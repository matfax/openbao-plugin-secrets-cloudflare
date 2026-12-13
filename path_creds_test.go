package cloudflaresecrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/client_golang/prometheus"
)

func newCredsTestBackend(t *testing.T, apiBaseURL string, storage logical.Storage, sys logical.SystemView) *cloudflareBackend {
	t.Helper()
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	if sys != nil {
		conf.System = sys
	}
	b := newBackend(newPluginMetrics(prometheus.NewRegistry()))
	b.apiBaseURL = apiBaseURL
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b
}

// TestCredsStandbyForwarding verifies that credential minting on creds/<name>
// returns logical.ErrReadOnly on performance standbys without calling the
// Cloudflare API, while succeeding on active nodes for both Read and Update.
func TestCredsStandbyForwarding(t *testing.T) {
	var createCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeTokenCountEnvelope(w, 0)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			n := createCalls.Add(1)
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n))
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	defer srv.Close()

	storage := &logical.InmemStorage{}
	active := newCredsTestBackend(t, srv.URL, storage, nil)
	standby := newCredsTestBackend(t, srv.URL, storage, &logical.StaticSystemView{
		ReplicationStateVal: consts.ReplicationPerformanceStandby,
	})
	ctx := context.Background()

	mustWrite(t, ctx, active, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})
	mustWrite(t, ctx, active, storage, "role/r", map[string]interface{}{
		"token_type": "account",
		"policies":   `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	})

	ops := []struct {
		name string
		op   logical.Operation
	}{
		{name: "read", op: logical.ReadOperation},
		{name: "update", op: logical.UpdateOperation},
	}

	for _, tc := range ops {
		t.Run("standby_"+tc.name, func(t *testing.T) {
			before := createCalls.Load()
			resp, err := standby.HandleRequest(ctx, &logical.Request{
				Operation: tc.op,
				Path:      "creds/r",
				Storage:   storage,
			})
			if !errors.Is(err, logical.ErrReadOnly) {
				t.Fatalf("standby %s: got err=%v resp=%v, want %v", tc.name, err, resp, logical.ErrReadOnly)
			}
			if resp != nil {
				t.Fatalf("standby %s: expected nil response with ErrReadOnly, got %v", tc.name, resp)
			}
			if got := createCalls.Load() - before; got != 0 {
				t.Fatalf("standby %s: expected 0 Cloudflare create calls, got %d", tc.name, got)
			}
		})
	}

	for _, tc := range ops {
		t.Run("active_"+tc.name, func(t *testing.T) {
			before := createCalls.Load()
			resp, err := active.HandleRequest(ctx, &logical.Request{
				Operation: tc.op,
				Path:      "creds/r",
				Storage:   storage,
			})
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("active %s: err=%v resp=%v", tc.name, err, resp)
			}
			if resp == nil || resp.Secret == nil {
				t.Fatalf("active %s: expected leased response, got %v", tc.name, resp)
			}
			if got := createCalls.Load() - before; got != 1 {
				t.Fatalf("active %s: expected 1 Cloudflare create call, got %d", tc.name, got)
			}
		})
	}
}

// TestCredsErrorsHideCloudflareDetails verifies that credential callers see
// only safe Cloudflare failure metadata, not configured destinations, account
// identifiers, parent tokens, or upstream error messages.
func TestCredsErrorsHideCloudflareDetails(t *testing.T) {
	const (
		parentToken    = "test-parent-token-sensitive-value"
		privateHost    = "private-api.example"
		upstreamText   = "private routing detail"
		permissionID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		permissionName = "Synthetic Permission"
	)

	assertSafeError := func(t *testing.T, err error, method string, wantStatusAndCode bool) {
		t.Helper()
		if err == nil {
			t.Fatal("expected credential request to return an error")
		}
		got := err.Error()
		for _, forbidden := range []string{privateHost, testAccountID, parentToken, upstreamText} {
			if strings.Contains(strings.ToLower(got), strings.ToLower(forbidden)) {
				t.Fatalf("credential error leaked %q: %q", forbidden, got)
			}
		}
		if !strings.Contains(got, method) {
			t.Fatalf("credential error %q does not identify %s operation", got, method)
		}
		if wantStatusAndCode && (!strings.Contains(got, "status 400") || !strings.Contains(got, "code 7003")) {
			t.Fatalf("credential error %q does not retain safe status and code", got)
		}
	}

	for _, tc := range []struct {
		name     string
		method   string
		policies string
	}{
		{
			name:   "permission_group_lookup",
			method: http.MethodGet,
			policies: `[{"permission_groups":[{"name":"` + permissionName + `"}],` +
				`"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		},
		{
			name:   "token_creation",
			method: http.MethodPost,
			policies: `[{"permission_groups":[{"id":"` + permissionID + `"}],` +
				`"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		},
	} {
		t.Run(tc.name+"_upstream_error", func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.method == http.MethodPost && r.Method == http.MethodGet {
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"total_count":0}}`)
					return
				}
				if r.Method != tc.method {
					t.Errorf("request method = %s, want %s", r.Method, tc.method)
				}
				writeEnvelope(w, http.StatusBadRequest, fmt.Sprintf(
					`{"success":false,"errors":[{"code":7003,"message":"%s from https://%s/accounts/%s for token %s"}]}`,
					upstreamText, privateHost, testAccountID, parentToken,
				))
			}))
			t.Cleanup(srv.Close)

			b, storage := newTestBackendWithAPI(t, srv.URL)
			ctx := context.Background()
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  parentToken,
			})
			mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
				"token_type": tokenTypeAccount,
				"policies":   tc.policies,
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			if resp != nil {
				t.Fatalf("credential failure returned response %#v", resp)
			}
			assertSafeError(t, err, tc.method, true)
		})
	}

	t.Run("invalid_private_request_url", func(t *testing.T) {
		b, storage := newTestBackendWithAPI(t, "https://"+privateHost+"/%")
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  parentToken,
		})
		mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies": `[{"permission_groups":[{"id":"` + permissionID + `"}],` +
				`"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
		})

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/r",
			Storage:   storage,
		})
		if resp != nil {
			t.Fatalf("credential failure returned response %#v", resp)
		}
		assertSafeError(t, err, http.MethodGet, false)
	})
}

// TestCredsTokenNameFormatAndTruncation verifies that minted tokens use the
// obao-<role>-<unix>-<8 hex> format, truncate role names longer than 64
// characters in the Cloudflare token name only, and preserve the full role name
// in the response data.
func TestCredsTokenNameFormatAndTruncation(t *testing.T) {
	var (
		mu       sync.Mutex
		gotNames []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeTokenCountEnvelope(w, 0)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			var body createTokenRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode create request: %v", err)
				writeEnvelope(w, http.StatusBadRequest, `{"success":false,"errors":[{"code":1,"message":"bad"}]}`)
				return
			}
			mu.Lock()
			gotNames = append(gotNames, body.Name)
			idx := len(gotNames)
			mu.Unlock()
			respJSON, _ := json.Marshal(map[string]any{
				"success": true,
				"result": map[string]any{
					"id":    fmt.Sprintf("tok-%d", idx),
					"value": fmt.Sprintf("val-%d", idx),
					"name":  body.Name,
				},
			})
			writeEnvelope(w, http.StatusOK, string(respJSON))
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	policies := `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	shortRole := "dns-editor"
	longRole := strings.Repeat("r", 64) + "abcdef" // 70 chars
	if len(longRole) != 70 {
		t.Fatalf("test bug: expected 70-char role, got %d", len(longRole))
	}

	for _, roleName := range []string{shortRole, longRole} {
		mustWrite(t, ctx, b, storage, "role/"+roleName, map[string]interface{}{
			"token_type": tokenTypeAccount,
			"policies":   policies,
		})
	}

	t.Run("short_role", func(t *testing.T) {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/" + shortRole,
			Storage:   storage,
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("creds read: err=%v resp=%v", err, resp)
		}
		gotName, _ := resp.Data["token_name"].(string)
		pattern := regexp.MustCompile(`^obao-` + regexp.QuoteMeta(shortRole) + `-\d+-[0-9a-f]{8}$`)
		if !pattern.MatchString(gotName) {
			t.Fatalf("token name %q did not match %s", gotName, pattern)
		}
		if resp.Data["role"] != shortRole {
			t.Fatalf("response role = %v, want %q", resp.Data["role"], shortRole)
		}
	})

	t.Run("long_role_truncated_to_64_chars", func(t *testing.T) {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "creds/" + longRole,
			Storage:   storage,
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("creds read: err=%v resp=%v", err, resp)
		}
		gotName, _ := resp.Data["token_name"].(string)
		wantPrefix := "obao-" + longRole[:64] + "-"
		pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(wantPrefix) + `\d+-[0-9a-f]{8}$`)
		if !pattern.MatchString(gotName) {
			t.Fatalf("long role token name %q did not match %s", gotName, pattern)
		}
		if len(gotName) > 89 {
			t.Fatalf("token name length %d exceeds 89: %q", len(gotName), gotName)
		}
		// Full 70-character role name must stay intact in the response.
		if resp.Data["role"] != longRole {
			t.Fatalf("response role = %q (len %d), want full %q (len %d)", resp.Data["role"], len(resp.Data["role"].(string)), longRole, len(longRole))
		}
	})
}

func writeTokenCountEnvelope(w http.ResponseWriter, total int) {
	count := total
	if count > listTokensPerPage {
		count = listTokensPerPage
	}
	tokens := make([]string, count)
	for i := range tokens {
		tokens[i] = fmt.Sprintf(`{"id":"existing-%d","name":"existing-%d","status":"active","expires_on":null}`, i, i)
	}
	totalPages := 1
	if total > 0 {
		totalPages = (total + listTokensPerPage - 1) / listTokensPerPage
	}
	writeEnvelope(w, http.StatusOK, fmt.Sprintf(
		`{"success":true,"result":[%s],"result_info":{"page":1,"per_page":%d,"count":%d,"total_count":%d,"total_pages":%d}}`,
		strings.Join(tokens, ","), listTokensPerPage, count, total, totalPages,
	))
}

func TestCredsTokenSafetyBudget(t *testing.T) {
	tests := []struct {
		name       string
		tokenType  string
		totalCount int
		wantCreate bool
	}{
		{name: "account below budget", tokenType: tokenTypeAccount, totalCount: accountTokenSafetyBudget - 1, wantCreate: true},
		{name: "account at budget", tokenType: tokenTypeAccount, totalCount: accountTokenSafetyBudget},
		{name: "user below budget", tokenType: tokenTypeUser, totalCount: userTokenSafetyBudget - 1, wantCreate: true},
		{name: "user at budget", tokenType: tokenTypeUser, totalCount: userTokenSafetyBudget},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var createCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
					writeTokenCountEnvelope(w, tc.totalCount)
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
					createCalls.Add(1)
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"val-1","name":"obao-r-1"}}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
				}
			}))
			defer srv.Close()

			b, storage := newTestBackendWithAPI(t, srv.URL)
			ctx := context.Background()
			mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
				"cloudflare_account_id":     testAccountID,
				"cloudflare_api_token":      "account-parent",
				"cloudflare_user_api_token": "user-parent",
			})
			policies := testPoliciesAccount
			if tc.tokenType == tokenTypeUser {
				policies = testPoliciesUser
			}
			mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
				"token_type": tc.tokenType,
				"policies":   policies,
			})

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			if tc.wantCreate {
				if err != nil || resp == nil || resp.Secret == nil || resp.IsError() {
					t.Fatalf("mint below budget: err=%v resp=%v", err, resp)
				}
				if got := createCalls.Load(); got != 1 {
					t.Fatalf("create calls = %d, want 1", got)
				}
				return
			}

			var coded logical.HTTPCodedError
			if !errors.As(err, &coded) || coded.Code() != http.StatusTooManyRequests {
				t.Fatalf("mint at budget: err=%T %v, want HTTP 429", err, err)
			}
			if resp != nil {
				t.Fatalf("mint at budget returned response: %v", resp)
			}
			if got := createCalls.Load(); got != 0 {
				t.Fatalf("create calls = %d, want 0", got)
			}
		})
	}
}

func TestCredsConcurrentMintsCannotRacePastSafetyBudget(t *testing.T) {
	var (
		totalCount  atomic.Int32
		createCalls atomic.Int32
		listCalls   atomic.Int32
		firstDone   = make(chan struct{})
		secondList  = make(chan struct{})
	)
	totalCount.Store(accountTokenSafetyBudget - 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
			call := listCalls.Add(1)
			if call == 1 {
				select {
				case <-secondList:
					writeTokenCountEnvelope(w, accountTokenSafetyBudget-1)
				case <-time.After(50 * time.Millisecond):
					writeTokenCountEnvelope(w, int(totalCount.Load()))
				}
				close(firstDone)
				return
			}
			select {
			case <-firstDone:
				writeTokenCountEnvelope(w, int(totalCount.Load()))
			default:
				close(secondList)
				writeTokenCountEnvelope(w, accountTokenSafetyBudget-1)
			}
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
			n := createCalls.Add(1)
			totalCount.Add(1)
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(
				`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"obao-r-%d"}}`, n, n, n,
			))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})
	mustWrite(t, ctx, b, storage, "role/r", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"policies":   testPoliciesAccount,
	})

	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "creds/r",
				Storage:   storage,
			})
			if err == nil && (resp == nil || resp.Secret == nil || resp.IsError()) {
				err = fmt.Errorf("unexpected mint response: %v", resp)
			}
			results <- err
		}()
	}
	close(start)

	var successes, rejected int
	for range 2 {
		err := <-results
		if err == nil {
			successes++
			continue
		}
		var coded logical.HTTPCodedError
		if errors.As(err, &coded) && coded.Code() == http.StatusTooManyRequests {
			rejected++
			continue
		}
		t.Fatalf("unexpected concurrent mint error: %T %v", err, err)
	}
	if successes != 1 || rejected != 1 || createCalls.Load() != 1 {
		t.Fatalf("successes=%d rejected=%d create_calls=%d, want 1/1/1", successes, rejected, createCalls.Load())
	}
}

// TestCredsOAuthMode verifies that in OAuth mode a mint authenticates to
// Cloudflare with the grant's access token, and that without a grant the
// caller is told which path authorizes the mount.
func TestCredsOAuthMode(t *testing.T) {
	ctx := context.Background()

	t.Run("mint_sends_the_access_token", func(t *testing.T) {
		oauth := newFakeOAuthServer(t)
		api := newOAuthMintAPI(t)
		b, storage, _ := newOAuthTestBackend(t, api.srv.URL, oauth)
		authorizeOAuth(t, b, storage)
		writeOAuthTestRole(t, b, storage)

		resp := mustCreds(t, ctx, b, storage, "r")
		if resp.Data["token"] != "val-1" || resp.Secret == nil {
			t.Fatalf("unexpected mint response: %#v", resp.Data)
		}
		if got := api.seenBearers(); strings.Join(got, ",") != "access-token-1,access-token-1" {
			t.Fatalf("bearer tokens sent to cloudflare (budget check, create) = %v, want [access-token-1 access-token-1]", got)
		}
	})

	t.Run("no_grant_names_the_start_path", func(t *testing.T) {
		oauth := newFakeOAuthServer(t)
		api := newOAuthMintAPI(t)
		b, storage, _ := newOAuthTestBackend(t, api.srv.URL, oauth)
		mustWrite(t, ctx, b, storage, "config", oauthConfigData())
		writeOAuthTestRole(t, b, storage)

		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "creds/r", Storage: storage})
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "config/oauth/start") {
			t.Fatalf("expected an error response naming config/oauth/start, got %v", resp)
		}
		if n := len(api.seenBearers()); n != 0 {
			t.Fatalf("cloudflare API got %d requests without a grant, want 0", n)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("token endpoint got %d requests without a grant, want 0", n)
		}
	})
}
