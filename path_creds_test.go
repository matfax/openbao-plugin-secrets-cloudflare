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
		if got := api.seenBearers(); len(got) != 1 || got[0] != "access-token-1" {
			t.Fatalf("bearer tokens sent to cloudflare = %v, want [access-token-1]", got)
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
