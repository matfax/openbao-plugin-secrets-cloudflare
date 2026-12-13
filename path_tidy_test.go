package cloudflaresecrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// fakeClock is a goroutine-safe clock for deterministic tidy tests under -race.
type fakeClock struct {
	unixNano atomic.Int64
}

func newFakeClock(t time.Time) *fakeClock {
	c := &fakeClock{}
	c.Set(t)
	return c
}

func (c *fakeClock) Now() time.Time {
	return time.Unix(0, c.unixNano.Load()).UTC()
}

func (c *fakeClock) Set(t time.Time) {
	c.unixNano.Store(t.UTC().UnixNano())
}

func (c *fakeClock) Advance(d time.Duration) {
	c.unixNano.Add(int64(d))
}

func newTidyTestBackend(t *testing.T, apiBaseURL string, clk *fakeClock) (*cloudflareBackend, logical.Storage) {
	t.Helper()
	b, storage := newTestBackendWithAPI(t, apiBaseURL)
	if clk != nil {
		b.now = clk.Now
		b.tidyMu.Lock()
		b.tidyLastStart = clk.Now()
		b.tidyMu.Unlock()
	}
	t.Cleanup(func() {
		b.Cleanup(context.Background())
	})
	return b, storage
}

func waitForTidyDone(t *testing.T, b *cloudflareBackend) {
	t.Helper()
	b.tidyMu.Lock()
	done := b.tidyDone
	b.tidyMu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for tidy pass to finish")
	}
}

func readTidyStatus(t *testing.T, b logical.Backend, storage logical.Storage) map[string]any {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "tidy/status",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("read tidy/status: %v", err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("read tidy/status unexpected resp: %#v", resp)
	}
	return resp.Data
}

func assertTidyAcceptedResponse(t *testing.T, resp *logical.Response) {
	t.Helper()
	if resp == nil {
		t.Fatal("expected non-nil 202 response")
	}
	if code, _ := resp.Data[logical.HTTPStatusCode].(int); code != http.StatusAccepted {
		t.Fatalf("http_status_code = %v, want %d", resp.Data[logical.HTTPStatusCode], http.StatusAccepted)
	}
	rawBody, ok := resp.Data[logical.HTTPRawBody].(string)
	if !ok || rawBody == "" {
		t.Fatalf("expected non-empty http_raw_body, got %#v", resp.Data[logical.HTTPRawBody])
	}
	var httpResp logical.HTTPResponse
	if err := json.Unmarshal([]byte(rawBody), &httpResp); err != nil {
		t.Fatalf("unmarshal http_raw_body: %v", err)
	}
	if started, _ := httpResp.Data["started"].(bool); !started {
		t.Fatalf("httpResp.Data[started] = %#v, want true", httpResp.Data["started"])
	}
}

func TestTidyStatusInitial(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, nil)
	data := readTidyStatus(t, b, storage)

	if running, ok := data["running"].(bool); !ok || running {
		t.Fatalf("running = %#v, want false", data["running"])
	}
	if data["last_pass"] != nil {
		t.Fatalf("last_pass = %#v, want nil before first pass", data["last_pass"])
	}

	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if !strings.Contains(string(raw), `"last_pass":null`) {
		t.Fatalf("expected last_pass:null in JSON, got %s", string(raw))
	}
}

// TestTidySelectionRules proves that tidy deletes ONLY tokens with the strict
// "obao-" prefix, a non-nil expires_on, and expires_on strictly before passStart.
func TestTidySelectionRules(t *testing.T) {
	passStart := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(passStart)

	expired := passStart.Add(-time.Second)
	exact := passStart
	future := passStart.Add(time.Minute)

	listedTokens := []tokenSummary{
		{ID: "del-1", Name: "obao-dns-1700000000-deadbeef", Status: "expired", ExpiresOn: &expired},
		{ID: "keep-future", Name: "obao-dns-1700000001-cafebabe", Status: "active", ExpiresOn: &future},
		{ID: "keep-vault", Name: "vault-dns-1700000000-deadbeef", Status: "expired", ExpiresOn: &expired},
		{ID: "keep-manual", Name: "my-manual-token", Status: "expired", ExpiresOn: &expired},
		{ID: "keep-upper", Name: "OBAO-dns-1700000000-deadbeef", Status: "expired", ExpiresOn: &expired},
		{ID: "keep-infix", Name: "x-obao-dns-1700000000-deadbeef", Status: "expired", ExpiresOn: &expired},
		{ID: "keep-nil-expiry", Name: "obao-no-expiry-1700000000-12345678", Status: "active", ExpiresOn: nil},
		{ID: "keep-exact-boundary", Name: "obao-boundary-1700000000-abcdef01", Status: "active", ExpiresOn: &exact},
	}

	var (
		mu      sync.Mutex
		deleted []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens":
			body, _ := json.Marshal(map[string]any{
				"success": true,
				"result":  listedTokens,
				"result_info": resultInfo{
					Page:       1,
					PerPage:    50,
					Count:      len(listedTokens),
					TotalCount: len(listedTokens),
					TotalPages: 1,
				},
			})
			writeEnvelope(w, http.StatusOK, string(body))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/"):
			id := strings.TrimPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/")
			mu.Lock()
			deleted = append(deleted, id)
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+id+`"}}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("tidy update: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)
	waitForTidyDone(t, b)

	mu.Lock()
	gotDeleted := slices.Clone(deleted)
	mu.Unlock()
	if !slices.Equal(gotDeleted, []string{"del-1"}) {
		t.Fatalf("deleted = %v, want [del-1]", gotDeleted)
	}

	status := readTidyStatus(t, b, storage)
	lp := status["last_pass"].(map[string]any)
	targets := lp["targets"].([]map[string]any)
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	tgt := targets[0]
	if tgt["listed"] != len(listedTokens) || tgt["matched"] != 1 || tgt["deleted"] != 1 || tgt["already_gone"] != 0 || tgt["total_count"] != len(listedTokens) || tgt["error"] != "" {
		t.Fatalf("unexpected target summary: %#v", tgt)
	}
}

// TestTidyListsAllPagesBeforeDeleting verifies that 120 tokens spread across 3
// pages (per_page=50, total_pages=3, total_count=120) are completely listed
// before the very first DELETE call is issued.
func TestTidyListsAllPagesBeforeDeleting(t *testing.T) {
	passStart := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(passStart)
	expired := passStart.Add(-time.Hour)
	future := passStart.Add(time.Hour)

	const totalTokens = 120
	all := make([]tokenSummary, totalTokens)
	var wantDeleted []string
	for i := range totalTokens {
		id := fmt.Sprintf("tok-%03d", i)
		if i == 0 || i == 55 || i == 119 {
			all[i] = tokenSummary{ID: id, Name: fmt.Sprintf("obao-role-%d-01234567", i), Status: "expired", ExpiresOn: &expired}
			wantDeleted = append(wantDeleted, id)
		} else {
			all[i] = tokenSummary{ID: id, Name: fmt.Sprintf("obao-role-%d-89abcdef", i), Status: "active", ExpiresOn: &future}
		}
	}

	var (
		mu     sync.Mutex
		events []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens":
			if got := r.URL.Query().Get("per_page"); got != "50" {
				t.Errorf("per_page = %q, want 50", got)
			}
			if got := r.URL.Query().Get("include_expired"); got != "true" {
				t.Errorf("include_expired = %q, want true", got)
			}
			page, err := strconv.Atoi(r.URL.Query().Get("page"))
			if err != nil || page < 1 || page > 3 {
				t.Errorf("unexpected page %q", r.URL.Query().Get("page"))
				writeEnvelope(w, http.StatusBadRequest, `{"success":false,"errors":[{"code":1,"message":"bad page"}]}`)
				return
			}
			mu.Lock()
			events = append(events, fmt.Sprintf("GET:page=%d", page))
			mu.Unlock()

			start := (page - 1) * 50
			end := min(start+50, totalTokens)
			slice := all[start:end]
			body, _ := json.Marshal(map[string]any{
				"success": true,
				"result":  slice,
				"result_info": resultInfo{
					Page:       page,
					PerPage:    50,
					Count:      len(slice),
					TotalCount: totalTokens,
					TotalPages: 3,
				},
			})
			writeEnvelope(w, http.StatusOK, string(body))

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/"):
			id := strings.TrimPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/")
			mu.Lock()
			events = append(events, "DELETE:"+id)
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+id+`"}}`)

		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)
	waitForTidyDone(t, b)

	mu.Lock()
	gotEvents := slices.Clone(events)
	mu.Unlock()

	wantEvents := []string{
		"GET:page=1",
		"GET:page=2",
		"GET:page=3",
		"DELETE:tok-000",
		"DELETE:tok-055",
		"DELETE:tok-119",
	}
	if !slices.Equal(gotEvents, wantEvents) {
		t.Fatalf("request order = %v, want %v", gotEvents, wantEvents)
	}

	status := readTidyStatus(t, b, storage)
	lp := status["last_pass"].(map[string]any)
	tgt := lp["targets"].([]map[string]any)[0]
	if tgt["listed"] != totalTokens || tgt["total_count"] != totalTokens || tgt["matched"] != len(wantDeleted) || tgt["deleted"] != len(wantDeleted) {
		t.Fatalf("unexpected target counts: %#v", tgt)
	}
}

// TestTidyTargetsOrderIsolationAndPrivacy verifies:
//   - targets run in deterministic order: config account -> sorted distinct
//     account-role account_ids -> user target
//   - user-context roles with an account_id are NOT added as account targets
//   - one target failing does NOT stop subsequent targets
//   - tidy/status contains ZERO account_id strings anywhere in its JSON output
func TestTidyTargetsOrderIsolationAndPrivacy(t *testing.T) {
	const (
		cfgAccount   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		roleAccountA = "11111111111111111111111111111111"
		roleAccountB = "22222222222222222222222222222222"
		userRoleAcct = "33333333333333333333333333333333"
	)

	passStart := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(passStart)
	expired := passStart.Add(-time.Minute)

	var (
		mu          sync.Mutex
		targetOrder []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mu.Lock()
			targetOrder = append(targetOrder, r.URL.Path)
			mu.Unlock()

			switch r.URL.Path {
			case "/accounts/" + cfgAccount + "/tokens":
				body, _ := json.Marshal(map[string]any{
					"success":     true,
					"result":      []tokenSummary{{ID: "cfg-tok", Name: "obao-cfg-1-aaaaaaaa", ExpiresOn: &expired}},
					"result_info": resultInfo{Page: 1, PerPage: 50, Count: 1, TotalCount: 1, TotalPages: 1},
				})
				writeEnvelope(w, http.StatusOK, string(body))
			case "/accounts/" + roleAccountA + "/tokens":
				// Simulate a failure on the second target; subsequent targets must still run.
				writeEnvelope(w, http.StatusForbidden, `{"success":false,"errors":[{"code":9109,"message":"forbidden"}]}`)
			case "/accounts/" + roleAccountB + "/tokens":
				body, _ := json.Marshal(map[string]any{
					"success":     true,
					"result":      []tokenSummary{{ID: "b-tok", Name: "obao-b-1-bbbbbbbb", ExpiresOn: &expired}},
					"result_info": resultInfo{Page: 1, PerPage: 50, Count: 1, TotalCount: 1, TotalPages: 1},
				})
				writeEnvelope(w, http.StatusOK, string(body))
			case "/user/tokens":
				body, _ := json.Marshal(map[string]any{
					"success":     true,
					"result":      []tokenSummary{{ID: "u-tok", Name: "obao-u-1-cccccccc", ExpiresOn: &expired}},
					"result_info": resultInfo{Page: 1, PerPage: 50, Count: 1, TotalCount: 1, TotalPages: 1},
				})
				writeEnvelope(w, http.StatusOK, string(body))
			default:
				t.Errorf("unexpected GET %s", r.URL.Path)
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
			}
			return
		}
		if r.Method == http.MethodDelete {
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{}}`)
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	policies := `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + cfgAccount + `":"*"}}]`

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id":     cfgAccount,
		"cloudflare_api_token":      "acct-parent",
		"cloudflare_user_api_token": "user-parent",
	})
	// Write roleAccountB before roleAccountA to prove lexicographical sorting.
	mustWrite(t, ctx, b, storage, "role/z-role", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"account_id": roleAccountB,
		"policies":   policies,
	})
	mustWrite(t, ctx, b, storage, "role/a-role", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"account_id": roleAccountA,
		"policies":   policies,
	})
	// Duplicate of roleAccountB and duplicate of cfgAccount must not repeat.
	mustWrite(t, ctx, b, storage, "role/dup-b", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"account_id": roleAccountB,
		"policies":   policies,
	})
	mustWrite(t, ctx, b, storage, "role/dup-cfg", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"account_id": cfgAccount,
		"policies":   policies,
	})
	// A user role carrying an account_id must NOT be tidied as an account target.
	mustWrite(t, ctx, b, storage, "role/user-role", map[string]interface{}{
		"token_type": tokenTypeUser,
		"account_id": userRoleAcct,
		"policies":   policies,
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)
	waitForTidyDone(t, b)

	mu.Lock()
	gotOrder := slices.Clone(targetOrder)
	mu.Unlock()
	wantOrder := []string{
		"/accounts/" + cfgAccount + "/tokens",
		"/accounts/" + roleAccountA + "/tokens",
		"/accounts/" + roleAccountB + "/tokens",
		"/user/tokens",
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("target order = %v, want %v", gotOrder, wantOrder)
	}

	status := readTidyStatus(t, b, storage)
	lp := status["last_pass"].(map[string]any)
	targets := lp["targets"].([]map[string]any)
	if len(targets) != 4 {
		t.Fatalf("expected 4 targets, got %d: %#v", len(targets), targets)
	}

	// Verify per-target isolation: target 1 failed, targets 0, 2, 3 succeeded.
	if targets[0]["token_type"] != tokenTypeAccount || targets[0]["deleted"] != 1 || targets[0]["error"] != "" {
		t.Fatalf("unexpected target[0]: %#v", targets[0])
	}
	if targets[1]["token_type"] != tokenTypeAccount || targets[1]["error"] == "" {
		t.Fatalf("expected error on target[1], got %#v", targets[1])
	}
	if targets[2]["token_type"] != tokenTypeAccount || targets[2]["deleted"] != 1 || targets[2]["error"] != "" {
		t.Fatalf("unexpected target[2] (should still run after target[1] error): %#v", targets[2])
	}
	if targets[3]["token_type"] != tokenTypeUser || targets[3]["deleted"] != 1 || targets[3]["error"] != "" {
		t.Fatalf("unexpected target[3] (user target): %#v", targets[3])
	}

	// Privacy: verify exact allowed keys on each target and zero account_id
	// leakage anywhere in the serialized status JSON.
	allowedKeys := []string{"already_gone", "deleted", "error", "listed", "matched", "token_type", "total_count"}
	for i, tgt := range targets {
		keys := make([]string, 0, len(tgt))
		for k := range tgt {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, allowedKeys) {
			t.Fatalf("target[%d] keys = %v, want %v", i, keys, allowedKeys)
		}
	}

	rawJSON, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	s := string(rawJSON)
	for _, secretAcct := range []string{cfgAccount, roleAccountA, roleAccountB, userRoleAcct, "account_id"} {
		if strings.Contains(s, secretAcct) {
			t.Fatalf("tidy/status JSON leaked %q: %s", secretAcct, s)
		}
	}
}

// TestTidyTransportErrorDoesNotLeakAccountID verifies that even a low-level
// *url.Error (whose default Error() contains the full request URL with
// /accounts/{account_id}/tokens) does not leak account_id in tidy/status.
func TestTidyTransportErrorDoesNotLeakAccountID(t *testing.T) {
	// Start and immediately close a server so every HTTP call fails with a *url.Error.
	srv := httptest.NewServer(http.NotFoundHandler())
	closedURL := srv.URL
	srv.Close()

	b, storage := newTidyTestBackend(t, closedURL, newFakeClock(time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)))
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	res := b.tidyTarget(ctx, tidyTarget{
		scope:       tokenScope{Type: tokenTypeAccount, AccountID: testAccountID},
		parentToken: "parent",
	}, time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC))
	if res.Error == "" {
		t.Fatal("expected transport error, got empty error")
	}
	if strings.Contains(res.Error, testAccountID) {
		t.Fatalf("tidyTarget error leaked account_id %q: %q", testAccountID, res.Error)
	}
}

// TestTidy429And404Handling verifies:
//   - a 429 during listing or deletion ends that target's work immediately with
//     zero retries and records an error while still running subsequent targets
//   - a 404 during deletion increments already_gone (not deleted, not error)
//     and continues deleting remaining tokens
func TestTidy429And404Handling(t *testing.T) {
	passStart := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(passStart)
	expired := passStart.Add(-time.Minute)

	t.Run("429_on_list_no_retry_and_next_target_runs", func(t *testing.T) {
		var acctListCalls, userListCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/accounts/" + testAccountID + "/tokens":
				acctListCalls.Add(1)
				w.Header().Set("Retry-After", "0")
				writeEnvelope(w, http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
			case "/user/tokens":
				userListCalls.Add(1)
				writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
			}
		}))
		defer srv.Close()

		b, storage := newTidyTestBackend(t, srv.URL, clk)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id":     testAccountID,
			"cloudflare_api_token":      "acct-parent",
			"cloudflare_user_api_token": "user-parent",
		})

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "tidy",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("tidy: %v", err)
		}
		assertTidyAcceptedResponse(t, resp)
		waitForTidyDone(t, b)

		if got := acctListCalls.Load(); got != 1 {
			t.Fatalf("account list attempts on 429 = %d, want 1 (no retry)", got)
		}
		if got := userListCalls.Load(); got != 1 {
			t.Fatalf("user list attempts = %d, want 1 (must still run after account 429)", got)
		}

		status := readTidyStatus(t, b, storage)
		targets := status["last_pass"].(map[string]any)["targets"].([]map[string]any)
		if len(targets) != 2 {
			t.Fatalf("expected 2 targets, got %d", len(targets))
		}
		if !strings.Contains(targets[0]["error"].(string), "429") {
			t.Fatalf("target[0] expected 429 error, got %#v", targets[0])
		}
		if targets[1]["error"] != "" {
			t.Fatalf("target[1] expected no error, got %#v", targets[1])
		}
	})

	t.Run("404_counts_as_already_gone_and_429_stops_further_deletes", func(t *testing.T) {
		var (
			mu          sync.Mutex
			deleteCalls []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens" {
				body, _ := json.Marshal(map[string]any{
					"success": true,
					"result": []tokenSummary{
						{ID: "tok-ok", Name: "obao-a-1-11111111", ExpiresOn: &expired},
						{ID: "tok-404", Name: "obao-b-1-22222222", ExpiresOn: &expired},
						{ID: "tok-429", Name: "obao-c-1-33333333", ExpiresOn: &expired},
						{ID: "tok-after-429", Name: "obao-d-1-44444444", ExpiresOn: &expired},
					},
					"result_info": resultInfo{Page: 1, PerPage: 50, Count: 4, TotalCount: 4, TotalPages: 1},
				})
				writeEnvelope(w, http.StatusOK, string(body))
				return
			}
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/") {
				id := strings.TrimPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/")
				mu.Lock()
				deleteCalls = append(deleteCalls, id)
				mu.Unlock()
				switch id {
				case "tok-ok":
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-ok"}}`)
				case "tok-404":
					writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1001,"message":"not found"}]}`)
				case "tok-429":
					w.Header().Set("Retry-After", "0")
					writeEnvelope(w, http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
				default:
					t.Errorf("unexpected delete of %s after 429", id)
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":{}}`)
				}
				return
			}
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}))
		defer srv.Close()

		b, storage := newTidyTestBackend(t, srv.URL, clk)
		ctx := context.Background()
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "acct-parent",
		})

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "tidy",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("tidy: %v", err)
		}
		assertTidyAcceptedResponse(t, resp)
		waitForTidyDone(t, b)

		mu.Lock()
		gotDeletes := slices.Clone(deleteCalls)
		mu.Unlock()
		wantDeletes := []string{"tok-ok", "tok-404", "tok-429"}
		if !slices.Equal(gotDeletes, wantDeletes) {
			t.Fatalf("delete calls = %v, want %v", gotDeletes, wantDeletes)
		}

		status := readTidyStatus(t, b, storage)
		tgt := status["last_pass"].(map[string]any)["targets"].([]map[string]any)[0]
		if tgt["listed"] != 4 || tgt["matched"] != 4 || tgt["deleted"] != 1 || tgt["already_gone"] != 1 {
			t.Fatalf("unexpected counts: %#v", tgt)
		}
		if !strings.Contains(tgt["error"].(string), "429") {
			t.Fatalf("expected 429 error on target, got %#v", tgt)
		}
	})
}

// TestTidyConcurrencyStatusAndValidation verifies:
//   - first tidy returns HTTP 202 with started: true
//   - second tidy while running returns HTTP 409 ("a tidy pass is already running")
//   - tidy/status shows running: true during pass, then running: false with
//     RFC 3339 UTC started_at and finished_at once complete
//   - tidy rejects unknown fields with HTTP 400
func TestTidyConcurrencyStatusAndValidation(t *testing.T) {
	startTime := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(startTime)

	inFlight := make(chan struct{})
	release := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens" {
			close(inFlight)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
			return
		}
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	// Unknown fields on tidy must be rejected with HTTP 400 before starting a pass.
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
		Data:      map[string]interface{}{"bogus": true},
	})
	assertUnknownFieldError(t, resp, err, "unknown field: bogus")

	// First tidy call starts the background pass and returns HTTP 202.
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("first tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)

	// Wait until the goroutine is actively inside the HTTP handler.
	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for tidy request to reach server")
	}

	// Status during pass: running=true, last_pass=nil.
	during := readTidyStatus(t, b, storage)
	if running, _ := during["running"].(bool); !running {
		t.Fatalf("running during pass = %#v, want true", during["running"])
	}
	if during["last_pass"] != nil {
		t.Fatalf("last_pass during first pass = %#v, want nil", during["last_pass"])
	}

	// Second tidy call while running must return HTTP 409.
	resp2, err2 := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if resp2 != nil {
		t.Fatalf("expected nil response on 409, got %#v", resp2)
	}
	var coded logical.HTTPCodedError
	if !errors.As(err2, &coded) || coded.Code() != http.StatusConflict {
		t.Fatalf("expected HTTP 409 CodedError, got %T (%v)", err2, err2)
	}
	if err2.Error() != "a tidy pass is already running" {
		t.Fatalf("409 message = %q, want %q", err2.Error(), "a tidy pass is already running")
	}

	// Advance clock by 4 seconds and release the HTTP handler.
	clk.Advance(4 * time.Second)
	close(release)
	waitForTidyDone(t, b)

	after := readTidyStatus(t, b, storage)
	if running, _ := after["running"].(bool); running {
		t.Fatalf("running after pass = %#v, want false", after["running"])
	}
	lp, ok := after["last_pass"].(map[string]any)
	if !ok {
		t.Fatalf("expected last_pass map after completion, got %#v", after["last_pass"])
	}
	if got := lp["started_at"]; got != "2026-12-06T13:00:00Z" {
		t.Fatalf("started_at = %#v, want 2026-12-06T13:00:00Z", got)
	}
	if got := lp["finished_at"]; got != "2026-12-06T13:00:04Z" {
		t.Fatalf("finished_at = %#v, want 2026-12-06T13:00:04Z", got)
	}
}

// TestTidyPeriodicScheduleAndDisable verifies:
//   - PeriodicFunc does not fire before 1 hour after backend load
//   - PeriodicFunc fires once >= 1 hour has elapsed
//   - PeriodicFunc does not fire again until another hour passes
//   - disable_periodic_tidy=true prevents PeriodicFunc from starting a pass
func TestTidyPeriodicScheduleAndDisable(t *testing.T) {
	t.Run("hourly_cadence_after_load", func(t *testing.T) {
		var listCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			listCalls.Add(1)
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
		}))
		defer srv.Close()

		t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(t0)
		b, storage := newTidyTestBackend(t, srv.URL, clk)
		ctx := context.Background()

		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent",
		})

		tick := func() {
			t.Helper()
			if _, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.RollbackOperation,
				Storage:   storage,
			}); err != nil {
				t.Fatalf("rollback/periodic tick: %v", err)
			}
		}

		// 59m59s after load: must NOT fire.
		clk.Set(t0.Add(time.Hour - time.Second))
		tick()
		waitForTidyDone(t, b)
		if got := listCalls.Load(); got != 0 {
			t.Fatalf("periodic tidy fired too early (at 59m59s): listCalls=%d", got)
		}

		// Exactly 1h00m00s after load: MUST fire.
		clk.Set(t0.Add(time.Hour))
		tick()
		waitForTidyDone(t, b)
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("periodic tidy did not fire at 1h: listCalls=%d", got)
		}

		// 30m later: must NOT fire again yet.
		clk.Set(t0.Add(90 * time.Minute))
		tick()
		waitForTidyDone(t, b)
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("periodic tidy fired again after only 30m: listCalls=%d", got)
		}

		// Another full hour later: MUST fire a second time.
		clk.Set(t0.Add(2 * time.Hour))
		tick()
		waitForTidyDone(t, b)
		if got := listCalls.Load(); got != 2 {
			t.Fatalf("periodic tidy did not fire at 2h: listCalls=%d", got)
		}
	})

	t.Run("disable_periodic_tidy_blocks_periodic_but_not_manual", func(t *testing.T) {
		var listCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			listCalls.Add(1)
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
		}))
		defer srv.Close()

		t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		clk := newFakeClock(t0)
		b, storage := newTidyTestBackend(t, srv.URL, clk)
		ctx := context.Background()

		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent",
			"disable_periodic_tidy": true,
		})

		clk.Set(t0.Add(2 * time.Hour))
		if _, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.RollbackOperation,
			Storage:   storage,
		}); err != nil {
			t.Fatalf("periodic tick: %v", err)
		}
		waitForTidyDone(t, b)
		if got := listCalls.Load(); got != 0 {
			t.Fatalf("disable_periodic_tidy=true must block periodic tidy, got %d list calls", got)
		}

		// Manual tidy still runs even when periodic tidy is disabled.
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "tidy",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("manual tidy: %v", err)
		}
		assertTidyAcceptedResponse(t, resp)
		waitForTidyDone(t, b)
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("manual tidy should run when disable_periodic_tidy=true, got %d list calls", got)
		}
	})
}

// TestTidyStandbyForwarding verifies that both tidy and tidy/status return
// logical.ErrReadOnly on performance standbys without making any Cloudflare calls.
func TestTidyStandbyForwarding(t *testing.T) {
	var apiCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
	}))
	defer srv.Close()

	storage := &logical.InmemStorage{}
	active := newCredsTestBackend(t, srv.URL, storage, nil)
	t.Cleanup(func() { active.Cleanup(context.Background()) })
	standby := newCredsTestBackend(t, srv.URL, storage, &logical.StaticSystemView{
		ReplicationStateVal: consts.ReplicationPerformanceStandby,
	})
	t.Cleanup(func() { standby.Cleanup(context.Background()) })

	ctx := context.Background()
	mustWrite(t, ctx, active, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	cases := []struct {
		name string
		op   logical.Operation
		path string
	}{
		{name: "tidy_update", op: logical.UpdateOperation, path: "tidy"},
		{name: "tidy_status_read", op: logical.ReadOperation, path: "tidy/status"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := standby.HandleRequest(ctx, &logical.Request{
				Operation: tc.op,
				Path:      tc.path,
				Storage:   storage,
			})
			if !errors.Is(err, logical.ErrReadOnly) {
				t.Fatalf("standby %s: got err=%v resp=%v, want %v", tc.name, err, resp, logical.ErrReadOnly)
			}
			if resp != nil {
				t.Fatalf("standby %s: expected nil response with ErrReadOnly, got %v", tc.name, resp)
			}
		})
	}
	if got := apiCalls.Load(); got != 0 {
		t.Fatalf("expected 0 Cloudflare API calls from standby, got %d", got)
	}
}

// TestTidySelectionRawJSONMissingNullAndZeroExpiry proves that raw Cloudflare
// JSON tokens with omitted expires_on, null expires_on, or the Go zero
// timestamp "0001-01-01T00:00:00Z" are NEVER deleted.
func TestTidySelectionRawJSONMissingNullAndZeroExpiry(t *testing.T) {
	passStart := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(passStart)

	var (
		mu      sync.Mutex
		deleted []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts/"+testAccountID+"/tokens":
			writeEnvelope(w, http.StatusOK, `{
				"success": true,
				"result": [
					{"id":"keep-omitted","name":"obao-omitted-1-11111111","status":"active"},
					{"id":"keep-null","name":"obao-null-1-22222222","status":"active","expires_on":null},
					{"id":"keep-zero","name":"obao-zero-1-33333333","status":"active","expires_on":"0001-01-01T00:00:00Z"},
					{"id":"del-real","name":"obao-real-1-44444444","status":"expired","expires_on":"2026-12-06T12:00:00Z"}
				],
				"result_info": {"page":1,"per_page":50,"count":4,"total_count":4,"total_pages":1}
			}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/"):
			id := strings.TrimPrefix(r.URL.Path, "/accounts/"+testAccountID+"/tokens/")
			mu.Lock()
			deleted = append(deleted, id)
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+id+`"}}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)
	waitForTidyDone(t, b)

	mu.Lock()
	gotDeleted := slices.Clone(deleted)
	mu.Unlock()
	if !slices.Equal(gotDeleted, []string{"del-real"}) {
		t.Fatalf("deleted = %v, want [del-real] (omitted, null, and zero expires_on must all be kept)", gotDeleted)
	}
}

// TestTidyErrorScrubbing verifies that centralized client errors and the tidy
// fallback never disclose account IDs, parent tokens, upstream messages, or
// request URLs.
func TestTidyErrorScrubbing(t *testing.T) {
	const (
		acctID      = "0123456789abcdef0123456789abcdef"
		parentToken = "cf-secret-parent-token-value-9999"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate Cloudflare error 7003 echoing both the account_id (in
		// mixed/upper case) and the parent token in the error message.
		writeEnvelope(w, http.StatusBadRequest, fmt.Sprintf(
			`{"success":false,"errors":[{"code":7003,"message":"Could not route to /accounts/%s/tokens (%s) for token %s"}]}`,
			acctID, strings.ToUpper(acctID), parentToken,
		))
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, newFakeClock(time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)))
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": acctID,
		"cloudflare_api_token":  parentToken,
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)
	waitForTidyDone(t, b)

	status := readTidyStatus(t, b, storage)
	rawJSON, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	lowerStatus := strings.ToLower(string(rawJSON))
	if strings.Contains(lowerStatus, strings.ToLower(acctID)) {
		t.Fatalf("tidy/status leaked account_id: %s", string(rawJSON))
	}
	if strings.Contains(string(rawJSON), parentToken) {
		t.Fatalf("tidy/status leaked parentToken: %s", string(rawJSON))
	}
	if strings.Contains(string(rawJSON), "Could not route") {
		t.Fatalf("tidy/status leaked upstream error message: %s", string(rawJSON))
	}
	if !strings.Contains(string(rawJSON), "GET") || !strings.Contains(string(rawJSON), "status 400") || !strings.Contains(string(rawJSON), "code 7003") {
		t.Fatalf("tidy/status omitted safe operation, status, or code: %s", string(rawJSON))
	}

	// Also verify *url.Error with nil inner Err does not fall through to urlErr.Error().
	nilInner := &url.Error{
		Op:  http.MethodGet,
		URL: "https://api.cloudflare.com/client/v4/accounts/" + acctID + "/tokens",
		Err: nil,
	}
	scrubbed := tidyErrorString(nilInner, tidyTarget{
		scope:       tokenScope{Type: tokenTypeAccount, AccountID: acctID},
		parentToken: parentToken,
	})
	if strings.Contains(strings.ToLower(scrubbed), strings.ToLower(acctID)) || strings.Contains(scrubbed, "api.cloudflare.com") {
		t.Fatalf("tidyErrorString with nil urlErr.Err leaked URL/account_id: %q", scrubbed)
	}
}

// TestTidyPaginationFallbackUsesResultInfoPerPage verifies that when
// result_info omits total_pages (0) but specifies per_page, pagination stops
// based on result_info.per_page rather than hardcoding 50.
func TestTidyPaginationFallbackUsesResultInfoPerPage(t *testing.T) {
	passStart := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(passStart)
	future := passStart.Add(time.Hour)

	var pagesSeen []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		mu.Lock()
		pagesSeen = append(pagesSeen, page)
		mu.Unlock()
		switch page {
		case "1":
			body, _ := json.Marshal(map[string]any{
				"success": true,
				"result": []tokenSummary{
					{ID: "t1", Name: "obao-a-1-11111111", ExpiresOn: &future},
					{ID: "t2", Name: "obao-b-1-22222222", ExpiresOn: &future},
				},
				"result_info": resultInfo{Page: 1, PerPage: 2, Count: 2, TotalCount: 3, TotalPages: 0},
			})
			writeEnvelope(w, http.StatusOK, string(body))
		case "2":
			body, _ := json.Marshal(map[string]any{
				"success": true,
				"result": []tokenSummary{
					{ID: "t3", Name: "obao-c-1-33333333", ExpiresOn: &future},
				},
				"result_info": resultInfo{Page: 2, PerPage: 2, Count: 1, TotalCount: 3, TotalPages: 0},
			})
			writeEnvelope(w, http.StatusOK, string(body))
		default:
			t.Errorf("unexpected page %q", page)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, resp)
	waitForTidyDone(t, b)

	mu.Lock()
	gotPages := slices.Clone(pagesSeen)
	mu.Unlock()
	if !slices.Equal(gotPages, []string{"1", "2"}) {
		t.Fatalf("pages requested = %v, want [1 2]", gotPages)
	}
	status := readTidyStatus(t, b, storage)
	tgt := status["last_pass"].(map[string]any)["targets"].([]map[string]any)[0]
	if tgt["listed"] != 3 || tgt["total_count"] != 3 {
		t.Fatalf("unexpected counts: %#v", tgt)
	}
}

// TestTidyClosedPreventsNewPass verifies that once Clean has been called on the
// backend, neither manual tidy nor periodicFunc starts a new pass.
func TestTidyClosedPreventsNewPass(t *testing.T) {
	var apiCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
	}))
	defer srv.Close()

	t0 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(t0)
	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	b.Cleanup(ctx)

	// Manual tidy after Clean must fail without calling Cloudflare.
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	}); err == nil {
		t.Fatal("expected error from tidy after Cleanup, got nil")
	}

	// Periodic tick after Clean must silently no-op without calling Cloudflare.
	clk.Set(t0.Add(2 * time.Hour))
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RollbackOperation,
		Storage:   storage,
	}); err != nil {
		t.Fatalf("periodic tick after Cleanup: %v", err)
	}
	if got := apiCalls.Load(); got != 0 {
		t.Fatalf("expected 0 API calls after Cleanup, got %d", got)
	}
	// No pass may have been left running or registered by the tick either.
	b.tidyMu.Lock()
	done := b.tidyDone
	b.tidyMu.Unlock()
	if done != nil {
		t.Fatal("periodic tick after Cleanup started a tidy pass")
	}
}

// TestTidyOAuthMode verifies a tidy pass in OAuth mode authenticates with the
// grant's access token, keeps that token out of tidy/status, and has no
// account target when there is no grant.
func TestTidyOAuthMode(t *testing.T) {
	ctx := context.Background()
	runTidy := func(t *testing.T, b *cloudflareBackend, storage logical.Storage) map[string]any {
		t.Helper()
		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "tidy", Storage: storage})
		if err != nil {
			t.Fatalf("tidy: %v", err)
		}
		assertTidyAcceptedResponse(t, resp)
		waitForTidyDone(t, b)
		return readTidyStatus(t, b, storage)
	}
	targetTypes := func(t *testing.T, status map[string]any) []string {
		t.Helper()
		lastPass, _ := status["last_pass"].(map[string]any)
		targets, _ := lastPass["targets"].([]map[string]any)
		var types []string
		for _, target := range targets {
			types = append(types, target["token_type"].(string))
		}
		return types
	}

	t.Run("pass_uses_the_access_token_and_never_reports_it", func(t *testing.T) {
		var (
			mu      sync.Mutex
			bearers []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			mu.Lock()
			bearers = append(bearers, bearer)
			mu.Unlock()
			// An error that echoes the credential, as a proxy might.
			writeEnvelope(w, http.StatusForbidden, fmt.Sprintf(`{"success":false,"errors":[{"code":9109,"message":"denied for %s"}]}`, bearer))
		}))
		defer srv.Close()

		oauth := newFakeOAuthServer(t)
		b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
		authorizeOAuth(t, b, storage)

		status := runTidy(t, b, storage)
		mu.Lock()
		got := slices.Clone(bearers)
		mu.Unlock()
		if len(got) != 1 || got[0] != "access-token-1" {
			t.Fatalf("bearer tokens sent to cloudflare = %v, want [access-token-1]", got)
		}
		if types := targetTypes(t, status); !slices.Equal(types, []string{tokenTypeAccount}) {
			t.Fatalf("tidy targets = %v, want [account]", types)
		}
		rawJSON, err := json.Marshal(status)
		if err != nil {
			t.Fatalf("marshal status: %v", err)
		}
		if strings.Contains(string(rawJSON), "access-token-1") {
			t.Fatalf("tidy/status leaked the access token: %s", rawJSON)
		}
		if strings.Contains(string(rawJSON), "denied for") {
			t.Fatalf("tidy/status leaked the upstream error message: %s", rawJSON)
		}
		if !strings.Contains(string(rawJSON), "GET") || !strings.Contains(string(rawJSON), "status 403") || !strings.Contains(string(rawJSON), "code 9109") {
			t.Fatalf("tidy/status omitted safe operation, status, or code: %s", rawJSON)
		}
	})

	t.Run("scheduled_pass_refreshes_unless_periodic_tidy_is_disabled", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":[]}`)
		}))
		defer srv.Close()

		oauth := newFakeOAuthServer(t)
		b, storage, clk := newOAuthTestBackend(t, srv.URL, oauth)
		authorizeOAuth(t, b, storage)
		b.tidyMu.Lock()
		b.tidyLastStart = clk.Now()
		b.tidyMu.Unlock()
		tick := func() {
			t.Helper()
			if err := b.periodicFunc(ctx, &logical.Request{Storage: storage}); err != nil {
				t.Fatalf("periodicFunc: %v", err)
			}
			waitForTidyDone(t, b)
		}

		// Disabled: the scheduler still ticks, and must leave the grant alone
		// even though the access token has expired.
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{"disable_periodic_tidy": true})
		clk.Advance(2 * time.Hour)
		tick()
		tick()
		if n := len(oauth.requests("refresh_token")); n != 0 {
			t.Fatalf("refreshes with periodic tidy disabled = %d, want 0", n)
		}

		// Enabled: the due pass refreshes once, which keeps the grant in use.
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: "config", Storage: storage,
			Data: map[string]interface{}{"disable_periodic_tidy": false},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}
		tick()
		tick()
		if n := len(oauth.requests("refresh_token")); n != 1 {
			t.Fatalf("refreshes for one due scheduled pass = %d, want 1", n)
		}
		if types := targetTypes(t, readTidyStatus(t, b, storage)); !slices.Equal(types, []string{tokenTypeAccount}) {
			t.Fatalf("tidy targets = %v, want [account]", types)
		}
	})

	t.Run("refresh_failure_does_not_block_the_user_context", func(t *testing.T) {
		// A token endpoint outage says nothing about the user parent token,
		// whose tokens must still be tidied.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":[]}`)
		}))
		defer srv.Close()

		oauth := newFakeOAuthServer(t)
		b, storage, clk := newOAuthTestBackend(t, srv.URL, oauth)
		authorizeOAuth(t, b, storage)
		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{"cloudflare_user_api_token": "user-parent"})
		clk.Advance(2 * time.Hour)
		oauth.setRespond(func(url.Values) (int, string) { return http.StatusServiceUnavailable, `busy` })

		status := runTidy(t, b, storage)
		if types := targetTypes(t, status); !slices.Equal(types, []string{tokenTypeUser}) {
			t.Fatalf("tidy targets = %v, want [user]", types)
		}
	})

	t.Run("no_grant_means_no_account_target", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Path != "/user/tokens" {
				t.Errorf("unexpected tidy request %s %s", r.Method, r.URL.Path)
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":[]}`)
		}))
		defer srv.Close()

		oauth := newFakeOAuthServer(t)
		b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
		data := oauthConfigData()
		data["cloudflare_user_api_token"] = "user-parent"
		mustWrite(t, ctx, b, storage, "config", data)

		status := runTidy(t, b, storage)
		if types := targetTypes(t, status); !slices.Equal(types, []string{tokenTypeUser}) {
			t.Fatalf("tidy targets = %v, want [user]", types)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("cloudflare API got %d requests, want 1 (the user target)", got)
		}
	})
}
