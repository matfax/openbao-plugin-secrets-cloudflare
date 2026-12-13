package cloudflaresecrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestRevokeGracefulWhenConfigDeleted verifies that if the backend config is
// removed while a lease is outstanding, revocation clears the lease (returns no
// error) instead of failing forever; the Cloudflare token is reclaimed by its
// expires_on backstop. [M4/M5]
func TestRevokeGracefulWhenConfigDeleted(t *testing.T) {
	var deleteCalled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeTokenCountEnvelope(w, 0)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok","value":"val","name":"n"}}`)
		case r.Method == http.MethodDelete:
			deleteCalled = true
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok"}}`)
		default:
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
		"token_type": "account",
		"policies":   `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	})
	minted := mustCreds(t, ctx, b, storage, "r")

	// Remove the config, then revoke the outstanding lease.
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation, Path: "config", Storage: storage,
	}); err != nil {
		t.Fatalf("delete config: %v", err)
	}

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/r",
		Storage:   storage,
		Secret:    minted.Secret,
	})
	if err != nil {
		t.Fatalf("revoke should degrade gracefully, got error: %v", err)
	}
	if resp != nil && resp.IsError() {
		t.Fatalf("revoke should degrade gracefully, got error response: %v", resp)
	}
	if deleteCalled {
		t.Fatal("delete should not be attempted once the backend is deconfigured")
	}
}

// oauthRevokeAPI mints one token and answers delete calls with a configurable
// status, counting them.
type oauthRevokeAPI struct {
	srv          *httptest.Server
	deletes      atomic.Int32
	deleteStatus atomic.Int32
}

func newOAuthRevokeAPI(t *testing.T) *oauthRevokeAPI {
	t.Helper()
	a := &oauthRevokeAPI{}
	a.deleteStatus.Store(http.StatusOK)
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeTokenCountEnvelope(w, 0)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok","value":"val","name":"n"}}`)
		case r.Method == http.MethodDelete:
			a.deletes.Add(1)
			if status := int(a.deleteStatus.Load()); status != http.StatusOK {
				writeEnvelope(w, status, `{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok"}}`)
		default:
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func revokeLease(b logical.Backend, storage logical.Storage, minted *logical.Response) (*logical.Response, error) {
	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/r",
		Storage:   storage,
		Secret:    minted.Secret,
	})
}

// TestRevokeOAuthMode covers lease revocation when the account context uses an
// OAuth grant: a dead grant must clear the lease instead of wedging it, while
// a failure a retry can fix must keep the lease.
func TestRevokeOAuthMode(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*fakeOAuthServer, *oauthRevokeAPI, *cloudflareBackend, logical.Storage, *fakeClock, *logical.Response) {
		oauth := newFakeOAuthServer(t)
		api := newOAuthRevokeAPI(t)
		b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
		authorizeOAuth(t, b, storage)
		writeOAuthTestRole(t, b, storage)
		return oauth, api, b, storage, clk, mustCreds(t, ctx, b, storage, "r")
	}
	deadGrant := func(url.Values) (int, string) {
		return http.StatusBadRequest, `{"error":"invalid_grant"}`
	}

	t.Run("revoke_deletes_with_the_access_token", func(t *testing.T) {
		_, api, b, storage, _, minted := setup(t)
		if resp, err := revokeLease(b, storage, minted); err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("revoke: err=%v resp=%v", err, resp)
		}
		if got := api.deletes.Load(); got != 1 {
			t.Fatalf("delete calls = %d, want 1", got)
		}
	})

	t.Run("dead_grant_clears_the_lease", func(t *testing.T) {
		oauth, api, b, storage, clk, minted := setup(t)
		clk.Advance(2 * time.Hour)
		oauth.setRespond(deadGrant)
		before := snapshotPluginMetrics(t, b, storage)

		if resp, err := revokeLease(b, storage, minted); err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("revoke with a dead grant must clear the lease: err=%v resp=%v", err, resp)
		}
		if got := api.deletes.Load(); got != 0 {
			t.Fatalf("delete calls = %d, want 0", got)
		}
		assertMetricDeltas(t, before, snapshotPluginMetrics(t, b, storage), map[string]float64{
			"openbao_cloudflare_revoke_total{outcome=skipped_no_config,token_type=account}": 1,
		})
	})

	t.Run("unavailable_token_endpoint_keeps_the_lease", func(t *testing.T) {
		oauth, api, b, storage, clk, minted := setup(t)
		clk.Advance(2 * time.Hour)
		oauth.setRespond(func(url.Values) (int, string) { return http.StatusBadGateway, `bad gateway` })

		if resp, err := revokeLease(b, storage, minted); err == nil {
			t.Fatalf("revoke must fail so the lease is retried, got resp=%v", resp)
		}
		if got := api.deletes.Load(); got != 0 {
			t.Fatalf("delete calls = %d, want 0", got)
		}

		// The retry succeeds once the endpoint is back.
		oauth.setRespond(nil)
		if resp, err := revokeLease(b, storage, minted); err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("revoke retry: err=%v resp=%v", err, resp)
		}
		if got := api.deletes.Load(); got != 1 {
			t.Fatalf("delete calls after the retry = %d, want 1", got)
		}
	})

	t.Run("refused_client_keeps_the_lease", func(t *testing.T) {
		// A refused client (a rotated client secret, say) leaves the grant in
		// place and an operator can fix it, so the token must still be deleted.
		oauth, api, b, storage, clk, minted := setup(t)
		clk.Advance(2 * time.Hour)
		oauth.setRespond(func(url.Values) (int, string) {
			return http.StatusUnauthorized, `{"error":"invalid_client"}`
		})

		if resp, err := revokeLease(b, storage, minted); err == nil {
			t.Fatalf("revoke must fail so the lease is retried, got resp=%v", resp)
		}
		if got := api.deletes.Load(); got != 0 {
			t.Fatalf("delete calls = %d, want 0", got)
		}

		oauth.setRespond(nil)
		if resp, err := revokeLease(b, storage, minted); err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("revoke after the client is fixed: err=%v resp=%v", err, resp)
		}
		if got := api.deletes.Load(); got != 1 {
			t.Fatalf("delete calls after the retry = %d, want 1", got)
		}
	})

	t.Run("rejected_access_token_converges_in_two_attempts", func(t *testing.T) {
		oauth, api, b, storage, _, minted := setup(t)
		// The grant was revoked at Cloudflare while the cached access token
		// still looks valid: the API rejects it, then the refresh is refused.
		api.deleteStatus.Store(http.StatusUnauthorized)
		oauth.setRespond(deadGrant)

		if resp, err := revokeLease(b, storage, minted); err == nil {
			t.Fatalf("first attempt must fail on the rejected access token, got resp=%v", resp)
		}
		if n := len(oauth.requests("refresh_token")); n != 0 {
			t.Fatalf("refreshes during the first attempt = %d, want 0", n)
		}

		if resp, err := revokeLease(b, storage, minted); err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("second attempt must clear the lease: err=%v resp=%v", err, resp)
		}
		if n := len(oauth.requests("refresh_token")); n != 1 {
			t.Fatalf("refreshes after the second attempt = %d, want 1 (the rejected token must not be reused)", n)
		}
		if got := api.deletes.Load(); got != 1 {
			t.Fatalf("delete calls = %d, want 1", got)
		}
		if readOAuthAuthorized(t, b, storage) {
			t.Fatal("oauth_authorized is still true after the grant was refused")
		}
	})
}
