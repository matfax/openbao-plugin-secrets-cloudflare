package cloudflaresecrets

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	testOAuthClientID     = "test-client-id"
	testOAuthClientSecret = "test-client-secret-value"
	testOAuthRedirectURI  = "https://openbao.example.com/v1/cloudflare/config/oauth/callback"
	testOAuthCode         = "test-authorization-code"
	// testOAuthGrantKey is where the plugin persists the refresh token.
	testOAuthGrantKey = "oauth/token"
)

var testOAuthStart = time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

// fakeOAuthServer is a stand-in for Cloudflare's token endpoint. It accepts
// one authorization code and the current refresh token, and can rotate the
// refresh token on every use the way the real endpoint is expected to.
type fakeOAuthServer struct {
	srv *httptest.Server

	mu        sync.Mutex
	forms     []url.Values
	refresh   string
	issued    int
	rotate    bool
	expiresIn int64
	// noRefreshToken makes the code exchange answer without a refresh token.
	noRefreshToken bool
	// respond, when it returns a non-zero status, replaces the normal answer.
	respond func(form url.Values) (int, string)
}

func newFakeOAuthServer(t *testing.T) *fakeOAuthServer {
	t.Helper()
	f := &fakeOAuthServer{rotate: true, expiresIn: 3600}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOAuthServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/oauth2/token" {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forms = append(f.forms, r.PostForm)

	w.Header().Set("Content-Type", "application/json")
	if f.respond != nil {
		if status, body := f.respond(r.PostForm); status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
	}

	refused := func() {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"token-endpoint-description-marker"}`))
	}
	if r.PostForm.Get("client_id") != testOAuthClientID || r.PostForm.Get("client_secret") != testOAuthClientSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}

	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		if r.PostForm.Get("code") != testOAuthCode {
			refused()
			return
		}
	case "refresh_token":
		if f.refresh == "" || r.PostForm.Get("refresh_token") != f.refresh {
			refused()
			return
		}
	default:
		refused()
		return
	}

	f.issued++
	if f.refresh == "" || f.rotate {
		f.refresh = fmt.Sprintf("refresh-token-%d", f.issued)
	}
	out := map[string]any{
		"access_token": fmt.Sprintf("access-token-%d", f.issued),
		"token_type":   "bearer",
		"expires_in":   f.expiresIn,
	}
	if !f.noRefreshToken {
		out["refresh_token"] = f.refresh
	}
	_ = json.NewEncoder(w).Encode(out)
}

// requests returns the token requests received so far, optionally only those
// of one grant type.
func (f *fakeOAuthServer) requests(grantType string) []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []url.Values
	for _, form := range f.forms {
		if grantType == "" || form.Get("grant_type") == grantType {
			out = append(out, form)
		}
	}
	return out
}

func (f *fakeOAuthServer) currentRefreshToken() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refresh
}

func (f *fakeOAuthServer) setRespond(fn func(form url.Values) (int, string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.respond = fn
}

// newOAuthTestBackend builds a backend whose Cloudflare API calls go to
// apiBaseURL and whose OAuth calls go to the fake token endpoint, through the
// same environment variable an operator would set. The clock is controllable.
func newOAuthTestBackend(t *testing.T, apiBaseURL string, oauth *fakeOAuthServer) (*cloudflareBackend, logical.Storage, *fakeClock) {
	t.Helper()
	t.Setenv("CLOUDFLARE_OAUTH_BASE_URL", oauth.srv.URL)
	b, storage := newTestBackendWithAPI(t, apiBaseURL)
	clk := newFakeClock(testOAuthStart)
	b.now = clk.Now
	t.Cleanup(func() { b.Cleanup(context.Background()) })
	return b, storage, clk
}

func oauthConfigData() map[string]interface{} {
	return map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"oauth_client_id":       testOAuthClientID,
		"oauth_client_secret":   testOAuthClientSecret,
		"oauth_redirect_uri":    testOAuthRedirectURI,
		"oauth_scopes":          "account-api-tokens.write,workers-r2-bucket-item.write",
	}
}

// oauthStart calls config/oauth/start and returns the parsed consent URL.
func oauthStart(t *testing.T, b logical.Backend, s logical.Storage) (*url.URL, *logical.Response) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/oauth/start",
		Storage:   s,
	})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("config/oauth/start: err=%v resp=%v", err, resp)
	}
	raw, _ := resp.Data["auth_url"].(string)
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		t.Fatalf("auth_url %q does not parse: %v", raw, err)
	}
	return u, resp
}

// oauthCallback calls the callback the way the HTTP layer does for a GET with
// query parameters, and returns the HTTP status and body it answers with.
func oauthCallback(t *testing.T, b logical.Backend, s logical.Storage, query map[string]interface{}) (int, string) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config/oauth/callback",
		Storage:   s,
		Data:      query,
	})
	if err != nil || resp == nil {
		t.Fatalf("config/oauth/callback: err=%v resp=%v", err, resp)
	}
	status, _ := resp.Data[logical.HTTPStatusCode].(int)
	body, _ := resp.Data[logical.HTTPRawBody].([]byte)
	if ct, _ := resp.Data[logical.HTTPContentType].(string); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("callback content type = %q, want text/plain", ct)
	}
	return status, string(body)
}

// authorizeOAuth configures OAuth mode and completes one consent.
func authorizeOAuth(t *testing.T, b logical.Backend, s logical.Storage) {
	t.Helper()
	mustWrite(t, context.Background(), b, s, "config", oauthConfigData())
	u, _ := oauthStart(t, b, s)
	status, body := oauthCallback(t, b, s, map[string]interface{}{
		"state": u.Query().Get("state"),
		"code":  testOAuthCode,
	})
	if status != http.StatusOK {
		t.Fatalf("callback status = %d body=%q, want 200", status, body)
	}
}

func storedRefreshToken(t *testing.T, s logical.Storage) string {
	t.Helper()
	entry, err := s.Get(context.Background(), testOAuthGrantKey)
	if err != nil {
		t.Fatalf("get %s: %v", testOAuthGrantKey, err)
	}
	if entry == nil {
		return ""
	}
	var grant struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := entry.DecodeJSON(&grant); err != nil {
		t.Fatalf("decode %s: %v", testOAuthGrantKey, err)
	}
	return grant.RefreshToken
}

func readOAuthAuthorized(t *testing.T, b logical.Backend, s logical.Storage) bool {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
		Storage:   s,
	})
	if err != nil || resp == nil {
		t.Fatalf("read config: err=%v resp=%v", err, resp)
	}
	authorized, ok := resp.Data["oauth_authorized"].(bool)
	if !ok {
		t.Fatalf("oauth_authorized = %#v, want a bool", resp.Data["oauth_authorized"])
	}
	return authorized
}

// oauthMintAPI is a Cloudflare API stand-in that mints tokens and records the
// Authorization header of every request.
type oauthMintAPI struct {
	srv     *httptest.Server
	mu      sync.Mutex
	bearers []string
	minted  atomic.Int32
	// onCreate, when set, runs before a create-token request is answered.
	onCreate func()
}

func newOAuthMintAPI(t *testing.T) *oauthMintAPI {
	t.Helper()
	a := &oauthMintAPI{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.bearers = append(a.bearers, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		onCreate := a.onCreate
		a.mu.Unlock()
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeTokenCountEnvelope(w, 0)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			if onCreate != nil {
				onCreate()
			}
			n := a.minted.Add(1)
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"n"}}`, n, n))
			return
		}
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *oauthMintAPI) seenBearers() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.bearers...)
}

const oauthTestRolePolicies = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`

func writeOAuthTestRole(t *testing.T, b logical.Backend, s logical.Storage) {
	t.Helper()
	mustWrite(t, context.Background(), b, s, "role/r", map[string]interface{}{
		"token_type": "account",
		"policies":   oauthTestRolePolicies,
	})
}

// TestOAuthStartBuildsAuthorizationURL verifies the consent URL carries every
// parameter of an authorization code request with PKCE, and that the response
// holds nothing but the URL and its lifetime (in particular no code verifier).
func TestOAuthStartBuildsAuthorizationURL(t *testing.T) {
	oauth := newFakeOAuthServer(t)
	b, storage, _ := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", oauthConfigData())

	u, resp := oauthStart(t, b, storage)

	if got := u.Scheme + "://" + u.Host + u.Path; got != oauth.srv.URL+"/oauth2/auth" {
		t.Fatalf("authorization endpoint = %q, want %q", got, oauth.srv.URL+"/oauth2/auth")
	}
	q := u.Query()
	want := map[string]string{
		"response_type":         "code",
		"client_id":             testOAuthClientID,
		"redirect_uri":          testOAuthRedirectURI,
		"scope":                 "account-api-tokens.write workers-r2-bucket-item.write offline_access",
		"code_challenge_method": "S256",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("auth_url %s = %q, want %q", k, q.Get(k), v)
		}
	}
	if len(q.Get("state")) < 43 {
		t.Errorf("state %q is shorter than 32 random bytes in base64url", q.Get("state"))
	}
	if raw, err := base64.RawURLEncoding.DecodeString(q.Get("code_challenge")); err != nil || len(raw) != sha256.Size {
		t.Errorf("code_challenge %q is not a base64url SHA-256 digest", q.Get("code_challenge"))
	}

	if len(resp.Data) != 2 || resp.Data["expires_in"] != int64(600) {
		t.Fatalf("start response = %#v, want exactly auth_url and expires_in=600", resp.Data)
	}

	// A second start issues a fresh state.
	u2, _ := oauthStart(t, b, storage)
	if u2.Query().Get("state") == q.Get("state") {
		t.Fatal("two starts returned the same state")
	}
}

// TestOAuthStartRequiresOAuthMode rejects a start when the account context
// uses a static parent token.
func TestOAuthStartRequiresOAuthMode(t *testing.T) {
	b, storage := newTestBackend(t)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent",
	})

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/oauth/start",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected an error response without oauth mode, got %v", resp)
	}
}

// TestOAuthCallbackStoresGrant walks the happy path: the code is exchanged
// with the PKCE verifier that matches the challenge in the consent URL, the
// refresh token is persisted, and the browser gets fixed text with no secret.
func TestOAuthCallbackStoresGrant(t *testing.T) {
	oauth := newFakeOAuthServer(t)
	b, storage, _ := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", oauthConfigData())

	if readOAuthAuthorized(t, b, storage) {
		t.Fatal("oauth_authorized is true before any consent")
	}

	u, _ := oauthStart(t, b, storage)
	state := u.Query().Get("state")
	status, body := oauthCallback(t, b, storage, map[string]interface{}{"state": state, "code": testOAuthCode})
	if status != http.StatusOK {
		t.Fatalf("callback status = %d body=%q, want 200", status, body)
	}

	exchanges := oauth.requests("authorization_code")
	if len(exchanges) != 1 {
		t.Fatalf("code exchanges = %d, want 1", len(exchanges))
	}
	form := exchanges[0]
	for k, want := range map[string]string{
		"code":          testOAuthCode,
		"redirect_uri":  testOAuthRedirectURI,
		"client_id":     testOAuthClientID,
		"client_secret": testOAuthClientSecret,
	} {
		if form.Get(k) != want {
			t.Errorf("exchange form %s = %q, want %q", k, form.Get(k), want)
		}
	}
	challenge := sha256.Sum256([]byte(form.Get("code_verifier")))
	if got := base64.RawURLEncoding.EncodeToString(challenge[:]); got != u.Query().Get("code_challenge") {
		t.Fatalf("code_verifier does not hash to the code_challenge of the consent URL")
	}

	refresh := oauth.currentRefreshToken()
	if got := storedRefreshToken(t, storage); got == "" || got != refresh {
		t.Fatalf("stored refresh token = %q, want %q", got, refresh)
	}
	if !readOAuthAuthorized(t, b, storage) {
		t.Fatal("oauth_authorized is false after a completed consent")
	}
	for _, secret := range []string{state, testOAuthCode, refresh, "access-token-", form.Get("code_verifier")} {
		if strings.Contains(body, secret) {
			t.Fatalf("callback body %q discloses %q", body, secret)
		}
	}
}

// TestOAuthCallbackRejections covers every way the unauthenticated callback
// must refuse a request, and what it must leave untouched when it does.
func TestOAuthCallbackRejections(t *testing.T) {
	setup := func(t *testing.T) (*fakeOAuthServer, *cloudflareBackend, logical.Storage, *fakeClock) {
		oauth := newFakeOAuthServer(t)
		b, storage, clk := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
		mustWrite(t, context.Background(), b, storage, "config", oauthConfigData())
		return oauth, b, storage, clk
	}

	t.Run("no_authorization_started", func(t *testing.T) {
		oauth, b, storage, _ := setup(t)
		status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": "anything", "code": testOAuthCode})
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", status)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("token endpoint got %d requests, want 0", n)
		}
	})

	t.Run("wrong_state_changes_nothing_and_calls_nothing", func(t *testing.T) {
		oauth, b, storage, _ := setup(t)
		u, _ := oauthStart(t, b, storage)

		status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": "not-the-state", "code": testOAuthCode})
		if status != http.StatusBadRequest {
			t.Fatalf("wrong state: status = %d, want 400", status)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("wrong state: token endpoint got %d requests, want 0", n)
		}
		// The pending authorization survived the wrong attempt.
		status, body := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode})
		if status != http.StatusOK {
			t.Fatalf("right state after a wrong one: status = %d body=%q, want 200", status, body)
		}
	})

	t.Run("state_is_single_use", func(t *testing.T) {
		oauth, b, storage, _ := setup(t)
		u, _ := oauthStart(t, b, storage)
		query := map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode}

		if status, _ := oauthCallback(t, b, storage, query); status != http.StatusOK {
			t.Fatalf("first use: status = %d, want 200", status)
		}
		if status, _ := oauthCallback(t, b, storage, query); status != http.StatusBadRequest {
			t.Fatalf("replay: status = %d, want 400", status)
		}
		if n := len(oauth.requests("")); n != 1 {
			t.Fatalf("token endpoint got %d requests, want 1", n)
		}
	})

	t.Run("expired_state", func(t *testing.T) {
		oauth, b, storage, clk := setup(t)
		u, _ := oauthStart(t, b, storage)
		clk.Advance(10*time.Minute + time.Second)

		status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode})
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", status)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("token endpoint got %d requests, want 0", n)
		}
		if readOAuthAuthorized(t, b, storage) {
			t.Fatal("an expired authorization stored a grant")
		}
	})

	t.Run("provider_error_is_not_reflected", func(t *testing.T) {
		oauth, b, storage, _ := setup(t)
		u, _ := oauthStart(t, b, storage)
		const marker = "redirect-description-marker"

		status, body := oauthCallback(t, b, storage, map[string]interface{}{
			"state":             u.Query().Get("state"),
			"error":             "access_denied",
			"error_description": marker,
		})
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", status)
		}
		if strings.Contains(body, marker) || strings.Contains(body, "access_denied") {
			t.Fatalf("callback body %q reflects the redirect's error", body)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("token endpoint got %d requests, want 0", n)
		}
		// The state was spent by the denied attempt.
		if status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode}); status != http.StatusBadRequest {
			t.Fatalf("state reused after a denied attempt: status = %d, want 400", status)
		}
	})

	t.Run("malformed_parameters_get_the_fixed_reply", func(t *testing.T) {
		oauth, b, storage, _ := setup(t)
		u, _ := oauthStart(t, b, storage)
		state := u.Query().Get("state")
		const marker = "repeated-parameter-marker"

		// A parameter repeated in the query reaches the plugin as a list. It
		// is not a state, even when one of its values is the right one.
		status, body := oauthCallback(t, b, storage, map[string]interface{}{
			"state": []interface{}{state, marker},
			"code":  testOAuthCode,
		})
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", status)
		}
		if strings.Contains(body, marker) {
			t.Fatalf("callback body %q reflects a request parameter", body)
		}
		if n := len(oauth.requests("")); n != 0 {
			t.Fatalf("token endpoint got %d requests, want 0", n)
		}
		// The malformed attempt did not spend the pending authorization.
		if status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": state, "code": testOAuthCode}); status != http.StatusOK {
			t.Fatalf("well-formed callback after a malformed one: status = %d, want 200", status)
		}
	})

	t.Run("response_without_refresh_token_stores_nothing", func(t *testing.T) {
		oauth, b, storage, _ := setup(t)
		oauth.mu.Lock()
		oauth.noRefreshToken = true
		oauth.mu.Unlock()
		u, _ := oauthStart(t, b, storage)

		status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode})
		if status == http.StatusOK {
			t.Fatal("callback reported success without a refresh token")
		}
		if got := storedRefreshToken(t, storage); got != "" {
			t.Fatalf("stored refresh token = %q, want none", got)
		}
		if readOAuthAuthorized(t, b, storage) {
			t.Fatal("oauth_authorized is true without a refresh token")
		}
	})

	t.Run("refused_exchange_does_not_reflect_the_endpoint", func(t *testing.T) {
		_, b, storage, _ := setup(t)
		u, _ := oauthStart(t, b, storage)

		status, body := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": "not-the-code"})
		if status == http.StatusOK {
			t.Fatal("callback reported success for a refused code")
		}
		if strings.Contains(body, "token-endpoint-description-marker") || strings.Contains(body, "invalid_grant") {
			t.Fatalf("callback body %q reflects the token endpoint's error", body)
		}
		if readOAuthAuthorized(t, b, storage) {
			t.Fatal("a refused exchange stored a grant")
		}
	})
}

// TestOAuthAccessTokenCacheAndRefresh verifies the access token is reused
// until it nears expiry, then refreshed once, and that a rotated refresh token
// is already persisted when the new access token is first used.
func TestOAuthAccessTokenCacheAndRefresh(t *testing.T) {
	oauth := newFakeOAuthServer(t)
	api := newOAuthMintAPI(t)
	b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
	ctx := context.Background()
	authorizeOAuth(t, b, storage)
	writeOAuthTestRole(t, b, storage)
	firstRefresh := storedRefreshToken(t, storage)

	// At the moment Cloudflare sees a create-token call, storage must hold the
	// refresh token the token endpoint currently accepts.
	api.mu.Lock()
	api.onCreate = func() {
		if got, want := storedRefreshToken(t, storage), oauth.currentRefreshToken(); got != want {
			t.Errorf("at mint time the stored refresh token is %q, want the current one %q", got, want)
		}
	}
	api.mu.Unlock()

	mustCreds(t, ctx, b, storage, "r")
	mustCreds(t, ctx, b, storage, "r")
	if n := len(oauth.requests("refresh_token")); n != 0 {
		t.Fatalf("refreshes while the access token is valid = %d, want 0", n)
	}

	// Inside the safety margin the cached token is no longer handed out.
	clk.Advance(time.Hour - time.Minute)
	mustCreds(t, ctx, b, storage, "r")
	refreshes := oauth.requests("refresh_token")
	if len(refreshes) != 1 {
		t.Fatalf("refreshes after the access token neared expiry = %d, want 1", len(refreshes))
	}
	if got := refreshes[0].Get("refresh_token"); got != firstRefresh {
		t.Fatalf("refresh presented %q, want the stored token %q", got, firstRefresh)
	}
	rotated := storedRefreshToken(t, storage)
	if rotated == firstRefresh || rotated != oauth.currentRefreshToken() {
		t.Fatalf("stored refresh token after rotation = %q, want %q", rotated, oauth.currentRefreshToken())
	}

	mustCreds(t, ctx, b, storage, "r")
	if n := len(oauth.requests("refresh_token")); n != 1 {
		t.Fatalf("refreshes after the new access token was cached = %d, want 1", n)
	}

	want := []string{"access-token-1", "access-token-1", "access-token-1", "access-token-1", "access-token-2", "access-token-2", "access-token-2", "access-token-2"}
	if got := api.seenBearers(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("bearer tokens sent to cloudflare = %v, want %v", got, want)
	}
}

// TestOAuthConcurrentMintsRefreshOnce verifies that mints racing on an expired
// access token cause a single refresh. A second refresh would present a
// refresh token the first one already rotated away.
func TestOAuthConcurrentMintsRefreshOnce(t *testing.T) {
	oauth := newFakeOAuthServer(t)
	api := newOAuthMintAPI(t)
	b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
	ctx := context.Background()
	authorizeOAuth(t, b, storage)
	writeOAuthTestRole(t, b, storage)
	clk.Advance(2 * time.Hour)

	const mints = 8
	var wg sync.WaitGroup
	errs := make(chan string, mints)
	for range mints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "creds/r", Storage: storage})
			if err != nil || resp == nil || resp.IsError() {
				errs <- fmt.Sprintf("err=%v resp=%v", err, resp)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("concurrent mint failed: %s", e)
	}

	if n := len(oauth.requests("refresh_token")); n != 1 {
		t.Fatalf("refreshes for %d concurrent mints = %d, want 1", mints, n)
	}
	if got := api.minted.Load(); got != mints {
		t.Fatalf("minted tokens = %d, want %d", got, mints)
	}
}

// TestOAuthRotationPersistFailureIssuesNothing verifies that when a rotated
// refresh token cannot be persisted the mint fails before any token is
// created: using the access token would hide that the grant may be lost.
func TestOAuthRotationPersistFailureIssuesNothing(t *testing.T) {
	oauth := newFakeOAuthServer(t)
	api := newOAuthMintAPI(t)
	b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
	ctx := context.Background()
	authorizeOAuth(t, b, storage)
	writeOAuthTestRole(t, b, storage)
	clk.Advance(2 * time.Hour)

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/r",
		Storage:   &failingStorage{Storage: storage, failPutPrefix: "oauth/"},
	})
	if err == nil {
		t.Fatalf("mint succeeded although the rotated refresh token was not persisted: %v", resp)
	}
	if n := len(oauth.requests("refresh_token")); n != 1 {
		t.Fatalf("refreshes = %d, want 1", n)
	}
	if got := api.minted.Load(); got != 0 {
		t.Fatalf("minted tokens = %d, want 0", got)
	}
}

// TestOAuthRefreshFailures separates a grant Cloudflare no longer accepts
// (stored token removed, operator told to authorize again) from a failure a
// retry can fix (stored token kept).
// TestOAuthRefreshOutlivesACancelledRequest covers a caller that goes away
// while the refresh is in flight. Cloudflare has already rotated the refresh
// token by then, so abandoning the response would lose the grant for good.
func TestOAuthRefreshOutlivesACancelledRequest(t *testing.T) {
	oauth := newFakeOAuthServer(t)
	api := newOAuthMintAPI(t)
	b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
	authorizeOAuth(t, b, storage)
	writeOAuthTestRole(t, b, storage)
	clk.Advance(2 * time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	oauth.setRespond(func(url.Values) (int, string) {
		cancel()
		time.Sleep(100 * time.Millisecond) // let the client see the cancellation
		return 0, ""                       // then answer normally, rotating the token
	})

	// The mint itself may fail, since its caller has gone.
	_, _ = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/r",
		Storage:   storage,
	})

	if got, want := storedRefreshToken(t, storage), oauth.currentRefreshToken(); got != want {
		t.Fatalf("stored refresh token = %q, want the rotated %q", got, want)
	}
}

// TestOAuthTransientFailureKeepsAUsableAccessToken: tidy asks for a longer
// remaining lifetime than a mint does. When its early refresh fails for a
// reason a retry can fix, mints must still use the token that is still valid.
func TestOAuthTransientFailureKeepsAUsableAccessToken(t *testing.T) {
	ctx := context.Background()
	oauth := newFakeOAuthServer(t)
	api := newOAuthMintAPI(t)
	b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
	authorizeOAuth(t, b, storage)
	writeOAuthTestRole(t, b, storage)
	clk.Advance(55 * time.Minute) // five minutes of the access token left
	oauth.setRespond(func(url.Values) (int, string) { return http.StatusServiceUnavailable, `busy` })

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "tidy",
		Storage:   storage,
	}); err == nil {
		t.Fatal("tidy must report the failed refresh on an account-only mount")
	}
	if n := len(oauth.requests("refresh_token")); n != 1 {
		t.Fatalf("refreshes by tidy = %d, want 1", n)
	}
	mustCreds(t, ctx, b, storage, "r")
}

func TestOAuthRefreshFailures(t *testing.T) {
	setup := func(t *testing.T) (*fakeOAuthServer, *oauthMintAPI, *cloudflareBackend, logical.Storage) {
		oauth := newFakeOAuthServer(t)
		api := newOAuthMintAPI(t)
		b, storage, clk := newOAuthTestBackend(t, api.srv.URL, oauth)
		authorizeOAuth(t, b, storage)
		writeOAuthTestRole(t, b, storage)
		clk.Advance(2 * time.Hour)
		return oauth, api, b, storage
	}
	mint := func(b logical.Backend, storage logical.Storage) (*logical.Response, error) {
		return b.HandleRequest(context.Background(), &logical.Request{Operation: logical.ReadOperation, Path: "creds/r", Storage: storage})
	}

	t.Run("invalid_grant_clears_the_stored_grant", func(t *testing.T) {
		oauth, api, b, storage := setup(t)
		oauth.setRespond(func(url.Values) (int, string) {
			return http.StatusBadRequest, `{"error":"invalid_grant","error_description":"token-endpoint-description-marker"}`
		})

		resp, err := mint(b, storage)
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() {
			t.Fatalf("expected an error response for a dead grant, got %v", resp)
		}
		msg := resp.Error().Error()
		if !strings.Contains(msg, "config/oauth/start") {
			t.Fatalf("error %q does not name config/oauth/start", msg)
		}
		if strings.Contains(msg, "token-endpoint-description-marker") {
			t.Fatalf("error %q reflects the token endpoint's description", msg)
		}
		if got := storedRefreshToken(t, storage); got != "" {
			t.Fatalf("stored refresh token = %q, want it removed", got)
		}
		if readOAuthAuthorized(t, b, storage) {
			t.Fatal("oauth_authorized is still true after invalid_grant")
		}
		if got := api.minted.Load(); got != 0 {
			t.Fatalf("minted tokens = %d, want 0", got)
		}
	})

	t.Run("server_error_keeps_the_stored_grant", func(t *testing.T) {
		oauth, _, b, storage := setup(t)
		before := storedRefreshToken(t, storage)
		// A server error is not a verdict on the grant, even when its body is
		// shaped like an OAuth error.
		oauth.setRespond(func(url.Values) (int, string) {
			return http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`
		})

		resp, err := mint(b, storage)
		if err == nil {
			t.Fatalf("expected a hard error for an unavailable token endpoint, got %v", resp)
		}
		if got := storedRefreshToken(t, storage); got != before {
			t.Fatalf("stored refresh token = %q, want it kept as %q", got, before)
		}

		// Once the endpoint is back the same grant mints again.
		oauth.setRespond(nil)
		if resp, err := mint(b, storage); err != nil || resp == nil || resp.IsError() {
			t.Fatalf("mint after the endpoint recovered: err=%v resp=%v", err, resp)
		}
	})

	t.Run("refused_client_keeps_the_stored_grant", func(t *testing.T) {
		oauth, _, b, storage := setup(t)
		before := storedRefreshToken(t, storage)
		oauth.setRespond(func(url.Values) (int, string) {
			return http.StatusUnauthorized, `{"error":"invalid_client"}`
		})

		resp, err := mint(b, storage)
		if err != nil {
			t.Fatalf("unexpected hard error: %v", err)
		}
		if resp == nil || !resp.IsError() {
			t.Fatalf("expected an error response for a refused client, got %v", resp)
		}
		if got := storedRefreshToken(t, storage); got != before {
			t.Fatalf("stored refresh token = %q, want it kept as %q", got, before)
		}
	})
}
