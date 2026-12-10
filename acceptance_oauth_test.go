//go:build acceptance

package cloudflaresecrets

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestAcceptance_OAuth exercises OAuth mode against the live Cloudflare API
// and token endpoint: mint inside the granted scopes, a refusal outside them,
// lease revoke with a check of Cloudflare's token list, a tidy pass, and a
// forced refresh. Skipped unless OPENBAO_ACC and CLOUDFLARE_OAUTH_CLIENT_ID
// are set.
//
// Required environment:
//   - OPENBAO_ACC=1
//   - CLOUDFLARE_ACCOUNT_ID           account the OAuth client belongs to
//   - CLOUDFLARE_OAUTH_CLIENT_ID      OAuth client with the authorization code
//     and refresh token grant types and client_secret_post
//   - CLOUDFLARE_OAUTH_CLIENT_SECRET
//   - CLOUDFLARE_OAUTH_REDIRECT_URI   a redirect URI registered on the client
//   - CLOUDFLARE_OAUTH_TEST_BUCKET    an R2 bucket (default jurisdiction) for
//     the role inside the scopes
//
// Optional:
//   - CLOUDFLARE_OAUTH_SCOPES  comma list, default
//     "account-api-tokens.write,workers-r2-bucket-item.write"
//   - CLOUDFLARE_TEST_R2=1     also check the derived R2 S3 fields
//
// The grant comes from CLOUDFLARE_OAUTH_REFRESH_TOKEN. Without it the test
// runs the consent in two steps: the first run logs a consent URL and a code
// verifier and skips; after approving, a second run within ten minutes with
// CLOUDFLARE_OAUTH_CALLBACK_URL (the full URL the browser was redirected to)
// and CLOUDFLARE_OAUTH_CODE_VERIFIER completes it through the callback path.
// Whenever the stored refresh token differs from the one the run started
// with, the test logs it for the next run: Cloudflare may rotate it on every
// refresh, which makes the old one unusable.
func TestAcceptance_OAuth(t *testing.T) {
	if os.Getenv("OPENBAO_ACC") == "" {
		t.Skip("acceptance test; set OPENBAO_ACC=1 to run")
	}
	if os.Getenv("CLOUDFLARE_OAUTH_CLIENT_ID") == "" {
		t.Skip("set CLOUDFLARE_OAUTH_CLIENT_ID and the other CLOUDFLARE_OAUTH_* variables to run the OAuth case")
	}
	accountID := requireEnv(t, "CLOUDFLARE_ACCOUNT_ID")
	bucket := requireEnv(t, "CLOUDFLARE_OAUTH_TEST_BUCKET")
	ctx := context.Background()

	b, storage := newTestBackendWithAPI(t, "") // live API and token endpoint
	t.Cleanup(func() { b.Cleanup(context.Background()) })
	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": accountID,
		"oauth_client_id":       requireEnv(t, "CLOUDFLARE_OAUTH_CLIENT_ID"),
		"oauth_client_secret":   requireEnv(t, "CLOUDFLARE_OAUTH_CLIENT_SECRET"),
		"oauth_redirect_uri":    requireEnv(t, "CLOUDFLARE_OAUTH_REDIRECT_URI"),
		"oauth_scopes":          envOr("CLOUDFLARE_OAUTH_SCOPES", "account-api-tokens.write,workers-r2-bucket-item.write"),
		"ttl":                   "5m",
		"max_ttl":               "10m",
	})

	startRefresh := os.Getenv("CLOUDFLARE_OAUTH_REFRESH_TOKEN")
	if startRefresh == "" {
		completeAcceptanceConsent(t, ctx, b, storage)
	} else if err := putOAuthGrant(ctx, storage, &oauthGrant{RefreshToken: startRefresh}); err != nil {
		t.Fatalf("seed the grant: %v", err)
	}
	// Registered after the grant exists, so it runs even when a later step fails.
	t.Cleanup(func() {
		grant, err := getOAuthGrant(context.Background(), storage)
		switch {
		case err != nil:
			t.Logf("could not read the stored refresh token: %v", err)
		case grant == nil:
			t.Log("no refresh token is stored any more (the grant was refused); run the consent again")
		case grant.RefreshToken != startRefresh:
			t.Logf("refresh token for the next run: CLOUDFLARE_OAUTH_REFRESH_TOKEN=%s", grant.RefreshToken)
		default:
			t.Log("the refresh token did not change; reuse CLOUDFLARE_OAUTH_REFRESH_TOKEN")
		}
	})

	reportRefresh(t, ctx, b, storage, "first refresh")

	// 1. A role inside the granted scopes mints.
	r2 := os.Getenv("CLOUDFLARE_TEST_R2") != ""
	mustWrite(t, ctx, b, storage, "role/oauth-in-scope", map[string]interface{}{
		"token_type":        tokenTypeAccount,
		"policies":          fmt.Sprintf(`[{"effect":"allow","permission_groups":[{"name":"Workers R2 Storage Bucket Item Write"}],"resources":{"com.cloudflare.edge.r2.bucket.%s_default_%s":"*"}}]`, accountID, bucket),
		"r2_s3_credentials": r2,
	})
	minted := mustCreds(t, ctx, b, storage, "oauth-in-scope")
	revoked := false
	t.Cleanup(func() {
		if !revoked {
			_, _ = b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.RevokeOperation, Path: "creds/oauth-in-scope", Storage: storage, Secret: minted.Secret,
			})
		}
	})
	tokenID, _ := minted.Data["token_id"].(string)
	tokenValue, _ := minted.Data["token"].(string)
	if tokenID == "" || tokenValue == "" || minted.Secret == nil {
		t.Fatalf("mint inside the scopes returned token_id=%q, a token of %d bytes, secret=%v", tokenID, len(tokenValue), minted.Secret != nil)
	}
	t.Logf("minted token id=%s inside the granted scopes", tokenID)
	if r2 {
		ak, _ := minted.Data["r2_access_key_id"].(string)
		sk, _ := minted.Data["r2_secret_access_key"].(string)
		ep, _ := minted.Data["r2_endpoint"].(string)
		if ak != tokenID {
			t.Fatalf("r2_access_key_id (%s) must equal token_id (%s)", ak, tokenID)
		}
		if sk != r2SecretAccessKey(tokenValue) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sk) {
			t.Fatal("r2_secret_access_key is not the hex SHA-256 of the token value")
		}
		if want := r2Endpoint(accountID); ep != want {
			t.Fatalf("r2_endpoint = %q, want %q", ep, want)
		}
	}

	// 2. A role outside the granted scopes is refused by Cloudflare.
	mustWrite(t, ctx, b, storage, "role/oauth-out-of-scope", map[string]interface{}{
		"token_type": tokenTypeAccount,
		"policies":   fmt.Sprintf(`[{"effect":"allow","permission_groups":[{"name":"DNS Write"}],"resources":{"com.cloudflare.api.account.%s":{"com.cloudflare.api.account.zone.*":"*"}}}]`, accountID),
	})
	resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "creds/oauth-out-of-scope", Storage: storage})
	if err == nil && resp != nil && resp.Secret != nil {
		_, _ = b.HandleRequest(ctx, &logical.Request{Operation: logical.RevokeOperation, Path: "creds/oauth-out-of-scope", Storage: storage, Secret: resp.Secret})
		t.Fatal("a DNS Write role minted outside the granted scopes: the scope cap did not hold (the token was revoked)")
	}
	refusal := ""
	if err != nil {
		refusal = err.Error()
	} else if resp != nil && resp.IsError() {
		refusal = resp.Error().Error()
	}
	if !strings.Contains(refusal, "code 1001") {
		t.Fatalf("DNS Write mint: want Cloudflare's refusal with code 1001, got err=%v resp=%v", err, resp)
	}
	t.Logf("DNS Write role refused: %s", refusal)

	// 3. Revoking the lease deletes the token at Cloudflare.
	revResp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/oauth-in-scope", Storage: storage, Secret: minted.Secret,
	})
	if err != nil || (revResp != nil && revResp.IsError()) {
		t.Fatalf("revoke: err=%v resp=%v", err, revResp)
	}
	revoked = true
	waitTokenGone(t, ctx, b, storage, accountID, tokenID)

	// 4. A tidy pass lists the account's tokens with the access token.
	tidyResp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "tidy", Storage: storage})
	if err != nil {
		t.Fatalf("tidy: %v", err)
	}
	assertTidyAcceptedResponse(t, tidyResp)
	waitForAcceptanceTidy(t, b)
	status := readTidyStatus(t, b, storage)
	lastPass, _ := status["last_pass"].(map[string]any)
	targets, _ := lastPass["targets"].([]map[string]any)
	if len(targets) != 1 || targets[0]["token_type"] != tokenTypeAccount || targets[0]["error"] != "" {
		t.Fatalf("tidy pass: want one account target without error, got %v", targets)
	}
	t.Logf("tidy pass: listed=%v matched=%v deleted=%v", targets[0]["listed"], targets[0]["matched"], targets[0]["deleted"])

	// 5. A forced refresh, to observe the token lifetimes and rotation.
	reportRefresh(t, ctx, b, storage, "forced refresh")
}

// completeAcceptanceConsent runs the two-step consent described on
// TestAcceptance_OAuth. The second step restores the pending authorization of
// the first run and completes it through the real callback path.
func completeAcceptanceConsent(t *testing.T, ctx context.Context, b *cloudflareBackend, storage logical.Storage) {
	t.Helper()
	callback := os.Getenv("CLOUDFLARE_OAUTH_CALLBACK_URL")
	if callback == "" {
		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.UpdateOperation, Path: "config/oauth/start", Storage: storage})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("config/oauth/start: err=%v resp=%v", err, resp)
		}
		b.oauthMu.Lock()
		verifier := b.oauthPending.verifier
		b.oauthMu.Unlock()
		t.Logf("open this URL and approve: %s", resp.Data["auth_url"])
		t.Logf("then, within ten minutes, run again with CLOUDFLARE_OAUTH_CODE_VERIFIER=%s and CLOUDFLARE_OAUTH_CALLBACK_URL set to the URL the browser was redirected to", verifier)
		t.Skip("consent started; see the log above")
	}

	u, err := url.Parse(callback)
	if err != nil {
		t.Fatalf("CLOUDFLARE_OAUTH_CALLBACK_URL is not a URL: %v", err)
	}
	state, code := u.Query().Get("state"), u.Query().Get("code")
	if state == "" || code == "" {
		t.Fatalf("CLOUDFLARE_OAUTH_CALLBACK_URL carries no state or code (error=%q)", u.Query().Get("error"))
	}
	b.oauthMu.Lock()
	b.oauthPending = &oauthPendingAuth{
		stateHash:   sha256.Sum256([]byte(state)),
		verifier:    requireEnv(t, "CLOUDFLARE_OAUTH_CODE_VERIFIER"),
		redirectURI: requireEnv(t, "CLOUDFLARE_OAUTH_REDIRECT_URI"),
		expiry:      b.currentTime().Add(oauthPendingTTL),
	}
	b.oauthMu.Unlock()

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config/oauth/callback",
		Storage:   storage,
		Data:      map[string]interface{}{"state": state, "code": code},
	})
	if err != nil {
		t.Fatalf("config/oauth/callback: %v", err)
	}
	if status, _ := resp.Data[logical.HTTPStatusCode].(int); status != http.StatusOK {
		t.Fatalf("config/oauth/callback status = %d, want 200 (the code may have expired or been used)", status)
	}
	t.Log("consent completed through config/oauth/callback")
}

// reportRefresh drops the cached access token, refreshes, and logs the access
// token lifetime Cloudflare granted and whether the refresh token rotated.
func reportRefresh(t *testing.T, ctx context.Context, b *cloudflareBackend, storage logical.Storage, label string) {
	t.Helper()
	before, err := getOAuthGrant(ctx, storage)
	if err != nil || before == nil {
		t.Fatalf("%s: no stored grant (err=%v)", label, err)
	}
	cfg, err := getConfig(ctx, storage)
	if err != nil || cfg == nil {
		t.Fatalf("%s: read config: %v", label, err)
	}

	b.oauthMu.Lock()
	b.oauthAccess, b.oauthAccessExpiry = "", time.Time{}
	b.oauthMu.Unlock()

	requested := time.Now()
	if _, err := b.oauthAccessToken(ctx, storage, cfg, oauthAccessMargin); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	b.oauthMu.Lock()
	expiry := b.oauthAccessExpiry
	b.oauthMu.Unlock()

	after, err := getOAuthGrant(ctx, storage)
	if err != nil || after == nil {
		t.Fatalf("%s: no stored grant after the refresh (err=%v)", label, err)
	}
	t.Logf("%s: access token expires_in about %s, refresh token rotated: %t",
		label, expiry.Sub(requested).Round(time.Second), after.RefreshToken != before.RefreshToken)
}

// waitTokenGone polls Cloudflare's token list until tokenID is no longer in
// it, allowing for a short propagation delay after the delete.
func waitTokenGone(t *testing.T, ctx context.Context, b *cloudflareBackend, storage logical.Storage, accountID, tokenID string) {
	t.Helper()
	cfg, err := getConfig(ctx, storage)
	if err != nil || cfg == nil {
		t.Fatalf("read config: %v", err)
	}
	scope := tokenScope{Type: tokenTypeAccount, AccountID: accountID}
	deadline := time.Now().Add(30 * time.Second)
	for {
		access, err := b.oauthAccessToken(ctx, storage, cfg, oauthAccessMargin)
		if err != nil {
			t.Fatalf("access token for the token list: %v", err)
		}
		found, err := tokenListed(ctx, b.newClient(access), scope, tokenID)
		if err != nil {
			t.Fatalf("list tokens: %v", err)
		}
		if !found {
			t.Logf("token id=%s is gone from Cloudflare's token list", tokenID)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("token id=%s is still in Cloudflare's token list 30s after the revoke", tokenID)
		}
		time.Sleep(3 * time.Second)
	}
}

func tokenListed(ctx context.Context, c *cloudflareClient, scope tokenScope, tokenID string) (bool, error) {
	for page := 1; ; page++ {
		tokens, info, err := c.listTokens(ctx, scope, page)
		if err != nil {
			return false, err
		}
		for _, tok := range tokens {
			if tok.ID == tokenID {
				return true, nil
			}
		}
		if info == nil {
			return false, errors.New("token list response has no result_info")
		}
		if page >= info.TotalPages || len(tokens) == 0 {
			return false, nil
		}
	}
}

// waitForAcceptanceTidy waits for a live tidy pass, which can take longer than
// the unit test helper allows.
func waitForAcceptanceTidy(t *testing.T, b *cloudflareBackend) {
	t.Helper()
	b.tidyMu.Lock()
	done := b.tidyDone
	b.tidyMu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(tidyPassTimeout):
		t.Fatal("timed out waiting for the tidy pass to finish")
	}
}
