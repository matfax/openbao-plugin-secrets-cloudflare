package cloudflaresecrets

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// The callback answers a browser, not an API client, and with fixed text only:
// nothing a caller sends and nothing the token endpoint returns is reflected.
const (
	oauthCallbackSuccessBody = "Authorization complete. You can close this tab.\n"
	oauthCallbackFailureBody = "Authorization failed. Start again from config/oauth/start.\n"
)

func pathConfigOAuth(b *cloudflareBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "config/oauth/start",
			Fields:  map[string]*framework.FieldSchema{},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{
					Callback:                  withFieldValidator(b.pathConfigOAuthStart),
					ForwardPerformanceStandby: true,
				},
			},
			HelpSynopsis: "Start the OAuth authorization that grants the account context its credential.",
			HelpDescription: `Returns auth_url, the Cloudflare consent page for the configured OAuth client.
Open it in a browser and approve it: Cloudflare then redirects to
config/oauth/callback, which stores the grant. The URL is valid for expires_in
seconds and for one use; starting again replaces an earlier, unfinished start.`,
		},
		{
			Pattern: "config/oauth/callback",
			// No field schema and no withFieldValidator. An authorization
			// server may add parameters to the redirect, and a browser cannot
			// be told to drop them. The handler reads state, code and error
			// from the request itself, so a malformed value gets the fixed
			// reply instead of a framework error that quotes it.
			Fields: map[string]*framework.FieldSchema{},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback:                  b.pathConfigOAuthCallback,
					ForwardPerformanceStandby: true,
				},
			},
			HelpSynopsis: "Unauthenticated redirect target that completes an OAuth authorization.",
			HelpDescription: `Cloudflare redirects the browser here after the consent page. The request
is accepted only with the state of the authorization that config/oauth/start
began, once, and before it expires. It reads the query parameters state, code
and error. The response is plain text.`,
		},
	}
}

// pathConfigOAuthStart begins an authorization code flow with PKCE and hands
// the consent URL to the authenticated caller.
func (b *cloudflareBackend) pathConfigOAuthStart(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	// Held so a config write cannot change the client or the scopes between
	// the read below and the moment the authorization becomes pending: such a
	// write cancels pending authorizations, and must not miss this one.
	b.lock.RLock()
	defer b.lock.RUnlock()

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, errBackendNotConfigured
	}
	if !config.oauthEnabled() {
		return logical.ErrorResponse("oauth mode is not configured: set the oauth_* fields on the config endpoint first"), nil
	}

	state, err := randomURLToken()
	if err != nil {
		return nil, err
	}
	verifier, err := randomURLToken()
	if err != nil {
		return nil, err
	}
	challenge := sha256.Sum256([]byte(verifier))

	b.oauthMu.Lock()
	b.oauthPending = &oauthPendingAuth{
		stateHash:   sha256.Sum256([]byte(state)),
		verifier:    verifier,
		redirectURI: config.OAuthRedirectURI,
		expiry:      b.currentTime().Add(oauthPendingTTL),
	}
	b.oauthMu.Unlock()

	base := b.oauthBaseURL
	if base == "" {
		base = cloudflareOAuthBase
	}
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {config.OAuthClientID},
		"redirect_uri":          {config.OAuthRedirectURI},
		"scope":                 {oauthScopeParam(config.OAuthScopes)},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"auth_url":   base + "/oauth2/auth?" + query.Encode(),
			"expires_in": int64(oauthPendingTTL.Seconds()),
		},
	}, nil
}

// pathConfigOAuthCallback completes the authorization that
// pathConfigOAuthStart began. The path is unauthenticated, so until the state
// matches it changes nothing and calls nothing: an anonymous caller can
// neither cancel a pending authorization nor make the plugin send a request.
func (b *cloudflareBackend) pathConfigOAuthCallback(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	// A parameter that is not a single string (absent, or repeated in the
	// query) reads as empty.
	state, _ := req.Data["state"].(string)
	code, _ := req.Data["code"].(string)
	providerError, _ := req.Data["error"].(string)

	// oauthMu is held across the code exchange. A config write that changes
	// the client or the scopes clears the grant under the same mutex, so it
	// either cancels this authorization first or removes what it stored.
	b.oauthMu.Lock()
	defer b.oauthMu.Unlock()

	now := b.currentTime()
	pending := b.oauthPending
	if pending == nil {
		return oauthCallbackResponse(http.StatusBadRequest), nil
	}
	if !now.Before(pending.expiry) {
		b.oauthPending = nil
		return oauthCallbackResponse(http.StatusBadRequest), nil
	}
	stateHash := sha256.Sum256([]byte(state))
	if subtle.ConstantTimeCompare(stateHash[:], pending.stateHash[:]) != 1 {
		return oauthCallbackResponse(http.StatusBadRequest), nil
	}

	// The state matched: it is spent whatever happens next.
	b.oauthPending = nil

	if providerError != "" {
		b.Logger().Warn("oauth authorization was denied or failed at cloudflare", "error_class", oauthErrorClass(providerError))
		return oauthCallbackResponse(http.StatusBadRequest), nil
	}
	if code == "" {
		b.Logger().Warn("oauth callback carried no authorization code")
		return oauthCallbackResponse(http.StatusBadRequest), nil
	}

	config, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if config == nil || !config.oauthEnabled() {
		return oauthCallbackResponse(http.StatusBadRequest), nil
	}

	tr, err := b.oauthTokenRequest(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {pending.redirectURI},
		"client_id":     {config.OAuthClientID},
		"client_secret": {config.OAuthClientSecret},
		"code_verifier": {pending.verifier},
	})
	if err != nil {
		var refused *oauthRefusedError
		if errors.As(err, &refused) {
			b.Logger().Error("oauth code exchange was refused by cloudflare", "error_class", refused.Code, "status", refused.StatusCode)
		} else {
			b.Logger().Error("oauth code exchange failed", "error", err)
		}
		return oauthCallbackResponse(http.StatusBadGateway), nil
	}
	if tr.RefreshToken == "" {
		b.Logger().Error("oauth code exchange returned no refresh token; the oauth client needs the refresh token grant type")
		return oauthCallbackResponse(http.StatusBadGateway), nil
	}

	if err := putOAuthGrant(ctx, req.Storage, &oauthGrant{RefreshToken: tr.RefreshToken}); err != nil {
		return nil, err
	}
	b.cacheOAuthAccessLocked(tr, now)
	b.Logger().Info("oauth authorization completed; the account context now uses the oauth grant")

	return oauthCallbackResponse(http.StatusOK), nil
}

// oauthCallbackResponse builds the plain-text reply of the callback.
func oauthCallbackResponse(status int) *logical.Response {
	body := oauthCallbackFailureBody
	if status == http.StatusOK {
		body = oauthCallbackSuccessBody
	}
	return &logical.Response{
		Data: map[string]interface{}{
			logical.HTTPContentType: "text/plain; charset=utf-8",
			logical.HTTPRawBody:     []byte(body),
			logical.HTTPStatusCode:  status,
		},
	}
}

// randomURLToken returns 32 random bytes in unpadded base64url: 43 characters,
// which is also a valid PKCE code verifier.
func randomURLToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
