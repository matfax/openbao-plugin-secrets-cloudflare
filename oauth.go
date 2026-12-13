package cloudflaresecrets

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	// cloudflareOAuthBase is the root of Cloudflare's OAuth 2.0 authorization
	// server. The authorization endpoint is /oauth2/auth and the token endpoint
	// is /oauth2/token below it.
	cloudflareOAuthBase = "https://dash.cloudflare.com"

	// oauthStoragePrefix holds everything the OAuth grant persists. It is
	// listed in SealWrapStorage as a prefix.
	oauthStoragePrefix = "oauth/"

	// oauthTokenStoragePath stores the refresh token of the current grant.
	oauthTokenStoragePath = oauthStoragePrefix + "token"

	// oauthOfflineScope asks the authorization server for a refresh token.
	oauthOfflineScope = "offline_access"

	// oauthAccessMargin is how much lifetime a cached access token must have
	// left to be handed to a mint or a revoke.
	oauthAccessMargin = 2 * time.Minute

	// oauthPendingTTL bounds how long an authorization started through
	// config/oauth/start can be completed by the callback.
	oauthPendingTTL = 10 * time.Minute

	// oauthHTTPTimeout bounds one request to the token endpoint.
	oauthHTTPTimeout = 30 * time.Second
)

// errOAuthNotAuthorized means the account context is in OAuth mode but there
// is no usable grant: none was stored yet, Cloudflare revoked it, or the token
// endpoint refused the client. An operator fixes it; retrying does not.
var errOAuthNotAuthorized = errors.New("the oauth grant is missing or was refused by cloudflare: check the oauth client settings on the config endpoint, then write to config/oauth/start and approve the consent")

// errOAuthUnavailable marks a failure to obtain an access token that a retry
// may fix: the token endpoint could not be reached or answered with a server
// error, or the grant could not be read from or written to storage.
var errOAuthUnavailable = errors.New("the oauth access token could not be obtained")

// errOAuthClientRefused accompanies errOAuthNotAuthorized when the token
// endpoint refused the refresh for a reason other than the grant itself. The
// grant is kept and works again once the operator fixes the client, so a lease
// revoke must be retried rather than cleared.
var errOAuthClientRefused = errors.New("cloudflare refused the oauth client")

// oauthErrorCodePattern matches the error codes of RFC 6749. Anything else a
// token endpoint or a redirect puts in an error field is never logged.
var oauthErrorCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// oauthGrant is the persisted part of an OAuth grant.
type oauthGrant struct {
	RefreshToken string `json:"refresh_token"`
}

// oauthPendingAuth is an authorization that config/oauth/start began and the
// callback has not completed yet. It lives in memory only: a plugin restart
// between the two steps means the operator starts again.
type oauthPendingAuth struct {
	stateHash   [sha256.Size]byte
	verifier    string
	redirectURI string
	expiry      time.Time
}

// oauthTokenResponse is the subset of a token endpoint response the plugin
// reads. A failed request carries Error instead of the tokens.
type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Error        string `json:"error"`
}

// oauthRefusedError is a token endpoint response that names an OAuth error.
// The endpoint understood the request and refused it, so repeating the same
// request cannot succeed. It never carries the endpoint's error_description.
type oauthRefusedError struct {
	StatusCode int
	Code       string
}

func (e *oauthRefusedError) Error() string {
	return fmt.Sprintf("oauth token endpoint refused the request (status %d): %s", e.StatusCode, e.Code)
}

// oauthErrorClass reduces an error field from a token endpoint or a redirect
// to a value that is safe to log.
func oauthErrorClass(code string) string {
	if oauthErrorCodePattern.MatchString(code) {
		return code
	}
	return "unrecognised"
}

// validateOAuthRedirectURI requires an absolute https URL without a fragment,
// which is what an authorization server accepts as a redirect URI.
func validateOAuthRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return errors.New("oauth_redirect_uri must be an https URL without a fragment")
	}
	return nil
}

// validateOAuthScopes requires at least one scope and rejects values that
// could not be sent in a space-delimited scope parameter.
func validateOAuthScopes(scopes []string) error {
	if len(scopes) == 0 {
		return errors.New("oauth_scopes requires at least one scope")
	}
	for _, s := range scopes {
		if s == "" || strings.ContainsFunc(s, func(r rune) bool {
			return r <= ' ' || r == '"' || r == '\\' || r >= 0x7f
		}) {
			return fmt.Errorf("oauth_scopes: %q is not a valid scope", s)
		}
	}
	return nil
}

// oauthScopeParam joins the configured scopes for the authorization request
// and adds offline_access, without which no refresh token is issued.
func oauthScopeParam(scopes []string) string {
	out := make([]string, 0, len(scopes)+1)
	offline := false
	for _, s := range scopes {
		if s == oauthOfflineScope {
			offline = true
		}
		out = append(out, s)
	}
	if !offline {
		out = append(out, oauthOfflineScope)
	}
	return strings.Join(out, " ")
}

// oauthTokenRequest posts one grant request to the token endpoint. It does not
// retry: a refresh may rotate the refresh token, so a repeated request could
// present a token the first attempt already invalidated. The response body is
// never echoed into an error, because it can hold tokens.
func (b *cloudflareBackend) oauthTokenRequest(ctx context.Context, form url.Values) (*oauthTokenResponse, error) {
	base := b.oauthBaseURL
	if base == "" {
		base = cloudflareOAuthBase
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{
		Timeout: oauthHTTPTimeout,
		// The form holds the client secret and a code or refresh token. A
		// redirect must never carry it to another location.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}

	var tr oauthTokenResponse
	if err := json.Unmarshal(data, &tr); err != nil {
		return nil, fmt.Errorf("oauth: failed to parse token endpoint response (status %d)", resp.StatusCode)
	}
	// Only a client error is a refusal. A server error or a rate limit that
	// happens to carry an OAuth error body says nothing about the grant.
	refusable := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests
	if tr.Error != "" && refusable {
		return nil, &oauthRefusedError{StatusCode: resp.StatusCode, Code: oauthErrorClass(tr.Error)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth: token endpoint request failed with status %d", resp.StatusCode)
	}
	if tr.AccessToken == "" {
		return nil, fmt.Errorf("oauth: token endpoint response carried no access token")
	}
	return &tr, nil
}

// parentCredential returns the credential that authenticates token operations
// for a token context: the configured parent API token, or in OAuth mode the
// current access token of the account context. An error that wraps
// errOAuthUnavailable is worth retrying; any other error means the context is
// not usable until an operator changes something.
func (b *cloudflareBackend) parentCredential(ctx context.Context, s logical.Storage, config *cloudflareConfig, tokenType string) (string, error) {
	if config.oauthEnabled() && (tokenType == tokenTypeAccount || tokenType == "") {
		return b.oauthAccessToken(ctx, s, config, oauthAccessMargin)
	}
	return config.parentTokenFor(tokenType)
}

// oauthAccessToken returns an access token that stays valid for at least
// minValidity, refreshing it when the cached one would not. Holding oauthMu
// across the refresh makes it single-flight: concurrent callers wait and reuse
// the result. Callers must not hold b.lock, since this performs network I/O.
func (b *cloudflareBackend) oauthAccessToken(ctx context.Context, s logical.Storage, config *cloudflareConfig, minValidity time.Duration) (string, error) {
	b.oauthMu.Lock()
	defer b.oauthMu.Unlock()

	now := b.currentTime()
	if b.oauthAccess != "" && b.oauthAccessExpiry.Sub(now) > minValidity {
		return b.oauthAccess, nil
	}

	// From here the work must finish even if the caller goes away: Cloudflare
	// may rotate the refresh token on receipt, and abandoning the response or
	// the write below would lose the grant.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*oauthHTTPTimeout)
	defer cancel()

	// The refresh token is read from storage on every refresh and never kept
	// in memory, so a grant replaced or removed through another request is
	// seen at once.
	grant, err := getOAuthGrant(ctx, s)
	if err != nil {
		return "", fmt.Errorf("%w: reading the stored grant: %w", errOAuthUnavailable, err)
	}
	if grant == nil {
		b.oauthAccess, b.oauthAccessExpiry = "", time.Time{}
		return "", errOAuthNotAuthorized
	}

	tr, err := b.oauthTokenRequest(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {grant.RefreshToken},
		"client_id":     {config.OAuthClientID},
		"client_secret": {config.OAuthClientSecret},
	})
	if err != nil {
		var refused *oauthRefusedError
		if !errors.As(err, &refused) {
			// The cached access token stays: a caller that needs less
			// remaining lifetime than this one can still use it.
			return "", fmt.Errorf("%w: %w", errOAuthUnavailable, err)
		}
		b.oauthAccess, b.oauthAccessExpiry = "", time.Time{}
		if refused.Code == "invalid_grant" {
			// The grant is gone at Cloudflare. Drop the dead refresh token so
			// config reads report oauth_authorized=false.
			if delErr := s.Delete(ctx, oauthTokenStoragePath); delErr != nil {
				b.Logger().Error("the oauth grant is no longer valid and its stored refresh token could not be removed", "error", delErr)
			}
			b.Logger().Error("the oauth grant is no longer valid; write to config/oauth/start and approve the consent again")
			return "", errOAuthNotAuthorized
		}
		b.Logger().Error("the oauth token endpoint refused the refresh; check the oauth client settings", "error_class", refused.Code, "status", refused.StatusCode)
		return "", fmt.Errorf("%w (%w)", errOAuthNotAuthorized, errOAuthClientRefused)
	}

	// A rotated refresh token is persisted before the access token is used for
	// anything: once the old one is spent, the new one is the only way to keep
	// the grant.
	if tr.RefreshToken != "" && tr.RefreshToken != grant.RefreshToken {
		if err := putOAuthGrant(ctx, s, &oauthGrant{RefreshToken: tr.RefreshToken}); err != nil {
			b.Logger().Error("cloudflare rotated the oauth refresh token but the new one could not be persisted; "+
				"if the next refresh fails, write to config/oauth/start and approve the consent again", "error", err)
			return "", fmt.Errorf("%w: persisting the rotated refresh token: %w", errOAuthUnavailable, err)
		}
	}

	b.cacheOAuthAccessLocked(tr, now)
	return tr.AccessToken, nil
}

// cacheOAuthAccessLocked remembers an access token until it expires. A
// response without a lifetime is not cached. Callers hold oauthMu.
func (b *cloudflareBackend) cacheOAuthAccessLocked(tr *oauthTokenResponse, now time.Time) {
	if tr.ExpiresIn <= 0 {
		b.oauthAccess, b.oauthAccessExpiry = "", time.Time{}
		return
	}
	b.oauthAccess = tr.AccessToken
	b.oauthAccessExpiry = now.Add(time.Duration(tr.ExpiresIn) * time.Second)
}

// dropOAuthAccessToken forgets the cached access token when it equals token,
// so the next operation refreshes. Cloudflare clients call it on HTTP 401; a
// static parent token never equals the cache, so for it this does nothing.
func (b *cloudflareBackend) dropOAuthAccessToken(token string) {
	b.oauthMu.Lock()
	defer b.oauthMu.Unlock()
	if b.oauthAccess != "" && b.oauthAccess == token {
		b.oauthAccess, b.oauthAccessExpiry = "", time.Time{}
	}
}

// clearOAuthGrant removes the stored refresh token, the cached access token
// and any pending authorization. Callers may hold b.lock: the lock order is
// b.lock, then oauthMu.
func (b *cloudflareBackend) clearOAuthGrant(ctx context.Context, s logical.Storage) error {
	b.oauthMu.Lock()
	defer b.oauthMu.Unlock()
	b.oauthAccess, b.oauthAccessExpiry = "", time.Time{}
	b.oauthPending = nil
	return s.Delete(ctx, oauthTokenStoragePath)
}

func getOAuthGrant(ctx context.Context, s logical.Storage) (*oauthGrant, error) {
	entry, err := s.Get(ctx, oauthTokenStoragePath)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	grant := &oauthGrant{}
	if err := entry.DecodeJSON(grant); err != nil {
		return nil, fmt.Errorf("error reading the stored oauth grant: %w", err)
	}
	if grant.RefreshToken == "" {
		return nil, nil
	}
	return grant, nil
}

func putOAuthGrant(ctx context.Context, s logical.Storage, grant *oauthGrant) error {
	entry, err := logical.StorageEntryJSON(oauthTokenStoragePath, grant)
	if err != nil {
		return err
	}
	return s.Put(ctx, entry)
}
