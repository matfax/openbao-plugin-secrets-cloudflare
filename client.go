package cloudflaresecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// cloudflareAPIBase is the root of the Cloudflare v4 REST API.
const cloudflareAPIBase = "https://api.cloudflare.com/client/v4"

const (
	// maxResponseBytes bounds how much of a Cloudflare response body is read
	// into memory, protecting the Vault process from a malicious or
	// malfunctioning endpoint returning an unbounded body. Token responses are
	// a few KB at most.
	maxResponseBytes = 2 << 20 // 2 MiB

	// maxRetries is the number of additional attempts made after the first for
	// transiently-failing requests (429 / 5xx / transport errors).
	maxRetries = 3

	// defaultRetryBackoff is the initial wait before the first retry; it
	// doubles each subsequent attempt unless the server sends Retry-After.
	defaultRetryBackoff = 250 * time.Millisecond

	// maxRateLimitWait is the maximum Retry-After duration the client will wait
	// before retrying an HTTP 429. Longer waits (such as a 300s lockout) return
	// the 429 error immediately instead of stalling the caller.
	maxRateLimitWait = 10 * time.Second

	// listTokensPerPage is the page size requested when listing tokens.
	listTokensPerPage = 50
)

// Token contexts. Cloudflare mints either account-owned tokens (tied to a
// service, created under /accounts/{id}/tokens) or user-owned tokens (tied to
// an individual, created under /user/tokens). Permission groups and some
// operations are only available in one context or the other.
const (
	tokenTypeAccount = "account"
	tokenTypeUser    = "user"
)

// tokenScope identifies which Cloudflare context a token operation targets.
type tokenScope struct {
	Type      string // tokenTypeAccount or tokenTypeUser
	AccountID string // required for account-owned tokens
}

// basePath returns the API path prefix for this scope.
func (s tokenScope) basePath() (string, error) {
	switch s.Type {
	case tokenTypeUser:
		return "/user", nil
	case tokenTypeAccount, "":
		if s.AccountID == "" {
			return "", errors.New("account_id is required for account-owned tokens")
		}
		// Escape as defense-in-depth even though account_id is validated on
		// write, so a stored value can never manipulate the request path.
		return "/accounts/" + url.PathEscape(s.AccountID), nil
	default:
		return "", fmt.Errorf("invalid token_type %q (must be %q or %q)", s.Type, tokenTypeAccount, tokenTypeUser)
	}
}

// cloudflareClient wraps the Cloudflare API token endpoints. It authenticates
// with a parent API token allowed to mint and delete other tokens.
type cloudflareClient struct {
	apiToken   string
	baseURL    string
	httpClient *http.Client
	// retryBackoff is the initial backoff before the first retry. Zero means
	// defaultRetryBackoff; tests set it small to stay fast.
	retryBackoff time.Duration
	// no429Retry disables retrying HTTP 429 responses when true (used by tidy
	// passes so rate limits end the target's work immediately).
	no429Retry bool
	// onUnauthorized, when set, is called each time Cloudflare answers HTTP
	// 401, which means it no longer accepts apiToken.
	onUnauthorized func()
}

func newCloudflareClient(apiToken string) *cloudflareClient {
	return &cloudflareClient{
		apiToken:     apiToken,
		baseURL:      cloudflareAPIBase,
		httpClient:   &http.Client{Timeout: 30 * time.Second},
		retryBackoff: defaultRetryBackoff,
	}
}

// cfError is the safe error representation returned by the Cloudflare client.
// It retains only the operation, HTTP status, and Cloudflare error code so
// callers can classify failures without exposing request URLs or upstream
// messages. cause is restricted to context cancellation sentinels so
// errors.Is continues to work without retaining a destination-bearing error.
type cfError struct {
	Operation  string
	StatusCode int
	Code       int
	cause      error
}

func (e *cfError) Error() string {
	operation := e.Operation
	if operation == "" {
		operation = "request"
	}
	switch {
	case e.StatusCode != 0 && e.Code != 0:
		return fmt.Sprintf("cloudflare API %s failed (status %d, code %d)", operation, e.StatusCode, e.Code)
	case e.StatusCode != 0:
		return fmt.Sprintf("cloudflare API %s failed (status %d)", operation, e.StatusCode)
	case e.Code != 0:
		return fmt.Sprintf("cloudflare API %s failed (code %d)", operation, e.Code)
	default:
		return fmt.Sprintf("cloudflare API %s failed", operation)
	}
}

func (e *cfError) Unwrap() error {
	return e.cause
}

func newCFError(operation string, statusCode, code int, err error) *cfError {
	apiErr := &cfError{
		Operation:  operation,
		StatusCode: statusCode,
		Code:       code,
	}
	switch {
	case errors.Is(err, context.Canceled):
		apiErr.cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		apiErr.cause = context.DeadlineExceeded
	}
	return apiErr
}

// isNotFound reports whether the error signals that the target resource no
// longer exists (HTTP 404), so an operation such as delete can be treated as
// already complete.
func (e *cfError) isNotFound() bool {
	return e.StatusCode == http.StatusNotFound
}

// isRateLimited reports whether the error is an HTTP 429 rate-limit response.
func (e *cfError) isRateLimited() bool {
	return e.StatusCode == http.StatusTooManyRequests
}

// idempotent reports whether a request method is safe to retry after a
// transient failure without risking a duplicate side effect. POST is excluded
// because a lost response could hide a token that was actually created, and
// PUT is excluded because our only PUT (rolling a token's value) generates a
// new secret on every call: retrying an ambiguous failure could invalidate a
// value that was already rolled and returned. 429 responses are still retried
// for every method, since a rate-limited request was not processed.
func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodDelete, http.MethodHead:
		return true
	default:
		return false
	}
}

// parseRetryAfter parses a Retry-After header expressed either as non-negative
// delay-seconds or as an HTTP-date.
//   - present=false, ok=true when the header is absent or blank
//   - present=true, ok=true with wait >= 0 when parsed validly
//   - present=true, ok=false when present but unparseable or negative
func parseRetryAfter(resp *http.Response, now time.Time) (wait time.Duration, present bool, ok bool) {
	v := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if v == "" {
		return 0, false, true
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs < 0 {
			return 0, true, false
		}
		if secs > math.MaxInt64/int64(time.Second) {
			return math.MaxInt64, true, true
		}
		return time.Duration(secs) * time.Second, true, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true, true
	}
	return 0, true, false
}

// resultInfo carries pagination metadata returned by Cloudflare list endpoints.
type resultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// cfAPIError captures only the safe numeric code from a Cloudflare error.
type cfAPIError struct {
	Code int `json:"code"`
}

// cfResponse is the standard Cloudflare API envelope.
type cfResponse struct {
	Success    bool            `json:"success"`
	Errors     []cfAPIError    `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *resultInfo     `json:"result_info"`
}

// permissionGroup is a named bundle of permissions. In a policy only the ID is
// required; Name is accepted on input so operators can reference groups by
// human-readable name and let the plugin resolve them.
type permissionGroup struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// policy is a single access policy attached to a token. Resources is passed
// through verbatim so the full Cloudflare resource model (account, zone,
// all-zones, user, r2, ...) is supported.
type policy struct {
	Effect           string            `json:"effect"`
	Resources        json.RawMessage   `json:"resources"`
	PermissionGroups []permissionGroup `json:"permission_groups"`
}

// requestIP is the client-IP restriction on a token.
type requestIP struct {
	In    []string `json:"in,omitempty"`
	NotIn []string `json:"not_in,omitempty"`
}

// tokenCondition carries optional token-level conditions (currently only the
// client-IP restriction).
type tokenCondition struct {
	RequestIP *requestIP `json:"request_ip,omitempty"`
}

// createTokenRequest is the body for POST .../tokens.
type createTokenRequest struct {
	Name      string          `json:"name"`
	Policies  []policy        `json:"policies"`
	Condition *tokenCondition `json:"condition,omitempty"`
	ExpiresOn string          `json:"expires_on,omitempty"`
}

// tokenResult is the relevant subset of the create-token response.
type tokenResult struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// tokenSummary is the subset of a listed Cloudflare token inspected by tidy.
type tokenSummary struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	ExpiresOn *time.Time `json:"expires_on"`
}

type attemptResult struct {
	status            int
	retryAfter        time.Duration
	retryAfterPresent bool
	retryAfterOK      bool
	resultInfo        *resultInfo
}

// do performs an authenticated request and unwraps the response envelope,
// retrying transient failures (429 / 5xx / transport errors) with backoff.
// Non-idempotent methods (POST) are not retried on ambiguous failures so a
// lost response cannot cause a duplicate token to be minted.
func (c *cloudflareClient) do(ctx context.Context, method, path string, body, out interface{}) error {
	_, err := c.doWithResultInfo(ctx, method, path, body, out)
	return err
}

// doWithResultInfo behaves like do and also returns the response's result_info
// pagination block when present.
func (c *cloudflareClient) doWithResultInfo(ctx context.Context, method, path string, body, out interface{}) (*resultInfo, error) {
	var bodyBytes []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, newCFError(method, 0, 0, err)
		}
		bodyBytes = b
	}

	base := c.baseURL
	if base == "" {
		base = cloudflareAPIBase
	}
	reqURL := base + path

	backoff := c.retryBackoff
	if backoff <= 0 {
		backoff = defaultRetryBackoff
	}

	var lastErr error
	for attempt := 0; ; attempt++ {
		res, err := c.doOnce(ctx, method, reqURL, bodyBytes, out)
		if err == nil {
			return res.resultInfo, nil
		}
		lastErr = err
		if res.status == http.StatusUnauthorized && c.onUnauthorized != nil {
			c.onUnauthorized()
		}

		// status == 0 indicates a transport error (no HTTP response).
		transient := res.status == 0 || res.status == http.StatusTooManyRequests || res.status >= 500
		allowRetry := res.status == http.StatusTooManyRequests || idempotent(method)
		if !transient || !allowRetry || attempt >= maxRetries {
			return nil, lastErr
		}

		if res.status == http.StatusTooManyRequests {
			if c.no429Retry {
				return nil, lastErr
			}
			if res.retryAfterPresent && (!res.retryAfterOK || res.retryAfter > maxRateLimitWait) {
				return nil, lastErr
			}
		}

		wait := backoff
		if res.retryAfterPresent && res.retryAfterOK {
			if res.status == http.StatusTooManyRequests || res.retryAfter > 0 {
				wait = res.retryAfter
			}
		}
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, newCFError(method, 0, 0, ctx.Err())
			case <-timer.C:
			}
		} else if err := ctx.Err(); err != nil {
			return nil, newCFError(method, 0, 0, err)
		}
		backoff *= 2
	}
}

// doOnce performs a single HTTP attempt. It returns the attempt metadata
// (HTTP status code, Retry-After parse result, and result_info on success) and
// any error. On success it unmarshals the result into out.
func (c *cloudflareClient) doOnce(ctx context.Context, method, reqURL string, bodyBytes []byte, out interface{}) (attemptResult, error) {
	var reqBody io.Reader
	if bodyBytes != nil {
		reqBody = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, reqBody) //nolint:gosec // G704: base URL is cloudflareAPIBase or operator-controlled CLOUDFLARE_API_BASE_URL (docs/security.md).
	if err != nil {
		return attemptResult{}, newCFError(method, 0, 0, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: base URL is cloudflareAPIBase or operator-controlled CLOUDFLARE_API_BASE_URL (docs/security.md).
	if err != nil {
		return attemptResult{}, newCFError(method, 0, 0, err)
	}
	defer func() { _ = resp.Body.Close() }()

	retryAfter, retryAfterPresent, retryAfterOK := parseRetryAfter(resp, time.Now())
	res := attemptResult{
		status:            resp.StatusCode,
		retryAfter:        retryAfter,
		retryAfterPresent: retryAfterPresent,
		retryAfterOK:      retryAfterOK,
	}

	// Bound the read: token responses are tiny, and an unbounded body from a
	// misbehaving endpoint must not exhaust Vault's memory.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return res, newCFError(method, resp.StatusCode, 0, err)
	}

	var cfResp cfResponse
	if err := json.Unmarshal(data, &cfResp); err != nil {
		// The body is not the expected envelope. Do NOT echo it: token-endpoint
		// responses can contain a freshly minted secret token value.
		return res, newCFError(method, resp.StatusCode, 0, err)
	}

	if !cfResp.Success {
		code := 0
		if len(cfResp.Errors) > 0 {
			code = cfResp.Errors[0].Code
		}
		return res, newCFError(method, resp.StatusCode, code, nil)
	}

	// Guard against a non-2xx response that nonetheless claims success (e.g. a
	// misbehaving proxy/cache): the HTTP layer's own signal must agree.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return res, newCFError(method, resp.StatusCode, 0, nil)
	}

	if out != nil && len(cfResp.Result) > 0 {
		if err := json.Unmarshal(cfResp.Result, out); err != nil {
			return res, newCFError(method, resp.StatusCode, 0, err)
		}
	}
	res.resultInfo = cfResp.ResultInfo
	return res, nil
}

// listPermissionGroups returns the permission groups available in a scope.
func (c *cloudflareClient) listPermissionGroups(ctx context.Context, scope tokenScope) ([]permissionGroup, error) {
	base, err := scope.basePath()
	if err != nil {
		return nil, err
	}
	var pgs []permissionGroup
	if err := c.do(ctx, http.MethodGet, base+"/tokens/permission_groups", nil, &pgs); err != nil {
		return nil, err
	}
	return pgs, nil
}

// createToken mints a new token in the given scope.
func (c *cloudflareClient) createToken(ctx context.Context, scope tokenScope, req *createTokenRequest) (*tokenResult, error) {
	base, err := scope.basePath()
	if err != nil {
		return nil, err
	}
	var res tokenResult
	if err := c.do(ctx, http.MethodPost, base+"/tokens", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// verifyToken returns the ID of the token used to authenticate this client, by
// calling the scope's tokens/verify endpoint. It is used by root rotation to
// discover the parent token's own ID before rolling it.
func (c *cloudflareClient) verifyToken(ctx context.Context, scope tokenScope) (string, error) {
	base, err := scope.basePath()
	if err != nil {
		return "", err
	}
	var res struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := c.do(ctx, http.MethodGet, base+"/tokens/verify", nil, &res); err != nil {
		return "", err
	}
	return res.ID, nil
}

// rollToken regenerates the value of tokenID and returns the new value. The
// token's ID and permissions are preserved; only the secret changes. The old
// value is invalidated by Cloudflare once this returns.
func (c *cloudflareClient) rollToken(ctx context.Context, scope tokenScope, tokenID string) (string, error) {
	base, err := scope.basePath()
	if err != nil {
		return "", err
	}
	var newValue string
	if err := c.do(ctx, http.MethodPut, base+"/tokens/"+url.PathEscape(tokenID)+"/value", struct{}{}, &newValue); err != nil {
		return "", err
	}
	return newValue, nil
}

// listTokens returns a single page of tokens in the given scope, including
// expired tokens so tidy can find and delete them.
func (c *cloudflareClient) listTokens(ctx context.Context, scope tokenScope, page int) ([]tokenSummary, *resultInfo, error) {
	base, err := scope.basePath()
	if err != nil {
		return nil, nil, err
	}
	path := fmt.Sprintf("%s/tokens?page=%d&per_page=%d&include_expired=true", base, page, listTokensPerPage)
	var tokens []tokenSummary
	info, err := c.doWithResultInfo(ctx, http.MethodGet, path, nil, &tokens)
	if err != nil {
		return nil, nil, err
	}
	return tokens, info, nil
}

// deleteToken revokes a previously created token by ID in the given scope.
// It returns (true, nil) when the token was deleted, (false, nil) when
// Cloudflare returned 404 (already gone), and (false, err) on other errors.
//
// Revocation is idempotent: if the token is already gone (expired via the
// Cloudflare-side expires_on backstop, deleted out-of-band, or a double
// revoke), Cloudflare returns 404. That is treated as success so OpenBao can
// clear the lease, instead of the revocation failing forever and wedging the
// lease in the retry queue.
func (c *cloudflareClient) deleteToken(ctx context.Context, scope tokenScope, tokenID string) (bool, error) {
	base, err := scope.basePath()
	if err != nil {
		return false, err
	}
	err = c.do(ctx, http.MethodDelete, base+"/tokens/"+url.PathEscape(tokenID), nil, nil)
	if err == nil {
		return true, nil
	}

	var apiErr *cfError
	if errors.As(err, &apiErr) && apiErr.isNotFound() {
		return false, nil
	}
	return false, err
}
