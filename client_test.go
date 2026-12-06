package cloudflaresecrets

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newTestClient returns a client whose requests are directed at srv instead of
// the real Cloudflare API, with a tiny retry backoff so tests stay fast.
func newTestClient(srv *httptest.Server) *cloudflareClient {
	c := newCloudflareClient("test-parent-token")
	c.baseURL = srv.URL
	c.retryBackoff = time.Millisecond
	return c
}

func writeEnvelope(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// TestDoRetriesOn429ThenSucceeds verifies transient 429s are retried and the
// Retry-After header is honored for pacing.
func TestDoRetriesOn429ThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			writeEnvelope(w, http.StatusTooManyRequests,
				`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
			return
		}
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"ok":true}}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("expected 2 attempts (429 then 200), got %d", got)
	}
}

// TestDoDoesNotRetryPostOn500 verifies that an ambiguous 5xx on a POST is not
// retried, so a lost response cannot mint duplicate tokens.
func TestDoDoesNotRetryPostOn500(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		writeEnvelope(w, http.StatusInternalServerError,
			`{"success":false,"errors":[{"code":10000,"message":"boom"}]}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	err := c.do(context.Background(), http.MethodPost, "/x", map[string]string{"a": "b"}, nil)
	if err == nil {
		t.Fatal("expected error from 500")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("POST must not be retried on 5xx; expected 1 attempt, got %d", got)
	}
}

// TestDoRetriesIdempotent5xxThenGivesUp verifies a GET is retried on 5xx up to
// the cap and then returns the error.
func TestDoRetriesIdempotent5xxThenGivesUp(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		writeEnvelope(w, http.StatusBadGateway, `{"success":false,"errors":[{"code":10000,"message":"bad gateway"}]}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	if got := atomic.LoadInt32(&calls); got != maxRetries+1 {
		t.Fatalf("expected %d attempts, got %d", maxRetries+1, got)
	}
}

// TestDoParseErrorDoesNotLeakBody verifies that when the response is not a
// valid envelope, the raw body (which may contain a secret token value) is not
// included in the returned error.
func TestDoParseErrorDoesNotLeakBody(t *testing.T) {
	const secret = "v1.0-SUPERSECRETTOKENVALUE-should-not-appear"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 200 OK but not the expected JSON envelope, carrying a secret.
		writeEnvelope(w, http.StatusOK, `<html>token=`+secret+`</html>`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	err := c.do(context.Background(), http.MethodGet, "/x", nil, nil)
	if err == nil {
		t.Fatal("expected parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked response body containing a secret: %v", err)
	}
}

// TestDoBoundsResponseBody verifies an oversized body is truncated by the read
// limit (the truncated, invalid JSON then fails to parse) rather than being
// read unbounded into memory.
func TestDoBoundsResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Valid JSON prefix followed by far more than maxResponseBytes of junk.
		_, _ = w.Write([]byte(`{"success":true,"result":`))
		junk := strings.Repeat("A", maxResponseBytes+1024)
		_, _ = w.Write([]byte(junk))
	}))
	defer srv.Close()

	c := newTestClient(srv)
	// Truncated at the limit, so it is not valid JSON -> parse error, and
	// crucially the process did not read the whole oversized body.
	if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err == nil {
		t.Fatal("expected parse error on truncated oversized body")
	}
}

// TestCfErrorIsNotFound verifies the 404 classification used by idempotent
// revocation.
func TestCfErrorIsNotFound(t *testing.T) {
	if !(&cfError{StatusCode: http.StatusNotFound}).isNotFound() {
		t.Fatal("404 cfError should be classified as not-found")
	}
	if (&cfError{StatusCode: http.StatusForbidden}).isNotFound() {
		t.Fatal("403 cfError must not be classified as not-found")
	}
}

// TestCfErrorIsRateLimited verifies the 429 classification.
func TestCfErrorIsRateLimited(t *testing.T) {
	if !(&cfError{StatusCode: http.StatusTooManyRequests}).isRateLimited() {
		t.Fatal("429 cfError should be classified as rate-limited")
	}
	if (&cfError{StatusCode: http.StatusNotFound}).isRateLimited() {
		t.Fatal("404 cfError must not be classified as rate-limited")
	}
	if (&cfError{StatusCode: http.StatusInternalServerError}).isRateLimited() {
		t.Fatal("500 cfError must not be classified as rate-limited")
	}
}

// TestDeleteTokenFoundOnSuccess verifies that a successful delete returns
// (true, nil).
func TestDeleteTokenFoundOnSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok"}}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	scope := tokenScope{Type: tokenTypeAccount, AccountID: "acct"}
	found, err := c.deleteToken(context.Background(), scope, "tok")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !found {
		t.Fatal("expected found=true on 200 delete")
	}
}

// TestDeleteTokenIdempotentOn404 verifies that deleting an already-gone token
// returns (false, nil), so OpenBao can clear the lease instead of retrying
// forever and tidy can distinguish already_gone from deleted. [H1]
func TestDeleteTokenIdempotentOn404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		writeEnvelope(w, http.StatusNotFound,
			`{"success":false,"errors":[{"code":1001,"message":"token not found"}],"result":null}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	scope := tokenScope{Type: tokenTypeAccount, AccountID: "acct"}
	found, err := c.deleteToken(context.Background(), scope, "already-gone")
	if err != nil {
		t.Fatalf("expected 404 delete to be treated as success, got: %v", err)
	}
	if found {
		t.Fatal("expected found=false on 404 delete")
	}
}

// TestDoRejectsSuccessOnNon2xx verifies a non-2xx response claiming success is
// treated as an error rather than trusted. [L2]
func TestDoRejectsSuccessOnNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, http.StatusNotFound, `{"success":true,"result":{}}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err == nil {
		t.Fatal("expected error for success=true on a 404")
	}
}

// TestDeleteTokenPropagatesRealErrors verifies that a genuine failure (403) is
// still surfaced, so revocation problems that are not "already gone" are not
// silently swallowed.
func TestDeleteTokenPropagatesRealErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeEnvelope(w, http.StatusForbidden,
			`{"success":false,"errors":[{"code":9109,"message":"unauthorized"}],"result":null}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	scope := tokenScope{Type: tokenTypeAccount, AccountID: "acct"}
	found, err := c.deleteToken(context.Background(), scope, "tok")
	if err == nil {
		t.Fatal("expected a 403 to propagate as an error, got nil")
	}
	if found {
		t.Fatal("expected found=false when delete returns an error")
	}
}

// TestDo429RetryAfterAboveCapReturnsImmediately verifies that a 429 with
// Retry-After > 10s (both just over the cap at 11s and Cloudflare's 300s
// lockout) or an unparseable Retry-After returns the 429 *cfError at once
// without sleeping or retrying.
func TestDo429RetryAfterAboveCapReturnsImmediately(t *testing.T) {
	for _, header := range []string{"11", "300", "18446744074", "99999999999999999999999999", "not-a-date-or-int", "-5"} {
		t.Run("retry_after_"+header, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				w.Header().Set("Retry-After", header)
				writeEnvelope(w, http.StatusTooManyRequests,
					`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
			}))
			defer srv.Close()

			c := newTestClient(srv)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()

			start := time.Now()
			err := c.do(ctx, http.MethodGet, "/x", nil, nil)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("expected 429 error, got nil")
			}
			var apiErr *cfError
			if !errors.As(err, &apiErr) || !apiErr.isRateLimited() {
				t.Fatalf("expected rate-limited *cfError (429), got %T (%v)", err, err)
			}
			if got := atomic.LoadInt32(&calls); got != 1 {
				t.Fatalf("expected 1 attempt without retry, got %d", got)
			}
			if elapsed > 150*time.Millisecond {
				t.Fatalf("expected immediate return without sleeping, took %v", elapsed)
			}
		})
	}
}

// TestDo429RetryAfterWithinCapRetriesAndSucceeds verifies that a 429 with
// Retry-After: 1 (within the 10s cap) waits and retries to success.
func TestDo429RetryAfterWithinCapRetriesAndSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) == 1 {
			w.Header().Set("Retry-After", "1")
			writeEnvelope(w, http.StatusTooManyRequests,
				`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
			return
		}
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"ok":true}}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err != nil {
		t.Fatalf("expected success after Retry-After: 1 retry, got: %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("expected 2 attempts, got %d", got)
	}
}

// TestDo429RetryAfterHTTPDate verifies HTTP-date Retry-After handling: a date
// more than 10s in the future returns immediately without retry, while a past
// date retries and succeeds.
func TestDo429RetryAfterHTTPDate(t *testing.T) {
	t.Run("future_above_cap", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.Header().Set("Retry-After", time.Now().UTC().Add(5*time.Minute).Format(http.TimeFormat))
			writeEnvelope(w, http.StatusTooManyRequests,
				`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		err := c.do(context.Background(), http.MethodGet, "/x", nil, nil)
		var apiErr *cfError
		if !errors.As(err, &apiErr) || !apiErr.isRateLimited() {
			t.Fatalf("expected 429 *cfError, got %v", err)
		}
		if got := atomic.LoadInt32(&calls); got != 1 {
			t.Fatalf("expected 1 attempt without retry, got %d", got)
		}
	})

	t.Run("past_within_cap", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt32(&calls, 1) == 1 {
				w.Header().Set("Retry-After", time.Now().UTC().Add(-time.Second).Format(http.TimeFormat))
				writeEnvelope(w, http.StatusTooManyRequests,
					`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{}}`)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err != nil {
			t.Fatalf("expected success after retry, got %v", err)
		}
		if got := atomic.LoadInt32(&calls); got != 2 {
			t.Fatalf("expected 2 attempts, got %d", got)
		}
	})
}

// TestDo429AbsentRetryAfterUsesBackoffAndCapsAtMaxRetries verifies that absent
// Retry-After retries using backoff and stops after maxRetries (4 attempts on
// persistent 429s).
func TestDo429AbsentRetryAfterUsesBackoffAndCapsAtMaxRetries(t *testing.T) {
	t.Run("retries_and_succeeds", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if atomic.AddInt32(&calls, 1) == 1 {
				writeEnvelope(w, http.StatusTooManyRequests,
					`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{}}`)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		if err := c.do(context.Background(), http.MethodGet, "/x", nil, nil); err != nil {
			t.Fatalf("expected success after retry, got: %v", err)
		}
		if got := atomic.LoadInt32(&calls); got != 2 {
			t.Fatalf("expected 2 attempts, got %d", got)
		}
	})

	t.Run("four_429s_stop_after_three_retries", func(t *testing.T) {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			writeEnvelope(w, http.StatusTooManyRequests,
				`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
		}))
		defer srv.Close()

		c := newTestClient(srv)
		err := c.do(context.Background(), http.MethodGet, "/x", nil, nil)
		var apiErr *cfError
		if !errors.As(err, &apiErr) || !apiErr.isRateLimited() {
			t.Fatalf("expected 429 *cfError after exhausting retries, got %v", err)
		}
		if got := atomic.LoadInt32(&calls); got != maxRetries+1 {
			t.Fatalf("expected %d attempts (1 initial + %d retries), got %d", maxRetries+1, maxRetries, got)
		}
	})
}

// TestDoNo429RetryNeverRetries verifies that no429Retry=true disables all 429
// retries even when Retry-After is 0 or absent.
func TestDoNo429RetryNeverRetries(t *testing.T) {
	for _, retryAfter := range []string{"", "0"} {
		name := "absent"
		if retryAfter != "" {
			name = "retry_after_" + retryAfter
		}
		t.Run(name, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				if retryAfter != "" {
					w.Header().Set("Retry-After", retryAfter)
				}
				writeEnvelope(w, http.StatusTooManyRequests,
					`{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
			}))
			defer srv.Close()

			c := newTestClient(srv)
			c.no429Retry = true
			err := c.do(context.Background(), http.MethodGet, "/x", nil, nil)
			var apiErr *cfError
			if !errors.As(err, &apiErr) || !apiErr.isRateLimited() {
				t.Fatalf("expected 429 *cfError, got %v", err)
			}
			if got := atomic.LoadInt32(&calls); got != 1 {
				t.Fatalf("no429Retry must not retry 429; expected 1 attempt, got %d", got)
			}
		})
	}
}

// TestListTokensQueryAndResultInfo verifies listTokens sends the expected path
// and query parameters and decodes both token summaries and result_info.
func TestListTokensQueryAndResultInfo(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		writeEnvelope(w, http.StatusOK, `{
			"success": true,
			"result": [
				{"id":"t1","name":"obao-r-1-deadbeef","status":"expired","expires_on":"2026-01-01T00:00:00Z"},
				{"id":"t2","name":"manual-tok","status":"active","expires_on":null}
			],
			"result_info": {"page":2,"per_page":50,"count":2,"total_count":52,"total_pages":2}
		}`)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	tokens, info, err := c.listTokens(context.Background(), tokenScope{Type: tokenTypeAccount, AccountID: testAccountID}, 2)
	if err != nil {
		t.Fatalf("listTokens: %v", err)
	}
	if gotPath != "/accounts/"+testAccountID+"/tokens" {
		t.Fatalf("path = %q, want /accounts/%s/tokens", gotPath, testAccountID)
	}
	if gotQuery != "page=2&per_page=50&include_expired=true" {
		t.Fatalf("query = %q, want page=2&per_page=50&include_expired=true", gotQuery)
	}
	if len(tokens) != 2 || tokens[0].ID != "t1" || tokens[0].ExpiresOn == nil || tokens[1].ExpiresOn != nil {
		t.Fatalf("unexpected tokens: %+v", tokens)
	}
	if info == nil || info.Page != 2 || info.PerPage != 50 || info.Count != 2 || info.TotalCount != 52 || info.TotalPages != 2 {
		t.Fatalf("unexpected result_info: %+v", info)
	}
}
