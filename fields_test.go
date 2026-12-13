package cloudflaresecrets

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func assertUnknownFieldError(t *testing.T, resp *logical.Response, err error, wantMsg string) {
	t.Helper()
	if resp != nil {
		t.Fatalf("expected nil response on coded error, got %#v", resp)
	}
	if err == nil {
		t.Fatalf("expected error %q, got nil", wantMsg)
	}
	var coded logical.HTTPCodedError
	if !errors.As(err, &coded) {
		t.Fatalf("expected logical.HTTPCodedError, got %T (%v)", err, err)
	}
	if coded.Code() != http.StatusBadRequest {
		t.Fatalf("expected HTTP status %d, got %d (err=%v)", http.StatusBadRequest, coded.Code(), err)
	}
	if err.Error() != wantMsg {
		t.Fatalf("expected error %q, got %q", wantMsg, err.Error())
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	const testPolicies = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`

	type opCase struct {
		name      string
		op        logical.Operation
		path      string
		validData map[string]interface{}
		setup     func(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage)
		checkResp func(t *testing.T, resp *logical.Response)
	}

	cases := []opCase{
		{
			name: "config_create",
			op:   logical.CreateOperation,
			path: "config",
			validData: map[string]interface{}{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  "parent-token",
			},
		},
		{
			name: "config_update",
			op:   logical.UpdateOperation,
			path: "config",
			validData: map[string]interface{}{
				"ttl": 120,
			},
			setup: func(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage) {
				mustWrite(t, ctx, b, s, "config", map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "parent-token",
				})
			},
		},
		{
			name: "config_rotate_root_update",
			op:   logical.UpdateOperation,
			path: "config/rotate-root",
			validData: map[string]interface{}{
				"token_type": tokenTypeAccount,
			},
			setup: func(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage) {
				mustWrite(t, ctx, b, s, "config", map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "old-parent-token",
				})
			},
			checkResp: func(t *testing.T, resp *logical.Response) {
				t.Helper()
				if resp == nil || resp.Data["rotated"] != true {
					t.Fatalf("expected rotated=true response, got %#v", resp)
				}
			},
		},
		{
			name: "role_create",
			op:   logical.CreateOperation,
			path: "role/test-role",
			validData: map[string]interface{}{
				"token_type": tokenTypeAccount,
				"policies":   testPolicies,
			},
		},
		{
			name: "role_update",
			op:   logical.UpdateOperation,
			path: "role/test-role",
			validData: map[string]interface{}{
				"ttl": 60,
			},
			setup: func(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage) {
				mustWrite(t, ctx, b, s, "role/test-role", map[string]interface{}{
					"token_type": tokenTypeAccount,
					"policies":   testPolicies,
				})
			},
		},
		{
			name:      "creds_update",
			op:        logical.UpdateOperation,
			path:      "creds/test-role",
			validData: map[string]interface{}{},
			setup: func(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage) {
				mustWrite(t, ctx, b, s, "config", map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "parent-token",
				})
				mustWrite(t, ctx, b, s, "role/test-role", map[string]interface{}{
					"token_type": tokenTypeAccount,
					"policies":   testPolicies,
				})
			},
			checkResp: func(t *testing.T, resp *logical.Response) {
				t.Helper()
				if resp == nil || resp.Data["token"] != "minted-val" {
					t.Fatalf("expected minted token response, got %#v", resp)
				}
			},
		},
		{
			name:      "tidy_update",
			op:        logical.UpdateOperation,
			path:      "tidy",
			validData: map[string]interface{}{},
			setup: func(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage) {
				mustWrite(t, ctx, b, s, "config", map[string]interface{}{
					"cloudflare_account_id": testAccountID,
					"cloudflare_api_token":  "parent-token",
				})
			},
			checkResp: func(t *testing.T, resp *logical.Response) {
				t.Helper()
				assertTidyAcceptedResponse(t, resp)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newEnv := func(t *testing.T) (*cloudflareBackend, logical.Storage, *int32) {
				t.Helper()
				var apiCalls int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					atomic.AddInt32(&apiCalls, 1)
					switch {
					case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify"):
						writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-root","status":"active"}}`)
					case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/tokens/tok-root/value"):
						writeEnvelope(w, http.StatusOK, `{"success":true,"result":"new-parent-token"}`)
					case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
						writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"minted-val","name":"obao-test-role"}}`)
					case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
						writeEnvelope(w, http.StatusOK, `{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"count":0,"total_count":0,"total_pages":1}}`)
					default:
						writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
					}
				}))
				t.Cleanup(srv.Close)

				b, storage := newTestBackendWithAPI(t, srv.URL)
				t.Cleanup(func() { b.Cleanup(context.Background()) })
				if tc.setup != nil {
					tc.setup(t, context.Background(), b, storage)
				}
				atomic.StoreInt32(&apiCalls, 0)
				return b, storage, &apiCalls
			}

			t.Run("single_unknown_field", func(t *testing.T) {
				b, storage, apiCalls := newEnv(t)
				data := maps.Clone(tc.validData)
				data["bogus"] = "unexpected"

				resp, err := b.HandleRequest(context.Background(), &logical.Request{
					Operation: tc.op,
					Path:      tc.path,
					Storage:   storage,
					Data:      data,
				})
				assertUnknownFieldError(t, resp, err, "unknown field: bogus")
				if got := atomic.LoadInt32(apiCalls); got != 0 {
					t.Fatalf("expected 0 API calls when unknown field rejected, got %d", got)
				}
			})

			t.Run("multiple_unknown_fields_sorted", func(t *testing.T) {
				b, storage, apiCalls := newEnv(t)
				data := maps.Clone(tc.validData)
				data["zeta"] = 1
				data["alpha"] = 2
				data["mu"] = 3

				resp, err := b.HandleRequest(context.Background(), &logical.Request{
					Operation: tc.op,
					Path:      tc.path,
					Storage:   storage,
					Data:      data,
				})
				assertUnknownFieldError(t, resp, err, "unknown fields: alpha, mu, zeta")
				if got := atomic.LoadInt32(apiCalls); got != 0 {
					t.Fatalf("expected 0 API calls when unknown fields rejected, got %d", got)
				}
			})

			t.Run("known_fields_only_succeeds", func(t *testing.T) {
				b, storage, _ := newEnv(t)
				data := maps.Clone(tc.validData)

				resp, err := b.HandleRequest(context.Background(), &logical.Request{
					Operation: tc.op,
					Path:      tc.path,
					Storage:   storage,
					Data:      data,
				})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if resp != nil && resp.IsError() {
					t.Fatalf("unexpected error response: %v", resp)
				}
				if tc.checkResp != nil {
					tc.checkResp(t, resp)
				}
			})
		})
	}
}

func TestRoleAndCredsPathParamNotRejected(t *testing.T) {
	const testPolicies = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeTokenCountEnvelope(w, 0)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens") {
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-1","value":"minted-val","name":"obao-path-role"}}`)
			return
		}
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()

	mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "parent-token",
	})

	// Explicitly pass "name" in Data (matching how framework routing merges URL
	// captures into req.Data) on create, update, and creds update.
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "role/path-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"name":       "path-role",
			"token_type": tokenTypeAccount,
			"policies":   testPolicies,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("role create with name in Data failed: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "role/path-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"name": "path-role",
			"ttl":  90,
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("role update with name in Data failed: err=%v resp=%v", err, resp)
	}

	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "creds/path-role",
		Storage:   storage,
		Data: map[string]interface{}{
			"name": "path-role",
		},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("creds update with name in Data failed: err=%v resp=%v", err, resp)
	}
	if resp == nil || resp.Data["token"] != "minted-val" {
		t.Fatalf("expected minted token, got %#v", resp)
	}

	// ReadOperation on creds/<name> remains unwrapped and succeeds even if query-like data is present.
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/path-role",
		Storage:   storage,
		Data:      map[string]interface{}{"extra_read_param": "ignored"},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("creds read should not be rejected: err=%v resp=%v", err, resp)
	}
}

func TestWithFieldValidatorNilSafety(t *testing.T) {
	ctx := context.Background()

	called := false
	inner := func(_ context.Context, _ *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
		called = true
		return &logical.Response{Data: map[string]interface{}{"ok": true}}, nil
	}
	wrapped := withFieldValidator(inner)

	t.Run("nil_request", func(t *testing.T) {
		called = false
		resp, err := wrapped(ctx, nil, &framework.FieldData{})
		if err != nil || !called || resp == nil {
			t.Fatalf("expected inner called without error, got called=%v resp=%v err=%v", called, resp, err)
		}
	})

	t.Run("nil_data", func(t *testing.T) {
		called = false
		resp, err := wrapped(ctx, &logical.Request{Data: nil}, &framework.FieldData{})
		if err != nil || !called || resp == nil {
			t.Fatalf("expected inner called without error, got called=%v resp=%v err=%v", called, resp, err)
		}
	})

	t.Run("nil_field_data", func(t *testing.T) {
		called = false
		resp, err := wrapped(ctx, &logical.Request{Data: map[string]interface{}{"a": 1}}, nil)
		if err != nil || !called || resp == nil {
			t.Fatalf("expected inner called without error, got called=%v resp=%v err=%v", called, resp, err)
		}
	})

	t.Run("nil_schema_with_data", func(t *testing.T) {
		called = false
		resp, err := wrapped(ctx, &logical.Request{Data: map[string]interface{}{"extra": 1}}, &framework.FieldData{})
		if called {
			t.Fatal("inner should not be called when unknown field is present")
		}
		assertUnknownFieldError(t, resp, err, "unknown field: extra")
	})
}
