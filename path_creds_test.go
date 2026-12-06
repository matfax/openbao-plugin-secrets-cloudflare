package cloudflaresecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func newCredsTestBackend(t *testing.T, apiBaseURL string, storage logical.Storage, sys logical.SystemView) *cloudflareBackend {
	t.Helper()
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	if sys != nil {
		conf.System = sys
	}
	b := newBackend()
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
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(`{"success":true,"result":{"id":"tok-%d","value":"val-%d","name":"vault-r-%d"}}`, n, n, n))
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
