package cloudflaresecrets

import (
	"context"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/client_golang/prometheus"
)

// testAccountID is a syntactically valid (32-char lowercase hex) Cloudflare
// account ID for unit tests that exercise config/role writes now that the
// account ID format is validated.
const testAccountID = "0123456789abcdef0123456789abcdef"

// newTestBackend builds a backend backed by in-memory storage for unit tests.
func newTestBackend(t *testing.T) (logical.Backend, logical.Storage) {
	t.Helper()
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	b := newBackend(newPluginMetrics(prometheus.NewRegistry()))
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b, storage
}

// newTestBackendWithAPI builds a *cloudflareBackend whose Cloudflare clients are
// pointed at apiBaseURL (an httptest server), so backend flows that call the
// Cloudflare API can be exercised offline.
func newTestBackendWithAPI(t *testing.T, apiBaseURL string) (*cloudflareBackend, logical.Storage) {
	t.Helper()
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	b := newBackend(newPluginMetrics(prometheus.NewRegistry()))
	b.apiBaseURL = apiBaseURL
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b, storage
}

func mustWrite(t *testing.T, ctx context.Context, b logical.Backend, s logical.Storage, path string, data map[string]interface{}) {
	t.Helper()
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      path,
		Storage:   s,
		Data:      data,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("write %s: err=%v resp=%v", path, err, resp)
	}
}
