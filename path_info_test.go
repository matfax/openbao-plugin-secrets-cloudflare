package cloudflaresecrets

import (
	"context"
	"slices"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestPathInfo(t *testing.T) {
	origVersion := PluginVersion
	origRevision := BuildRevision
	t.Cleanup(func() {
		PluginVersion = origVersion
		BuildRevision = origRevision
	})

	cases := []struct {
		name     string
		version  string
		revision string
	}{
		{
			name:     "dev_defaults",
			version:  "",
			revision: "",
		},
		{
			name:     "release_metadata",
			version:  "v0.2.0",
			revision: "0123456789abcdef",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			PluginVersion = tc.version
			BuildRevision = tc.revision

			b, storage := newTestBackend(t)
			resp, err := b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.ReadOperation,
				Path:      "info",
				Storage:   storage,
			})
			if err != nil {
				t.Fatalf("GET info error: %v", err)
			}
			if resp == nil || resp.IsError() {
				t.Fatalf("GET info unexpected response: %#v", resp)
			}

			want := map[string]any{
				"project_name":   "openbao-plugin-secrets-cloudflare",
				"project_docs":   "https://github.com/rknightion/openbao-plugin-secrets-cloudflare",
				"build_version":  tc.version,
				"build_revision": tc.revision,
			}
			if len(resp.Data) != len(want) {
				t.Fatalf("GET info keys = %v, want exact keys %v", resp.Data, want)
			}
			for k, wantVal := range want {
				gotVal, ok := resp.Data[k]
				if !ok {
					t.Fatalf("GET info missing key %q", k)
				}
				if gotVal != wantVal {
					t.Fatalf("GET info[%q] = %#v, want %#v", k, gotVal, wantVal)
				}
			}
		})
	}
}

func TestPathsSpecialUnauthenticated(t *testing.T) {
	b, _ := newTestBackend(t)
	special := b.SpecialPaths()
	if special == nil {
		t.Fatal("SpecialPaths() returned nil")
	}
	want := []string{"info", "metrics", "config/oauth/callback"}
	if !slices.Equal(special.Unauthenticated, want) {
		t.Fatalf("SpecialPaths().Unauthenticated = %v, want %v", special.Unauthenticated, want)
	}
}
