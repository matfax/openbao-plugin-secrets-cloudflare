package cloudflaresecrets

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestParentTokenFor(t *testing.T) {
	cfg := &cloudflareConfig{AccountID: "acct", APIToken: "acct-tok", UserAPIToken: "user-tok"}

	if tok, err := cfg.parentTokenFor(tokenTypeAccount); err != nil || tok != "acct-tok" {
		t.Fatalf("account: got (%q, %v), want (acct-tok, nil)", tok, err)
	}
	if tok, err := cfg.parentTokenFor(""); err != nil || tok != "acct-tok" {
		t.Fatalf("default: got (%q, %v), want (acct-tok, nil)", tok, err)
	}
	if tok, err := cfg.parentTokenFor(tokenTypeUser); err != nil || tok != "user-tok" {
		t.Fatalf("user: got (%q, %v), want (user-tok, nil)", tok, err)
	}

	// Missing the matching credential must fail clearly.
	accountOnly := &cloudflareConfig{AccountID: "acct", APIToken: "acct-tok"}
	if _, err := accountOnly.parentTokenFor(tokenTypeUser); err == nil {
		t.Fatal("expected error requesting user token when only account creds configured")
	}
	userOnly := &cloudflareConfig{UserAPIToken: "user-tok"}
	if _, err := userOnly.parentTokenFor(tokenTypeAccount); err == nil {
		t.Fatal("expected error requesting account token when only user creds configured")
	}
}

func TestConfigWriteValidation(t *testing.T) {
	cases := []struct {
		name    string
		data    map[string]interface{}
		wantErr bool
	}{
		{"account only", map[string]interface{}{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "t"}, false},
		{"user only", map[string]interface{}{"cloudflare_user_api_token": "u"}, false},
		{"both", map[string]interface{}{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "t", "cloudflare_user_api_token": "u"}, false},
		{"account_id without token", map[string]interface{}{"cloudflare_account_id": testAccountID}, true},
		{"malformed account_id", map[string]interface{}{"cloudflare_account_id": "not-hex", "cloudflare_api_token": "t"}, true},
		{"token without account_id", map[string]interface{}{"cloudflare_api_token": "t"}, true},
		{"nothing", map[string]interface{}{}, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			storage := &logical.InmemStorage{}
			conf := logical.TestBackendConfig()
			conf.StorageView = storage
			b, err := Factory(ctx, conf)
			if err != nil {
				t.Fatalf("factory: %v", err)
			}

			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      c.data,
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			gotErr := resp != nil && resp.IsError()
			if gotErr != c.wantErr {
				t.Fatalf("wantErr=%v gotErr=%v (resp=%v)", c.wantErr, gotErr, resp)
			}
		})
	}
}

func TestConfigReadMasksBothTokens(t *testing.T) {
	ctx := context.Background()
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	b, _ := Factory(ctx, conf)

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data: map[string]interface{}{
			"cloudflare_account_id":     testAccountID,
			"cloudflare_api_token":      "secret-account-token",
			"cloudflare_user_api_token": "secret-user-token",
		},
	}); err != nil {
		t.Fatalf("write: %v", err)
	}

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "config",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	for _, field := range []string{"cloudflare_api_token", "cloudflare_user_api_token"} {
		v, _ := resp.Data[field].(string)
		if strings.Contains(v, "secret-") {
			t.Fatalf("%s leaked unmasked: %q", field, v)
		}
		// The mask must reveal neither content nor length: a fixed marker.
		if v != redactedToken {
			t.Fatalf("%s not fully masked: %q", field, v)
		}
	}
}

func TestConfigDisablePeriodicTidy(t *testing.T) {
	ctx := context.Background()

	t.Run("default_false_and_toggle", func(t *testing.T) {
		b, storage := newTestBackend(t)

		mustWrite(t, ctx, b, storage, "config", map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "parent-token",
		})
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read config: %v", err)
		}
		v, ok := resp.Data["disable_periodic_tidy"].(bool)
		if !ok || v {
			t.Fatalf("disable_periodic_tidy = %#v (ok=%v), want false", resp.Data["disable_periodic_tidy"], ok)
		}

		// Update to true.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"disable_periodic_tidy": true},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update config: err=%v resp=%v", err, resp)
		}
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read config after update: %v", err)
		}
		if v, _ := resp.Data["disable_periodic_tidy"].(bool); !v {
			t.Fatalf("disable_periodic_tidy = %#v, want true", resp.Data["disable_periodic_tidy"])
		}

		// Partial update of unrelated field preserves disable_periodic_tidy=true.
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"ttl": 120},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update ttl: err=%v resp=%v", err, resp)
		}
		resp, err = b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read config after ttl update: %v", err)
		}
		if v, _ := resp.Data["disable_periodic_tidy"].(bool); !v {
			t.Fatalf("disable_periodic_tidy was reset on unrelated update: %#v", resp.Data["disable_periodic_tidy"])
		}
	})

	t.Run("legacy_stored_config_without_field_reads_false", func(t *testing.T) {
		b, storage := newTestBackend(t)

		legacyJSON := `{"cloudflare_account_id":"` + testAccountID + `","cloudflare_api_token":"parent-token","ttl":3600000000000,"max_ttl":86400000000000}`
		if err := storage.Put(ctx, &logical.StorageEntry{
			Key:   configStoragePath,
			Value: []byte(legacyJSON),
		}); err != nil {
			t.Fatalf("put legacy config: %v", err)
		}

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "config",
			Storage:   storage,
		})
		if err != nil {
			t.Fatalf("read legacy config: %v", err)
		}
		v, ok := resp.Data["disable_periodic_tidy"].(bool)
		if !ok || v {
			t.Fatalf("legacy config disable_periodic_tidy = %#v (ok=%v), want false", resp.Data["disable_periodic_tidy"], ok)
		}
	})
}

// TestConfigWriteValidationOAuth covers the account context's second
// credential form: the OAuth client fields, which exclude a parent API token.
func TestConfigWriteValidationOAuth(t *testing.T) {
	with := func(overrides map[string]interface{}) map[string]interface{} {
		data := oauthConfigData()
		for k, v := range overrides {
			if v == nil {
				delete(data, k)
			} else {
				data[k] = v
			}
		}
		return data
	}
	cases := []struct {
		name    string
		data    map[string]interface{}
		wantErr bool
	}{
		{"oauth only", with(nil), false},
		{"oauth with user token", with(map[string]interface{}{"cloudflare_user_api_token": "u"}), false},
		{"oauth and api token", with(map[string]interface{}{"cloudflare_api_token": "t"}), true},
		{"without account_id", with(map[string]interface{}{"cloudflare_account_id": nil}), true},
		{"without client secret", with(map[string]interface{}{"oauth_client_secret": nil}), true},
		{"without redirect uri", with(map[string]interface{}{"oauth_redirect_uri": nil}), true},
		{"http redirect uri", with(map[string]interface{}{"oauth_redirect_uri": "http://openbao.example.com/v1/cloudflare/config/oauth/callback"}), true},
		{"redirect uri without host", with(map[string]interface{}{"oauth_redirect_uri": "https:///callback"}), true},
		{"redirect uri with fragment", with(map[string]interface{}{"oauth_redirect_uri": testOAuthRedirectURI + "#x"}), true},
		{"without scopes", with(map[string]interface{}{"oauth_scopes": nil}), true},
		{"scope with a space", with(map[string]interface{}{"oauth_scopes": []string{"two words"}}), true},
		{"oauth fields without client id", with(map[string]interface{}{"oauth_client_id": nil}), true},
		{"static token with a stray oauth field", map[string]interface{}{"cloudflare_account_id": testAccountID, "cloudflare_api_token": "t", "oauth_scopes": "account-api-tokens.write"}, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			b, storage := newTestBackend(t)
			resp, err := b.HandleRequest(ctx, &logical.Request{
				Operation: logical.CreateOperation,
				Path:      "config",
				Storage:   storage,
				Data:      c.data,
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			gotErr := resp != nil && resp.IsError()
			if gotErr != c.wantErr {
				t.Fatalf("wantErr=%v gotErr=%v (resp=%v)", c.wantErr, gotErr, resp)
			}
		})
	}
}

// TestConfigReadOAuthFields verifies a read returns the OAuth settings with
// the client secret masked, and reports no grant before any consent.
func TestConfigReadOAuthFields(t *testing.T) {
	ctx := context.Background()
	b, storage := newTestBackend(t)
	mustWrite(t, ctx, b, storage, "config", oauthConfigData())

	resp, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "config", Storage: storage})
	if err != nil || resp == nil {
		t.Fatalf("read: err=%v resp=%v", err, resp)
	}
	if resp.Data["oauth_client_secret"] != redactedToken {
		t.Fatalf("oauth_client_secret = %q, want the fixed mask", resp.Data["oauth_client_secret"])
	}
	if resp.Data["oauth_client_id"] != testOAuthClientID || resp.Data["oauth_redirect_uri"] != testOAuthRedirectURI {
		t.Fatalf("oauth client fields not returned: %#v", resp.Data)
	}
	scopes, _ := resp.Data["oauth_scopes"].([]string)
	if strings.Join(scopes, ",") != "account-api-tokens.write,workers-r2-bucket-item.write" {
		t.Fatalf("oauth_scopes = %#v", resp.Data["oauth_scopes"])
	}
	if authorized, ok := resp.Data["oauth_authorized"].(bool); !ok || authorized {
		t.Fatalf("oauth_authorized = %#v, want false", resp.Data["oauth_authorized"])
	}
	if resp.Data["cloudflare_api_token"] != "" {
		t.Fatalf("cloudflare_api_token = %q, want empty in oauth mode", resp.Data["cloudflare_api_token"])
	}
}

// TestConfigChangeClearsOAuthGrant verifies a grant is dropped exactly when it
// no longer matches the configuration it was approved for: a different account,
// a different client, different scopes, OAuth mode turned off, or the config
// deleted.
func TestConfigChangeClearsOAuthGrant(t *testing.T) {
	cases := []struct {
		name      string
		op        logical.Operation
		data      map[string]interface{}
		wantGrant bool
	}{
		{"unrelated field keeps the grant", logical.UpdateOperation, map[string]interface{}{"ttl": 120}, true},
		{"new client secret keeps the grant", logical.UpdateOperation, map[string]interface{}{"oauth_client_secret": "another-secret"}, true},
		{"same scopes rewritten keep the grant", logical.UpdateOperation, map[string]interface{}{"oauth_scopes": "account-api-tokens.write,workers-r2-bucket-item.write"}, true},
		{"same account id rewritten keeps the grant", logical.UpdateOperation, map[string]interface{}{"cloudflare_account_id": testAccountID}, true},
		{"different account id", logical.UpdateOperation, map[string]interface{}{"cloudflare_account_id": "fedcba9876543210fedcba9876543210"}, false},
		{"different client id", logical.UpdateOperation, map[string]interface{}{"oauth_client_id": "another-client"}, false},
		{"different scopes", logical.UpdateOperation, map[string]interface{}{"oauth_scopes": "account-api-tokens.write"}, false},
		{"oauth mode turned off", logical.UpdateOperation, map[string]interface{}{"oauth_client_id": "", "cloudflare_api_token": "parent"}, false},
		{"config deleted", logical.DeleteOperation, nil, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			oauth := newFakeOAuthServer(t)
			b, storage, _ := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
			authorizeOAuth(t, b, storage)

			resp, err := b.HandleRequest(ctx, &logical.Request{Operation: c.op, Path: "config", Storage: storage, Data: c.data})
			if err != nil || (resp != nil && resp.IsError()) {
				t.Fatalf("config %s: err=%v resp=%v", c.op, err, resp)
			}
			if got := storedRefreshToken(t, storage) != ""; got != c.wantGrant {
				t.Fatalf("grant stored = %v, want %v", got, c.wantGrant)
			}
		})
	}

	t.Run("turning oauth mode off drops the client secret", func(t *testing.T) {
		ctx := context.Background()
		b, storage := newTestBackend(t)
		mustWrite(t, ctx, b, storage, "config", oauthConfigData())
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: "config", Storage: storage,
			Data: map[string]interface{}{"oauth_client_id": "", "cloudflare_api_token": "parent"},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}
		entry, err := storage.Get(ctx, "config")
		if err != nil || entry == nil {
			t.Fatalf("get config: err=%v entry=%v", err, entry)
		}
		if strings.Contains(string(entry.Value), testOAuthClientSecret) || strings.Contains(string(entry.Value), "oauth_") {
			t.Fatalf("stored config still holds oauth settings: %s", entry.Value)
		}
	})

	t.Run("a config change cancels a pending authorization", func(t *testing.T) {
		ctx := context.Background()
		oauth := newFakeOAuthServer(t)
		b, storage, _ := newOAuthTestBackend(t, "http://127.0.0.1:0", oauth)
		authorizeOAuth(t, b, storage)
		u, _ := oauthStart(t, b, storage)

		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation, Path: "config", Storage: storage,
			Data: map[string]interface{}{"oauth_scopes": "account-api-tokens.write"},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("config update: err=%v resp=%v", err, resp)
		}
		// The consent URL handed out before the change asked for the old scopes.
		if status, _ := oauthCallback(t, b, storage, map[string]interface{}{"state": u.Query().Get("state"), "code": testOAuthCode}); status != http.StatusBadRequest {
			t.Fatalf("callback for a cancelled authorization: status = %d, want 400", status)
		}
	})
}
