//go:build integration

// Package integration runs the compiled plugin inside a real OpenBao server.
//
// The tests are skipped unless BAO_BIN points at an OpenBao binary. They build
// the plugin, start `bao server -dev` with a plugin directory, register the
// plugin in the catalog (sha256 + semver version, as an operator would), mount
// it and drive every endpoint against a fake Cloudflare API, which the plugin
// reaches through the CLOUDFLARE_API_BASE_URL environment variable injected at
// catalog registration. The same fake serves the OAuth token endpoint, reached
// through CLOUDFLARE_OAUTH_BASE_URL.
//
//	BAO_BIN=$(which bao) go test -tags integration ./integration -v
package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const (
	pluginName    = "openbao-plugin-secrets-cloudflare"
	pluginVersion = "v1.2.3"
	pluginCommit  = "deadbeef"
	rootToken     = "root"
	accountID     = "0123456789abcdef0123456789abcdef"

	pgDNSReadID  = "11111111111111111111111111111111"
	pgZoneReadID = "22222222222222222222222222222222"

	oauthClientID     = "integration-client"
	oauthClientSecret = "integration-client-secret"
	oauthCode         = "integration-authorization-code"
	// oauthAccessLifetime is how long the fake honours an access token. It is
	// short so the suite can outlive one and see the plugin refresh.
	oauthAccessLifetime = 2 * time.Second
)

var (
	tokensPath = regexp.MustCompile(`^/accounts/([0-9a-f]{32})/tokens$`)
	tokenPath  = regexp.MustCompile(`^/accounts/([0-9a-f]{32})/tokens/([0-9a-f]{32})$`)
	rollPath   = regexp.MustCompile(`^/accounts/([0-9a-f]{32})/tokens/([0-9a-f]{32})/value$`)
)

type fakeToken struct {
	ID        string
	Name      string
	Status    string
	ExpiresOn *time.Time
	Active    bool
	Seeded    bool
}

// fakeCloudflare implements the token endpoints the engine uses: permission
// group listing, verify, list, create, delete and value roll. It authenticates
// every call against the current parent value and records tokens so tests can
// assert revocation and tidy behavior.
type fakeCloudflare struct {
	*httptest.Server

	mu          sync.Mutex
	parentID    string
	parentValue string                // current live parent token value
	tokens      map[string]*fakeToken // token id -> state
	nextID      int
	lastCreate  map[string]any // body of the last create call

	// OAuth token endpoint state. Access tokens are accepted as a parent
	// credential until they expire; every grant request rotates the refresh
	// token, and oauthDead makes the endpoint refuse the grant.
	oauthSeq          int
	oauthRefresh      string
	oauthAccess       string
	oauthAccessExpiry time.Time
	oauthRefreshes    int
	oauthDead         bool
	oauthLastExchange url.Values
}

func newFakeCloudflare(t *testing.T) *fakeCloudflare {
	t.Helper()

	f := &fakeCloudflare{
		parentID:    "ffffffffffffffffffffffffffffffff",
		parentValue: "parent-secret-v1",
		tokens:      map[string]*fakeToken{},
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.Close)

	return f
}

func envelope(w http.ResponseWriter, status int, result string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	ok := "true"
	if status >= 400 {
		ok = "false"
	}
	_, _ = fmt.Fprintf(w, `{"success":%s,"errors":[],"result":%s}`, ok, result)
}

func (f *fakeCloudflare) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Method == http.MethodPost && r.URL.Path == "/oauth2/token" {
		f.handleOAuthToken(w, r)

		return
	}

	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	oauthBearer := f.oauthAccess != "" && bearer == f.oauthAccess && time.Now().Before(f.oauthAccessExpiry)
	if bearer != f.parentValue && !oauthBearer {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"invalid token"}]}`)

		return
	}

	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/permission_groups"):
		envelope(w, http.StatusOK, fmt.Sprintf(
			`[{"id":%q,"name":"DNS Read"},{"id":%q,"name":"Zone Read"}]`, pgDNSReadID, pgZoneReadID))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify"):
		envelope(w, http.StatusOK, fmt.Sprintf(`{"id":%q,"status":"active"}`, f.parentID))
	case r.Method == http.MethodPut && rollPath.MatchString(r.URL.Path):
		f.parentValue += "-rolled"
		envelope(w, http.StatusOK, fmt.Sprintf("%q", f.parentValue))
	case r.Method == http.MethodGet && tokensPath.MatchString(r.URL.Path):
		f.handleListTokens(w, r)
	case r.Method == http.MethodPost && tokensPath.MatchString(r.URL.Path):
		body := map[string]any{}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		f.lastCreate = body
		f.nextID++
		id := fmt.Sprintf("%032x", 0xabc0+f.nextID)
		name, _ := body["name"].(string)
		var expiresOn *time.Time
		if rawExp, ok := body["expires_on"].(string); ok && rawExp != "" {
			if parsed, err := time.Parse(time.RFC3339, rawExp); err == nil {
				u := parsed.UTC()
				expiresOn = &u
			}
		}
		f.tokens[id] = &fakeToken{
			ID:        id,
			Name:      name,
			Status:    "active",
			ExpiresOn: expiresOn,
			Active:    true,
		}
		envelope(w, http.StatusCreated, fmt.Sprintf(
			`{"id":%q,"name":%q,"value":"minted-%d"}`, id, name, f.nextID))
	case r.Method == http.MethodDelete && tokenPath.MatchString(r.URL.Path):
		id := tokenPath.FindStringSubmatch(r.URL.Path)[2]
		tok := f.tokens[id]
		if tok == nil || !tok.Active {
			envelope(w, http.StatusNotFound, "null")

			return
		}
		tok.Active = false
		envelope(w, http.StatusOK, "null")
	default:
		envelope(w, http.StatusNotFound, "null")
	}
}

// handleOAuthToken implements the authorization code and refresh token grants
// with client_secret_post authentication. The caller holds f.mu.
func (f *fakeCloudflare) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"fake token endpoint refused the request"}`, code)
	}
	if err := r.ParseForm(); err != nil {
		refuse(http.StatusBadRequest, "invalid_request")

		return
	}
	form := r.PostForm
	if form.Get("client_id") != oauthClientID || form.Get("client_secret") != oauthClientSecret {
		refuse(http.StatusUnauthorized, "invalid_client")

		return
	}

	switch form.Get("grant_type") {
	case "authorization_code":
		if form.Get("code") != oauthCode || form.Get("code_verifier") == "" {
			refuse(http.StatusBadRequest, "invalid_grant")

			return
		}
		f.oauthLastExchange = form
	case "refresh_token":
		if f.oauthDead || f.oauthRefresh == "" || form.Get("refresh_token") != f.oauthRefresh {
			refuse(http.StatusBadRequest, "invalid_grant")

			return
		}
		f.oauthRefreshes++
	default:
		refuse(http.StatusBadRequest, "unsupported_grant_type")

		return
	}

	f.oauthSeq++
	f.oauthRefresh = fmt.Sprintf("oauth-refresh-%d", f.oauthSeq)
	f.oauthAccess = fmt.Sprintf("oauth-access-%d", f.oauthSeq)
	f.oauthAccessExpiry = time.Now().Add(oauthAccessLifetime)
	_, _ = fmt.Fprintf(w, `{"access_token":%q,"refresh_token":%q,"token_type":"bearer","expires_in":%d}`,
		f.oauthAccess, f.oauthRefresh, int(oauthAccessLifetime.Seconds()))
}

// oauthState returns the refresh token the fake currently accepts, how many
// refresh grants it has served and the form of the last code exchange.
func (f *fakeCloudflare) oauthState() (string, int, url.Values) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.oauthRefresh, f.oauthRefreshes, f.oauthLastExchange
}

// killOAuthGrant makes the fake behave as if the grant was revoked: refreshes
// are refused and the current access token stops working.
func (f *fakeCloudflare) killOAuthGrant() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.oauthDead = true
	f.oauthAccess = ""
}

// expire marks a token as gone, as Cloudflare does at its expires_on.
func (f *fakeCloudflare) expire(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if tok := f.tokens[id]; tok != nil {
		tok.Active = false
	}
}

func (f *fakeCloudflare) handleListTokens(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if p, err := strconv.Atoi(q.Get("page")); err == nil && p > 0 {
		page = p
	}
	perPage := 50
	if pp, err := strconv.Atoi(q.Get("per_page")); err == nil && pp > 0 {
		perPage = pp
	}
	includeExpired := q.Get("include_expired") == "true"
	now := time.Now().UTC()

	var matching []*fakeToken
	for _, tok := range f.tokens {
		if !tok.Active {
			continue
		}
		if !includeExpired && tok.ExpiresOn != nil && !tok.ExpiresOn.IsZero() && tok.ExpiresOn.Before(now) {
			continue
		}
		matching = append(matching, tok)
	}
	slices.SortFunc(matching, func(a, b *fakeToken) int {
		return strings.Compare(a.ID, b.ID)
	})

	totalCount := len(matching)
	totalPages := 0
	if totalCount > 0 {
		totalPages = (totalCount + perPage - 1) / perPage
	}

	start := (page - 1) * perPage
	if start > totalCount {
		start = totalCount
	}
	end := start + perPage
	if end > totalCount {
		end = totalCount
	}

	type tokenDTO struct {
		ID        string     `json:"id"`
		Name      string     `json:"name"`
		Status    string     `json:"status"`
		ExpiresOn *time.Time `json:"expires_on,omitempty"`
	}
	items := make([]tokenDTO, 0, end-start)
	for _, tok := range matching[start:end] {
		items = append(items, tokenDTO{
			ID:        tok.ID,
			Name:      tok.Name,
			Status:    tok.Status,
			ExpiresOn: tok.ExpiresOn,
		})
	}

	payload := map[string]any{
		"success": true,
		"errors":  []any{},
		"result":  items,
		"result_info": map[string]int{
			"page":        page,
			"per_page":    perPage,
			"count":       len(items),
			"total_count": totalCount,
			"total_pages": totalPages,
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func (f *fakeCloudflare) seedToken(name string, expiresOn *time.Time) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nextID++
	id := fmt.Sprintf("%032x", 0xabc0+f.nextID)
	status := "active"
	var expCopy *time.Time
	if expiresOn != nil {
		u := expiresOn.UTC()
		expCopy = &u
		if u.Before(time.Now().UTC()) {
			status = "expired"
		}
	}
	f.tokens[id] = &fakeToken{
		ID:        id,
		Name:      name,
		Status:    status,
		ExpiresOn: expCopy,
		Active:    true,
		Seeded:    true,
	}
	return id
}

// activeCount returns the number of active leased (non-seeded) tokens.
func (f *fakeCloudflare) activeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	n := 0
	for _, tok := range f.tokens {
		if tok.Active && !tok.Seeded {
			n++
		}
	}

	return n
}

func (f *fakeCloudflare) isActive(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	tok := f.tokens[id]
	return tok != nil && tok.Active
}

func (f *fakeCloudflare) liveParent() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.parentValue
}

func (f *fakeCloudflare) last() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lastCreate
}

// buildPlugin compiles the plugin with pluginVersion and pluginCommit stamped in
// and returns the plugin directory and the binary sha256.
func buildPlugin(t *testing.T) (string, string) {
	t.Helper()

	dir, err := filepath.EvalSymlinks(t.TempDir()) // OpenBao rejects symlinked plugin dirs (macOS /var)
	if err != nil {
		t.Fatal(err)
	}

	bin := filepath.Join(dir, pluginName)
	ldflags := fmt.Sprintf("-X main.version=%s -X main.commit=%s",
		strings.TrimPrefix(pluginVersion, "v"), pluginCommit)
	cmd := exec.Command("go", "build", "-o", bin,
		"-ldflags", ldflags,
		"../cmd/openbao-plugin-secrets-cloudflare")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building plugin: %v\n%s", err, out)
	}

	content, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)

	return dir, hex.EncodeToString(sum[:])
}

func freeAddr(t *testing.T) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	return addr
}

// startOpenBao runs a dev server whose plugin_directory is pluginDir, without
// auto-registering anything so the test exercises the real catalog flow.
func startOpenBao(t *testing.T, baoBin, pluginDir string) (*api.Client, string) {
	t.Helper()

	cfg := filepath.Join(t.TempDir(), "bao.hcl")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("plugin_directory = %q\n", pluginDir)), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := freeAddr(t)
	logFile, err := os.Create(filepath.Join(t.TempDir(), "bao.log"))
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(baoBin, "server", "-dev",
		"-dev-root-token-id="+rootToken,
		"-dev-listen-address="+addr,
		"-dev-no-store-token",
		"-config="+cfg,
		"-log-level=debug")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(), "BAO_DISABLE_MLOCK=true", "SKIP_SETCAP=true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			logs, _ := os.ReadFile(logFile.Name())
			t.Logf("openbao server logs:\n%s", logs)
		}
	})

	conf := api.DefaultConfig()
	conf.Address = "http://" + addr
	client, err := api.NewClient(conf)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken(rootToken)

	deadline := time.Now().Add(30 * time.Second)
	for {
		h, err := client.Sys().Health()
		if err == nil && h.Initialized && !h.Sealed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("openbao dev server did not become ready")
		}
		time.Sleep(200 * time.Millisecond)
	}

	return client, conf.Address
}

func fatalIf(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

//nolint:gocyclo,maintidx
func TestOpenBao(t *testing.T) {
	baoBin := os.Getenv("BAO_BIN")
	if baoBin == "" {
		t.Skip("BAO_BIN not set; skipping OpenBao integration tests")
	}
	out, err := exec.Command(baoBin, "version").CombinedOutput()
	fatalIf(t, err, "bao version")
	t.Logf("running against %s", strings.TrimSpace(string(out)))

	ctx := context.Background()
	fake := newFakeCloudflare(t)
	pluginDir, sha := buildPlugin(t)
	client, baoAddr := startOpenBao(t, baoBin, pluginDir)
	sys := client.Sys()
	logical := client.Logical()

	register := func(version string) error {
		_, err := logical.WriteWithContext(ctx, "sys/plugins/catalog/secret/"+pluginName, map[string]any{
			"type":    "secret",
			"command": pluginName,
			"sha256":  sha,
			"version": version,
			// Point the plugin at the fake API; operator-controlled, injected
			// into the plugin process by the server.
			"env": []string{
				"CLOUDFLARE_API_BASE_URL=" + fake.URL,
				"CLOUDFLARE_OAUTH_BASE_URL=" + fake.URL,
			},
		})
		return err
	}

	t.Run("binary reports its version", func(t *testing.T) {
		out, err := exec.Command(filepath.Join(pluginDir, pluginName), "--version").CombinedOutput()
		fatalIf(t, err, "plugin --version")
		if !strings.Contains(string(out), strings.TrimPrefix(pluginVersion, "v")) {
			t.Fatalf("--version output %q does not contain %s", out, pluginVersion)
		}
		if !strings.Contains(string(out), pluginCommit) {
			t.Fatalf("--version output %q does not contain %s", out, pluginCommit)
		}
	})

	t.Run("registering with a mismatched version is rejected", func(t *testing.T) {
		err := register("v9.9.9")
		if err == nil || !strings.Contains(err.Error(), "version mismatch") {
			t.Fatalf("expected a version-mismatch rejection, got %v", err)
		}
	})

	t.Run("register versioned plugin and mount pinned to it", func(t *testing.T) {
		fatalIf(t, register(pluginVersion), "register")

		p, err := sys.GetPluginWithContext(ctx, &api.GetPluginInput{
			Name: pluginName, Type: api.PluginTypeSecrets, Version: pluginVersion,
		})
		fatalIf(t, err, "get plugin")
		if p.Version != pluginVersion || p.SHA256 != sha {
			t.Fatalf("catalog entry mismatch: %+v", p)
		}

		fatalIf(t, sys.MountWithContext(ctx, "cloudflare", &api.MountInput{
			Type:   pluginName,
			Config: api.MountConfigInput{PluginVersion: pluginVersion},
		}), "mount")

		m, err := sys.MountInfoWithContext(ctx, "cloudflare")
		fatalIf(t, err, "get mount")
		if m.RunningVersion != pluginVersion || m.RunningSha256 != sha {
			t.Fatalf("mount running version/sha mismatch: %+v", m)
		}
	})

	t.Run("config write, redaction on read, account id validation", func(t *testing.T) {
		_, err := logical.Write("cloudflare/config", map[string]any{
			"cloudflare_account_id": "../user", "cloudflare_api_token": "x",
		})
		if err == nil || !strings.Contains(err.Error(), "32-character hex") {
			t.Fatalf("expected account id rejection, got %v", err)
		}

		_, err = logical.Write("cloudflare/config", map[string]any{
			"cloudflare_account_id": accountID,
			"cloudflare_api_token":  fake.liveParent(),
			"max_ttl":               "2h",
			"ttl":                   "10m",
		})
		fatalIf(t, err, "config write")

		resp, err := logical.Read("cloudflare/config")
		fatalIf(t, err, "config read")
		if resp.Data["cloudflare_account_id"] != accountID {
			t.Fatalf("account id not returned: %v", resp.Data)
		}
		got, _ := resp.Data["cloudflare_api_token"].(string)
		if strings.Contains(got, "parent-secret") || got != "***redacted***" {
			t.Fatalf("token not fully redacted on read: %q", got)
		}
	})

	t.Run("role validation and CRUD", func(t *testing.T) {
		_, err := logical.Write("cloudflare/role/bad", map[string]any{
			"policies": `[{"permission_groups":[{"id":"x"}],"resources":{"a":"*"},"effect":"maybe"}]`,
		})
		if err == nil || !strings.Contains(err.Error(), `effect must be`) {
			t.Fatalf("expected effect rejection, got %v", err)
		}

		_, err = logical.Write("cloudflare/role/bad", map[string]any{
			"policies":      fmt.Sprintf(`[{"permission_groups":[{"id":%q}],"resources":{"a":"*"}}]`, pgDNSReadID),
			"request_ip_in": "not-a-cidr",
		})
		if err == nil || !strings.Contains(err.Error(), "not a valid IP") {
			t.Fatalf("expected CIDR rejection, got %v", err)
		}

		// One group by id, one by (case-insensitive) name to exercise live resolution.
		_, err = logical.Write("cloudflare/role/dns", map[string]any{
			"policies": fmt.Sprintf(
				`[{"permission_groups":[{"id":%q},{"name":"zone read"}],"resources":{"com.cloudflare.api.account.%s":"*"}}]`,
				pgDNSReadID, accountID),
			"ttl": "5m",
		})
		fatalIf(t, err, "role write")

		resp, err := logical.List("cloudflare/role")
		fatalIf(t, err, "role list")
		keys := fmt.Sprintf("%v", resp.Data["keys"])
		if !strings.Contains(keys, "dns") {
			t.Fatalf("role listing missing dns: %v", keys)
		}
	})

	var mintedID string

	t.Run("creds: mint resolves names, lease revoke deletes in cloudflare", func(t *testing.T) {
		resp, err := logical.Read("cloudflare/creds/dns")
		fatalIf(t, err, "creds read")
		if resp.LeaseID == "" || !resp.Renewable {
			t.Fatalf("expected a renewable lease, got %+v", resp)
		}
		if resp.LeaseDuration != 300 {
			t.Fatalf("lease duration = %d, want role ttl 300", resp.LeaseDuration)
		}
		mintedID, _ = resp.Data["token_id"].(string)
		if mintedID == "" || resp.Data["token"] == "" {
			t.Fatalf("missing token data: %v", resp.Data)
		}

		createdName, _ := fake.last()["name"].(string)
		if !strings.HasPrefix(createdName, "obao-") {
			t.Fatalf("created token name %q does not have obao- prefix", createdName)
		}

		// The create request must carry resolved IDs only.
		body, _ := json.Marshal(fake.last()["policies"])
		if !strings.Contains(string(body), pgZoneReadID) || strings.Contains(string(body), "Zone Read") {
			t.Fatalf("permission group name was not resolved to an id: %s", body)
		}

		fatalIf(t, sys.RevokeWithContext(ctx, resp.LeaseID), "lease revoke")
		if fake.isActive(mintedID) {
			t.Fatalf("token %s still active in cloudflare after lease revoke", mintedID)
		}
	})

	t.Run("lease expiry revokes automatically", func(t *testing.T) {
		_, err := logical.Write("cloudflare/role/short", map[string]any{
			"policies": fmt.Sprintf(`[{"permission_groups":[{"id":%q}],"resources":{"a":"*"}}]`, pgDNSReadID),
			"ttl":      "3s",
		})
		fatalIf(t, err, "role write")

		resp, err := logical.Read("cloudflare/creds/short")
		fatalIf(t, err, "creds read")
		id, _ := resp.Data["token_id"].(string)

		deadline := time.Now().Add(30 * time.Second)
		for fake.isActive(id) {
			if time.Now().After(deadline) {
				t.Fatalf("token %s not revoked after lease expiry", id)
			}
			time.Sleep(250 * time.Millisecond)
		}
	})

	t.Run("renew honors the increment, capped by the issuance max_ttl", func(t *testing.T) {
		resp, err := logical.Read("cloudflare/creds/dns")
		fatalIf(t, err, "creds read")

		renewed, err := sys.RenewWithContext(ctx, resp.LeaseID, 3600)
		fatalIf(t, err, "renew")
		if renewed.LeaseDuration != 3600 {
			t.Fatalf("renewed lease duration = %d, want the 3600s increment", renewed.LeaseDuration)
		}

		// An increment beyond max_ttl (2h at issuance) must be capped: the
		// lease can never outlive the Cloudflare-side expires_on backstop.
		renewed, err = sys.RenewWithContext(ctx, resp.LeaseID, 5*3600)
		fatalIf(t, err, "renew beyond cap")
		if renewed.LeaseDuration > 2*3600 {
			t.Fatalf("renewed lease duration = %d, exceeds the 7200s max_ttl cap", renewed.LeaseDuration)
		}
	})

	t.Run("rotate-root: old parent dies, minting continues on the new value", func(t *testing.T) {
		before := fake.liveParent()

		resp, err := logical.Write("cloudflare/config/rotate-root", map[string]any{"token_type": "account"})
		fatalIf(t, err, "rotate-root")
		if resp.Data["rotated"] != true {
			t.Fatalf("unexpected rotate response: %v", resp.Data)
		}
		for _, v := range resp.Data {
			if s, ok := v.(string); ok && strings.Contains(s, fake.liveParent()) {
				t.Fatalf("rotate-root leaked the new parent value")
			}
		}
		if fake.liveParent() == before {
			t.Fatalf("parent value did not roll")
		}

		// The fake 401s any stale bearer, so a successful mint proves the
		// plugin persisted and now uses the rolled value.
		if _, err := logical.Read("cloudflare/creds/dns"); err != nil {
			t.Fatalf("mint after rotation failed: %v", err)
		}
	})

	t.Run("multiplexed second mount is isolated", func(t *testing.T) {
		fatalIf(t, sys.MountWithContext(ctx, "cloudflare-b", &api.MountInput{
			Type:   pluginName,
			Config: api.MountConfigInput{PluginVersion: pluginVersion},
		}), "second mount")

		resp, err := logical.Read("cloudflare-b/config")
		fatalIf(t, err, "config read on second mount")
		if resp != nil {
			t.Fatalf("second mount sees the first mount's config: %v", resp.Data)
		}

		_, err = logical.Read("cloudflare-b/creds/dns")
		if err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("expected missing role on isolated mount, got %v", err)
		}
	})

	t.Run("plugin reload keeps mounts working", func(t *testing.T) {
		_, err := sys.ReloadPluginWithContext(ctx, &api.ReloadPluginInput{Plugin: pluginName})
		fatalIf(t, err, "reload")

		deadline := time.Now().Add(15 * time.Second)
		for {
			if _, err = logical.Read("cloudflare/creds/dns"); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("mint after reload failed: %v", err)
			}
			time.Sleep(250 * time.Millisecond)
		}
	})

	t.Run("path help and openapi", func(t *testing.T) {
		resp, err := client.Logical().ReadWithData("cloudflare/config", map[string][]string{"help": {"1"}})
		fatalIf(t, err, "path-help")
		help, _ := resp.Data["help"].(string)
		if !strings.Contains(help, "Cloudflare") {
			t.Fatalf("unexpected help output: %q", help)
		}

		r := client.NewRequest(http.MethodGet, "/v1/sys/internal/specs/openapi")
		raw, err := client.RawRequestWithContext(ctx, r) //nolint:staticcheck
		fatalIf(t, err, "openapi")
		defer func() { _ = raw.Body.Close() }()

		var spec struct {
			Paths map[string]any `json:"paths"`
		}
		fatalIf(t, json.NewDecoder(raw.Body).Decode(&spec), "decode openapi")
		for _, p := range []string{"/cloudflare/config", "/cloudflare/creds/{name}", "/cloudflare/config/rotate-root"} {
			if _, ok := spec.Paths[p]; !ok {
				t.Fatalf("openapi is missing %s", p)
			}
		}
	})

	t.Run("tidy deletes only expired obao- tokens", func(t *testing.T) {
		now := time.Now().UTC()
		past1 := now.Add(-2 * time.Hour)
		past2 := now.Add(-1 * time.Hour)
		future := now.Add(2 * time.Hour)

		expiredObao1 := fake.seedToken("obao-expired-1", &past1)
		expiredObao2 := fake.seedToken("obao-expired-2", &past2)
		liveObao := fake.seedToken("obao-live-1", &future)
		expiredOther := fake.seedToken("external-expired-1", &past1)

		resp, err := logical.WriteWithContext(ctx, "cloudflare/tidy", nil)
		fatalIf(t, err, "tidy start")
		if resp == nil || resp.Data["started"] != true {
			t.Fatalf("expected tidy started=true, got %+v", resp)
		}

		deadline := time.Now().Add(15 * time.Second)
		var statusResp *api.Secret
		for {
			statusResp, err = logical.ReadWithContext(ctx, "cloudflare/tidy/status")
			fatalIf(t, err, "tidy status")
			running, _ := statusResp.Data["running"].(bool)
			if !running && statusResp.Data["last_pass"] != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("tidy pass did not finish in time: %+v", statusResp.Data)
			}
			time.Sleep(100 * time.Millisecond)
		}

		if fake.isActive(expiredObao1) || fake.isActive(expiredObao2) {
			t.Fatalf("expired obao- tokens were not deleted by tidy")
		}
		if !fake.isActive(liveObao) {
			t.Fatalf("non-expired obao- token %s was deleted by tidy", liveObao)
		}
		if !fake.isActive(expiredOther) {
			t.Fatalf("expired non-obao- token %s was deleted by tidy", expiredOther)
		}
	})

	t.Run("info endpoint is unauthenticated and returns build metadata", func(t *testing.T) {
		httpClient := &http.Client{Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baoAddr+"/v1/cloudflare/info", nil)
		fatalIf(t, err, "build info request")

		res, err := httpClient.Do(req)
		fatalIf(t, err, "GET info")
		defer func() { _ = res.Body.Close() }()

		if res.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(res.Body)
			t.Fatalf("GET info status = %d, want 200: %s", res.StatusCode, body)
		}

		var envelope struct {
			Data map[string]any `json:"data"`
		}
		fatalIf(t, json.NewDecoder(res.Body).Decode(&envelope), "decode info")
		if envelope.Data["project_name"] != pluginName {
			t.Fatalf("project_name = %v, want %q", envelope.Data["project_name"], pluginName)
		}
		if docs, _ := envelope.Data["project_docs"].(string); docs == "" {
			t.Fatalf("project_docs is empty: %v", envelope.Data)
		}
		if envelope.Data["build_version"] != pluginVersion {
			t.Fatalf("build_version = %v, want %q", envelope.Data["build_version"], pluginVersion)
		}
		if rev, _ := envelope.Data["build_revision"].(string); rev == "" {
			t.Fatalf("build_revision is empty: %v", envelope.Data)
		}
	})

	t.Run("metrics endpoint is unauthenticated and exposes Prometheus metrics without identifiers", func(t *testing.T) {
		httpClient := &http.Client{Timeout: 5 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baoAddr+"/v1/cloudflare/metrics", nil)
		fatalIf(t, err, "build metrics request")

		res, err := httpClient.Do(req)
		fatalIf(t, err, "GET metrics")
		defer func() { _ = res.Body.Close() }()

		if res.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(res.Body)
			t.Fatalf("GET metrics status = %d, want 200: %s", res.StatusCode, body)
		}

		rawBody, err := io.ReadAll(res.Body)
		fatalIf(t, err, "read metrics body")
		body := string(rawBody)

		parser := expfmt.NewTextParser(model.UTF8Validation)
		families, err := parser.TextToMetricFamilies(strings.NewReader(body))
		fatalIf(t, err, "parse prometheus metrics")

		mf, ok := families["openbao_cloudflare_mint_total"]
		if !ok {
			t.Fatalf("missing openbao_cloudflare_mint_total metric family in:\n%s", body)
		}
		var mintSuccess float64
		for _, m := range mf.GetMetric() {
			var tokenType, outcome string
			for _, lp := range m.GetLabel() {
				switch lp.GetName() {
				case "token_type":
					tokenType = lp.GetValue()
				case "outcome":
					outcome = lp.GetValue()
				}
			}
			if tokenType == "account" && outcome == "success" {
				mintSuccess = m.GetCounter().GetValue()
			}
		}
		if mintSuccess < 1 {
			t.Fatalf("openbao_cloudflare_mint_total{token_type=\"account\",outcome=\"success\"} = %v, want >= 1", mintSuccess)
		}

		for _, forbidden := range []string{accountID, "role=", "dns", "short"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("metrics response contains forbidden identifier %q", forbidden)
			}
		}
	})

	// The OAuth subtests run on their own mount, so the account context of the
	// mounts above keeps its static parent token.
	const oauthMount = "cloudflare-oauth"
	// Tokens minted on the OAuth mount that are still leased when its grant dies.
	var oauthOutstanding []string
	oauthCallbackURL := baoAddr + "/v1/" + oauthMount + "/config/oauth/callback"
	getCallback := func(t *testing.T, query url.Values) (int, string, string) {
		t.Helper()
		// A plain client: the callback must work without an OpenBao token.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, oauthCallbackURL+"?"+query.Encode(), nil)
		fatalIf(t, err, "build callback request")
		res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		fatalIf(t, err, "GET callback")
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		fatalIf(t, err, "read callback body")

		return res.StatusCode, res.Header.Get("Content-Type"), string(body)
	}

	t.Run("oauth: consent through start and the unauthenticated callback", func(t *testing.T) {
		fatalIf(t, sys.MountWithContext(ctx, oauthMount, &api.MountInput{
			Type:   pluginName,
			Config: api.MountConfigInput{PluginVersion: pluginVersion},
		}), "oauth mount")

		redirectURI := "https://openbao.example.com/v1/" + oauthMount + "/config/oauth/callback"
		_, err := logical.Write(oauthMount+"/config", map[string]any{
			"cloudflare_account_id": accountID,
			"oauth_client_id":       oauthClientID,
			"oauth_client_secret":   oauthClientSecret,
			"oauth_redirect_uri":    redirectURI,
			"oauth_scopes":          "account-api-tokens.write,workers-r2-bucket-item.write",
			"ttl":                   "10m",
			"max_ttl":               "2h",
		})
		fatalIf(t, err, "oauth config write")

		resp, err := logical.Read(oauthMount + "/config")
		fatalIf(t, err, "oauth config read")
		if resp.Data["oauth_client_secret"] != "***redacted***" || resp.Data["oauth_authorized"] != false {
			t.Fatalf("unexpected oauth config before consent: %v", resp.Data)
		}

		resp, err = logical.Write(oauthMount+"/config/oauth/start", nil)
		fatalIf(t, err, "oauth start")
		rawURL, _ := resp.Data["auth_url"].(string)
		authURL, err := url.Parse(rawURL)
		fatalIf(t, err, "parse auth_url")
		if !strings.HasPrefix(rawURL, fake.URL+"/oauth2/auth?") {
			t.Fatalf("auth_url %q does not point at the authorization endpoint", rawURL)
		}
		state := authURL.Query().Get("state")
		if state == "" || authURL.Query().Get("code_challenge") == "" {
			t.Fatalf("auth_url %q lacks state or code_challenge", rawURL)
		}

		status, _, _ := getCallback(t, url.Values{"state": {"not-the-state"}, "code": {oauthCode}})
		if status != http.StatusBadRequest {
			t.Fatalf("callback with a wrong state: status = %d, want 400", status)
		}

		// Cloudflare adds parameters of its own to the redirect; they must not
		// make the callback fail.
		status, contentType, body := getCallback(t, url.Values{"state": {state}, "code": {oauthCode}, "scope": {"offline_access"}, "iss": {fake.URL}})
		if status != http.StatusOK {
			t.Fatalf("callback status = %d, want 200: %s", status, body)
		}
		if !strings.HasPrefix(contentType, "text/plain") || !strings.Contains(body, "Authorization complete") {
			t.Fatalf("callback answered %q %q, want the plain-text confirmation", contentType, body)
		}

		_, _, exchange := fake.oauthState()
		if exchange.Get("redirect_uri") != redirectURI {
			t.Fatalf("code exchange redirect_uri = %q, want %q", exchange.Get("redirect_uri"), redirectURI)
		}

		resp, err = logical.Read(oauthMount + "/config")
		fatalIf(t, err, "oauth config read after consent")
		if resp.Data["oauth_authorized"] != true {
			t.Fatalf("oauth_authorized = %v after consent, want true", resp.Data["oauth_authorized"])
		}

		// The state is single use.
		if status, _, _ := getCallback(t, url.Values{"state": {state}, "code": {oauthCode}}); status != http.StatusBadRequest {
			t.Fatalf("replayed callback: status = %d, want 400", status)
		}
	})

	t.Run("oauth: mint, lease revoke and tidy use the grant", func(t *testing.T) {
		_, err := logical.Write(oauthMount+"/role/r2", map[string]any{
			"policies": fmt.Sprintf(`[{"permission_groups":[{"id":%q}],"resources":{"a":"*"}}]`, pgDNSReadID),
			"ttl":      "5m",
		})
		fatalIf(t, err, "oauth role write")

		resp, err := logical.Read(oauthMount + "/creds/r2")
		fatalIf(t, err, "oauth creds read")
		id, _ := resp.Data["token_id"].(string)
		if resp.LeaseID == "" || !fake.isActive(id) {
			t.Fatalf("expected a leased, active token, got %+v", resp)
		}
		fatalIf(t, sys.RevokeWithContext(ctx, resp.LeaseID), "oauth lease revoke")
		if fake.isActive(id) {
			t.Fatalf("token %s still active in cloudflare after lease revoke", id)
		}

		past := time.Now().UTC().Add(-time.Hour)
		expired := fake.seedToken("obao-oauth-expired-1", &past)
		_, err = logical.WriteWithContext(ctx, oauthMount+"/tidy", nil)
		fatalIf(t, err, "oauth tidy start")
		deadline := time.Now().Add(15 * time.Second)
		for fake.isActive(expired) {
			if time.Now().After(deadline) {
				status, _ := logical.ReadWithContext(ctx, oauthMount+"/tidy/status")
				t.Fatalf("tidy did not delete the expired token in oauth mode: %+v", status)
			}
			time.Sleep(100 * time.Millisecond)
		}
	})

	t.Run("oauth: an expired access token is refreshed and the rotated refresh token kept", func(t *testing.T) {
		refreshBefore, countBefore, _ := fake.oauthState()
		time.Sleep(oauthAccessLifetime + 500*time.Millisecond)

		for i := range 2 {
			resp, err := logical.Read(oauthMount + "/creds/r2")
			if err != nil {
				t.Fatalf("mint %d after the access token expired: %v", i+1, err)
			}
			id, _ := resp.Data["token_id"].(string)
			oauthOutstanding = append(oauthOutstanding, id)
		}
		refreshAfter, countAfter, _ := fake.oauthState()
		// The fake accepts only the refresh token it issued last, so two
		// successful refreshes prove each rotated token was stored and used.
		if countAfter < countBefore+2 || refreshAfter == refreshBefore {
			t.Fatalf("refreshes went from %d to %d and the refresh token from %q to %q; want two more rotations",
				countBefore, countAfter, refreshBefore, refreshAfter)
		}
	})

	t.Run("oauth: a dead grant does not block disabling the mount", func(t *testing.T) {
		resp, err := logical.Read(oauthMount + "/creds/r2")
		fatalIf(t, err, "oauth creds read")
		id, _ := resp.Data["token_id"].(string)
		oauthOutstanding = append(oauthOutstanding, id)

		fake.killOAuthGrant()
		_, err = logical.Read(oauthMount + "/creds/r2")
		if err == nil || !strings.Contains(err.Error(), "config/oauth/start") {
			t.Fatalf("expected a mint error naming config/oauth/start, got %v", err)
		}
		cfg, err := logical.Read(oauthMount + "/config")
		fatalIf(t, err, "oauth config read")
		if cfg.Data["oauth_authorized"] != false {
			t.Fatalf("oauth_authorized = %v after the grant died, want false", cfg.Data["oauth_authorized"])
		}

		fatalIf(t, sys.UnmountWithContext(ctx, oauthMount), "unmount with a dead grant")

		// The plugin could not delete these; Cloudflare removes them at expires_on.
		for _, tok := range oauthOutstanding {
			if !fake.isActive(tok) {
				t.Fatalf("token %s was deleted although the grant was dead", tok)
			}
			fake.expire(tok)
		}
	})

	t.Run("disabling the mounts revokes every outstanding token", func(t *testing.T) {
		if fake.activeCount() == 0 {
			t.Fatal("expected outstanding tokens before unmount")
		}
		for _, mount := range []string{"cloudflare", "cloudflare-b"} {
			fatalIf(t, sys.UnmountWithContext(ctx, mount), "unmount "+mount)
		}
		if n := fake.activeCount(); n != 0 {
			t.Fatalf("%d tokens left in cloudflare after unmount", n)
		}
	})
}
