package cloudflaresecrets

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/client_golang/prometheus"
)

// PluginVersion is the running plugin version reported to OpenBao (shown by
// `bao plugin list` and used for pinning). It is set by the main package from
// build-time metadata; empty means unversioned.
var PluginVersion string

// BuildRevision is the git commit revision embedded at build time.
var BuildRevision string

// Factory returns a configured Cloudflare secrets backend. It is the entry
// point referenced by the plugin's main package.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend(defaultPluginMetrics())
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

// cloudflareBackend implements logical.Backend for minting dynamic Cloudflare
// API tokens.
type cloudflareBackend struct {
	*framework.Backend
	// lock serializes read-modify-write mutations of the config and role
	// entries. Vault core does not serialize concurrent logical requests to the
	// same storage key across a Get+Put, so without this two concurrent writes
	// could lose an update (e.g. a rotated parent token clobbered back).
	lock sync.RWMutex
	// mintMu serializes the shared-token-count check with token creation. Without
	// it, concurrent creds requests could all observe the same remaining quota
	// and race past the safety budget before Cloudflare updates total_count.
	mintMu sync.Mutex
	// apiBaseURL, when non-empty, overrides the Cloudflare API base URL for
	// every client this backend builds. It is not settable through any
	// configured path: unit tests assign it directly, and the compiled plugin
	// honors the CLOUDFLARE_API_BASE_URL environment variable (set per plugin
	// at catalog registration, or on the Vault server process) so integration
	// suites can point it at a mock. The environment is operator-controlled -
	// the same trust level as the plugin binary itself.
	apiBaseURL string
	// now returns the current wall-clock time; unit tests override it for
	// deterministic periodic-tidy and expiry checks.
	now func() time.Time

	// oauthBaseURL, when non-empty, overrides the root of Cloudflare's OAuth
	// endpoints. Like apiBaseURL it is not settable through any path: the
	// compiled plugin honors the CLOUDFLARE_OAUTH_BASE_URL environment
	// variable, which is operator-controlled.
	oauthBaseURL string
	// oauthMu guards the OAuth state below and the read-modify-write of the
	// stored refresh token. It is separate from lock because a refresh needs
	// exclusive access while tidy holds lock for reading, and a RWMutex cannot
	// be upgraded. Lock order is lock, then oauthMu, never the reverse, and no
	// token-endpoint request is made while lock is held.
	oauthMu sync.Mutex
	// oauthAccess is the cached access token (memory only) and
	// oauthAccessExpiry is when Cloudflare stops accepting it.
	oauthAccess       string
	oauthAccessExpiry time.Time
	// oauthPending is the one authorization started and not yet completed.
	oauthPending *oauthPendingAuth

	// Tidy pass state (active node only; guarded by tidyMu).
	tidyMu        sync.Mutex
	tidyClosed    bool
	tidyRunning   bool
	tidyLastStart time.Time
	tidyLastPass  *tidyPassResult
	tidyCancel    context.CancelFunc
	tidyDone      chan struct{}

	// metrics holds the plugin-owned Prometheus collectors and gatherer.
	metrics *pluginMetrics
}

// currentTime returns the current UTC time using the backend's clock.
func (b *cloudflareBackend) currentTime() time.Time {
	if b.now != nil {
		return b.now().UTC()
	}
	return time.Now().UTC()
}

// newClient builds a Cloudflare client for a parent token, applying the
// backend's API base override when set (tests only). When Cloudflare answers
// HTTP 401 the client reports it, so a cached OAuth access token that stopped
// working is dropped and the next operation refreshes.
func (b *cloudflareBackend) newClient(token string) *cloudflareClient {
	c := newCloudflareClient(token)
	if b.apiBaseURL != "" {
		c.baseURL = b.apiBaseURL
	}
	c.onUnauthorized = func() { b.dropOAuthAccessToken(token) }
	return c
}

func newBackend(m *pluginMetrics) *cloudflareBackend {
	if m == nil {
		m = newPluginMetrics(prometheus.NewRegistry())
	}
	nowFn := time.Now
	b := &cloudflareBackend{
		now:           nowFn,
		tidyLastStart: nowFn().UTC(),
		metrics:       m,
	}
	if v := os.Getenv("CLOUDFLARE_API_BASE_URL"); v != "" {
		b.apiBaseURL = v
	}
	if v := os.Getenv("CLOUDFLARE_OAUTH_BASE_URL"); v != "" {
		b.oauthBaseURL = v
	}

	b.Backend = &framework.Backend{
		Help:        strings.TrimSpace(backendHelp),
		BackendType: logical.TypeLogical,
		Paths: framework.PathAppend(
			pathRole(b),
			pathTidy(b),
			pathConfigOAuth(b),
			[]*framework.Path{
				pathConfig(b),
				pathConfigRotateRoot(b),
				pathCreds(b),
				pathInfo(b),
				pathMetrics(b),
			},
		),
		Secrets: []*framework.Secret{
			secretToken(b),
		},
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{configStoragePath, oauthStoragePrefix},
			Unauthenticated: []string{"info", "metrics", "config/oauth/callback"},
		},
		// Recovers interrupted root rotations (see walRotateRoot / walRollback).
		WALRollback:       b.walRollback,
		WALRollbackMinAge: 5 * time.Minute,
		// Runs about once a minute on the active node to trigger hourly tidy passes.
		PeriodicFunc: b.periodicFunc,
		Clean:        b.clean,
	}
	if PluginVersion != "" {
		b.RunningVersion = PluginVersion
	}

	return b
}

const backendHelp = `
The Cloudflare secrets engine generates dynamic, short-lived Cloudflare API
tokens. Configure it with a parent account ID and API token, then read from the
generate endpoint to mint scoped tokens. Each generated token is leased by Vault
and revoked (deleted from Cloudflare) when its lease expires.
`
