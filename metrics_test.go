package cloudflaresecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

const testPoliciesAccount = `[{"permission_groups":[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`
const testPoliciesUser = `[{"permission_groups":[{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"resources":{"com.cloudflare.api.user.*":"*"}}]`

type metricSnapshot map[string]float64

func scrapeMetricsRaw(t *testing.T, b logical.Backend, storage logical.Storage) (int, string, []byte) {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "metrics",
		Storage:   storage,
	})
	if err != nil {
		t.Fatalf("GET metrics error: %v", err)
	}
	if resp == nil || resp.IsError() {
		t.Fatalf("GET metrics unexpected response: %#v", resp)
	}
	statusCode, ok := resp.Data[logical.HTTPStatusCode].(int)
	if !ok {
		t.Fatalf("GET metrics missing/invalid HTTPStatusCode: %#v", resp.Data[logical.HTTPStatusCode])
	}
	contentType, ok := resp.Data[logical.HTTPContentType].(string)
	if !ok {
		t.Fatalf("GET metrics missing/invalid HTTPContentType: %#v", resp.Data[logical.HTTPContentType])
	}
	rawBody, ok := resp.Data[logical.HTTPRawBody].([]byte)
	if !ok {
		t.Fatalf("GET metrics missing/invalid HTTPRawBody: %T", resp.Data[logical.HTTPRawBody])
	}
	return statusCode, contentType, rawBody
}

func parseMetricsText(t *testing.T, body []byte) map[string]*dto.MetricFamily {
	t.Helper()
	parser := expfmt.NewTextParser(model.UTF8Validation)
	mfs, err := parser.TextToMetricFamilies(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("TextToMetricFamilies failed: %v\nbody:\n%s", err, string(body))
	}
	return mfs
}

func metricKey(name string, pairs []*dto.LabelPair) string {
	parts := make([]string, 0, len(pairs))
	for _, lp := range pairs {
		parts = append(parts, fmt.Sprintf("%s=%s", lp.GetName(), lp.GetValue()))
	}
	sort.Strings(parts)
	return name + "{" + strings.Join(parts, ",") + "}"
}

func snapshotPluginMetrics(t *testing.T, b logical.Backend, storage logical.Storage) metricSnapshot {
	t.Helper()
	_, _, body := scrapeMetricsRaw(t, b, storage)
	mfs := parseMetricsText(t, body)

	snap := make(metricSnapshot)
	for name, mf := range mfs {
		if !strings.HasPrefix(name, "openbao_cloudflare_") {
			continue
		}
		for _, m := range mf.GetMetric() {
			k := metricKey(name, m.GetLabel())
			switch mf.GetType() {
			case dto.MetricType_COUNTER:
				snap[k] = m.GetCounter().GetValue()
			case dto.MetricType_GAUGE:
				snap[k] = m.GetGauge().GetValue()
			case dto.MetricType_SUMMARY:
				snap[k+"_count"] = float64(m.GetSummary().GetSampleCount())
			}
		}
	}
	return snap
}

func assertMetricDeltas(t *testing.T, before, after metricSnapshot, wantDeltas map[string]float64) {
	t.Helper()
	allKeys := make(map[string]struct{})
	for k := range before {
		allKeys[k] = struct{}{}
	}
	for k := range after {
		allKeys[k] = struct{}{}
	}
	for k := range wantDeltas {
		allKeys[k] = struct{}{}
	}

	for k := range allKeys {
		gotDelta := after[k] - before[k]
		wantDelta := wantDeltas[k]
		if gotDelta != wantDelta {
			t.Errorf("metric %s delta = %v (before=%v after=%v), want %v", k, gotDelta, before[k], after[k], wantDelta)
		}
	}
}

func writeTestConfigAndRoles(t *testing.T, b logical.Backend, storage logical.Storage) {
	t.Helper()
	ctx := context.Background()
	mustWrite(t, ctx, b, storage, "config", map[string]any{
		"cloudflare_account_id":     testAccountID,
		"cloudflare_api_token":      "secret-parent-acct-token",
		"cloudflare_user_api_token": "secret-parent-user-token",
	})
	mustWrite(t, ctx, b, storage, "role/acct-role", map[string]any{
		"token_type": "account",
		"policies":   testPoliciesAccount,
	})
	mustWrite(t, ctx, b, storage, "role/user-role", map[string]any{
		"token_type": "user",
		"policies":   testPoliciesUser,
	})
}

func TestMetricsEndpointFormatFamiliesAndRedaction(t *testing.T) {
	origVersion := PluginVersion
	origRevision := BuildRevision
	t.Cleanup(func() {
		PluginVersion = origVersion
		BuildRevision = origRevision
	})
	PluginVersion = "v0.3.1"
	BuildRevision = "feedface"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeTokenCountEnvelope(w, 0)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-sensitive-id","value":"tok-sensitive-val","name":"obao-acct-role-1-deadbeef"}}`)
		case r.Method == http.MethodDelete:
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"tok-sensitive-id"}}`)
		default:
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)

	// Fresh backend before any operations must already emit all 7 families + go/process metrics.
	status, contentType, body := scrapeMetricsRaw(t, b, storage)
	if status != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200", status)
	}
	wantCT := string(expfmt.NewFormat(expfmt.TypeTextPlain))
	if contentType != wantCT {
		t.Fatalf("Content-Type = %q, want %q", contentType, wantCT)
	}

	mfs := parseMetricsText(t, body)
	expectedFamilies := []string{
		"openbao_cloudflare_mint_total",
		"openbao_cloudflare_mint_duration_seconds",
		"openbao_cloudflare_revoke_total",
		"openbao_cloudflare_rotate_root_total",
		"openbao_cloudflare_tidy_runs_total",
		"openbao_cloudflare_tidy_deleted_total",
		"openbao_cloudflare_build_info",
	}
	for _, fam := range expectedFamilies {
		if _, ok := mfs[fam]; !ok {
			t.Fatalf("fresh GET metrics missing family %q", fam)
		}
	}

	var hasGo, hasProcess bool
	for name := range mfs {
		if strings.HasPrefix(name, "go_") {
			hasGo = true
		}
		if strings.HasPrefix(name, "process_") {
			hasProcess = true
		}
	}
	if !hasGo {
		t.Fatal("GET metrics missing go_* collectors")
	}
	// The process collector only reports on Linux.
	if runtime.GOOS == "linux" && !hasProcess {
		t.Fatal("GET metrics missing process_* collectors")
	}

	// Verify build_info labels and value.
	buildMF := mfs["openbao_cloudflare_build_info"]
	if len(buildMF.GetMetric()) != 1 {
		t.Fatalf("build_info metric count = %d, want 1", len(buildMF.GetMetric()))
	}
	bm := buildMF.GetMetric()[0]
	if got := bm.GetGauge().GetValue(); got != 1 {
		t.Fatalf("build_info value = %v, want 1", got)
	}
	gotLabels := make(map[string]string)
	for _, lp := range bm.GetLabel() {
		gotLabels[lp.GetName()] = lp.GetValue()
	}
	if gotLabels["version"] != "v0.3.1" || gotLabels["revision"] != "feedface" || gotLabels["goversion"] != runtime.Version() {
		t.Fatalf("build_info labels = %v, want version=v0.3.1 revision=feedface goversion=%s", gotLabels, runtime.Version())
	}

	// Drive mint + revoke, then ensure no sensitive identifiers appear in metrics output.
	writeTestConfigAndRoles(t, b, storage)
	minted := mustCreds(t, context.Background(), b, storage, "acct-role")
	_, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.RevokeOperation,
		Path:      "creds/acct-role",
		Storage:   storage,
		Secret:    minted.Secret,
	})
	if err != nil {
		t.Fatalf("revoke error: %v", err)
	}

	_, _, afterBody := scrapeMetricsRaw(t, b, storage)
	afterText := string(afterBody)

	// The mint above recorded one observation, so the summary must carry
	// exactly the documented quantiles.
	var mintDuration *dto.Metric
	for _, m := range parseMetricsText(t, afterBody)["openbao_cloudflare_mint_duration_seconds"].GetMetric() {
		if metricKey("", m.GetLabel()) == "{token_type=account}" {
			mintDuration = m
		}
	}
	if mintDuration == nil {
		t.Fatal("mint_duration_seconds has no token_type=account series after a mint")
	}
	if got := mintDuration.GetSummary().GetSampleCount(); got != 1 {
		t.Fatalf("mint_duration_seconds sample count = %d, want 1", got)
	}
	var gotQuantiles []float64
	for _, q := range mintDuration.GetSummary().GetQuantile() {
		gotQuantiles = append(gotQuantiles, q.GetQuantile())
	}
	if want := []float64{0.5, 0.9, 0.99}; !slices.Equal(gotQuantiles, want) {
		t.Fatalf("mint_duration_seconds quantiles = %v, want %v", gotQuantiles, want)
	}
	forbidden := []string{
		testAccountID,
		"acct-role",
		"user-role",
		"secret-parent-acct-token",
		"secret-parent-user-token",
		"tok-sensitive-id",
		"tok-sensitive-val",
	}
	for _, s := range forbidden {
		if strings.Contains(afterText, s) {
			t.Fatalf("metrics output leaked forbidden value %q", s)
		}
	}
}

func TestMetricsOutcomeTableCreds(t *testing.T) {
	var (
		mu            sync.Mutex
		createStatus  = http.StatusOK
		createBody    = `{"success":true,"result":{"id":"tok-1","value":"val-1","name":"obao-r-1"}}`
		permStatus    = http.StatusOK
		permBody      = `{"success":true,"result":[{"id":"pg-1","name":"Workers Scripts Write"}]}`
		retryAfterHdr = ""
	)
	setResp := func(cStatus int, cBody string, pStatus int, pBody string, retryAfter string) {
		mu.Lock()
		defer mu.Unlock()
		createStatus = cStatus
		createBody = cBody
		permStatus = pStatus
		permBody = pBody
		retryAfterHdr = retryAfter
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cs, cb, ps, pb, ra := createStatus, createBody, permStatus, permBody, retryAfterHdr
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/permission_groups"):
			if ra != "" && ps == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", ra)
			}
			writeEnvelope(w, ps, pb)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens"):
			writeTokenCountEnvelope(w, 0)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tokens"):
			if ra != "" && cs == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", ra)
			}
			writeEnvelope(w, cs, cb)
		default:
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	writeTestConfigAndRoles(t, b, storage)

	// Role that triggers permission group name lookup.
	mustWrite(t, ctx, b, storage, "role/name-role", map[string]any{
		"token_type": "account",
		"policies":   `[{"permission_groups":[{"name":"Workers Scripts Write"}],"resources":{"com.cloudflare.api.account.` + testAccountID + `":"*"}}]`,
	})

	// 1. Unknown role -> NOT counted.
	before := snapshotPluginMetrics(t, b, storage)
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/does-not-exist",
		Storage:   storage,
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error response for unknown role, got resp=%v err=%v", resp, err)
	}
	after := snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{})

	// 2. Validation failure on UpdateOperation (withFieldValidator) -> NOT counted.
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "creds/acct-role",
		Storage:   storage,
		Data:      map[string]any{"bogus_field": "x"},
	})
	if err == nil {
		t.Fatal("expected field validation error")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{})

	// 3. Creds success (account) -> mint_total{account,success} +1 & duration count +1.
	before = after
	_ = mustCreds(t, ctx, b, storage, "acct-role")
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=success,token_type=account}":  1,
		"openbao_cloudflare_mint_duration_seconds{token_type=account}_count": 1,
	})

	// 4. Creds success (user) -> mint_total{user,success} +1 & duration count +1.
	before = after
	_ = mustCreds(t, ctx, b, storage, "user-role")
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=success,token_type=user}":  1,
		"openbao_cloudflare_mint_duration_seconds{token_type=user}_count": 1,
	})

	// 5. Creds 429 on createToken -> mint_total{account,rate_limited} +1, no duration.
	setResp(http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`, http.StatusOK, permBody, "300")
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/acct-role",
		Storage:   storage,
	})
	if err == nil {
		t.Fatal("expected 429 error on creds")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=rate_limited,token_type=account}": 1,
	})

	// 6. Creds 429 on listPermissionGroups -> mint_total{account,rate_limited} +1, no duration.
	setResp(http.StatusOK, createBody, http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`, "300")
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/name-role",
		Storage:   storage,
	})
	if err == nil {
		t.Fatal("expected 429 error on permission group lookup")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=rate_limited,token_type=account}": 1,
	})

	// 7. Creds other error (HTTP 500 from createToken) -> mint_total{account,error} +1, no duration.
	setResp(http.StatusInternalServerError, `{"success":false,"errors":[{"code":500,"message":"boom"}]}`, http.StatusOK, permBody, "")
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/acct-role",
		Storage:   storage,
	})
	if err == nil {
		t.Fatal("expected 500 error on creds")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=error,token_type=account}": 1,
	})

	// 8. Creds error due to missing user parent credential -> mint_total{user,error} +1.
	// Delete the config so the user-token mint fails for want of parent credentials.
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "config",
		Storage:   storage,
	}); err != nil {
		t.Fatalf("delete config: %v", err)
	}
	before = after
	// Missing config altogether:
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/user-role",
		Storage:   storage,
	})
	if err == nil {
		t.Fatal("expected missing config error on creds")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=error,token_type=user}": 1,
	})
}

func TestMetricsOutcomeTableRevoke(t *testing.T) {
	var (
		mu            sync.Mutex
		deleteStatus  = http.StatusOK
		deleteBody    = `{"success":true,"result":{"id":"tok"}}`
		retryAfterHdr = ""
	)
	setDelete := func(status int, body, ra string) {
		mu.Lock()
		defer mu.Unlock()
		deleteStatus = status
		deleteBody = body
		retryAfterHdr = ra
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			s, bdy, ra := deleteStatus, deleteBody, retryAfterHdr
			mu.Unlock()
			if ra != "" && s == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", ra)
			}
			writeEnvelope(w, s, bdy)
			return
		}
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	writeTestConfigAndRoles(t, b, storage)

	newSecret := func(internal map[string]any) *logical.Secret {
		return b.Secret(cloudflareTokenType).Response(nil, internal).Secret
	}
	acctSecret := newSecret(map[string]any{
		"token_id":   "tok-acct",
		"token_type": "account",
		"account_id": testAccountID,
	})
	userSecret := newSecret(map[string]any{
		"token_id":   "tok-user",
		"token_type": "user",
	})
	legacySecretNoType := newSecret(map[string]any{
		"token_id":   "tok-legacy",
		"account_id": testAccountID,
	})
	missingTokenIDSecret := newSecret(map[string]any{
		"token_type": "account",
	})

	// 1. Revoke success (account)
	before := snapshotPluginMetrics(t, b, storage)
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/acct-role", Storage: storage, Secret: acctSecret,
	}); err != nil {
		t.Fatalf("revoke account success: %v", err)
	}
	after := snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=success,token_type=account}": 1,
	})

	// 2. Revoke missing token_type defaults to account
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/acct-role", Storage: storage, Secret: legacySecretNoType,
	}); err != nil {
		t.Fatalf("revoke legacy no token_type: %v", err)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=success,token_type=account}": 1,
	})

	// 3. Revoke 404 (not_found)
	setDelete(http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`, "")
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/user-role", Storage: storage, Secret: userSecret,
	}); err != nil {
		t.Fatalf("revoke 404: %v", err)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=not_found,token_type=user}": 1,
	})

	// 4. Revoke 429 (rate_limited)
	setDelete(http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`, "300")
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/acct-role", Storage: storage, Secret: acctSecret,
	}); err == nil {
		t.Fatal("expected error on 429 revoke")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=rate_limited,token_type=account}": 1,
	})

	// 5. Revoke other error (HTTP 500 -> error)
	setDelete(http.StatusInternalServerError, `{"success":false,"errors":[{"code":500,"message":"boom"}]}`, "")
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/acct-role", Storage: storage, Secret: acctSecret,
	}); err == nil {
		t.Fatal("expected error on 500 revoke")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=error,token_type=account}": 1,
	})

	// 6. Revoke skipped_no_config: missing token_id
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/acct-role", Storage: storage, Secret: missingTokenIDSecret,
	}); err != nil {
		t.Fatalf("revoke missing token_id: %v", err)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=skipped_no_config,token_type=account}": 1,
	})

	// 7. Revoke skipped_no_config: missing parent token for user context
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation, Path: "config", Storage: storage,
	}); err != nil {
		t.Fatalf("delete config: %v", err)
	}
	mustWrite(t, ctx, b, storage, "config", map[string]any{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "acct-only",
	})
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/user-role", Storage: storage, Secret: userSecret,
	}); err != nil {
		t.Fatalf("revoke missing parent token: %v", err)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=skipped_no_config,token_type=user}": 1,
	})

	// 8. Revoke skipped_no_config: no config at all
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.DeleteOperation, Path: "config", Storage: storage,
	}); err != nil {
		t.Fatalf("delete config: %v", err)
	}
	before = after
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.RevokeOperation, Path: "creds/acct-role", Storage: storage, Secret: acctSecret,
	}); err != nil {
		t.Fatalf("revoke no config: %v", err)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_revoke_total{outcome=skipped_no_config,token_type=account}": 1,
	})
}

func TestMetricsOutcomeTableRotateRoot(t *testing.T) {
	var (
		mu           sync.Mutex
		verifyStatus = http.StatusOK
		rollStatus   = http.StatusOK
		retryAfter   = ""
	)
	setStatuses := func(vStatus, rStatus int, ra string) {
		mu.Lock()
		defer mu.Unlock()
		verifyStatus = vStatus
		rollStatus = rStatus
		retryAfter = ra
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		vs, rs, ra := verifyStatus, rollStatus, retryAfter
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify"):
			if vs == http.StatusTooManyRequests && ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			if vs != http.StatusOK {
				writeEnvelope(w, vs, fmt.Sprintf(`{"success":false,"errors":[{"code":%d,"message":"verify fail"}]}`, vs))
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"parent-id","status":"active"}}`)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/value"):
			if rs == http.StatusTooManyRequests && ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			if rs != http.StatusOK {
				writeEnvelope(w, rs, fmt.Sprintf(`{"success":false,"errors":[{"code":%d,"message":"roll fail"}]}`, rs))
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":"rotated-secret-value"}`)
		default:
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()
	writeTestConfigAndRoles(t, b, storage)

	// 1. Invalid token_type fails validation -> NOT counted.
	before := snapshotPluginMetrics(t, b, storage)
	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]any{"token_type": "invalid"},
	})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error response for invalid token_type, got resp=%v err=%v", resp, err)
	}
	after := snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{})

	// 2. Rotate success (account, default)
	before = after
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("rotate-root account failed: err=%v resp=%v", err, resp)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_rotate_root_total{outcome=success,token_type=account}": 1,
	})

	// 3. Rotate success (user)
	before = after
	resp, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]any{"token_type": "user"},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("rotate-root user failed: err=%v resp=%v", err, resp)
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_rotate_root_total{outcome=success,token_type=user}": 1,
	})

	// 4. Rotate 429 (on rollToken)
	setStatuses(http.StatusOK, http.StatusTooManyRequests, "300")
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]any{"token_type": "account"},
	})
	if err == nil {
		t.Fatal("expected 429 error on rotate-root roll")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_rotate_root_total{outcome=rate_limited,token_type=account}": 1,
	})

	// 5. Rotate 429 (on verifyToken for user)
	setStatuses(http.StatusTooManyRequests, http.StatusOK, "300")
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]any{"token_type": "user"},
	})
	if err == nil {
		t.Fatal("expected 429 error on rotate-root verify")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_rotate_root_total{outcome=rate_limited,token_type=user}": 1,
	})

	// 6. Rotate other error (HTTP 500)
	setStatuses(http.StatusOK, http.StatusInternalServerError, "")
	before = after
	_, err = b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]any{"token_type": "account"},
	})
	if err == nil {
		t.Fatal("expected 500 error on rotate-root")
	}
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_rotate_root_total{outcome=error,token_type=account}": 1,
	})
}

func TestMetricsOutcomeTableTidy(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	expired := now.Add(-1 * time.Hour)
	clk := newFakeClock(now)

	type handlerMode int
	const (
		modeSuccess handlerMode = iota
		modeRateLimited
		modeError
	)
	var (
		mu   sync.Mutex
		mode = modeSuccess
	)
	setMode := func(m handlerMode) {
		mu.Lock()
		defer mu.Unlock()
		mode = m
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m := mode
		mu.Unlock()

		isUser := strings.HasPrefix(r.URL.Path, "/user/")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/tokens"):
			if m == modeError && isUser {
				writeEnvelope(w, http.StatusInternalServerError, `{"success":false,"errors":[{"code":500,"message":"boom"}]}`)
				return
			}
			if m == modeRateLimited && isUser {
				writeEnvelope(w, http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10000,"message":"rate limited"}]}`)
				return
			}
			var tokens []tokenSummary
			if isUser {
				tokens = []tokenSummary{
					{ID: "u-del", Name: "obao-u-1-11111111", ExpiresOn: &expired},
				}
			} else {
				tokens = []tokenSummary{
					{ID: "a-del", Name: "obao-a-1-11111111", ExpiresOn: &expired},
					{ID: "a-404", Name: "obao-a-2-22222222", ExpiresOn: &expired},
				}
			}
			raw, _ := json.Marshal(tokens)
			writeEnvelope(w, http.StatusOK, fmt.Sprintf(`{"success":true,"result":%s,"result_info":{"page":1,"per_page":50,"count":%d,"total_count":%d,"total_pages":1}}`, string(raw), len(tokens), len(tokens)))
		case r.Method == http.MethodDelete:
			if strings.HasSuffix(r.URL.Path, "/a-404") {
				writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"deleted"}}`)
		default:
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"not found"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTidyTestBackend(t, srv.URL, clk)
	ctx := context.Background()
	writeTestConfigAndRoles(t, b, storage)

	runTidyAndWait := func() {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "tidy",
			Storage:   storage,
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("tidy trigger failed: err=%v resp=%v", err, resp)
		}
		waitForTidyDone(t, b)
	}

	// 1. Tidy success: account deletes 1 + 1 already_gone (2), user deletes 1 (1).
	setMode(modeSuccess)
	before := snapshotPluginMetrics(t, b, storage)
	runTidyAndWait()
	after := snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_tidy_runs_total{outcome=success}":       1,
		"openbao_cloudflare_tidy_deleted_total{token_type=account}": 2,
		"openbao_cloudflare_tidy_deleted_total{token_type=user}":    1,
	})

	// 2. Tidy rate_limited: account succeeds (2), user hits 429 on list -> runs_total{rate_limited} +1.
	setMode(modeRateLimited)
	before = after
	runTidyAndWait()
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_tidy_runs_total{outcome=rate_limited}":  1,
		"openbao_cloudflare_tidy_deleted_total{token_type=account}": 2,
	})

	// 3. Tidy error: account succeeds (2), user hits 500 on list -> runs_total{error} +1.
	setMode(modeError)
	before = after
	runTidyAndWait()
	after = snapshotPluginMetrics(t, b, storage)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_tidy_runs_total{outcome=error}":         1,
		"openbao_cloudflare_tidy_deleted_total{token_type=account}": 2,
	})
}

func TestFactorySharesMetricsAcrossMounts(t *testing.T) {
	ctx := context.Background()
	s1 := &logical.InmemStorage{}
	s2 := &logical.InmemStorage{}

	conf1 := logical.TestBackendConfig()
	conf1.StorageView = s1
	b1, err := Factory(ctx, conf1)
	if err != nil {
		t.Fatalf("Factory mount 1: %v", err)
	}

	conf2 := logical.TestBackendConfig()
	conf2.StorageView = s2
	b2, err := Factory(ctx, conf2)
	if err != nil {
		t.Fatalf("Factory mount 2: %v", err)
	}

	// Configure a role on mount 1 without backend config so creds/acct-role fails
	// cleanly offline and increments mint_total{account,error}.
	mustWrite(t, ctx, b1, s1, "role/acct-role", map[string]any{
		"token_type": "account",
		"policies":   testPoliciesAccount,
	})

	before := snapshotPluginMetrics(t, b2, s2)
	_, err = b1.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "creds/acct-role",
		Storage:   s1,
	})
	if err == nil {
		t.Fatal("expected error from unconfigured mount 1")
	}
	after := snapshotPluginMetrics(t, b2, s2)
	assertMetricDeltas(t, before, after, map[string]float64{
		"openbao_cloudflare_mint_total{outcome=error,token_type=account}": 1,
	})
}

func TestNewBackendNilMetricsFallback(t *testing.T) {
	b := newBackend(nil)
	conf := logical.TestBackendConfig()
	conf.StorageView = &logical.InmemStorage{}
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	status, _, body := scrapeMetricsRaw(t, b, conf.StorageView)
	if status != http.StatusOK || len(body) == 0 {
		t.Fatalf("unexpected metrics response: status=%d len=%d", status, len(body))
	}
}
