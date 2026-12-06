package cloudflaresecrets

import (
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

const (
	metricOutcomeSuccess         = "success"
	metricOutcomeRateLimited     = "rate_limited"
	metricOutcomeError           = "error"
	metricOutcomeNotFound        = "not_found"
	metricOutcomeSkippedNoConfig = "skipped_no_config"
)

var (
	sharedMetricsOnce sync.Once
	sharedMetrics     *pluginMetrics
)

func defaultPluginMetrics() *pluginMetrics {
	sharedMetricsOnce.Do(func() {
		sharedMetrics = newPluginMetrics(prometheus.NewRegistry())
	})
	return sharedMetrics
}

// pluginMetrics holds the plugin's Prometheus collectors and the Gatherer for
// the registry they are registered on.
type pluginMetrics struct {
	gatherer prometheus.Gatherer

	mintTotal        *prometheus.CounterVec
	mintDuration     *prometheus.SummaryVec
	revokeTotal      *prometheus.CounterVec
	rotateRootTotal  *prometheus.CounterVec
	tidyRunsTotal    *prometheus.CounterVec
	tidyDeletedTotal *prometheus.CounterVec
	buildInfo        *prometheus.GaugeVec
}

func newPluginMetrics(reg *prometheus.Registry) *pluginMetrics {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}

	m := &pluginMetrics{
		gatherer: reg,
		mintTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "openbao",
				Subsystem: "cloudflare",
				Name:      "mint_total",
				Help:      "Total number of dynamic Cloudflare token mint operations.",
			},
			[]string{"token_type", "outcome"},
		),
		mintDuration: prometheus.NewSummaryVec(
			prometheus.SummaryOpts{
				Namespace:  "openbao",
				Subsystem:  "cloudflare",
				Name:       "mint_duration_seconds",
				Help:       "Duration in seconds of successful dynamic Cloudflare token mint operations.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
			},
			[]string{"token_type"},
		),
		revokeTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "openbao",
				Subsystem: "cloudflare",
				Name:      "revoke_total",
				Help:      "Total number of Cloudflare token revocation operations.",
			},
			[]string{"token_type", "outcome"},
		),
		rotateRootTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "openbao",
				Subsystem: "cloudflare",
				Name:      "rotate_root_total",
				Help:      "Total number of Cloudflare root parent token rotation operations.",
			},
			[]string{"token_type", "outcome"},
		),
		tidyRunsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "openbao",
				Subsystem: "cloudflare",
				Name:      "tidy_runs_total",
				Help:      "Total number of completed Cloudflare token tidy passes.",
			},
			[]string{"outcome"},
		),
		tidyDeletedTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "openbao",
				Subsystem: "cloudflare",
				Name:      "tidy_deleted_total",
				Help:      "Total number of expired Cloudflare tokens deleted or found already gone during tidy passes.",
			},
			[]string{"token_type"},
		),
		buildInfo: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Namespace: "openbao",
				Subsystem: "cloudflare",
				Name:      "build_info",
				Help:      "Build metadata for the Cloudflare secrets plugin.",
			},
			[]string{"version", "revision", "goversion"},
		),
	}

	toRegister := []prometheus.Collector{
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.mintTotal,
		m.mintDuration,
		m.revokeTotal,
		m.rotateRootTotal,
		m.tidyRunsTotal,
		m.tidyDeletedTotal,
		m.buildInfo,
	}
	for _, c := range toRegister {
		if err := reg.Register(c); err != nil {
			panic(err)
		}
	}

	m.initKnownLabels()
	return m
}

// initKnownLabels pre-creates known label combinations with zero values so
// every metric family is emitted on the first scrape before traffic arrives.
func (m *pluginMetrics) initKnownLabels() {
	tokenTypes := []string{tokenTypeAccount, tokenTypeUser}
	mintOutcomes := []string{metricOutcomeSuccess, metricOutcomeRateLimited, metricOutcomeError}
	revokeOutcomes := []string{metricOutcomeSuccess, metricOutcomeNotFound, metricOutcomeSkippedNoConfig, metricOutcomeRateLimited, metricOutcomeError}
	rotateOutcomes := []string{metricOutcomeSuccess, metricOutcomeRateLimited, metricOutcomeError}
	tidyOutcomes := []string{metricOutcomeSuccess, metricOutcomeRateLimited, metricOutcomeError}

	for _, tt := range tokenTypes {
		for _, out := range mintOutcomes {
			m.mintTotal.WithLabelValues(tt, out)
		}
		m.mintDuration.WithLabelValues(tt)
		for _, out := range revokeOutcomes {
			m.revokeTotal.WithLabelValues(tt, out)
		}
		for _, out := range rotateOutcomes {
			m.rotateRootTotal.WithLabelValues(tt, out)
		}
		m.tidyDeletedTotal.WithLabelValues(tt)
	}
	for _, out := range tidyOutcomes {
		m.tidyRunsTotal.WithLabelValues(out)
	}
	m.buildInfo.WithLabelValues(PluginVersion, BuildRevision, runtime.Version()).Set(1)
}

func (m *pluginMetrics) observeMint(tokenType, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	m.mintTotal.WithLabelValues(tokenType, outcome).Inc()
	if outcome == metricOutcomeSuccess {
		m.mintDuration.WithLabelValues(tokenType).Observe(d.Seconds())
	}
}

func (m *pluginMetrics) incRevoke(tokenType, outcome string) {
	if m == nil {
		return
	}
	m.revokeTotal.WithLabelValues(tokenType, outcome).Inc()
}

func (m *pluginMetrics) incRotateRoot(tokenType, outcome string) {
	if m == nil {
		return
	}
	m.rotateRootTotal.WithLabelValues(tokenType, outcome).Inc()
}

func (m *pluginMetrics) incTidyRun(outcome string) {
	if m == nil {
		return
	}
	m.tidyRunsTotal.WithLabelValues(outcome).Inc()
}

func (m *pluginMetrics) incTidyDeleted(tokenType string, count int) {
	if m == nil || count <= 0 {
		return
	}
	m.tidyDeletedTotal.WithLabelValues(tokenType).Add(float64(count))
}

func isRateLimitedError(err error) bool {
	var apiErr *cfError
	return errors.As(err, &apiErr) && apiErr.isRateLimited()
}
