package cloudflaresecrets

import (
	"bytes"
	"context"
	"net/http"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/common/expfmt"
)

func pathMetrics(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "metrics",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathMetricsRead,
			},
		},
		HelpSynopsis:    "Expose Prometheus metrics for this plugin.",
		HelpDescription: "Returns plugin operational metrics, Go runtime metrics, and process metrics in Prometheus text exposition format.",
	}
}

func (b *cloudflareBackend) pathMetricsRead(_ context.Context, _ *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	if b.metrics == nil || b.metrics.gatherer == nil {
		return nil, logical.CodedError(http.StatusInternalServerError, "metrics registry not initialized")
	}

	mfs, err := b.metrics.gatherer.Gather()
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	format := expfmt.NewFormat(expfmt.TypeTextPlain)
	enc := expfmt.NewEncoder(&buf, format)
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			return nil, err
		}
	}
	if closer, ok := enc.(expfmt.Closer); ok {
		if err := closer.Close(); err != nil {
			return nil, err
		}
	}

	return &logical.Response{
		Data: map[string]any{
			logical.HTTPContentType: string(format),
			logical.HTTPRawBody:     buf.Bytes(),
			logical.HTTPStatusCode:  http.StatusOK,
		},
	}, nil
}
