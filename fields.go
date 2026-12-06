package cloudflaresecrets

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// withFieldValidator wraps a write operation handler so requests containing
// parameters outside the path's FieldSchema are rejected with HTTP 400 rather
// than silently ignored with a warning.
func withFieldValidator(f framework.OperationFunc) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
		if req != nil && req.Data != nil && d != nil {
			var unknown []string
			for key := range req.Data {
				if _, ok := d.Schema[key]; !ok {
					unknown = append(unknown, key)
				}
			}
			if len(unknown) > 0 {
				slices.Sort(unknown)
				if len(unknown) == 1 {
					return nil, logical.CodedError(http.StatusBadRequest, "unknown field: %s", unknown[0])
				}
				return nil, logical.CodedError(http.StatusBadRequest, "unknown fields: %s", strings.Join(unknown, ", "))
			}
		}
		return f(ctx, req, d)
	}
}
