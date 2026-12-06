package cloudflaresecrets

import (
	"context"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	infoProjectName = "openbao-plugin-secrets-cloudflare"
	infoProjectDocs = "https://github.com/rknightion/openbao-plugin-secrets-cloudflare"
)

func pathInfo(b *cloudflareBackend) *framework.Path {
	return &framework.Path{
		Pattern: "info",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathInfoRead,
			},
		},
		HelpSynopsis:    "Return unauthenticated plugin build and project metadata.",
		HelpDescription: "Returns static project metadata along with the compiled build version and revision.",
	}
}

func (b *cloudflareBackend) pathInfoRead(_ context.Context, _ *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return &logical.Response{
		Data: map[string]any{
			"project_name":   infoProjectName,
			"project_docs":   infoProjectDocs,
			"build_version":  PluginVersion,
			"build_revision": BuildRevision,
		},
	}, nil
}
