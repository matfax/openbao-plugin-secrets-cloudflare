package main

import (
	"fmt"
	"os"

	cloudflaresecrets "github.com/rknightion/openbao-plugin-secrets-cloudflare"

	hclog "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/plugin"
)

// Build metadata, injected via -ldflags at release time.
var (
	version = "dev"
	commit  = ""
)

func versionString() string {
	return fmt.Sprintf("openbao-plugin-secrets-cloudflare %s (commit %s)", version, commit)
}

func applyBuildMetadata() {
	// Report the build version to OpenBao (bao plugin list / pinning); dev
	// builds stay unversioned rather than reporting a bogus "vdev".
	if version != "dev" && version != "" {
		cloudflaresecrets.PluginVersion = "v" + version
	} else {
		cloudflaresecrets.PluginVersion = ""
	}
	cloudflaresecrets.BuildRevision = commit
}

func main() {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "--version", "-version", "version":
			fmt.Println(versionString()) //nolint:forbidigo // CLI --version output to stdout before plugin.ServeMultiplex.
			return
		}
	}

	applyBuildMetadata()

	// ServeMultiplex lets OpenBao run a single plugin process for every mount of
	// this plugin.
	err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: cloudflaresecrets.Factory,
	})
	if err != nil {
		logFatal(err)
	}
}

func logFatal(err error) {
	logger := hclog.New(&hclog.LoggerOptions{})
	logger.Error("plugin shutting down", "error", err)
	os.Exit(1)
}
