package main

import (
	"context"
	"testing"

	cloudflaresecrets "github.com/rknightion/openbao-plugin-secrets-cloudflare"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestBuildMetadataAndVersion(t *testing.T) {
	origVersion := version
	origCommit := commit
	origPluginVersion := cloudflaresecrets.PluginVersion
	origBuildRevision := cloudflaresecrets.BuildRevision
	t.Cleanup(func() {
		version = origVersion
		commit = origCommit
		cloudflaresecrets.PluginVersion = origPluginVersion
		cloudflaresecrets.BuildRevision = origBuildRevision
	})

	version = "1.2.3"
	commit = "deadbeef"

	if got, want := versionString(), "openbao-plugin-secrets-cloudflare 1.2.3 (commit deadbeef)"; got != want {
		t.Fatalf("versionString() = %q, want %q", got, want)
	}

	applyBuildMetadata()
	if got, want := cloudflaresecrets.PluginVersion, "v1.2.3"; got != want {
		t.Fatalf("PluginVersion = %q, want %q", got, want)
	}
	if got, want := cloudflaresecrets.BuildRevision, "deadbeef"; got != want {
		t.Fatalf("BuildRevision = %q, want %q", got, want)
	}

	conf := logical.TestBackendConfig()
	conf.StorageView = &logical.InmemStorage{}
	b, err := cloudflaresecrets.Factory(context.Background(), conf)
	if err != nil {
		t.Fatalf("Factory: %v", err)
	}
	pv, ok := b.(logical.PluginVersioner)
	if !ok {
		t.Fatalf("backend %T does not implement logical.PluginVersioner", b)
	}
	if got, want := pv.PluginVersion().Version, "v1.2.3"; got != want {
		t.Fatalf("RunningVersion = %q, want %q", got, want)
	}

	version = "dev"
	commit = "abc1234"
	applyBuildMetadata()
	if cloudflaresecrets.PluginVersion != "" {
		t.Fatalf("dev build PluginVersion = %q, want empty", cloudflaresecrets.PluginVersion)
	}
	if got, want := cloudflaresecrets.BuildRevision, "abc1234"; got != want {
		t.Fatalf("BuildRevision = %q, want %q", got, want)
	}
}
