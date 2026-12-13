# openbao-plugin-secrets-cloudflare

[![CI](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/actions/workflows/ci.yml/badge.svg)](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENCE.md)

An [OpenBao](https://openbao.org) secrets engine that mints short-lived, permission-scoped Cloudflare API tokens (and optional derived R2 S3 credentials) on demand.

> **Upstream attribution**: This project is a fork of [Believe-SA/vault-cloudflare-secret-engine](https://github.com/Believe-SA/vault-cloudflare-secret-engine), Copyright (c) 2026 Regis Despres, licensed under the [BSD 3-Clause License](LICENCE.md) and imported at `v1.3.1` (`42cf5ec`). See [NOTICE](NOTICE) for a summary of modifications in this fork. This fork is **not affiliated with or endorsed by** Believe-SA or Regis Despres.

Key capabilities:

- Issues short-lived Cloudflare API tokens bound to OpenBao leases and revokes them automatically on expiry or explicit revocation
- Supports both `account` and `user` token contexts
- Supports the full Cloudflare token policy model (permission groups, resource scopes, client IP restrictions)
- Optional S3-compatible Cloudflare R2 credentials derived from the minted token
- Periodic and manual token tidying (`tidy`, `tidy/status`) to reclaim expired `obao-` tokens against Cloudflare's 500-token account quota
- Standby forwarding (`ForwardPerformanceStandby`), WAL-backed parent token rotation (`config/rotate-root`), and unauthenticated `info` / Prometheus `metrics` endpoints
- Optional OAuth credential mode for the `account` context, where an OAuth grant replaces the parent API token

## Install

**Supported OpenBao versions:** OpenBao **2.7.x and later** (2.5 and 2.6 are untested).

The plugin is built against `github.com/openbao/openbao/sdk/v2` and serves over `plugin.ServeMultiplex`. Releases publish multi-architecture (`linux/amd64`, `linux/arm64`) scratch OCI images at `ghcr.io/rknightion/openbao-plugin-secrets-cloudflare` as well as standalone binaries and `checksums.txt` on GitHub Releases.

### Declarative OCI Install (Recommended)

For OpenBao 2.7.x and later, configure declarative plugin download and registration in your OpenBao server configuration (`openbao.hcl`):

```hcl
plugin_directory     = "/openbao/plugins"
plugin_auto_download = true
plugin_auto_register = true

plugin "secret" "openbao-plugin-secrets-cloudflare" {
  image       = "ghcr.io/rknightion/openbao-plugin-secrets-cloudflare:v0.1.0@sha256:<image-digest>"
  version     = "v0.1.0"
  binary_name = "openbao-plugin-secrets-cloudflare"
  sha256sum   = "<binary sha256 from release checksums.txt>"
}
```

Pin both the immutable OCI image digest (`@sha256:<image-digest>`) and `sha256sum` (the SHA-256 checksum of the extracted binary for your OS/architecture from `checksums.txt`), alongside `version` and `binary_name`. Ensure `plugin_directory` is writable by the OpenBao process.

On ARM64 hosts, OpenBao 2.7.x cannot resolve the `v0.1.0` image index (`no child with platform linux/arm64/v8 in index`), because that index lists `linux/arm64` without the `v8` variant. For `v0.1.0`, pin the digest of the `linux/arm64` platform manifest, which `docker buildx imagetools inspect <image>` lists, instead of the index digest. Releases after `v0.1.0` publish the variant, so the index digest works on ARM64; `docker buildx imagetools inspect <image>` shows it as `linux/arm64/v8`.

Once OpenBao starts, enable the secrets engine:

```sh
bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
```

### Manual Binary Install

1. Download the release binary matching your host (for example `openbao-plugin-secrets-cloudflare_linux_amd64`) and `checksums.txt` from the GitHub release.
2. Verify the checksum and install the binary into OpenBao's `plugin_directory`:

   ```sh
   sha256sum --ignore-missing -c checksums.txt
   install -m 0755 openbao-plugin-secrets-cloudflare_linux_amd64 \
       /openbao/plugins/openbao-plugin-secrets-cloudflare
   ```

3. Register the plugin and enable the mount:

   ```sh
   SHASUM=$(sha256sum /openbao/plugins/openbao-plugin-secrets-cloudflare | cut -d ' ' -f1)
   bao plugin register \
       -sha256="$SHASUM" \
       -command="openbao-plugin-secrets-cloudflare" \
       secret openbao-plugin-secrets-cloudflare
   bao secrets enable -path=cloudflare openbao-plugin-secrets-cloudflare
   ```

Check a binary's embedded version and commit at any time with `openbao-plugin-secrets-cloudflare --version`.

## Setup (`config`)

Configure the mount at `cloudflare/config` with parent credentials for the `account` context, the `user` context, or both:

```sh
bao write cloudflare/config \
    cloudflare_account_id="<32-hex-account-id>" \
    cloudflare_api_token="<account-parent-token>" \
    cloudflare_user_api_token="<user-parent-token>" \
    ttl="1h" \
    max_ttl="24h"
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `cloudflare_account_id` | string | `""` | 32-character lowercase hex Cloudflare account ID. Required together with `cloudflare_api_token`, or with the `oauth_*` fields in [OAuth mode](#oauth-credential-mode-account-context). |
| `cloudflare_api_token` | string | `""` | Parent API token for `token_type=account` roles (needs `Account · API Tokens · Edit`). |
| `cloudflare_user_api_token` | string | `""` | Parent API token for `token_type=user` roles (needs `User · API Tokens · Edit`). |
| `ttl` | duration | `1h` | Default lease TTL for minted tokens. Must not exceed `max_ttl`. |
| `max_ttl` | duration | `24h` | Maximum lease TTL for minted tokens and basis for the Cloudflare `expires_on` backstop (`max_ttl + 5m`). |
| `disable_periodic_tidy` | bool | `false` | Disables the hourly background tidy pass. Manual writes to `tidy` still run. |

At least one context (`cloudflare_account_id` + `cloudflare_api_token`, and/or `cloudflare_user_api_token`) must be configured.

- **Seal wrapping and redaction**: `config` is stored in seal-wrapped storage (`SealWrapStorage`), and reading `cloudflare/config` returns `***redacted***` for configured parent tokens (or `""` if unset) without disclosing token length or bytes.
- **Strict field validation (breaking change from upstream)**: All write and update endpoints reject unknown request parameters with **HTTP 400** (`unknown field: ...`) rather than silently ignoring them with a warning.

### OAuth Credential Mode (Account Context)

A parent API token that can create tokens can create them with permissions it does not hold itself (see [Security Summary](#security-summary)). OAuth mode replaces that parent token for the `account` context with an OAuth grant: the plugin creates tokens with a short-lived access token, and Cloudflare [documents](https://developers.cloudflare.com/changelog/post/2026-10-01-account-api-token-provisioning/) that tokens created this way are limited to the scopes approved at consent. The `user` context is unchanged and can be configured next to it.

1. Create an OAuth client in the Cloudflare dashboard (**Manage Account** > **OAuth clients**) with response type `code`, the grant types authorization code and refresh token, the token endpoint authentication method `client_secret_post`, and the redirect URI of this mount's callback, for example `https://openbao.example.com/v1/cloudflare/config/oauth/callback`. Give it the scope that allows creating account API tokens plus one scope for each permission the mount may hand out.
2. Write the client to the config, in place of `cloudflare_api_token`:

   ```sh
   bao write cloudflare/config \
       cloudflare_account_id="<32-hex-account-id>" \
       oauth_client_id="<client-id>" \
       oauth_client_secret="<client-secret>" \
       oauth_redirect_uri="https://openbao.example.com/v1/cloudflare/config/oauth/callback" \
       oauth_scopes="account-api-tokens.write,workers-r2-bucket-item.write"
   ```

3. Start the authorization and approve it in a browser:

   ```sh
   bao write -f cloudflare/config/oauth/start
   ```

   Open the returned `auth_url` (valid for `expires_in` seconds, for one use). Treat it as a secret until it is used: whoever opens it first can complete or spoil the authorization. After the consent page Cloudflare redirects the browser to `config/oauth/callback`, which answers `Authorization complete.` in plain text. `bao read cloudflare/config` then reports `oauth_authorized` as `true`.

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `oauth_client_id` | string | `""` | Client ID of the OAuth client. Setting it selects OAuth mode; it cannot be combined with `cloudflare_api_token`. Writing it empty turns OAuth mode off and clears the other `oauth_*` fields. |
| `oauth_client_secret` | string | `""` | Client secret. Returned as `***redacted***` on read. |
| `oauth_redirect_uri` | string | `""` | The `https` URL of this mount's `config/oauth/callback`, exactly as registered on the OAuth client. |
| `oauth_scopes` | comma list | `[]` | Scopes to request. `offline_access` is added automatically so that a refresh token is issued. |
| `oauth_authorized` | bool (read only) | `false` | Whether a grant is stored, which is when `token_type=account` roles can mint. |

What an operator needs to know that the fields do not say:

- **Only the operator's browser calls the callback.** Cloudflare redirects the browser; its servers never connect to OpenBao. The redirect URI therefore has to be reachable from where the consent is approved, not from the internet. The callback is the one unauthenticated path that changes state, and it does so only for the `state` value that `config/oauth/start` handed to an authenticated caller.
- **The grant is the credential.** The refresh token is kept in seal-wrapped storage under `oauth/`; the access token is held in memory and refreshed when it nears expiry. Neither is returned by any path.
- **A grant belongs to its account, client and scopes.** Changing `cloudflare_account_id`, `oauth_client_id` or `oauth_scopes`, turning OAuth mode off, or deleting the config discards the stored grant, and the mount needs a new consent. The plugin does not revoke the grant at Cloudflare: do that in the dashboard.
- **A lost grant stops minting until a person consents again.** If Cloudflare no longer accepts the grant, `creds` fails with an error that names `config/oauth/start`, and `oauth_authorized` turns `false`. Leases that end in the meantime are cleared without deleting their tokens, which then end at their `expires_on` backstop; a later tidy pass removes them.
- **A refused client is not a lost grant.** If the token endpoint refuses the client itself (a changed client secret, say), the grant is kept, mints fail, and lease revocations fail and are retried until the settings are fixed.
- **The hourly tidy pass also keeps the grant in use.** With `disable_periodic_tidy=true` an idle mount does not touch the grant between mints.

## Roles (`role/<name>`)

Roles define the token context (`account` or `user`), Cloudflare `policies`, optional IP restrictions, R2 credential derivation, and lease TTL bounds:

```sh
bao write cloudflare/role/dns-editor \
    token_type="account" \
    ttl="30m" \
    max_ttl="2h" \
    policies='[
      {
        "effect": "allow",
        "permission_groups": [
          {"id": "c8fed203ed3043cba015a93ad1616f1f"},
          {"id": "4755a26eedb94da69e1066d98aa820be"}
        ],
        "resources": {
          "com.cloudflare.api.account.zone.<zone-id>": "*"
        }
      }
    ]'
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `token_type` | string | `"account"` | Token context: `"account"` (service-tied) or `"user"` (user-owned). |
| `account_id` | string | `""` | Optional 32-hex Cloudflare account ID override for `account`-context roles; defaults to `config`'s `cloudflare_account_id`. |
| `policies` | JSON string | required | JSON array of Cloudflare policy objects (`effect`, `permission_groups`, `resources`). Unknown JSON keys are rejected. |
| `request_ip_in` | comma-separated CIDRs/IPs | `[]` | Client-IP allow list (`condition.request_ip.in`). |
| `request_ip_not_in` | comma-separated CIDRs/IPs | `[]` | Client-IP deny list (`condition.request_ip.not_in`). |
| `r2_s3_credentials` | bool | `false` | When `true`, `creds/<name>` also returns derived R2 S3 credentials (`r2_access_key_id`, `r2_secret_access_key`, and `r2_endpoint` when an account ID is known). |
| `ttl` | duration | backend `ttl` | Default lease TTL for tokens issued by this role. |
| `max_ttl` | duration | backend `max_ttl` | Maximum lease TTL for tokens issued by this role. |

- **Prefer permission-group IDs over names**: Each `permission_groups` entry accepts `{"id": "..."}` or `{"name": "..."}`. Referencing groups by `id` is strongly recommended because it skips an extra `GET .../tokens/permission_groups` API call on every mint and avoids ambiguity errors when Cloudflare has multiple groups with the same display name. You can use the upstream project's hosted [Policy builder](https://believe-sa.github.io/vault-cloudflare-secret-engine/) (provided by Believe-SA / Regis Despres; produces `vault write` commands that translate directly to `bao write`) to look up group IDs and resource structures.
- **Client IP restrictions**: Both `request_ip_in` and `request_ip_not_in` are validated at role write time and accept IPv4/IPv6 addresses or CIDRs:

  ```sh
  bao write cloudflare/role/dns-editor \
      token_type="account" \
      policies='[ ... ]' \
      request_ip_in="192.0.2.0/24,2001:db8::/32" \
      request_ip_not_in="198.51.100.7/32"
  ```

- **Resource scope examples**:

  | Scope | `resources` object |
  | --- | --- |
  | A specific zone | `{"com.cloudflare.api.account.zone.<zone-id>": "*"}` |
  | A specific account | `{"com.cloudflare.api.account.<account-id>": "*"}` |
  | All zones in an account | `{"com.cloudflare.api.account.<account-id>": {"com.cloudflare.api.account.zone.*": "*"}}` |
  | A user | `{"com.cloudflare.api.user.<user-id>": "*"}` |

List, inspect, or delete roles with `bao list cloudflare/role`, `bao read cloudflare/role/<name>`, and `bao delete cloudflare/role/<name>`.

## Usage (`creds/<name>`)

Mint a token by reading `cloudflare/creds/<name>` (or writing with `bao write -f cloudflare/creds/<name>`; both operations forward from performance standby nodes via `ForwardPerformanceStandby`):

```sh
bao read cloudflare/creds/dns-editor
```

Example output:

```text
Key                Value
---                -----
lease_id           cloudflare/creds/dns-editor/9f3c...
lease_duration     30m
lease_renewable    true
role               dns-editor
token              cfat_...
token_id           <token-id>
token_name         obao-dns-editor-1733497200-a1b2c3d4
```

- **Token naming**: Minted tokens are named `obao-<role>-<unix>-<8 hex>` (role truncated to 64 runes, followed by the Unix timestamp and 4 random bytes in hex, 89 characters maximum). The `obao-` prefix distinguishes tokens owned by this plugin during tidy passes.
- **Lease lifecycle and backstop**: Each minted token is leased by OpenBao. Renewals (`bao lease renew <lease_id>`) stay capped by the effective `ttl` and `max_ttl` recorded at mint time. When the lease expires or is revoked (`bao lease revoke <lease_id>`), OpenBao deletes the token from Cloudflare (treating HTTP 404 as already revoked so leases never wedge). Cloudflare `expires_on` is set to `now + effective_max_ttl + 5m` as a backstop if OpenBao never revokes.
- **Shared quota headroom**: Before each mint, the plugin reads Cloudflare's shared token count, including expired tokens, and refuses creation once 90% of the account or user allocation is occupied. The check and create are serialized within the mount so concurrent credential requests cannot race through the remaining budget. Revocation and tidy make capacity available to later requests by deleting tokens from Cloudflare.

## R2 S3 Credentials

Set `r2_s3_credentials=true` on a role whose `policies` grant R2 permissions to receive S3-compatible credentials alongside the API token:

```sh
bao read cloudflare/creds/r2-objects
```

The response includes:

- `r2_access_key_id`: equal to `token_id`
- `r2_secret_access_key`: lowercase hex `SHA-256(token)`
- `r2_endpoint`: `https://<account-id>.r2.cloudflarestorage.com` (taken from role `account_id`, falling back to `config`'s `cloudflare_account_id`; omitted if neither is set, such as a `user` role with no `cloudflare_account_id` configured)

Because this keypair is derived directly from the API token using Cloudflare's documented R2 S3 scheme, revoking the OpenBao lease deletes the Cloudflare token and immediately invalidates the R2 credentials, while renewing the lease keeps the same keypair valid.

## Parent Token Rotation (`config/rotate-root`)

Rotate the configured parent token's value in place so OpenBao owns the live secret:

```sh
bao write -f cloudflare/config/rotate-root token_type=account
```

Use `token_type=user` to rotate `cloudflare_user_api_token`. The endpoint returns `rotated`, `token_id`, and `token_type` without exposing the new secret. Only a top-level parent token holding `API Tokens · Write` can roll its own value (Cloudflare forbids API-minted sub-tokens from holding token-management permissions).

In [OAuth mode](#oauth-credential-mode-account-context) the `account` context has no parent token to roll, so `token_type=account` is rejected. Replace the grant with `config/oauth/start` instead.

**WAL-backed recovery**: Before calling Cloudflare, the plugin writes a `rotate-root` write-ahead log (WAL) entry (`WALRollbackMinAge = 5m`), aborting before any mutation if storage is not writable. If OpenBao crashes after Cloudflare rolls the value and before storage persists it, `walRollback` checks whether the stored credential still authenticates; on HTTP 401 it retains the WAL entry and logs a `CRITICAL` error with recovery steps (mint a fresh top-level parent token in the Cloudflare dashboard and write it to `cloudflare/config`) on every rollback pass until resolved.

## Tidy (`tidy`, `tidy/status`, Periodic Tidy)

Cloudflare enforces a **500-token** quota per account (and a **50-token** quota per user). Expired Cloudflare tokens remain in Cloudflare's token list and continue counting toward that quota until explicitly deleted. If an OpenBao lease is lost (for example after an ungraceful shutdown or after `config` deletion prior to mount disable), the token's `expires_on` backstop expires on Cloudflare, but the expired token stays listed until tidied.

**Selection rules:** Tidy lists tokens across configured targets (the config account, any extra distinct `account_id`s on `account`-context roles, and the `user` context if configured) and deletes **only** tokens where:

1. `id` is non-empty,
2. `name` starts with `obao-`, and
3. `expires_on` is present (non-nil, non-zero) and strictly earlier than the start time of the tidy pass.

Tokens without `expires_on` or without the `obao-` prefix are **never** deleted.

- **Periodic tidy**: OpenBao invokes `PeriodicFunc` roughly once a minute on the **active node only**, triggering a tidy pass every **1 hour** (with a 10-minute pass timeout) unless `disable_periodic_tidy=true` is set in `config`.
- **Manual tidy**: Trigger a pass on demand with `bao write -f cloudflare/tidy` (`ForwardPerformanceStandby: true`). Returns **HTTP 202** (`{"started": true}`) when launched asynchronously, or **HTTP 409** if a pass is already running.
- **Tidy status**: Inspect the current state and last completed pass with `bao read cloudflare/tidy/status` (`ForwardPerformanceStandby: true`):

  ```json
  {
    "running": false,
    "last_pass": {
      "started_at": "2026-12-06T15:00:00Z",
      "finished_at": "2026-12-06T15:00:01Z",
      "targets": [
        {
          "token_type": "account",
          "listed": 12,
          "matched": 3,
          "deleted": 3,
          "already_gone": 0,
          "total_count": 12,
          "error": ""
        }
      ]
    }
  }
  ```

  `last_pass` is `null` until the first pass finishes. Account IDs and parent tokens are never disclosed in `tidy/status` (any error strings are scrubbed).

## Observability (`info`, `metrics`)

Both `info` and `metrics` are registered in `PathsSpecial.Unauthenticated` so health checks and Prometheus scrapers can reach them without an OpenBao token:

- **`GET /v1/<mount>/info`** (`bao read cloudflare/info`): returns `project_name` (`"openbao-plugin-secrets-cloudflare"`), `project_docs` (`"https://github.com/rknightion/openbao-plugin-secrets-cloudflare"`), `build_version` (release tag with `v` prefix, or `""` in dev builds), and `build_revision` (commit SHA, or `""` in dev builds).
- **`GET /v1/<mount>/metrics`**: returns Prometheus text exposition format (`text/plain; version=0.0.4; charset=utf-8`), HTTP 200, exposing Go runtime collectors (`go_*`), process collectors (`process_*`), and 7 `openbao_cloudflare_*` metric families:

  | Metric | Type | Labels | Description |
  | --- | --- | --- | --- |
  | `openbao_cloudflare_mint_total` | Counter | `token_type`, `outcome` | Dynamic token mint attempts (`success`, `rate_limited`, `error`) |
  | `openbao_cloudflare_mint_duration_seconds` | Summary | `token_type` | Duration of successful mints (`0.5`, `0.9`, `0.99` quantiles) |
  | `openbao_cloudflare_revoke_total` | Counter | `token_type`, `outcome` | Token revocations (`success`, `not_found`, `skipped_no_config`, `rate_limited`, `error`) |
  | `openbao_cloudflare_rotate_root_total` | Counter | `token_type`, `outcome` | Root parent token rotations (`success`, `rate_limited`, `error`) |
  | `openbao_cloudflare_tidy_runs_total` | Counter | `outcome` | Completed tidy passes (`success`, `rate_limited`, `error`) |
  | `openbao_cloudflare_tidy_deleted_total` | Counter | `token_type` | Expired `obao-` tokens deleted or found already gone during tidy |
  | `openbao_cloudflare_build_info` | Gauge | `version`, `revision`, `goversion` | Constant `1` carrying build metadata |

Because the plugin serves multiplexed (`plugin.ServeMultiplex`), metrics are held in a single process-wide Prometheus registry per plugin OS process across all mounts and namespaces on a node. In HA deployments, scrape **every OpenBao node** rather than only scraping through a load balancer.

The only other unauthenticated path is `config/oauth/callback`, the browser redirect target of [OAuth mode](#oauth-credential-mode-account-context). It is not an observability endpoint and returns no data.

## Security Summary

Cloudflare allows a parent token with `Account API Tokens Write` to mint child tokens with permissions the parent itself does not hold, and expired tokens continue counting toward the 500-token account quota until deleted. Consequently, `role/*` writers hold near-account-root authority and should be isolated with OpenBao ACLs and rate-limit quotas. [OAuth mode](#oauth-credential-mode-account-context) narrows that authority to the scopes of an OAuth grant, at the cost of a third unauthenticated path (`config/oauth/callback`) and a credential that only a person can restore. See [docs/security.md](docs/security.md) for the full threat model, live Cloudflare API probe results, example ACL policies, and quota configuration.

## Development

This repository uses [`just`](https://github.com/casey/just) as its task runner:

```sh
just setup              # install module dependencies, golangci-lint, deadcode, and govulncheck
just check              # fmt-check, lint (incl. integration & acceptance build tags), verify-no-vault-sdk, audit, race-enabled unit tests
just image              # cross-compile linux/amd64 binary and build scratch OCI Containerfile
just test-integration   # run the OpenBao integration suite
```

Live Cloudflare acceptance tests are gated behind `-tags acceptance` and `OPENBAO_ACC=1`:

```sh
export OPENBAO_ACC=1
export CLOUDFLARE_ACCOUNT_ID="<32-hex-account-id>"
export CLOUDFLARE_API_TOKEN="<account-parent-token>"
# Optional:
# export CLOUDFLARE_USER_API_TOKEN="<user-parent-token>"
# export CLOUDFLARE_TEST_R2=1
# export CLOUDFLARE_ROTATE_ROOT_DESTRUCTIVE=1   # rolls CLOUDFLARE_API_TOKEN in place; use a throwaway token only!

go test -tags acceptance -run TestAcceptance -v ./...
```

The OAuth mode case, `TestAcceptance_OAuth`, runs only when `CLOUDFLARE_OAUTH_CLIENT_ID` is set. It mints a role inside the granted scopes, checks that a `DNS Write` role is refused, revokes the lease and checks the token is gone from Cloudflare's token list, runs a tidy pass, and forces a refresh that logs the access token lifetime and whether the refresh token rotated. It uses a grant of its own, so give it its own consent, never the refresh token of a mount in use:

```sh
export OPENBAO_ACC=1
export CLOUDFLARE_ACCOUNT_ID="<32-hex-account-id>"
export CLOUDFLARE_OAUTH_CLIENT_ID="<client-id>"
export CLOUDFLARE_OAUTH_CLIENT_SECRET="<client-secret>"
export CLOUDFLARE_OAUTH_REDIRECT_URI="<a redirect URI registered on the client>"
export CLOUDFLARE_OAUTH_TEST_BUCKET="<r2-bucket>"   # the role inside the scopes targets this bucket
# Optional:
# export CLOUDFLARE_OAUTH_SCOPES="account-api-tokens.write,workers-r2-bucket-item.write"
# export CLOUDFLARE_TEST_R2=1                      # also check the derived R2 S3 fields

# First run: logs a consent URL and a code verifier, then skips.
go test -count=1 -tags acceptance -run TestAcceptance_OAuth -v .
# Approve the consent, then within ten minutes pass the URL the browser was redirected to
# (the page there may show an error; only the URL matters):
CLOUDFLARE_OAUTH_CODE_VERIFIER="<from the log>" CLOUDFLARE_OAUTH_CALLBACK_URL="<redirected URL>" \
  go test -count=1 -tags acceptance -run TestAcceptance_OAuth -v .
# Later runs: the test logs the refresh token to use next whenever it changed.
CLOUDFLARE_OAUTH_REFRESH_TOKEN="<from the log>" go test -count=1 -tags acceptance -run TestAcceptance_OAuth -v .
```

The log holds the refresh token in clear text, so run this case on your own machine, not in a shared CI log.
