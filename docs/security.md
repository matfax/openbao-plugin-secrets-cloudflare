# Security Model and Threat Analysis

Read this before deploying `openbao-plugin-secrets-cloudflare` against a production Cloudflare account.

## Assets and Actors

### Protected Assets

1. **Parent Cloudflare API tokens (`cloudflare_api_token`, `cloudflare_user_api_token`)**:
   - Written to `config` and stored in OpenBao's seal-wrapped storage (`SealWrapStorage: ["config"]`).
   - Masked as `***redacted***` on `config` reads (never disclosing token bytes or length).
   - Never returned in plaintext on `config/rotate-root` or any other endpoint.
   - Scrubbed from `tidy/status` error strings and tidy logs (`[redacted]`).
2. **Minted Cloudflare API tokens and derived R2 S3 keypairs**:
   - `token`, `token_id`, and (when opted in) `r2_access_key_id` / `r2_secret_access_key` are returned once on `creds/<role>`.
   - Bound to an OpenBao lease and carrying a Cloudflare-side `expires_on` backstop (`max_ttl + 5m`).

### Actors

| Actor | Paths / Surface | Capability |
| --- | --- | --- |
| (a) Credential consumers | `creds/<role>` (read / update) | Mint leased tokens from pre-defined roles |
| (b) Role authors | `role/*` (create / update / read / list / delete) | Define `policies`, `account_id`, `request_ip_*`, `r2_s3_credentials`, TTLs |
| (c) Mount administrators | `config`, `config/rotate-root`, `tidy`, `tidy/status` | Manage parent credentials, rotate root token, trigger/inspect tidy |
| (d) Unauthenticated listener reachers | `info`, `metrics` | Read build metadata and Prometheus counters without an OpenBao token |
| (e) Catalog administrators | `sys/plugins/catalog` / server environment | Control the plugin binary and `CLOUDFLARE_API_BASE_URL` |

## Verified Cloudflare Behaviour (Live Probes, 2026-12-06)

The following behaviour was verified directly against the live Cloudflare v4 API (account context only; no account or token IDs are recorded here):

| # | Probe | Observed Result |
| --- | --- | --- |
| 1 | Create token holding `Account API Tokens Write` via an API token | Refused: `code 1001, "sub-token is not allowed to have permissions to manage other tokens"` |
| 2 | Create the same parent token with the global API key | Succeeded; value prefix `cfat_`, length 53 |
| 3 | Parent (`Account API Tokens Write` + `Account Settings Read`) mints child with `Account Settings Read` | Succeeded |
| 4 | Parent mints child with `Workers Scripts Write` (parent lacks it) | **Succeeded** |
| 5 | Parent mints child with `Account Settings Write` (parent lacks it) | **Succeeded** |
| 6 | Parent mints child with `Account API Tokens Write` | Refused, code 1001 |
| 7 | Parent lists account tokens | Sees every token in the account, not only its own |
| 8 | Parent rolls its own value | Succeeded |
| 9 | Token with `expires_on` = now + 2 min, checked 2 min after expiry | `status` still `active`; still counted in `total_count` with and without `include_expired`; deleted cleanly |

## Consequences and Mitigations

### 1. Role Writers Hold Near-Account-Root Authority

Cloudflare does **not** cap a child token's permissions to the permissions held by the parent token (Probes 4 and 5). Any parent token holding `Account API Tokens Write` can mint child tokens with arbitrary non-token-management permissions (only `API Tokens Write` itself is blocked by code 1001, Probe 6), and `openbao-plugin-secrets-cloudflare` passes a role's `policies` to Cloudflare verbatim. Additionally, a role author can set `account_id` on an `account`-context role if the parent token spans multiple accounts.

**Mitigations:**

- **Restrict the parent token's scope at creation time**: create the parent token in the Cloudflare dashboard (or via global API key, per Probe 2) scoped strictly to the target account(s) and holding only `Account API Tokens Write` (or `User API Tokens Write`). Do not share a single parent token across unrelated security boundaries; use separate OpenBao mounts per tenant or account.
- **Separate OpenBao ACL policies** for mount administrators, role authors, and credential consumers. Grant `role/*` write access only to identities trusted with near-account-root authority.

Example OpenBao ACL policy for **mount administrators**:

```hcl
path "cloudflare/config" {
  capabilities = ["create", "read", "update", "delete"]
}

path "cloudflare/config/rotate-root" {
  capabilities = ["update"]
}

path "cloudflare/role/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "cloudflare/tidy" {
  capabilities = ["update"]
}

path "cloudflare/tidy/status" {
  capabilities = ["read"]
}
```

Example OpenBao ACL policy for **role authors** (near-account-root; restrict tightly):

```hcl
path "cloudflare/role/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "cloudflare/tidy/status" {
  capabilities = ["read"]
}
```

Example least-privilege OpenBao ACL policy for **credential consumers** (only mints a single named role; no access to `config`, `role/*`, or wildcard `creds/*`):

```hcl
path "cloudflare/creds/dns-editor" {
  capabilities = ["read", "update"]
}
```

### 2. Token Quota Exhaustion by `creds` Holders

Cloudflare enforces a **500-token** quota per account (and a **50-token** quota per user). Probe 9 demonstrates that expired tokens remain in Cloudflare's token list with `status` still reported as `active` and continue counting toward `total_count` (both with and without `include_expired`) until explicitly deleted. A consumer with `creds/<role>` access could therefore exhaust the account's token quota and deny service to all applications in that account.

**Mitigations:**

- **Enforce an OpenBao rate-limit quota** on the `creds/` prefix:

  ```sh
  bao write sys/quotas/rate-limit/cloudflare-creds \
      path="cloudflare/creds/*" \
      rate=5 \
      interval="1m"
  ```

- **Keep `max_ttl` short** on roles and backend config so the Cloudflare `expires_on` backstop (`max_ttl + 5m`) passes quickly even if a lease is orphaned.
- **Keep periodic tidy enabled** (`disable_periodic_tidy=false`, the default) so expired `obao-` tokens are reaped hourly and removed from Cloudflare's quota count.

### 3. Client IP Restrictions on Parent and Minted Tokens

- **Parent token IP filter**: restrict the parent token's Cloudflare `condition.request_ip.in` filter to OpenBao's egress IP addresses (for example `203.0.113.0/24` using RFC 5737 documentation space) so a leaked parent credential cannot be used outside OpenBao's network.
- **Minted token IP filter**: set `request_ip_in` and/or `request_ip_not_in` on roles (`role/<name>`) when consumers call Cloudflare from predictable egress ranges (for example `192.0.2.0/24`, `198.51.100.0/24`, or `2001:db8::/32`). Write-time validation rejects malformed IPs or CIDRs upfront.

### 4. Tidy Safety and Cross-Mount Cleanup

- **Strict selection rules**: `shouldTidyToken` in `path_tidy.go` deletes a Cloudflare token **only** when all three conditions hold:
  1. It has a non-empty `id`.
  2. Its `name` starts with `obao-`.
  3. It has a non-nil, non-zero `expires_on` timestamp strictly earlier than the tidy pass start time.
  Tidy never relies on Cloudflare's `status` field (which Probe 9 showed remains `active` past expiry) and **never** deletes tokens that lack `expires_on` or lack the `obao-` prefix.
- **Cross-mount cleanup**: Probe 7 showed that a parent token lists **every** token in the account. If multiple OpenBao mounts manage the same Cloudflare account, a tidy pass on one mount will delete expired `obao-` tokens originally minted by another mount. Because `expires_on` is set to `max_ttl + 5m` at mint time, any token eligible for tidy has already outlived its OpenBao lease and its buffer.
- **No account ID or token disclosure in `tidy/status`**: `tidyTargetResult` omits `account_id` by design, and `tidyErrorString` strips request URLs, scrubs target account IDs (case-insensitively, including URL-escaped forms), and redacts parent token values.

### 5. R2 S3 Credentials Are Not an Extra Boundary

When a role sets `r2_s3_credentials=true`, `r2_access_key_id` equals `token_id` and `r2_secret_access_key` equals the lowercase hex `SHA-256` of `token`. This is Cloudflare's documented scheme for using an API token with R2's S3 API:

- Anyone holding a minted `token` can compute `r2_secret_access_key` regardless of `r2_s3_credentials`.
- Revoking the OpenBao lease deletes the Cloudflare token and immediately invalidates the derived R2 S3 keypair. Renewing the lease preserves the same token and keypair.

### 6. `config/rotate-root` WAL Recovery and `config` Deletion

- **WAL-backed root rotation**: `config/rotate-root` requires a top-level parent token (Probes 1, 2, 8: sub-tokens cannot hold `API Tokens Write`, while top-level parent tokens can roll their own value). Before calling Cloudflare, the plugin writes a `rotate-root` WAL entry (`WALRollbackMinAge = 5m`) so a non-writable storage backend aborts cleanly before invalidating the old secret. If OpenBao crashes after Cloudflare rolls the value and before storage persists it, `walRollback` verifies the stored token against Cloudflare and logs a `CRITICAL` error on every rollback pass until an administrator creates a fresh top-level parent token in the Cloudflare dashboard and writes it to `cloudflare/config`.
- **Deleting `config` before disabling the mount**: if `config` is deleted (or a token context's parent credential is removed) while leases remain active, subsequent lease revocation (`secretTokenRevoke`) logs a warning, skips the Cloudflare API delete call (recording `skipped_no_config` on `openbao_cloudflare_revoke_total`), and clears the OpenBao lease instead of wedging mount disable. The Cloudflare token still expires at `expires_on` and is deleted if tidy runs later on a reconfigured mount.

### 7. `CLOUDFLARE_API_BASE_URL` Trust Boundary

`newBackend` reads `CLOUDFLARE_API_BASE_URL` from the plugin process environment to allow integration tests to point the compiled binary at a local mock server. No API path on the engine can read or set this URL. Only `sys/plugins/catalog` administrators (who already control the plugin binary and `env` configuration) or the OpenBao host operator can set it, giving it the same trust level as the plugin binary itself.

### 8. Unauthenticated `info` and `metrics` Privacy Guarantees

`info` and `metrics` are registered in `PathsSpecial.Unauthenticated` (`backend.go`) so monitoring scrapers and health checks can read them without an OpenBao token:

- `info` returns only static project metadata (`project_name`, `project_docs`) and build metadata (`build_version`, `build_revision`).
- `metrics` emits Prometheus text format with only fixed, low-cardinality labels (`token_type`, `outcome`, `version`, `revision`, `goversion`) plus Go runtime and process collectors. It never emits account IDs, role names, token IDs, or error text.
- Because the plugin uses `plugin.ServeMultiplex` with a process-wide Prometheus registry (`sharedMetricsOnce`), metrics are **aggregated per plugin OS process across all mounts and namespaces on a node**. In multi-tenant deployments where cross-mount aggregate counts should not be exposed unauthenticated, restrict access to `info` and `metrics` at the reverse proxy or listener firewall.
