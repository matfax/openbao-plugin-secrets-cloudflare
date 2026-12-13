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
3. **OAuth client secret and grant (OAuth mode, `oauth_client_secret` and the refresh token)**:
   - The client secret is stored with `config` and masked as `***redacted***` on read.
   - The refresh token is stored under `oauth/`, which is listed in `SealWrapStorage` as a prefix. It is never held in memory beyond the request that uses it.
   - The access token exists in memory only. As the parent credential of a tidy target it is scrubbed from `tidy/status` and tidy logs like a parent token.
   - No path returns the refresh token, the access token, the authorization code or the PKCE verifier. Logs carry the event and an error class, never these values or a token endpoint response body.

### Actors

| Actor | Paths / Surface | Capability |
| --- | --- | --- |
| (a) Credential consumers | `creds/<role>` (read / update) | Mint leased tokens from pre-defined roles |
| (b) Role authors | `role/*` (create / update / read / list / delete) | Define `policies`, `account_id`, `request_ip_*`, `r2_s3_credentials`, TTLs |
| (c) Mount administrators | `config`, `config/rotate-root`, `config/oauth/start`, `tidy`, `tidy/status` | Manage parent credentials, rotate root token, start an OAuth authorization, trigger/inspect tidy |
| (d) Unauthenticated listener reachers | `info`, `metrics`, `config/oauth/callback` | Read build metadata and Prometheus counters without an OpenBao token; reach the OAuth callback, which acts only on the `state` of an authorization a mount administrator started |
| (e) Catalog administrators | `sys/plugins/catalog` / server environment | Control the plugin binary, `CLOUDFLARE_API_BASE_URL` and `CLOUDFLARE_OAUTH_BASE_URL` |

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
| 10 | OAuth grant with the scopes `account-api-tokens.write` and `workers-r2-bucket-item.write` mints child with `Workers R2 Storage Bucket Item Write` | Succeeded; value prefix `cfat_` |
| 11 | The same grant mints child with `DNS Write` (no granted scope covers it) | Refused: HTTP 400, code 1001, `The OAuth session does not include the scopes required for the requested permission groups: "DNS Write"` |

Probes 10 and 11 were made on 2026-12-11 in OAuth mode, through a role of this plugin in a running OpenBao, not with a direct API call.

## Consequences and Mitigations

### 1. Role Writers Hold Near-Account-Root Authority

Cloudflare does **not** cap a child token's permissions to the permissions held by the parent token (Probes 4 and 5). Any parent token holding `Account API Tokens Write` can mint child tokens with arbitrary non-token-management permissions (only `API Tokens Write` itself is blocked by code 1001, Probe 6), and `openbao-plugin-secrets-cloudflare` passes a role's `policies` to Cloudflare verbatim. Additionally, a role author can set `account_id` on an `account`-context role if the parent token spans multiple accounts.

**Mitigations:**

- **Restrict the parent token's scope at creation time**: create the parent token in the Cloudflare dashboard (or via global API key, per Probe 2) scoped strictly to the target account(s) and holding only `Account API Tokens Write` (or `User API Tokens Write`). Do not share a single parent token across unrelated security boundaries; use separate OpenBao mounts per tenant or account.
- **Separate OpenBao ACL policies** for mount administrators, role authors, and credential consumers. Grant `role/*` write access only to identities trusted with near-account-root authority.
- **Use OAuth mode for the account context** (`oauth_*` fields on `config`, then `config/oauth/start`). There is then no parent token: tokens are created with the access token of an OAuth grant, and Cloudflare [documents](https://developers.cloudflare.com/changelog/post/2026-10-01-account-api-token-provisioning/) that their permissions are limited to the scopes granted at consent. A role author's reach becomes those scopes instead of everything Probes 4 and 5 allow. Probes 10 and 11 observed this limit for one permission group inside the granted scopes and one outside them; beyond that it rests on Cloudflare's documentation. Scopes name permissions, not resources, so a role can still target any resource of the account that a granted scope applies to.

Example OpenBao ACL policy for **mount administrators**:

```hcl
path "cloudflare/config" {
  capabilities = ["create", "read", "update", "delete"]
}

path "cloudflare/config/rotate-root" {
  capabilities = ["update"]
}

# OAuth mode only. config/oauth/callback is unauthenticated: no policy applies to it.
path "cloudflare/config/oauth/start" {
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

Cloudflare enforces a **500-token** quota per account (and a **50-token** quota per user). Probe 9 demonstrates that expired tokens remain in Cloudflare's token list with `status` still reported as `active` and continue counting toward `total_count` (both with and without `include_expired`) until explicitly deleted.

Before every token creation, the plugin reads that shared `total_count` with expired tokens included. It serializes the count and create operations within the mount and refuses the mint once 90% of the account or user allocation is occupied. A credential consumer therefore cannot consume the reserved 10% headroom through repeated or concurrent requests to its role. Successful lease revocation and tidy delete tokens from Cloudflare, so the next admission check observes the released capacity.

**Defense in depth:**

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
- **OAuth mode has no `rotate-root` and no WAL**: with an OAuth grant there is no parent token to roll, so `config/rotate-root` rejects `token_type=account`. The grant is replaced by a new consent through `config/oauth/start`. A refresh may rotate the refresh token; the plugin persists the new one before it uses the access token and fails the operation if it cannot. A write-ahead log would not help here: a rotated refresh token that was never received cannot be recovered by any later step, and the recovery is the same either way.
- **Losing the OAuth grant**: the grant ends when it is revoked at Cloudflare, when the OAuth client is removed, or when a refresh succeeded at Cloudflare and its response was lost. The plugin then removes the stored refresh token (`oauth_authorized` reads `false`), `creds` fails with an error that names `config/oauth/start`, and tidy passes have no account targets. Only a person can restore it, by consenting again. Lease revocation in that state behaves as it does without a parent credential (next point): the lease is cleared and the token ends at `expires_on`. A token endpoint that is unreachable, answers with a server error or refuses the client itself (a changed client secret, say) is different: mints and lease revocations fail and are retried, and the stored grant is kept.
- **Deleting `config` before disabling the mount**: if `config` is deleted (or a token context's parent credential is removed) while leases remain active, subsequent lease revocation (`secretTokenRevoke`) logs a warning, skips the Cloudflare API delete call (recording `skipped_no_config` on `openbao_cloudflare_revoke_total`), and clears the OpenBao lease instead of wedging mount disable. The Cloudflare token still expires at `expires_on` and is deleted if tidy runs later on a reconfigured mount.

### 7. `CLOUDFLARE_API_BASE_URL` Trust Boundary

`newBackend` reads `CLOUDFLARE_API_BASE_URL` from the plugin process environment to allow integration tests to point the compiled binary at a local mock server. No API path on the engine can read or set this URL. Only `sys/plugins/catalog` administrators (who already control the plugin binary and `env` configuration) or the OpenBao host operator can set it, giving it the same trust level as the plugin binary itself.

`CLOUDFLARE_OAUTH_BASE_URL` is read the same way and sits behind the same boundary. It replaces the root of Cloudflare's authorization and token endpoints, to which the plugin sends the OAuth client secret, authorization codes and refresh tokens.

### 8. Unauthenticated `info` and `metrics` Privacy Guarantees

`info` and `metrics` are registered in `PathsSpecial.Unauthenticated` (`backend.go`) so monitoring scrapers and health checks can read them without an OpenBao token:

- `info` returns only static project metadata (`project_name`, `project_docs`) and build metadata (`build_version`, `build_revision`).
- `metrics` emits Prometheus text format with only fixed, low-cardinality labels (`token_type`, `outcome`, `version`, `revision`, `goversion`) plus Go runtime and process collectors. It never emits account IDs, role names, token IDs, or error text.
- Because the plugin uses `plugin.ServeMultiplex` with a process-wide Prometheus registry (`sharedMetricsOnce`), metrics are **aggregated per plugin OS process across all mounts and namespaces on a node**. In multi-tenant deployments where cross-mount aggregate counts should not be exposed unauthenticated, restrict access to `info` and `metrics` at the reverse proxy or listener firewall.

`config/oauth/callback` is the third unauthenticated path and the only one that can change state. It exists because the browser that Cloudflare redirects after the consent page carries no OpenBao token. What it guarantees:

- **Nothing happens without the right `state`.** `config/oauth/start` hands a random `state` to its authenticated caller and keeps only its SHA-256 in memory. The callback compares in constant time. On a missing, expired or wrong `state` it changes nothing and sends nothing, so an anonymous caller can neither cancel a pending authorization nor make the plugin issue a request.
- **One authorization, one use, ten minutes.** Only the latest `start` is pending. A matching callback spends it before anything else, whatever the outcome.
- **The code is bound to the plugin.** The authorization request uses PKCE (`S256`); the verifier never leaves the plugin process. A code that leaks from a browser history, an ingress access log or the audit log (where it is HMAC'd) cannot be redeemed by anyone else and is single use at Cloudflare.
- **A foreign grant gains nothing.** A grant approved for another Cloudflare account cannot act on the configured `cloudflare_account_id`.
- **Fixed plain-text replies.** The response is one of two constant strings as `text/plain`. Request parameters (including `error_description`) and token endpoint responses are never reflected.
- **No cross-site trigger.** `config/oauth/start` needs an OpenBao token, which a browser sends as a header and never on its own, so another site cannot start an authorization.

The callback only needs to be reachable from the browser that approves the consent. Where it is exposed more widely, it can be restricted at the reverse proxy like `info` and `metrics`.
