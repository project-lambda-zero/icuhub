# ICUHUB

ICUHUB is a standalone integration hub for enterprise security, engineering, and IT tools.
Each vendor integration is built once, and every internal platform uses it through one
governed, audited path. The first consumer is AILA; others include the posture management
console and other enterprise hubs.

**Status: MVP offline implementation is not fully closed; live acceptance pending.** Decisions D1-D22 are closed (`docs/adr/`).
The shared schema package [`packages/icuhub-schemas`](packages/icuhub-schemas) (OCSF 1.9.0, SARIF 2.1.0,
CloudEvents envelope, finding fingerprint), durable core runtime, REST/MCP surfaces, connector editions, and F1-F7
flows have offline implementations with fixtures and PostgreSQL integration tests. The OpenShift runtime profile is
included. Prisma Cloud CSPM now implements complete per-asset UVE export by paginating every CVE and downloading
V3 impacted-asset CSV per CVE, with fail-closed count, pagination, row-identity, and resource-budget checks. Its
live acceptance remains unexecuted under `GAP-PRISMA-001`. Native Invicti Standard XML also remains disabled until
current real exports are available (`GAP-INVICTI-001`). Live vendor and cluster acceptance is opt-in; remaining
target-system uncertainties are tracked in
[`docs/IMPLEMENTATION_GAPS.md`](docs/IMPLEMENTATION_GAPS.md).

Local process smoke covers real API health and readiness, authenticated MCP initialization and tool discovery, and a
queued Invicti JSON import through the real worker on local PostgreSQL. It is not live vendor acceptance. Container
image construction remains unexecuted until a Docker Linux engine is available.

## What it does

| Part | Responsibility |
|---|---|
| Connectors | One class per vendor (GitHub, GitLab, Bitbucket, Jira, ServiceNow, F5, Fortify, Nessus, CrowdStrike, Splunk, Sentinel, Prisma Cloud, Wiz, Kubernetes/OpenShift, Google Threat Intelligence, ...) |
| Connection store + credential broker | Immutable personal connections with owner-bound RLS; credentials injected server-side, never exposed to consumers |
| Policy + approvals | Every operation classified `read` / `write` / `destructive`; write actions require approval unless three switches are on |
| Audit | Every external call recorded with caller, tenant, correlation ID; hash-chained; exportable as OCSF |
| Evidence export | `GET /v1/cases/{case_id}/evidence-export` returns an Ed25519-signed, tenant-isolated bundle with offline digest, audit-chain, and evidence-reference verification |
| Normalization | OCSF for events and findings, SARIF 2.1.0 for code findings |

## Entry points

| Entry point | Used by |
|---|---|
| REST API (`/v1`) | Real users managing personal connections, AILA delegated REST calls, platform administration |
| Consumer authorization (`/oauth/*`, `/v1/consumer/*`) | AILA account linking, offline grants, token renewal, and revocation |
| MCP endpoint (`/mcp`) | AILA agents acting only through a user's grant-selected connections |
| Public token keys (`/.well-known/jwks.json`) | Verification of ICUHUB-issued consumer access tokens |
| Event stream (`icuhub.*` topics) | Subscribers |
| Webhook ingress (`/hooks/{connection_id}`) | Vendors |

## Personal BYOK and AILA delegation

ICUHUB authenticates real end users and owns integration authentication and authorization. A connection belongs to one
mapped end user, and its owner cannot change. Credentials are encrypted with tenant, owner, connection, field,
credential, and KEK binding. Runtime work, schedules, webhooks, and continuations preserve that identity. There are no
shared or team connections, no service-account or global fallback for personal work, and no LLM-provider BYOK surface.

AILA posts vendor secrets directly from the user's browser to ICUHUB. AILA stores only its consumer grant reference,
nonsecret connection metadata, and its own deployment client credential. It does not store vendor secret material.
The two OAuth flows below are distinct: consumer authorization delegates a user's selected ICUHUB connections to AILA;
vendor OAuth enrolls a personal Jira or GitLab connection with that vendor.

### Configure local accounts, enterprise OIDC, and browser access

Local password sign-in and self-service registration are enabled by default and remain available alongside enterprise
single sign-on; their flags are independent, so configuring Keycloak or another OIDC provider does not disable either
local control. Without SMTP, registration immediately creates a verified, usable local account and reports `account_created`.
No verification email is claimed or simulated, verification resend is unavailable, and password recovery stays disabled.
Configure `ICUHUB_SMTP_HOST`, `ICUHUB_SMTP_PORT`, and `ICUHUB_SMTP_FROM` together to retain pending-account, single-use
email-token activation; recovery additionally requires `ICUHUB_RECOVERY_ENABLED=true` and real SMTP delivery. Set
`ICUHUB_LOCAL_AUTH_ENABLED=false` or `ICUHUB_SIGNUP_ENABLED=false` only to disable that specific local capability.

With no public browser URL configured, local browser Origin and cookie policy defaults to `http://127.0.0.1:8000`, and
`python -m icuhub api` listens on `127.0.0.1`. A public deployment must explicitly configure an HTTPS public browser
origin (and the exact AILA origin when used). The container and OpenShift commands deliberately pass `--host 0.0.0.0`;
that is an explicit deployment listener choice, not the CLI default. Non-loopback plain-HTTP browser authentication is
rejected.

Set all three inbound OIDC values on the API when enterprise bearer authentication is used. ICUHUB accepts RS256 or ES256 JWTs with exact issuer and audience,
`exp`, and `sub`; it fetches keys directly from the configured JWKS URL. There is no OIDC discovery lookup. Tenant,
roles, and groups come from the mapped database user, not from token role claims. An optional `icuhub_tenant` claim
must equal that mapped tenant.

| Environment variable | Required value |
|---|---|
| `ICUHUB_OIDC_ISSUER` | Exact external OIDC issuer |
| `ICUHUB_OIDC_AUDIENCE` | Exact audience expected in user JWTs |
| `ICUHUB_OIDC_JWKS_URL` | Direct HTTPS JWKS URL; API egress must reach this host |
| `ICUHUB_PUBLIC_BASE_URL` | Browser-reachable ICUHUB origin without a path; required for vendor OAuth callbacks |
| `ICUHUB_AILA_ORIGIN` | Exact AILA scheme, host, and optional port, with no path, query, fragment, or credentials |

Plain HTTP AILA origins are accepted only for loopback development. If the AILA origin is set, CORS permits only that
origin, with CORS credentials enabled, for GET/POST/PUT/PATCH/DELETE/OPTIONS and the explicit Authorization,
content, idempotency, correlation, MCP, and replay headers used by the API. The Authorization header remains available
for bearer tokens. Binary download metadata headers are exposed to that origin. All API responses are `no-store`.

For negotiated AILA JSON account and consent flows, cross-site HTTPS responses use `SameSite=None; Secure` session,
CSRF, and form cookies. Same-host origins remain same-site across different ports: HTTPS uses `SameSite=Lax; Secure`,
while explicit loopback HTTP uses `SameSite=Lax` without `Secure`. The loopback names omit the Secure-only `__Host-`
prefix so browsers can accept them; hosted HTML always remains Lax. Cross-site HTTP cannot carry the required
`SameSite=None; Secure` cookies and is rejected with a requirement to use HTTPS or a same-origin/same-site reverse
proxy. Exact-origin CORS and POST Origin/CSRF validation remain mandatory in every mode. Use the same loopback hostname
on both sides; for example, `http://localhost:3000` and `http://localhost:8080`, not a mixture of `localhost` and
`127.0.0.1`.

Permit API network egress to the actual JWKS host, which can differ from the issuer host. For private-CA HTTPS, install
the authenticated root in the operating system/browser trust store used for browser-direct calls and configure every
Python API/worker HTTP client with a readable CA bundle through `SSL_CERT_FILE` (or a hashed directory through
`SSL_CERT_DIR`). Terminate server HTTPS with a certificate whose SAN matches the configured host. The bundle replaces
the default CA set for clients that use it, so include every required root. Never disable certificate or hostname
verification to make a private CA work.

On a user's first verified OIDC request, `GET /v1/me` reports `bootstrap_required=true`. Create the mapped user with
`POST /v1/users/bootstrap` and JSON `{"display_name":"..."}`. Bootstrap creates a personal tenant and roles `user`
and `operator`; it does not adopt a legacy tenant or its connections. Later `GET /v1/me` returns the mapped user.
Emergency `POST /v1/admin/users/{id}/disable`, `DELETE /v1/admin/users/{id}`, and matching
`/v1/admin/connections/{id}/disable` or deletion routes require the database-mapped `admin` role. They do not decrypt
credentials.

### Configure the confidential AILA consumer

Environment names are `ICUHUB_` plus the uppercase setting name. Empty values use defaults. The redirect and scope
settings are JSON arrays, not comma-separated strings.

| Environment variable | Default or constraint |
|---|---|
| `ICUHUB_CONSUMER_OAUTH_ENABLED` | `false`; when true, provision or rotate the configured client during API startup |
| `ICUHUB_CONSUMER_OAUTH_ISSUER` | Required absolute HTTPS issuer, or explicit loopback HTTP issuer for testbeds, for locally signed consumer tokens |
| `ICUHUB_CONSUMER_OAUTH_SIGNING_KEY_FILE` | Required private JWK/PEM key file; RSA uses RS256, P-256 EC uses ES256 |
| `ICUHUB_CONSUMER_OAUTH_TOKEN_TTL_SECONDS` | `300`; allowed range 1..300 seconds |
| `ICUHUB_CONSUMER_OAUTH_GRANT_TTL_SECONDS` | `2592000` (30 days); minimum 300 seconds and at least the token TTL |
| `ICUHUB_CONSUMER_OAUTH_AUTHORIZATION_TTL_SECONDS` | `600` seconds for the consent request |
| `ICUHUB_CONSUMER_OAUTH_CODE_TTL_SECONDS` | `300`; allowed range 1..300 seconds |
| `ICUHUB_CONSUMER_OAUTH_CLIENT_ID` | AILA client ID matching `[A-Za-z0-9][A-Za-z0-9._-]{0,99}` |
| `ICUHUB_CONSUMER_OAUTH_CLIENT_DISPLAY_NAME` | Consent-screen name, 1..200 characters |
| `ICUHUB_CONSUMER_OAUTH_CLIENT_SECRET_FILE` | Mounted secret file; trimmed content is 32..512 characters and only its SHA-256 digest is stored |
| `ICUHUB_CONSUMER_OAUTH_CLIENT_REDIRECT_URIS` | JSON array of 1..16 unique HTTPS URIs, with loopback HTTP permitted for testbeds; authorization requires an exact string match |
| `ICUHUB_CONSUMER_OAUTH_CLIENT_SCOPES` | Nonempty JSON scope array; use `["connections:read","actions:execute"]` for AILA MCP |

Keep the signing key and client secret in mounted files, not a ConfigMap. Use the same signing key on every API replica.
Startup registration updates an active client with the configured secret, redirect URIs, and scopes. Changing the client
secret immediately replaces the old client credential. Changing the signing key replaces the single published key, so
previously issued but unconsumed tokens no longer verify; the consumer must renew them from still-active grants. There
is no overlapping signing-key or dynamic-client-registration endpoint. Setting the enabled flag false does not unmount
routes or revoke existing grants.

`GET /.well-known/jwks.json` publishes only the public RSA or P-256 key. ICUHUB does not expose consumer OpenID
configuration, UserInfo, ID tokens, or dynamic registration. The authorization nonce is required and bound to the
request, but no `id_token` is returned. Inbound user OIDC and this consumer token signing configuration are separate.

### Manage personal connections

`GET /v1/connectors` retains the summary catalog. `GET /v1/connectors/{kind}/manifest` returns the complete generated
manifest, including configuration schemas, write-only secret fields, auth modes, streams, operations, actions, and any
`enrollment.oauth` metadata. These two static GET routes are anonymously readable and contain no personal connections,
credentials, tokens, or tenant data. Render connection forms from this manifest rather than duplicating connector schemas.
Every personal connection, credential, mutation, token, and execution route below remains authenticated and authorized.

| Operation | Route and required input |
|---|---|
| List own or grant-selected connections | `GET /v1/connections`; responses contain no config or secrets |
| List reusable credential metadata | `GET /v1/credentials`; owner-scoped active sources only, further limited to the selected consumer grant; responses contain no secret material or references |
| Create | `POST /v1/connections` with `kind`, `slug`, `display_name`, `config`, `secrets`, optional `credential_ids`, `secret_names`, `egress_class`, and `allowed_operations` |
| Read or update | `GET` or `PATCH /v1/connections/{connection_id}`; update accepts display name, config, secrets, allowed operations, and `active`, `paused`, or `disabled` status |
| Delete | `DELETE /v1/connections/{connection_id}`; findings require `?force=true` |
| Rotate one secret | `PUT /v1/connections/{connection_id}/secrets/{field}` with `{"value":"..."}` |
| Discover permitted work | `GET /v1/connections/{connection_id}/operations` |
| Run work | `POST /v1/connections/{connection_id}/operations/{name}` with `{"args":{}}` and `X-Correlation-Id`; writes also require `Idempotency-Key` |
| Health | `POST /v1/connections/{connection_id}/health` |
| Source archive | `POST /v1/connections/{connection_id}/source-archive`; bounded ZIP bytes remain on this authorized REST route, never MCP |

Supply nonsecret fields only in `config`. For each secret-typed field, either provide its raw value in `secrets` with a human-readable name in `secret_names`, or select an existing server-issued ID in `credential_ids`. Do not submit `{ref:...}` objects; ICUHUB issues credential references after encrypted storage. The credential catalog is metadata-only and contains only active source connections in the caller's owner scope and selected consumer grant. Reuse atomically re-encrypts the source value under a fresh target connection and field binding; it never shares the source reference. Create stores and validates atomically. Updates merge the supplied config and secret subsets, but cannot change owner or credential binding. Invisible, cross-owner, and quarantined connections fail closed. Service accounts and unbootstrapped users cannot open personal connections.

### Link AILA and maintain grants

1. AILA generates high-entropy `state`, `nonce`, and an S256 PKCE verifier/challenge. Send the user's verified OIDC
   bearer token to `GET /oauth/authorize` with `response_type=code`, the configured `client_id`, exact `redirect_uri`,
   space-delimited `scope`, `state`, `nonce`, `code_challenge`, and `code_challenge_method=S256`.
2. ICUHUB renders a no-store, frame-denied consent page listing only that user's non-disabled, non-quarantined
   connections. `GET /oauth/authorize` only begins authorization. The browser approves or denies with
   `POST /oauth/authorize`, submitting `request_id`, `consent_token`, `consent=approve|deny`, the unchanged original
   authorization parameters, and 1..50 repeated `connection_id` values for approval. GET cannot continue a consent
   request. Approval redirects to the registered AILA URI with one short-lived `code` and the original `state`; denial
   returns `error=access_denied` and `state`. Both decisions are audited with request/client metadata; approvals also
   record the granted scopes and selected connection IDs.
3. AILA validates `state`, then calls `POST /oauth/token` using HTTP Basic client authentication and a form body with
   `grant_type=authorization_code`, `code`, exact `redirect_uri`, `code_verifier`, and `audience` equal to
   `icuhub-api` or `icuhub-mcp`. Form-urlencode the client ID and secret components before constructing Basic, as
   required by the OAuth client-password authentication rules. Optional `scope` can only narrow the authorized set.
   Code, consent, and PKCE checks are transactional and single-use.
4. Persist the returned `grant_id` and nonsecret metadata. The response includes a Bearer `access_token`, `expires_in`,
   audience, user/tenant IDs, selected `connection_ids`, and scope. It intentionally contains no `refresh_token` and
   no `id_token`.
5. For every later delegated HTTP request, call `POST /v1/consumer/token` with Basic client authentication and form
   fields `grant_id`, `audience`, and optional narrowed `scope`. Use the fresh token once. Renewal requires an active,
   unexpired grant and enabled user/client, and does not extend grant expiry or revoke other unredeemed tokens.
6. Inspect with `GET /v1/consumer/grants/{grant_id}` using client Basic authentication. `DELETE` on that route revokes
   the grant and all its tokens. `POST /oauth/revoke` with form `token` and optional `token_type_hint=access_token`
   revokes one of the authenticated client's tokens; unknown or foreign tokens receive the same empty success response.
   For emergency whole-client revocation, a direct administrator calls
   `POST /v1/admin/consumer/clients/{client_id}/disable`. This disables the client, revokes every active grant and
   outstanding token for that client, and writes a `consumer.client.disable` audit event containing the client ID and
   disable timestamp. It is not a client-self-service or delegated-token operation.

Every accepted consumer REST or MCP request atomically marks the token JTI consumed. Replay, expiry, revocation, or wrong
audience fails. Both REST and MCP enforce scopes. The static connector summary and manifest GETs are anonymous; consumer
REST uses `connections:read` for connection reads and health, `operations:execute` for named read operations and bounded
source archives; `actions:execute` for action submission/status; and explicitly granted `connections:manage` for connection
mutation, secret rotation, and vendor OAuth enrollment/revocation. A read-only token cannot mutate connections or execute
actions.
Direct-only routes reject every delegated consumer token regardless of scope: approvals, findings, sync/report
submission, policy/ticket-route administration, audit verification, and user/client emergency administration remain
direct-human or appropriately roled service operations. `icuhub-api` is for REST and `icuhub-mcp` is for MCP; locally
identified consumer tokens never fall back to inbound OIDC. A new authorization/code exchange for the same user and
client supersedes the prior active grant and revokes its tokens. Disabling the user revokes that user's active grants
and outstanding tokens; disabling a client revokes the whole client's grants and tokens. Deleting a connection cascades
its grant selections, but does not add future connections to an existing grant.

### Use per-user MCP

`/mcp` is Streamable HTTP and accepts only a fresh `icuhub-mcp` consumer token on every HTTP request. `tools/list`
includes only active, grant-selected connections and operations allowed by connection filters and policy. Reads require
`connections:read`; actions require `actions:execute`. Tool names are `<connection.slug>.<operation>`.

A read `tools/call` returns structured `{"result":...}`. An action requires `meta.idempotency_key` and returns
`{action_id,state,correlation_id}`; `pending_approval`, `denied`, and other action states remain typed results. Approval
decisions are direct-only; a delegated caller with `actions:execute` can read action status only while that action's
connection remains selected by its current grant. Removing the selection hides the old action.

A consumer action durably records its initiating grant. Before planning and again after the executing claim immediately
before the vendor write, the worker rechecks that the grant is active, unexpired, and not superseded; the user and client
are enabled; `actions:execute` remains in both grant and client scopes; and the target remains a selected, unquarantined,
active/degraded connection owned by the initiating user. Current policy and any required plan-bound approval are also
rechecked. Revocation, client/user disable, selection removal, or loss of current policy authorization transitions the
queued action to `revoked` with `AuthorizationRevoked` instead of performing the vendor write. There is no worker
service-account or global-connection fallback. Self-approval, separation-of-duty, expiry, and stale-plan checks remain in
force. Binary source archives are excluded from MCP.

AILA's Dante, VR, malware, forensics, pentest, and template consumers use this per-user MCP path. Interactive,
resume, continuation, and scheduled work carry explicit principal and grant identity; task deduplication includes that
principal/grant rather than falling back to a deployment-wide integration identity.

### Enroll Jira or GitLab vendor OAuth

Create the personal connection first with the vendor OAuth application values. The vendor client ID is nonsecret config;
the vendor client secret goes in `secrets.client_secret`. ICUHUB never returns either vendor token.

- Jira Cloud: use `auth_method="oauth2_3lo"`, explicit `cloud_id`, `client_id`, and `client_secret`. Initial `base_url`
  is `https://api.atlassian.com` or its selected `/ex/jira/{cloud_id}` gateway. ICUHUB requests `read:jira-work`,
  `write:jira-work`, `manage:jira-webhook`, and `offline_access`, then verifies that accessible resources contain exactly
  the selected cloud ID before activating the connection.
- GitLab.com or Self-Managed: use `auth_method="oauth2_authorization_code"`, `principal_kind="oauth"`, `client_id`, and
  `client_secret`, without a static access token. `base_url` ends in `/api/v4`; the instance origin and any path prefix
  determine the OAuth endpoints. ICUHUB requests scope `api` with S256 PKCE. Self-Managed requires an explicit non-
  GitLab.com base URL.

Call `POST /v1/connections/{connection_id}/oauth/authorize` with `{}`. It returns only `authorization_url`,
`attempt_id`, and `expires_at`, pauses the connection, and supersedes an earlier pending attempt. Attempts last ten
minutes. Register the exact vendor redirect `<ICUHUB_PUBLIC_BASE_URL>/v1/oauth/vendor/{kind}/callback`; the public base
must be an origin without a path. The user's browser must be able to reach this callback and the vendor authorize URL.

The callback is authenticated by one-time owner/connection-bound state, not a logged-in session. It exchanges the code,
encrypts access/refresh tokens, and activates the connection on success. Failure leaves it paused. The browser receives
only a 303 to `<ICUHUB_AILA_ORIGIN>/settings?settings=icuhub&icuhub_oauth=authorized|failed|cancelled`. Callback query
values are redacted before response or exception logging, and vendor codes, errors, tokens, and exception details never
enter the AILA URL.

Refresh holds a database row lock across vendor rotation, giving cross-process single-flight. Replacement refresh and
access tokens are committed before either is adopted in memory. A refresh failure marks the grant `refresh_failed` and
an active connection `degraded`; vendor-side rotation cannot be rolled back if persistence then fails. Re-enrollment
creates a newly persisted token generation.

`POST /v1/connections/{connection_id}/oauth/revoke` is owner/grant-bound. GitLab revokes the refresh token remotely
before local grant revocation, token overwrite, and connection disable. Jira performs local revocation only; the user
must separately revoke Atlassian consent when remote revocation is desired. Connection deletion does not implicitly
perform vendor revocation. If GitLab remote revocation fails, local revocation is not attempted; if a remote side effect
succeeds and the local transaction fails, no remote compensation is possible.

### Configure Archer saved reports and private DNS

Set `report_ids` in the Archer connection `config` object when an empty ad-hoc `ExecuteSearch` result must fall back to
a saved report. JSON object keys are decimal level IDs and values are positive saved-report IDs. For example,
`{"report_ids":{"401":9108}}` uses saved report 9108 for level 401. The fallback preserves the requested page number.
Without a mapping for the queried level, an empty result stays empty. Escaped XML record payloads are parsed normally;
a malformed nonempty result fails closed and never triggers the fallback.

Set `private_hosts` in the same configuration object to an array of exact private DNS hostnames, for example
`{"private_hosts":["archer.internal.example"]}`. Stock `ConnectorRuntime` passes these hosts to the egress policy for
that connection only. List only approved hosts and keep the corresponding network egress policy narrow. There is no
`ICUHUB_PRIVATE_HOSTS` environment variable.

### Private-host egress and rollback limits

Application egress and Kubernetes/OpenShift NetworkPolicy are separate, required layers. Real HTTP transport validates
every DNS answer, pins the validated numeric addresses for the connection while retaining Host and TLS SNI, does not
follow redirects, and does not trust environment proxies. A forward proxy cannot provide this guarantee and is rejected
on the real network transport. Vendor NetworkPolicies must include token, refresh, revocation, resource-discovery, and
API endpoints, not only the API host.

Public globally routable addresses are allowed by application policy. A literal private IP in an approved `base_url`
gets a host-specific exception. A private on-prem DNS name fails closed unless its exact hostname is present in the
connection's `private_hosts` array, where the connector manifest exposes that field. A NetworkPolicy alone cannot
authorize it. Loopback requires its own exact-host exception and `allow_plain_http_loopback` for plain HTTP development.

## Migrate existing installations

Current head is `0016_consent_grant_bindings`. Migrations 0006..0016 run in this order:

| Revision | Effect |
|---|---|
| `0006_personal_identity_expand` | Adds end users, OIDC identities, the explicit legacy owner map, nullable owner/binding columns, and quarantine fields |
| `0007_personal_identity_backfill` | Applies only explicit active same-tenant OIDC owner mappings, rewraps eligible credentials to AAD v2, quarantines ambiguity, and backfills execution owners |
| `0008_personal_identity_contract` | Enforces personal RLS, immutable owner/credential binding, active-user checks, bootstrap/admin functions, and owner-aware scheduler/webhook lookup |
| `0009_consumer_grants` | Adds function-only consumer client, consent, grant, selected-connection, and single-use-token persistence |
| `0010_vendor_oauth` | Adds owner-bound vendor OAuth attempts and durable token-grant references |
| `0011_deferred_action_grants` | Adds durable action initiator/grant identity and rechecks current delegated-grant authorization for deferred consumer actions |
| `0012_raw_batch_retention` | Adds raw-batch expiry indexing, non-secret tombstone metadata/digests, and bounded dependency-safe garbage collection |
| `0013_local_authentication` | Adds local accounts, single-use email capabilities, browser sessions, and shared throttles |
| `0014_consumer_browser_onboarding` | Adds pre-authentication consumer requests, bootstrap mode, and enterprise browser transactions |
| `0015_personal_owner_map_runtime_insert` | Widens `alembic_version.version_num` to 128 characters and grants the runtime role only the INSERT capability required to create personal connection owner mappings |
| `0016_consent_grant_bindings` | Persists pending grants and selected-connection bindings at consent approval, activates the bound grant at code exchange, and cleans up unconsumed pending grants |

Migration 0015 grants no owner-map SELECT, UPDATE, or DELETE capability. Personal list/read/delete paths use the
`connection` table directly, and deleting a connection cascades to its owner-map row through the existing foreign key.
Migration 0016 requires consumer approval and code exchange to operate on the same pending grant. Only active,
unquarantined, owner-matched personal connections can be bound.

For a fresh database, stop API/worker rollout and run `python -m icuhub migrate --to head` with `ICUHUB_DATABASE_URL`
pointing to the migration role. Omitting `--to` also upgrades to head. Migrations 0008..0012 require a superuser or
`BYPASSRLS` migration role. Do not start old and new workers together across the contract boundary.

For a populated pre-0006 database, do not run the direct-head command before owner mapping. Use this sequence:

1. Stop API and workers, take a restorable database backup, and record the current schema and KEK configuration. Keep
   the same file KEK or OpenBao Transit keys available for both decryption and rewrap. For a file KEK set
   `ICUHUB_KEK_PROVIDER=file` and `ICUHUB_KEK_FILE_PATH`. For OpenBao set `ICUHUB_KEK_PROVIDER=openbao`,
   `ICUHUB_OPENBAO_URL`, and `ICUHUB_OPENBAO_TOKEN_FILE`; `ICUHUB_OPENBAO_TRANSIT_KEY` optionally overrides the key
   template. Only the direct-head migration and the dedicated 0007 rewrap stage receive OpenBao token/egress capability.
2. Expand to the explicit staging boundary:

   ```bash
   python -m icuhub migrate --to 0006_personal_identity_expand
   ```

3. Create a non-secret `owners.json` with this exact schema. Extra fields are rejected; each connection may appear once.
   Every issuer/subject pair is verified operator input, not an inferred owner:

   ```json
   {
     "schema_version": 1,
     "mappings": [
       {
         "connection_id": "<connection-uuid>",
         "oidc_issuer": "<verified-issuer>",
         "oidc_subject": "<verified-subject>",
         "display_name": "<display-name>"
       }
     ]
   }
   ```

   Apply it only while the database is at 0006:

   ```bash
   python -m icuhub migrate --owner-map owners.json
   ```

   The command atomically creates or validates active, same-tenant OIDC users and their connection mappings. It rejects
   unknown or duplicate connections, disabled or cross-tenant identities, and changed existing mappings. The file
   contains no credentials, tokens, or vendor secrets. There is no tenant-wide, first-user, or other automatic owner
   default.
4. Rewrap and backfill:

   ```bash
   python -m icuhub migrate --to 0007_personal_identity_backfill
   ```

   Before any write or rewrap, 0007 aborts if a mapped owner is disabled, cross-tenant, or lacks an OIDC identity.
   Only credentials referenced by exactly one non-ambiguous connection field with a valid owner are re-encrypted with a
   fresh DEK and nonce. Unmapped connections become disabled with `unmapped_legacy_owner`; reused, missing, malformed,
   or cross-tenant credential claims produce `ambiguous_legacy_credential`; unreferenced credentials become
   `unmapped_legacy_credential`. Cryptographic or KEK errors abort the migration rather than becoming quarantine.
5. Before contract enforcement, inspect `connection.quarantine_reason` and `credential.quarantine_reason` with the
   migration role. Any non-NULL reason is a stop condition. Also verify every intended connection has the expected
   `owner_user_id`, and every intended credential has the expected connection/field binding and `aad_version=2`.
   Quarantined rows are invisible to personal execution. There is no automatic reassignment or unquarantine operation.
6. Finalize through 0016:

   ```bash
   python -m icuhub migrate --to head
   ```

   This applies 0008..0016. Then start the matching API and workers. Configure consumer and vendor OAuth only after
   their migrations complete.

Rollback is limited. Once any credential reaches AAD v2, downgrade across 0007 raises by design; restore the
pre-migration backup to redo a populated backfill. Downgrading 0008 does not undo encryption or restore dropped
service-account OIDC values. Downgrading 0009 or 0010 drops its grants, protocol state, and history without a data
guard. Downgrading 0011 removes durable action-grant linkage, downgrading 0012 drops raw-batch tombstones, and
downgrading 0015 revokes runtime owner-map insertion while retaining the widened Alembic version column. Downgrading
0016 deletes pending grants before removing consent-to-grant linkage. Later downgrades do not make the 0007 rewrap
reversible.
Downgrading 0006 drops owner maps and can also fail if per-owner
slugs conflict under the old tenant-wide unique constraint. Prefer a rehearsed backup restore over reverse migration
for populated production data.

## Raw payload retention

`ICUHUB_RAW_RETENTION_DAYS` defaults to 30 days. Worker maintenance uses the database clock and `SKIP LOCKED` to purge
up to 500 expired raw batches per pass. Garbage collection removes expired ciphertext while retaining non-secret
`tombstone` metadata: tenant/connection/run identity, origin, stream, payload digest, record count, parser version, and
creation/expiry/purge timestamps. It preserves findings, source records, and quarantine metadata while detaching their
raw-batch references. Queued/running imports and unprocessed webhook deliveries tied to expired payloads fail with
`RawBatchExpired` rather than reading them.

Replay, import, and webhook processing reject expired raw payloads before decryption. Signed evidence exports include
both live and tombstoned raw metadata and digests, so payload, evidence-reference, audit-chain, and signature
verification remain available offline after retention deletes the ciphertext. A tombstone is evidence of the expired
payload, not a recoverable copy of it.

## Documents

| Document | Content |
|---|---|
| [`docs/BRD.md`](docs/BRD.md) | Business requirements |
| [`docs/MVP.md`](docs/MVP.md) | MVP scope, per-kind done gates, and delivery phases M1..M7 |
| [`docs/HLD.md`](docs/HLD.md) | High-level design |
| [`docs/COMMATRIX.md`](docs/COMMATRIX.md) | Communication matrix (network flows) |
| [`docs/INTEGRATION_INVENTORY.md`](docs/INTEGRATION_INVENTORY.md) | Integrations in existing consumers and their ICUHUB disposition |
| [`docs/OPTIONS.md`](docs/OPTIONS.md) | Technology options per concern and decision outcomes |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Delivery phases P0-P10 |
| [`docs/OPENSHIFT_RUNTIME.md`](docs/OPENSHIFT_RUNTIME.md) | OpenShift Secrets, consumer enablement, network policy, migration Job, and live-only checks |
| [`docs/PRIOR_ART.md`](docs/PRIOR_ART.md) | How comparable projects implement integrations, and the lessons ICUHUB takes |
| [`docs/CONNECTOR_FRAMEWORK.md`](docs/CONNECTOR_FRAMEWORK.md) | Connector contract, sync engine, mapping, actions, testing kit |
| [`docs/VENDOR_CONNECTORS.md`](docs/VENDOR_CONNECTORS.md) | Per-vendor API facts and connector specs |
| [`docs/COVERAGE_GAPS.md`](docs/COVERAGE_GAPS.md) | Vendor spec gaps against open-source integration platforms |
| [`docs/CONNECTOR_GUIDE.md`](docs/CONNECTOR_GUIDE.md) | How to add a connector |
| [`docs/adr/`](docs/adr/) | Architecture decision records |

## Development

```bash
python -m pip install -e ".[dev]" -e packages/icuhub-schemas
python -m ruff check .
python -m compileall -q src packages tools
python -m pytest -q --import-mode=importlib packages/icuhub-schemas/tests tests
python tools/license_check.py
```

Evidence export uses an Ed25519 PKCS8 private key and its SubjectPublicKeyInfo public key:
`ICUHUB_EVIDENCE_SIGNING_KEY_FILE` and `ICUHUB_EVIDENCE_VERIFICATION_KEY_FILE`. The private key is
never included in an export. Verify a bundle without database access:

```bash
python -m icuhub.core.evidence_export verify bundle.json --public-key evidence-verification.pem
```

AI coding agents: start with [`AGENTS.md`](AGENTS.md).

## License

AGPL-3.0. See [`LICENSE`](LICENSE).
