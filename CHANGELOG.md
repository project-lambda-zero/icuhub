# Changelog

All notable changes to ICUHUB are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.0.10] - 2026-12-30 -- Incident query integrity

### Fixed

- Forcepoint DLP relative and calendar investigations and summaries can reuse a complete typed `prepared_query` result. ICUHUB server-recompiles and compares the normalized request, exact effective window, vendor arguments, connection configuration, connector contract, and query hash before vendor I/O, preventing clock drift and rejecting inconsistent plans while retaining query-only requests.
- Exact incident ranges now report `ambiguous_time_range_membership` and incomplete coverage when a repeated manager-local timestamp has valid UTC interpretations on both sides of a range boundary. The affected evidence remains available in encrypted snapshot pages, summaries fail closed, and calendar or exact ranges containing the entire fold remain complete.

## [0.0.9] - 2026-12-30 -- Forcepoint DLP incident investigation

### Added

- Forcepoint DLP now publishes validated ID/filter query schemas, rich operation descriptions, synthetic examples, and namespaced MCP connection and intent metadata. New `prepare_incident_query`, `investigate_incidents`, `summarize_incidents`, and `read_incident_page` reads resolve typed calendar, relative-duration, and exact aware windows using the server clock and manager timezone. ICUHUB-derived adaptive slicing, exact-boundary filtering, de-duplication, complete-coverage reporting, deterministic aggregation, and stable pages are explicitly distinct from vendor pagination and semantic search.
- Migration 0019 adds tenant/owner/grant/connection-bound operation snapshots. Canonical incident payloads use encrypted raw-batch storage with byte and record caps, shared expiry, revoked-grant and inactive-connection denial, stable offset pages, and raw-retention cleanup. No export operation is advertised.

## [0.0.8] - 2026-12-28 -- Personal connections and connector runtime

### Added

- `POST /v1/connections/test` runs the connector's real health check with the ordinary connection-creation payload, creates and attaches credentials automatically, and saves only healthy or degraded results. Failing, unevaluated, and exceptional tests roll back so corrected retries do not leave duplicate connections or credentials. The caller's exact connection scope is preserved, and consumer health checks accept either manage or read permission.
- Local sign-in and registration are enabled by default for loopback deployments. Without SMTP, registration immediately creates a usable account with existing password screening and atomic personal ownership bootstrap, without claiming email delivery. SMTP retains pending-account email activation, and recovery still requires real delivery.

- Personal OIDC identities with first-login bootstrap, immutable per-user connection ownership, connection-and-field-bound AAD v2 credentials, active-user row-level security, emergency administration without credential decryption, and full connector manifest endpoints.
- Expand/backfill/contract migrations for explicit legacy owner mapping, credential rewrap, and fail-closed quarantine of unmapped or ambiguous personal execution state.
- Exact AILA-origin CORS and no-store response protections for browser-facing connection administration.
- Confidential AILA consumer registration with exact redirects, state/nonce/S256 PKCE consent, grant-selected personal connections, offline grants, single-use API/MCP tokens limited to five minutes, grant/token revocation, and public RSA or P-256 JWKS. Token responses contain no refresh token or ID token.
- Per-user MCP discovery and calls with grant selection, `connections:read` and `actions:execute` scopes, connection/policy filters, typed action states, and mandatory action idempotency. Binary source archives remain on authorized REST.
- Owner-bound Jira Cloud 3LO and GitLab.com/Self-Managed OAuth enrollment with exact callbacks, durable distributed refresh coordination, revocation, callback-query log redaction, and DNS-pinned fail-closed egress.

- Core runtime: typed policy decisions, plan/approve/apply actions with SoD and stale-plan rejection, correlation cases, sync engine with target discovery and per-target checkpoints, ticket routing with echo suppression, verified webhook ingress with rotation windows, SMTP approval notifications, worker queues and scheduler, outbox relay, and system-lookup migrations.
- REST `/v1` surface with service-account/OIDC auth, connector catalog, operations, actions, sync, report upload, approvals, policy, routes, webhooks, and audit verification; `/hooks/{endpoint_id}` ingress and MCP `/mcp`.
- F7 signed evidence export: auditor-only case bundles with Ed25519 signatures, bounded secret-free references, embedded audit-chain verification, offline CLI verification, and cross-tenant denial.
- Connectors: `fortify_ssc`, `fortify_fod`, `jira_cloud`, `jira_dc`, `nessus` (scans, history exports, compliance, `.nessus` uploads), `prisma_cloud` (CSPM and Compute), `f5_bigip` (inventory and Enforcer block/unblock), `google_threat_intelligence` (lookup), `smtp` (notification send).
- Forcepoint DLP 9.0 Manager two-token authentication, OCSF 2006 DLP and Discovery incident sync, complete incident search/update and policy export/import API coverage, fail-closed 10,000-row handling, and five destructive actions with preconditions, read-back, and no ambiguous-write replay.
- Invicti Enterprise REST sync, per-scan reports, bounded evidence, authenticated webhook reconciliation, and governed triage; Invicti Standard JSON report replay plus authenticated Send To Action ingestion.
- Archer GRC session authentication, application/content/history/user/group sync, metadata reads, bounded evidence downloads, data-feed execution, and governed content and attachment actions with read-back verification.
- Fortify SSC 25.4-aligned discovery, all-visibility reconciliation, activity replay, bounded issue/artifact/webhook reads, offline FPR and Fortify/WebInspect XML imports, custom-tag triage, upload dedupe, webhook registration, and explicitly gated purge actions.
- Fortify on Demand v3 discovery, complete issue and scan reconciliation, downloaded data-export snapshots, bounded issue/report/FPR reads, governed bulk triage, scan start/import, report creation, and separately gated cancellation and deletion with async ID recovery.
- GitHub.com and GitHub Enterprise Server editions with 29 streams, 36 reads, SARIF and native security actions, PR governance, App/PAT authentication, hint-only signed webhooks, and edition-specific feature probes.
- GitLab.com and GitLab Self-Managed editions with GraphQL vulnerability reconciliation, project/group/repository/MR/pipeline/audit streams, bounded file/log/artifact evidence, asynchronous exports, MR governance, and edition-aware Standard Webhook verification.
- Policy-governed ZIP source archives for GitHub, GitHub Enterprise Server, GitLab, GitLab Self-Managed, and the new `generic_git` connector, with resolved-commit metadata, bounded native downloads, credential-safe Git subprocess isolation, and a binary-only REST transport.
- F5 BIG-IP iRule collection and natural-key reads plus bounded, write-gated `create_irule` with exact no-op, conflict rejection, and uncertain-outcome reconciliation.
- F2 current-revision source directives and F3 durable Archer exception convergence with exact Prisma suppression scope, separate approvals, revision supersession, scheduled expiry, late-outcome reversal, source reconciliation, and signed evidence links.
- Mend SCA with eight streams, twelve operations, three governed actions, bounded report downloads, project UUID identity, and incremental activity replay.
- Kubernetes and OpenShift editions with inventory, policy and posture assessments, LIST/WATCH checkpoints, snapshot reconciliation, managed audit ingress, and separately gated workload, RBAC, Route, SCC, and BuildConfig actions.
- F1 real-scanner routing, F4 GitHub native publication, F5 GitLab native ingestion and feedback, and F6 OpenShift posture-to-approved-remediation flows with offline signed evidence and cross-tenant denial.
- OpenShift runtime profile with restricted workloads, migration and RBAC separation, TLS Route, default-deny NetworkPolicies, secure worker relay, optional narrow vendor and OIDC egress, optional API-only consumer signing/client Secret mounts, and migration-job KEK access for personal credential rewrap.
- Prisma Cloud complete per-asset UVE export through paginated `POST /uve/api/v1/vulnerabilities/search` CVE enumeration and per-CVE `POST /uve/api/v3/vulnerabilities/download` gzip CSV downloads. `cspm_vulnerability_export` validates query/page stability, unique impacted-asset counts, duplicate and package/location-sensitive row identity, bounded decompression and record counts, and query-plus-download snapshot digests. The 10,000-row all-query CSV is not used; live acceptance remains opt-in.
- Deduplicated action-plan, approval, and terminal-outcome evidence items whose digests verify offline in F7 bundles.
- Event and deterministic artifact-replay stream declarations, with hint-only webhooks able to enqueue canonical full or incremental reconciliation.
- Integration inventory of the existing consumer platforms with an ICUHUB disposition per integration (`docs/INTEGRATION_INVENTORY.md`).
- Technology options per design concern with licenses, air-gap fit, and sources (`docs/OPTIONS.md`).
- Delivery roadmap P0-P10; every phase runs as brainstorm, write, plan, implement, test (`docs/ROADMAP.md`).
- BRD v0.2: BR-16..27, NG8..13, FR-CNR-08..11, FR-ING-06, FR-AUD-05, FR-ADM-03..04, FR-TKT, FR-NTF, FR-DIR, FR-FET, FR-MCPG, FR-FEED, FR-MIG, NFR-13..16, R11..13; integration catalog waves updated.
- HLD capability protocols `Notifier`, `Directory`, `SbomSink`, `RiskRegister`, `VulnIntel`; extended `Tracker` operations.
- ADR-0004..0016 closing decisions D1-D14.
- `icuhub-schemas` 0.0.1 (`packages/icuhub-schemas`): OCSF 1.9.0 models for classes 2002-2007 and 6003 validated against the vendored official schemas, SARIF 2.1.0 codec with OCSF-to-SARIF conversion, CloudEvents 1.0 envelope, finding fingerprint (FR-NRM-01..06, FR-ING-05).
- Runtime dependency license check (`tools/license_check.py`) in CI (NFR-15).
- Prior-art survey of 51 comparable security, DevOps, and platform-engineering projects with cross-cutting lessons PA-01..PA-41 and anti-patterns AP-01..AP-18 (`docs/PRIOR_ART.md`).
- Connector framework design: connector contract, generated manifest, sync engine with transactional checkpoints, mapping and identity rules, plan/apply actions, testing kit (`docs/CONNECTOR_FRAMEWORK.md`).
- BRD v0.3: FR-CNR-12..19, FR-ING-07..13, FR-NRM-07..09, FR-CON-08..09, FR-TKT-09, FR-POL-09, NFR-18.
- Coverage gap analysis of the vendor connector specs against open-source integration platforms, with 192 vendor gaps and 25 platform-level gaps (`docs/COVERAGE_GAPS.md`).
- Per-vendor API facts and connector specifications for GitHub, GitLab, Bitbucket, Jira, Confluence, Kubernetes, OpenShift, Prisma Cloud, Fortify SSC and on Demand, Invicti, Mend, Qualys, Tenable, and Nessus (`docs/VENDOR_CONNECTORS.md`); `KnowledgeBase` capability and FR-KB-01..03; COMMATRIX F-122..123 and F-226..229.
- ADR-0017..0019 closing decisions D15-D17 (generated connector manifests, first-party in-process connectors, JMESPath extraction in mappers); `OPTIONS.md` section 17.
- Archer GRC (`archer`) API facts, connector specification, and capability scopes in `docs/VENDOR_CONNECTORS.md` section 10, with the summary row and open questions.
- MVP plan defining MVP scope, per-kind done gates, and delivery phases M1..M7 (`docs/MVP.md`).
- ADR-0020 (MVP scope) and ADR-0021 (service stack dependencies) recording the MVP scope and service stack decisions (`docs/adr/`).
- BRD v0.4: decisions D18..D21, FR-COR-01..05, and FR-GRC-01..04.

### Changed

- Local sign-in, registration, recovery, and enterprise SSO remain independently configurable; local authentication and Keycloak SSO can be active together. Browser Origin and cookie handling default to the loopback API origin, while public listeners still require explicit deployment configuration.
- Connection CRUD, credential resolution, runtime operations, actions, sync, webhooks, notifications, ticket routes, exception convergence, source archives, and MCP sessions now require and preserve durable personal owner identity; legacy ownerless execution fails closed.
- MCP accepts only a fresh single-use `icuhub-mcp` grant token on every request; personal REST and background work have no service-account or global owner fallback. Consumer account reauthorization supersedes the previous active grant and revokes its tokens.
- Real vendor HTTP uses direct DNS-pinned egress. Forward-proxy configuration fails closed because remote proxy DNS cannot provide the required address pinning; NetworkPolicy remains a separate required layer.
- Connector credentials are submitted separately from validated configuration, and connection ownership and credential binding are immutable after creation.

- Legacy Netsparker desktop/cloud XML profiles and their acceptance prerequisites are removed from scope. `GAP-INVICTI-001` now covers only current Invicti Standard XML; historical Netsparker parser citations remain research evidence, not supported profiles.
- Coverage matrices now reflect generated manifests and current offline tests for GitHub, GitLab, Jira, OpenShift, Prisma Cloud, Fortify, Invicti, Mend, and Nessus. Original source-linked gap contracts remain unchanged, and partial or missing capabilities stay explicit.
- Invicti Standard research now cites current official documentation for Standard XML vulnerability-list exports. Native Standard XML remains disabled because no genuine current export or element schema is available for golden parser validation.
- Decisions table in BRD section 18 records outcomes and ADR links; BR-15, FR-RX-01..10, NFR-17, and R10 are withdrawn (ADR-0011) with their IDs reserved.
- COMMATRIX event and secret flows describe Kafka and OpenBao Transit (ADR-0005, ADR-0006).
- CI installs `icuhub-schemas`, compiles `src`, `packages`, and `tools`, and runs the license check.
- HLD: ingestion capabilities are stream declarations driven by the sync engine; write and destructive operations are plan/apply actions; the `cursor` table is replaced by `stream_state`, with `target`, `sync_run`, `raw_batch`, `quarantine_item`, and `action_plan` added.
- ROADMAP P2, P3, P4, P5, and P10 carry the connector framework tasks and tests; connector guide checklist follows the framework.
- Scheduler, manual, webhook, and post-remediation sync triggers share one active job per durable stream state; OCSF persistence omits optional null fields to match schema golden serialization.
- Ticket creation uses strict `route_key` correlation for Jira and configured logical fields plus natural-key correlation for Archer.

### Fixed

- Migration 0018 corrects the create, lookup, and rotate browser-session functions to return `csrf_hash` as text, allowing successful local authentication to issue and maintain browser sessions without changing existing rows.
- Enterprise and direct negotiated-JSON consent now has an explicit nullable CSRF contract for AILA while local browser consent retains session and double-cookie CSRF validation.
- New and duplicate no-SMTP registrations return the same neutral account-ready response. Duplicate attempts leave the existing credentials, verified state, and ownership unchanged, preventing account enumeration.
- Jira Cloud issue creation now reads the authoritative issue before success and persists the mapper-compatible `issue_id:fields.updated` revision, preventing ICUHUB echo actions and duplicate remediation. A failed post-create read-back is `outcome_unknown`, not a definitive failure.
- Jira OAuth refresh-token rotation reaches durable credential storage before the replacement token is used; persistence failures retain the prior held token and never fall back to memory-only rotation.
- Action leases now renew throughout re-planning and vendor execution. Crash recovery after a vendor write preserves `outcome_unknown`, avoids a duplicate create, and records a digest-verified terminal outcome evidence item.
- Tenant-scoped natural-key action admission now has concurrent replay, conflicting-argument, tenant-isolation, and terminal-state reuse coverage backed by the database uniqueness contract.
- Prisma Cloud alert, RQL, export, remediation, Compute partition, registry scan, incident acknowledgment, collection, runtime audit, and WAAS contracts now fail closed on incomplete or inconsistent evidence. Registry scans require post-send evidence, and source cloud providers and policy types are never invented during mapping.
- Prisma alert count anomalies, failed pages, cross-partition mutation, duplicate-page cycles, and incomplete UVE responses no longer authorize checkpoint completion or absence closure.
- Nessus compliance findings use check-specific identity and fingerprints, and identifier-free severity 1-4 results map to advisory-backed OCSF 2002 rather than detection-only findings.
- Asynchronous actions now reconcile from the approved plan and persisted prior outcome without repeating the vendor write, including accepted-then-failed and bounded-poll paths.
- The runtime license gate now accepts valid MIT-0 metadata and normalizes legacy PSF and PSFL fields to PSF-2.0 without relaxing rejection of unrecognized or restricted licenses.
- OCSF `Resolved` status 4 now drives source resolution, and correlation cases reopen and resolve consistently as source members reappear or leave complete snapshots.
- OCSF 2003 compliance `pass` observations resolve source posture without routing resolved-only cases; Jira or Archer remediation state alone never closes detection.
- Route TLS private keys are removed before raw persistence and remain absent from plans, outcomes, database views, and signed evidence.
- Archer action planning permits only declared authentication and read-only POST endpoints, and cached clients no longer retain the planning facade into apply.
- One-shot test scenarios dispose per-loop database pools before loop shutdown, preventing connection exhaustion across the offline suite.

### Upgrade notes

- Apply migration 0018 through the existing migration path before using local browser sessions; existing rows are preserved. AILA deployments include the compatible subtree and deployment updates.

## [0.0.7] - 2026-12-17 -- Scoped reusable credentials and Jira form metadata

### Added

- Added `GET /v1/credentials`, a metadata-only catalog of reusable credentials limited to the caller's owner scope, active source connections, and selected consumer grant.
- Connection creation now accepts `credential_ids` for existing credential selection and `secret_names` for named inline secret creation.
- Jira Cloud schema metadata now declares conditional access token, API token, and client secret requirements through `x-required-when` for the selected authentication method.

### Changed

- Existing credentials are copied atomically by re-encrypting the source value under a fresh target connection and field binding. Active source ownership and consumer grant selection are enforced during the copy.
- Connection mutation reads and credential-copy source reads now take row locks, serializing conflicting credential and connection changes.

### Upgrade notes

- No database migration is required. Restart the API and workers with matching 0.0.7 code before using reusable credential selection.

## [0.0.6] - 2026-12-17 -- Archer search fallback and durable consent grants

### Added

- Archer connection configuration now accepts `report_ids`, mapping positive level IDs to saved report IDs for empty ad-hoc search fallback, and `private_hosts`, applying exact per-connection private-DNS egress exceptions through the stock runtime.

### Fixed

- Archer SOAP searches now treat missing result elements as empty and parse escaped XML record payloads. Malformed nonempty results still fail closed instead of triggering saved-report fallback.
- Consent approval and code exchange now bind only active, unquarantined, owner-matched personal connections.
- Migration `0015_personal_owner_map_runtime_insert` widens `alembic_version.version_num` to 128 characters before storing its revision, while retaining the least-privilege runtime owner-map insert grant.
- Migration `0016_consent_grant_bindings` persists a pending grant and its selected connection bindings at consent approval, activates that exact grant only during code exchange, and removes unconsumed pending grants during authorization cleanup.

### Upgrade notes

- Stop the API and workers, then run `python -m icuhub migrate --to head` with the migration database role before starting the matching 0.0.6 services. This applies the 0015 version-column widening and the 0016 consent grant lifecycle contract. Do not mix old and new workers across the migration boundary.
- Configure Archer `report_ids` and `private_hosts` in the connection `config` object as described in `README.md`. There is no `ICUHUB_PRIVATE_HOSTS` environment variable.

## [0.0.5] - 2026-12-16 -- atomic personal connection ownership and runtime privileges

### Fixed

- Personal connection creation now writes `personal_connection_owner_map` atomically with the connection and rolls back both on failure.
- Migration `0015_personal_owner_map_runtime_insert` grants `icuhub_app` only the `INSERT` privilege required for owner-map creation; list and delete continue through the connection with foreign-key cascade cleanup.

## [0.0.4] - 2026-12-15 -- loopback testbed and private-CA browser transport

### Changed

- Local account, enterprise browser OIDC endpoint, consumer OAuth issuer, and consumer callback validation now accepts explicit loopback HTTP URLs for testbeds. Non-loopback HTTP URLs remain rejected.
- Negotiated AILA JSON on same-host loopback HTTP across different ports uses `SameSite=Lax` cookies without `Secure`; the non-Secure names omit the Secure-only `__Host-` prefix. Exact-origin credentialed CORS and Origin/CSRF checks are unchanged. Hosted HTML remains `SameSite=Lax`, and same-host HTTPS across ports now uses Lax with `Secure`.
- Cross-site HTTPS AILA JSON retains `SameSite=None; Secure`. Cross-site HTTP browser flows fail with an actionable HTTPS or same-origin/same-site reverse-proxy requirement instead of emitting cookies browsers reject.
- Enterprise OIDC JWKS and token clients honor `SSL_CERT_FILE` and `SSL_CERT_DIR` for private-CA HTTPS while proxy environment use remains disabled. Certificate verification remains enabled.

## [0.0.3] - 2026-12-15 -- anonymous static connector discovery

### Changed

- Static `GET /v1/connectors` and `GET /v1/connectors/{kind}/manifest` requests are anonymously readable so AILA can render the live connector catalog and manifest-driven forms before account linking or reauthorization.
- Personal connections, credentials, secrets, mutations, tokens, vendor enrollment, and operation execution remain authenticated and authorized; anonymous discovery exposes only generated static connector metadata.

## [0.0.2] - 2026-12-15 -- AILA-rendered local account and consent

### Added

- Existing authorization and local-account routes now support credentialed JSON content negotiation and bounded JSON object request bodies for authentication requirements, form capabilities and CSRF, login, signup, verification, recovery, consent, and final registered callback delivery. AILA can render the complete manual flow without hosted HTML navigation or a second credential-verification path.
- Verification and recovery emails target AILA settings with fragment-carried one-time capabilities when an AILA origin is configured; hosted fragment links remain available otherwise.
- D22 and ADR-0023 record the approved exact-origin AILA account and consent integration.

### Changed

- Exact AILA-origin CORS now permits credentials. JSON account and consent POSTs require the configured AILA Origin, while hosted HTML POSTs retain the ICUHUB public-origin requirement.
- Cross-origin AILA JSON responses use `SameSite=None; Secure` for session, CSRF, and form cookies; hosted HTML responses always retain `SameSite=Lax`, including deployments with a cross-origin AILA integration.

## [0.0.1] - 2026-11-05 -- design documents and repository setup

### Added

- Business requirements (`docs/BRD.md`), high-level design (`docs/HLD.md`), and communication matrix (`docs/COMMATRIX.md`).
- Connector guide (`docs/CONNECTOR_GUIDE.md`) and architecture decision records 0001-0003.
- AI coding directives: `AGENTS.md` (canonical), `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.cursor/rules/`, `.claude/commands/`, `.claude/rules/`, `llms.txt`.
- Python project configuration, CI (lint, compile, tests), issue and pull request templates.
