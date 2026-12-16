# OpenShift runtime profile

This document describes the minimal production runtime profile for ICUHUB on OpenShift. The manifests live in `deploy/openshift/` and are applied with Kustomize. The container image is built from the repository `Dockerfile`.

## Components

| Workload | Kind | Command | Notes |
|---|---|---|---|
| `icuhub-api` | Deployment | `python -m icuhub api --host 0.0.0.0 --port 8080` | HTTP on the `http` port (8080), behind the `icuhub-api` Service and edge-TLS Route. Has `/healthz` probes. Mounts evidence keys and optional consumer-OAuth key/client files. |
| `icuhub-worker` | Deployment | `python -m icuhub worker --relay` | Leased Postgres workers and the outbox relay in one long-running process. No ports, no Service, no probes. Mounts the Kafka CA bundle. Each maintenance pass deletes at most 500 expired raw ciphertext batches and retains non-secret tombstone metadata/digests. |
| `icuhub-migrate` | Job | `python -m icuhub migrate --to head` | One-shot upgrade to head (`0015_personal_owner_map_runtime_insert`). Uses a superuser or BYPASSRLS migration role and mounts the OpenBao token because a direct-head migration can cross the 0007 credential rewrap. Populated pre-0006 databases instead use the four sequential optional migration Jobs below. |

The relay is not a CronJob. The worker publishes outbox batches to Kafka from its long-running loop. The profile contains no CronJob.

Shared resources:

- `ServiceAccount icuhub-runtime` with `automountServiceAccountToken: false` and an empty Role. The runtime identity has no Kubernetes API privileges, no SCC grant, and no Route or target-cluster Secret access.
- `icuhub-config` ConfigMap: non-secret settings. Each key maps to a field of `icuhub.settings.Settings`.
- `PodDisruptionBudget icuhub-api` with `minAvailable: 1`.
- NetworkPolicies: `default-deny-all`, plus `allow-api-ingress-from-router`, `allow-dns-egress`, `allow-postgres-egress`, `allow-openbao-egress` (API/worker only), `allow-openbao-migration-rewrap-egress` (direct-head/0007 rewrap Jobs only), `allow-kafka-egress` (worker only), and `allow-smtp-egress`.
- `optional/vendor-egress.yaml` is not in the kustomization. Apply it only when the deployment needs vendor egress.
- `optional/oidc-egress.yaml` is not in the kustomization. Replace its documentation-reserved `/32` address with the environment's OIDC issuer address, then apply it before enabling OIDC. It permits only TCP 443 from the API to that single address.

All pods run as non-root under the restricted Pod Security profile, with `readOnlyRootFilesystem`, all capabilities dropped, and `RuntimeDefault` seccomp.

## Personal BYOK and consumer OAuth

Set `ICUHUB_AILA_ORIGIN` to the exact external AILA origin and keep `ICUHUB_PUBLIC_BASE_URL` equal to the
browser-reachable ICUHUB Route origin. Neither value includes `/settings` or another path. The OIDC egress rule must
permit the host in `ICUHUB_OIDC_JWKS_URL`, not merely the issuer host when those differ.

The ConfigMap contains the consumer client ID, display name, issuer, TTLs, file paths, and JSON arrays for exact
redirect URIs and scopes. Replace `REPLACE_WITH_EXACT_ICUHUB_CALLBACK` with AILA's actual ICUHUB OAuth callback before
enabling the flow. Do not put signing-key or client-secret contents in the ConfigMap. Create the API-only Secret from
operator-held files, for example:

```bash
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out consumer-signing-key.pem
openssl rand -base64 48 > aila-client-secret
oc -n icuhub create secret generic icuhub-consumer-oauth \
  --from-file=signing-key.pem=consumer-signing-key.pem \
  --from-file=client-secret=aila-client-secret
```

The consumer private key can instead be P-256 EC. It is distinct from the Ed25519 evidence key. Only the API mounts
`icuhub-consumer-oauth`; the Secret volume is optional solely so the default `ICUHUB_CONSUMER_OAUTH_ENABLED=false`
profile can start. After both files and the exact callback are present, set the flag to `true` and roll the API. Startup
provisions or rotates the confidential client. Setting the flag false later does not revoke grants or unmount routes.

Consumer REST scopes are route-specific: `connections:read`, `operations:execute`, `actions:execute`, and explicitly
granted `connections:manage`. Direct-only findings, approval, policy/ticket-route, sync/report, audit, and user/client
administration surfaces reject delegated tokens regardless of scope. `GET /oauth/authorize` only starts consent;
approval/denial requires `POST /oauth/authorize` with the unchanged request parameters, consent token, and explicit
connection selection.

A direct administrator can disable a whole client with
`POST /v1/admin/consumer/clients/{client_id}/disable`. This revokes all of that client's active grants and outstanding
tokens and records `consumer.client.disable` metadata. Migration 0011 persists each consumer action's initiating grant;
the worker rechecks grant/client/user status, scope, selected connection, current policy, and any required plan-bound
approval before planning and again immediately before the vendor write. Revocation or selection/policy loss yields
`AuthorizationRevoked` without a vendor request.

Apply narrow vendor egress for Jira or GitLab token exchange, refresh, revocation, and resource discovery as well as API
calls. Application-layer private/loopback policy, DNS pinning, and the stock runtime's private-DNS limitation are
documented in `README.md`; NetworkPolicy does not replace that application policy.

## Kafka: TLS and SASL are required

Kafka publishing runs only in the worker. The profile sets `ICUHUB_KAFKA_SECURITY=sasl_ssl`. Plaintext is not a supported profile. The only other accepted value is `ssl`, which keeps TLS without SASL and requires the same CA setup. Do not set `plaintext` for any environment that runs this profile.

Settings used by the worker:

| Setting | Source in this profile |
|---|---|
| `ICUHUB_KAFKA_BOOTSTRAP` | ConfigMap, placeholder broker address |
| `ICUHUB_KAFKA_SECURITY` | ConfigMap, `sasl_ssl` |
| `ICUHUB_KAFKA_CA_FILE` | ConfigMap, `/var/run/icuhub/kafka/ca.pem` |
| `ICUHUB_KAFKA_SASL_MECHANISM` | ConfigMap, `SCRAM-SHA-512` |
| `ICUHUB_KAFKA_SASL_USERNAME_REF` | ConfigMap, `file:/var/run/icuhub/kafka-sasl/username` |
| `ICUHUB_KAFKA_SASL_PASSWORD_REF` | ConfigMap, `file:/var/run/icuhub/kafka-sasl/password` |

The worker accepts only two SecretRef forms: `env:NAME` or `file:/absolute/path`. Any other form is rejected before the broker starts. This profile uses `file:` because the credentials come from mounted Secret files. The SASL username and password are never stored as literal values in the ConfigMap. The CA bundle is mounted read-only from the `icuhub-kafka-ca` Secret, key `ca.pem`, at `/var/run/icuhub/kafka/`. The SASL credentials are mounted read-only from the `icuhub-kafka-sasl` Secret, keys `username` and `password`, at `/var/run/icuhub/kafka-sasl/`. Both Secrets are mounted by the worker only.

NetworkPolicy `allow-kafka-egress` selects `app.kubernetes.io/component: worker` and allows TCP 9092 to the broker namespace. The API has no Kafka egress.

## Target-cluster access

Connector credentials for target clusters are separate from the runtime identity. The runtime ServiceAccount has no RBAC and disables token automount, so the Kubernetes connector cannot use the in-cluster service account token. `in_cluster` reads `/var/run/secrets/kubernetes.io/serviceaccount/token`, which is absent in this profile. Configure target-cluster access with one of:

- `bearer_token` as a SecretRef, or `bearer_file` if the file is provisioned by an operator-controlled mount, or
- `kubeconfig` as a SecretRef, with `kubeconfig_context` if needed.

Do not grant the runtime ServiceAccount any Role, RoleBinding, SCC, Route, or Secret permission for target clusters.

## Database roles

Two database URLs are used, from two Secrets:

- `icuhub-runtime-db`, key `database-url`: the least-privilege runtime role. Mounted as `ICUHUB_DATABASE_URL` in the API and worker.
- `icuhub-migrate-db`, key `database-url`: a separate migration role. Mounted only in migration Jobs. Migrations 0008..0012 explicitly require this role to be a superuser or have `BYPASSRLS`; ordinary table ownership is insufficient.

The direct-head `icuhub-migrate` Job and dedicated `icuhub-migrate-rewrap` Job mount the OpenBao token at the same
path as API/worker because both can cross migration 0007. They carry `app.kubernetes.io/rewrap-credentials: "true"`,
which is the only migration capability selected by `allow-openbao-migration-rewrap-egress`. The expand, owner-map, and
finalize Jobs mount no OpenBao token and receive no OpenBao egress. No migration Job mounts evidence or consumer OAuth
keys. All Jobs run with `automountServiceAccountToken: false`. For a populated pre-0006 database, never run the
head-only Job before the sequential expand, explicit owner-map, rewrap, and quarantine-inspection stages below.

## Secrets expected in the namespace

The repository defines no Secret objects. The operator creates these before apply:

| Secret | Keys | Mounted by | Mode |
|---|---|---|---|
| `icuhub-runtime-db` | `database-url` | API, worker (env) | env |
| `icuhub-migrate-db` | `database-url` | migrate Job (env) | env |
| `icuhub-openbao` | `openbao-token` | API, worker, and only the direct-head/0007 rewrap migration Jobs at `/var/run/icuhub/runtime` | 0440 |
| `icuhub-evidence-keys` | `signing-key.pem`, `verification-key.pem` | API only at `/var/run/icuhub/evidence` | 0440 |
| `icuhub-consumer-oauth` | `signing-key.pem`, `client-secret` | API only at `/var/run/icuhub/consumer`; optional volume until consumer OAuth is enabled | 0440 |
| `icuhub-kafka-ca` | `ca.pem` | worker only at `/var/run/icuhub/kafka` | 0440 |
| `icuhub-kafka-sasl` | `username`, `password` | worker only at `/var/run/icuhub/kafka-sasl` | 0440 |

For staged legacy migration, the separately created `icuhub-personal-owner-map` ConfigMap holds only the reviewed,
non-secret `owners.json` documented in `README.md`. It contains no credentials or tokens and is mounted read-only only
by `icuhub-map-owners`.

Secret volumes use `defaultMode: 288` (0440), which is group-read for the `fsGroup` assigned by the restricted SCC. Only the file KEK provider checks file modes.

## Placeholders to replace

Replace environment-specific placeholders before apply. Consumer OAuth values must be finalized before that flow is enabled:

- Namespace `icuhub` (`namespace.yaml`, `kustomization.yaml`). Replace it consistently if the environment uses another namespace.
- Image `registry.example.com/icuhub/icuhub` and the digest `sha256:000...000` in `kustomization.yaml`. Set the digest of the image built from this repository.
- Hostnames: `icuhub.apps.example.com` (`ICUHUB_PUBLIC_BASE_URL`, Route, consumer issuer), `aila.apps.example.com` (`ICUHUB_AILA_ORIGIN` and exact consumer callback), `sso.example.com` (OIDC), `openbao.openbao.svc.cluster.local`, `kafka.kafka.svc.cluster.local:9092`, `smtp.smtp.svc.cluster.local`.
- `REPLACE_WITH_EXACT_ICUHUB_CALLBACK` in `ICUHUB_CONSUMER_OAUTH_CLIENT_REDIRECT_URIS`. Use the actual AILA callback and retain JSON-array syntax. Redirect matching is exact.
- OIDC JWKS address `192.0.2.10/32` in `optional/oidc-egress.yaml`. The placeholder is documentation-reserved and intentionally unusable; replace it with the resolved destination for `ICUHUB_OIDC_JWKS_URL` before applying that optional policy.
- The `icuhub-kafka-sasl` and `icuhub-kafka-ca` Secret contents, which the operator supplies from the Kafka cluster.

## Apply procedure

1. Build the image: `docker build -t icuhub:<tag> .`, push it, and put its digest in `kustomization.yaml`.
2. Create the namespace-scoped Secrets listed above. `icuhub-consumer-oauth` can be deferred only while consumer OAuth remains disabled.
3. Validate: `oc apply --dry-run=server -k deploy/openshift`.
4. If OIDC is enabled, replace the OIDC egress placeholder with the actual JWKS destination and apply `deploy/openshift/optional/oidc-egress.yaml`. Apply `vendor-egress.yaml` only after replacing its placeholder with narrow targets that include required OAuth token/refresh/revocation and API endpoints.
5. Migrate before starting matching API/worker versions. Never apply `deploy/openshift/optional/migration/` as a
   directory: its Jobs must run serially, with a successful wait and the required inspection between stages.

   - For a fresh database, or one already past the staged 0007 inspection, use only the direct-head Job:

     ```bash
     oc -n icuhub delete job icuhub-migrate --ignore-not-found
     oc apply -f deploy/openshift/migration-job.yaml
     oc -n icuhub wait --for=condition=complete job/icuhub-migrate --timeout=900s
     ```

   - For a populated pre-0006 database, stop API/workers, take a restorable backup, prepare the reviewed non-secret
     `owners.json` from `README.md`, and run each supplied Job separately:

     ```bash
     oc apply -f deploy/openshift/optional/migration/0006-expand-job.yaml
     oc -n icuhub wait --for=condition=complete job/icuhub-migrate-expand --timeout=900s

     oc -n icuhub create configmap icuhub-personal-owner-map --from-file=owners.json
     oc apply -f deploy/openshift/optional/migration/0006-owner-map-job.yaml
     oc -n icuhub wait --for=condition=complete job/icuhub-map-owners --timeout=900s

     oc apply -f deploy/openshift/optional/migration/0007-rewrap-job.yaml
     oc -n icuhub wait --for=condition=complete job/icuhub-migrate-rewrap --timeout=900s
     ```

     Stop after 0007. Using the migration role, verify intended owners, credential connection/field bindings, and
     `aad_version=2`; inspect every connection/credential quarantine reason. Any non-NULL reason is a stop condition.
     Only after that review succeeds, finalize through 0015:

     ```bash
     oc apply -f deploy/openshift/optional/migration/head-finalize-job.yaml
     oc -n icuhub wait --for=condition=complete job/icuhub-migrate-finalize --timeout=900s
     ```
6. Apply the profile: `oc apply -k deploy/openshift`. If enabling consumer OAuth, replace its callback placeholder, set `ICUHUB_CONSUMER_OAUTH_ENABLED=true`, and roll the API after migration 0009 is present. Vendor OAuth enrollment also requires migration 0010.
7. Confirm the API `/healthz` probes pass and the worker logs show the relay running with the Kafka settings accepted. Confirm `GET /.well-known/jwks.json` exposes only the configured consumer public key when consumer OAuth is configured.

## Live-only checks

The static tests in `tests/test_openshift_runtime.py` cannot verify these. Check them against a real cluster:

- The worker connects to Kafka over TLS with SASL and publishes an outbox batch.
- Kafka SASL `file:` references resolve through the worker system-secret resolver, and the runtime database URL comes from the mounted `icuhub-runtime-db` Secret. Neither value uses the tenant credential broker.
- The OpenBao token and KEK operations succeed from the API and worker. A direct-head migration can cross 0007 and
  receives rewrap capability; in a staged migration only `icuhub-migrate-rewrap` receives it. Expand, owner-map, and
  finalize must fail closed if asked to use unavailable OpenBao access. A populated 0007 rehearsal proves legacy
  credentials still resolve only with their mapped owner/connection/field binding.
- The appropriate migration Jobs complete serially and the database reaches revision `0015_personal_owner_map_runtime_insert`. A
  legacy migration rehearsal also proves the explicit owner map, quarantine review, and backup restoration; a populated
  AAD v2 backfill is not downgraded across 0007.
- Worker maintenance expires raw payloads by the database clock, deletes no more than 500 per pass, leaves signed-export
  tombstone metadata/digests verifiable offline, and causes expired replay/import/webhook attempts to fail before
  decryption. These are live database checks, not proof that deleted ciphertext remains recoverable.
- NetworkPolicies allow the required paths and deny the others. With the environment-specific OIDC policy applied, the API can fetch the configured JWKS document. A live OIDC user can bootstrap and manage only personal connections.
- Consumer authorization uses GET only to begin and POST for approval/denial; code exchange, renewal, single-use replay
  rejection, grant revocation, and signing-key rotation are checked with the actual AILA client and HTTPS callback.
  These checks are not vendor acceptance.
- A read-only delegated token cannot mutate or execute; delegated tokens cannot access direct-only findings, approvals,
  or administration. Whole-client disable revokes every client grant/token and writes audit metadata. A queued consumer
  action whose grant, client/user, selection, scope, or policy authorization is revoked before apply becomes
  `AuthorizationRevoked` and produces no vendor request.
- Jira or GitLab live OAuth acceptance remains vendor-specific and includes real consent, callback, accessible-resource/instance binding, refresh rotation, revocation, denied scopes, and reduced permissions.
- The restricted SCC admits the pods with the `fsGroup` used for 0440 Secret files.
