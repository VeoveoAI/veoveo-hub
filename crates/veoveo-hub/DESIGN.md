# Veoveo Hub

The Hub is the MCP entry point of a Veoveo installation. It authenticates
callers, admits MCP servers that register themselves, authorizes every request with
the installation's roles over the permissions each server declares, and forwards the
request with a fresh access token that names the caller and the permissions granted.
Neither its code nor its configuration names a server.

## Standards And Protocols

| Standard | Profile |
|---|---|
| MCP `2026-07-28`, Streamable HTTP | One endpoint per profile at `/mcp/{profile}`, aggregating tools, resources, resource templates, prompts, completions, Tasks and resource subscriptions of registered servers. `server/discover` lists `2026-07-28` as the only version, and another version is refused with `-32022`. The `resources.subscribe` capability declares `resourceSubscriptions` on `subscriptions/listen`; `resources/subscribe` and `resources/unsubscribe` are no methods of that version and answer `-32601` |
| MCP Skills extension `io.modelcontextprotocol/skills`, SEP-2640, and the Agent Skills format | `skills/list` and `skills/get` return the embedded and caller-scoped skills of the servers a caller reaches. A Computer's own client also discovers the installation's skills. `resources/read` returns authored files at their provider's addresses. Each manifest lists every file. The extension omits `directoryRead` and the `"dynamic"` manifest form. See [skills](#skills) |
| MCP Apps `2026-01-26`, extension `io.modelcontextprotocol/ui` | A server's Apps live under `ui://{slug}/`; `_meta.ui.resourceUri` keeps its value. The Hub is the installation's web host of Apps, with the sandbox proxy on its own origin; see [Apps host](#apps-host) |
| HTML iframe `sandbox` and Content Security Policy Level 3 | An App runs in an `allow-scripts` frame without `allow-same-origin`, under the policy the Hub builds from its declaration; see [Apps host](#apps-host) |
| [Server registration protocol](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/2ae51d84ae066f0de12f285aa662da9c15b79e4f/crates/veoveo-hub-sdk/src/registration/DESIGN.md) | RFC 7591 registration, RFC 7592 read, update and delete, RFC 8414 discovery, software statements under RFC 7523 claim rules, and the `veoveo_*` client metadata members |
| JWT access tokens, RFC 9068, with RFC 9396 and RFC 8693 `act` | The identity forwarded to a server, issued by the SDK's `HubInternalTokenIssuer`; a call another server made names that server as the prior actor |
| OAuth 2.0 Token Exchange, RFC 8693, with RFC 9396 token requests | `/oauth/token` with the `urn:ietf:params:oauth:grant-type:token-exchange` grant, for registered servers that declare uses; profile in [calls between servers](#calls-between-servers) |
| OAuth 2.0, RFC 6749, and RFC 7523 | The hosted authorization server; see [token and session authority](src/auth/DESIGN.md) |
| Authorization server metadata, RFC 8414 | `/.well-known/oauth-authorization-server` for the Hub's issuer and `/.well-known/oauth-authorization-server/oauth` for the hosted authorization server; each names its `jwks_uri`, and `response_types_supported`, `grant_types_supported` and `token_endpoint_auth_methods_supported` are always present because §2 gives an absent member a default |
| OpenID Connect Discovery 1.0 metadata location, by RFC 8414 §5 | The hosted authorization server's RFC 8414 metadata also at `/oauth/.well-known/openid-configuration`, for discovery clients that read the issuer and `jwks_uri` there. The Hub issues no ID tokens at that issuer and claims no OpenID Provider conformance |
| JWK Set, RFC 7517, and JWK Thumbprint, RFC 7638 | `/jwks.json` and `/oauth/jwks.json`, served as `application/jwk-set+json`: public ML-DSA-87 keys as RFC 9964 `AKP` JWKs, whose `kid` is the RFC 7638 thumbprint |
| Protected resource metadata, RFC 9728 | `/.well-known/oauth-protected-resource/mcp/{profile}` |
| Problem details, RFC 9457 | HTTP API errors outside OAuth endpoints, typed `https://veoveo.ai/problems/<code>` |
| gRPC over HTTP/2, Lore's `epic_urc.UrcAuthApi` | `LookupUserPermissions` only, on the Hub's own listener, for Lore's repository listing; see [repository listing](#repository-listing) |
| gRPC over HTTP/2, Lore's `ucs.auth.RebacApi` | `CreateResource` and `DeleteResource`, on the Hub's own listener, for the repositories Lore creates and deletes; see [repositories Lore creates and deletes](#repositories-lore-creates-and-deletes) |
| TLS 1.3 | Every connection the Hub makes or serves uses the SDK's [TLS profile](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/DESIGN.md#tls-profile), which the binary installs at startup: `TLS_AES_256_GCM_SHA384` with `MLKEM1024`, then `X25519MLKEM768`, then `secp384r1`; sqlx's own provider offers the hybrid to PostgreSQL |
| PostgreSQL 19 through sqlx 0.9.1 | The installation database: core's kernel schemas, then the Hub's own `hub` schema, applied at startup; `LISTEN` on the `hub` channel for registration changes; one login role per registration. A database per data environment in the same instance, with core's kernel schemas |
| OpenTelemetry | `service.name` is `veoveo-hub` |
| Veoveo installation configuration | `HubControlPlane` in `src/control_plane.rs`, read as JSON |
| [Veoveo audit envelope](https://github.com/VeoveoAI/veoveo-core/blob/9be8fac678163aae5cc76b87987282f739d5c2bc/platform/audit/contract/DESIGN.md), after NIST SP 800-53 Rev. 5 AU-3 and mapped to OCSF 1.9 | Records name owner-declared classes, each with its OCSF class and activity: the SDK's `mcp.*` classes, core's `task.*` and `audit.*` classes, and the Hub's `hub.*` classes. The Hub's records carry its own reason codes and name targets by URI |
| [Veoveo usage ledger](https://github.com/VeoveoAI/veoveo-core/blob/9be8fac678163aae5cc76b87987282f739d5c2bc/platform/usage/DESIGN.md), after FOCUS 1.4 with ISO 4217 currencies | The Hub prepares the ledger's monthly partitions and serves daily totals across servers |

## Execution Composition And Deployment Identity

There are no named environments. The live control plane's `execution` section holds
only `baseBranch`; routing comes from registrations and each principal's selection.

RFC 7591 metadata carries a deployment ID. A deployment registers either with the
installation's registration secret under the key its logical namespace is pinned
to, or as an instance with the registration token the Hub created for it, and
receives the namespace's explicit `shared_logical_schema` storage binding. Shared
schema is an explicit data binding, not owner isolation. A registration of a
namespace deployment with new metadata, under the pinned key, replaces its contract,
endpoint and storage, and an instance's every registration replaces them, key
included. Registrations and health remain independent per deployment.

Ordinary registration locks its deployment row before reading and comparing the
stored metadata; instance replacement obtains the same row lock through its
upsert. Both retain the lock through replacement or replica admission and commit,
serializing their effects per deployment, including a same-metadata replica's
admission. Instance registration and removal first lock the existing instance row,
including before the first registration creates a deployment row. Registration holds
that lock through admission and commit; removal holds it before taking the snapshot
of registrations to delete and through instance deletion and commit. An initial token
read does not keep a removed instance alive: when registration reaches that lock after
deletion, it returns the existing invalid-token outcome. Admission records the
authenticated arrival for that launch and client in the same transaction as the
registration and its login. If the binding fails, admission rolls back. A registration
which commits first succeeds even when removal subsequently deletes its row and login
before the response arrives. Exercise both orderings under contention and verify
that removal leaves no login, registration or route. Lock order is instance, then deployment when written, then
registration. Ordinary registration and per-client updates retain their deployment
then registration order and do not take an instance lock inside those transactions.
This ordering does not impose global equality on RFC 7592 per-client metadata.

An RFC 7592 metadata update takes the deployment lock before updating its client
registration, matching registration replacement's lock order. If the registration
write finds no row because the previously read registration was superseded, the
transaction rolls back its pending deployment change and completes as a no-op.
Ordinary SQL constraints and failures still propagate. Updating an existing client
continues to change only that registration and its deployment, not every replica.

Registering is serving: no enrollment step publishes a deployment. A slug with no
instances routes to its deployment that has registrations. When several deployments
of one slug have them, the newest registration whose process lives wins: the others
are set aside, not made unavailable, so moving to a new deployment needs no gap. A
registration is dead once housekeeping has set its `orphaned_at` (its login holds no
live kernel instance), so a slug whose newest deployment ended routes to a live older
one at once instead of failing for the grace period. Setting or clearing that mark
notifies the `hub` channel (migration `0027`), so every replica follows it; Hub
probes nothing else. When every deployment of a slug is orphaned, the newest still
routes, and its requests fail as before until the grace period removes its
registration or a process registers it again. Each replica logs one
WARN naming the slug, the deployment it routes to and the ones it set aside, and
logs again only when that changes, with an INFO once one deployment remains. Our
redeploys keep their deployment ID, so this happens only when a new deployment
replaces an old one.

Each authenticated stateless MCP operation routes on its own; a client selects
nothing, and the retired `veoveo-environment` header is ignored. The resource URL
stays `/mcp/{profile}`. The Hub resolves and retains the SDK's canonical immutable
composition (`formatVersion` 2, from slug to deployment) once, then selects exact
registered deployments for all surfaces. Signed downstream context keeps this same
capture while the target deployment changes per hop. Descriptor caches and catalog
continuation are scoped to that composition; a continuation from another composition
is refused. Domain collection cursors remain owned by their servers. HTTP pools use
deployment plus endpoint. Publication hints complete existing listens normally,
requiring native re-listen and current admission instead of silently keeping a stale
selection alive.

Each authenticated principal's selection, `hub.selection`, names a branch per server.
Each server that has registered instances, or that the selection names, routes to the
instance of the selected branch, or else of the configured `execution.baseBranch`,
instead of its registered deployment. When that instance is missing, when several
instances serve that branch, or when no base branch is configured, the component is
`unavailable`, never another branch or the server's other deployment, and a tool call to
that server answers with the cause. A server whose selected branch is
[linked](#linked-repositories) routes to the runners of that branch instead, one per
link, as the catalog lists them: the composition's `runners` component names each link's
runner, so a captured composition keeps routing each link where it did. A branch with
both an instance and runners is unavailable, as one with two instances is. `PUT
/selection/{profile}/{server}` with `{"branch": "…"}` and `DELETE` of the same path
change the caller's own selection and nothing else, so authentication is their only
check; a delegated caller changes the selection of the principal it carries. Each change
notifies the `hub` channel with the principal. Every replica completes that
principal's open MCP listens with a list-changed hint. The browser host uses
the same signal to recheck Home and Catalog admission.

For a fresh MCP admission, observe selection changes before resolving the
principal's routing. Recheck the admitted generation and any pending
selection notice after the required discovery audit commits. A changed
generation, a matching switch or a lost notice withholds the obsolete list
and requires a new request. Another person's switch leaves it usable.
An operation with an existing execution capture keeps that composition.
Only discovery replies use this final check. Tool and Task receipts must
still reach their caller. Exercise a switch during the audit wait, a
publication, a lagging receiver and an independent principal.

Tasks persist exact deployment and composition before the projected response.
A native retry of the same Task preserves its first capture. Later reads, changes,
cancellation, delegated work and re-listened Task filters use that capture while
checking current component/data policy, so a newer registration or a selection change
cannot retarget retained work. Current native destination bindings remain
authoritative: old bindings must be retained while work drains; explicit withdrawal
makes that work unavailable and is never undone from historical provenance. Core's
independent Task deployment affinity prevents same-namespace workers sharing a schema
from claiming or recovering one another's work. Migration `0026` drops the
environment columns of `hub.execution_composition` and `hub.task_route` and removes
their rows, whose version 1 records no longer read.

This boundary does not build or run deployments; routing inputs enter through
registrations, instance registrations and selection. Public provider callbacks need their own
deployment-qualified ingress proof; MCP routing alone does not establish it.

## Process

`veoveo-hub serve` starts in this order:

1. Connect to PostgreSQL with `VEOVEO_DATABASE_URL` and `VEOVEO_DATABASE_PASSWORD`,
   waiting up to `VEOVEO_DATABASE_WAIT_SECONDS` for the database to accept the login.
2. Apply pending kernel migrations, then the Hub's own migrations of the `hub`
   schema, whose history is `hub._sqlx_migrations`. Replicas starting together
   wait on the migrators' locks.
3. Record the audit classes the Hub writes in `audit.detail_type`, before its first
   audit record. Repeating a declaration changes nothing.
4. Load and admit the active database revision. `VEOVEO_CONFIG` seeds only an empty
   installation; restarting never republishes a stale seed over live changes.
   A concurrent bootstrap adopts the winning active revision. To deliberately
   replace installation configuration, use trusted `import-control-plane` while
   the hosted process is stopped; routine changes use the live administrative API.
5. Load registrations and start the native registration and active-control-revision
   listeners, retention and housekeeping loops, then listen: on the socket the process
   that started the Hub passed it, by sd_listen_fds(3)'s protocol, or else on
   `VEOVEO_LISTEN_ADDRESS`. The listener speaks HTTP/1.1 and cleartext HTTP/2 (prior
   knowledge), which gRPC needs. With Apps configured, the Hub also listens on
   `VEOVEO_APPS_LISTEN_ADDRESS` for the [sandbox proxy](#apps-host).
   Active revisions emit kernel notifications only after commit; each replica also
   reconciles on initial subscription and reconnection.

While it serves, the Hub holds a kernel instance of its own on the owner's login,
and it claims no Task work. When a lost connection ends the Hub's database sessions, its pools open new
connections, the registration listener reconnects and reloads every registration, and
core's instance takes its lock back on a new connection, so the Hub keeps serving
without a restart.

The Hub connects as the installation owner, a role that owns the databases and has
`CREATEROLE` and `CREATEDB`, because it applies the kernel and Hub migrations, creates
each registration's login and creates each data environment's database. The other commands are `validate`, `resolve-secret`, `audit` and
`generate-local-installation`; `audit` reads the same database settings.

| Variable | Meaning |
|---|---|
| `VEOVEO_LISTEN_ADDRESS` | Socket address, `127.0.0.1:8080` by default |
| `LISTEN_FDS`, `LISTEN_PID` | A listening socket passed at file descriptor 3 (`LISTEN_FDS=1`, and `LISTEN_PID`, when set, naming the Hub's process), on which the Hub listens instead of `VEOVEO_LISTEN_ADDRESS` |
| `VEOVEO_ISSUER` | The Hub's public origin: its RFC 8414 issuer, the `iss` of forwarded tokens and the base of every URL it announces |
| `VEOVEO_CONFIG` | Installation configuration file |
| `VEOVEO_DATABASE_URL`, `VEOVEO_DATABASE_PASSWORD` | The installation database as a `postgres://` URL naming host, database and user, and the user's password |
| `VEOVEO_DATABASE_WAIT_SECONDS` | How long startup waits for the database, 60 seconds by default |
| `VEOVEO_SERVER_DATABASE_URL` | The database URL registration grants name, when servers reach it at another address; by default the Hub's own URL without its user |
| `VEOVEO_REGISTRATION_GRACE_SECONDS` | How long a registration may go without a live process before the Hub removes it, 60 seconds by default |
| `VEOVEO_FORWARDED_TOKEN_KEY_B64` | ML-DSA-87 PKCS#8 key that signs forwarded tokens |
| `VEOVEO_FORWARDED_TOKEN_VERIFICATION_KEY_B64` | Optional ML-DSA-87 PKCS#8 key whose public half is published beside the signing key's and which never signs; the Hub keeps only that public half |
| `VEOVEO_REFRESH_DELIVERY_KEY_B64` | 32-byte AES-256-GCM key for refresh successor envelopes |
| `VEOVEO_AUDIT_SIGNING_KEY_B64`, `VEOVEO_AUDIT_RETENTION_DAYS`, `VEOVEO_AUDIT_EXPORT_CONFIG` | Audit sealing with the 32-byte ML-DSA-87 seed, retention and export |
| `VEOVEO_AUDIT_VIEWER_APP` | Exact MCP App URI trusted for the [browser audit reader](src/bin/hub/admin/console/audit/DESIGN.md). Unset leaves audit readers on OAuth scope admission alone. |
| `VEOVEO_ALLOW_LOOPBACK_HOSTS` | Accept loopback `Host` headers beside the issuer's host |
| `VEOVEO_APPS_SANDBOX_ORIGIN` | Optional: the public origin of the Apps sandbox proxy, such as `https://sandbox.apps.veoveo.example`; without it the Hub hosts no App ([Apps host](#apps-host)) |
| `VEOVEO_APPS_LISTEN_ADDRESS` | The socket address of the Apps listener, which serves the sandbox proxy, servers' app origins and the content domain, `127.0.0.1:8081` by default; bound only with `VEOVEO_APPS_SANDBOX_ORIGIN` |
| `VEOVEO_CONTENT_ORIGIN` | Optional: the [content domain](#content-domain) as an origin, such as `https://veoveo-content.example.net`; needs the Apps listener. Without it `/view/` answers 404 |
| `VEOVEO_FILE_VIEWER_PATH` | Where the `file-viewer` image is mounted, `/opt/veoveo/file-viewer` by default |
| `VEOVEO_APPS_LISTENS_PER_SESSION` | The most open live-resource listens of one browser session on a replica, 8 by default ([live resources](#live-resources)) |

The configuration's `secrets` section names the remaining secrets, such as the
registration secret and the hosted authorization server's signing key, by
environment variable. The process also reads a `.env` file in its working directory.

## Logging

An expected, planned unavailability logs at INFO, or at WARN where an operator should
notice it, and never at ERROR; ERROR is for failures. The HTTP trace layer logs every
server error response as a failure, except one the Hub answers on purpose and marks
expected (`http::expected`), whose cause the code that answers it logs once, at the
level the cause deserves.

- **The Computer proxy.** A request the proxy cannot forward gets its own `503`,
  marked expected, and one line, `Computer request answered unavailable`, with the
  Computer and the reason. It logs INFO when the owner's admission ended, or when the
  Hub's record shows a replacement running or the sandbox missing, starting, stopping,
  stopped or being deleted; WARN when forwarding capacity is exhausted, the Computer
  needs its owner (its last replacement failed, its sandbox is in error, or the Hub can
  no longer serve it safely) or its ready sandbox does not answer; ERROR when the Hub
  cannot read the Computer's state or the gateway refuses the Hub's authentication or
  configuration. A cause the forwarding error names decides first; otherwise the Hub
  observes the Computer after the failure.
- **Registered servers.** A server's connection that closes, as when its sandbox is
  replaced, is a reconnect: discovery and idempotent requests retry once on new
  connections ([Upstream Transport](#upstream-transport)), each logging one WARN that
  names the server and the transport error. A transport error names each of its causes
  after the request, such as a refused, reset or closed connection, in the log and in
  the refusal alike.

## Configuration

The installation configuration holds identity providers, the hosted authorization
server, profiles, OAuth clients, tenants, policy rules for the Hub's own actions, and
two sections for registered servers:

- `authorization`: roles that select permissions by access kind and risk, grants of
  roles to groups or principals, exact default billed read permissions for signed-in
  people, and overrides that add a risk to or deny a permission;
- `registration`: the secret reference of the registration secret.

`generate-local-installation` writes a complete local installation: the
configuration, its secrets, and two client-credentials callers, `acceptance-member`
and `acceptance-admin`, that hold the `member` and `admin` roles.

## Server Registration

`src/registration` implements the [server registration
protocol](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/2ae51d84ae066f0de12f285aa662da9c15b79e4f/crates/veoveo-hub-sdk/src/registration/DESIGN.md)
at `/oauth/register` and `/oauth/register/{client_id}`. Admission follows the
protocol's order: the initial access token, the request body, `ClientMetadata::check`,
then the software statement against the pinned key and the endpoint URL. The slug
`hub` names the Hub's own schema and is refused with `invalid_client_metadata`, and so
is `sandbox`, which names the origin of the [Apps sandbox proxy](#apps-host). An
initial access token whose digest names an instance registers that instance; any
other token must be the installation's registration secret.

| Table in the `hub` schema | Holds |
|---|---|
| `namespace_claim` | One row per slug: the RFC 7638 thumbprint of the pinned key |
| `instance` | One row per instance: its deployment ID, the Lore repository and branch it serves, one instance per pair, the SHA-256 digest of its registration token, the database its server registers into, and what the Hub records about its factory sandbox: the latest pusher, the revision it last applied, when its server last registered or resumed, its last failed step, the capacity warning of its creation, and the SHA-256 digest of its client's secret |
| `deployment` | One row per deployment: its slug, metadata and storage binding |
| `registration` | One row per registration: client identifier, deployment, metadata, software statement, SHA-256 digest of the registration access token, its login, and `orphaned_at`, when housekeeping found that login without a live process, which is NULL while it holds one |

One transaction registers a server: it claims the namespace on the slug's first
registration, or finds it pinned to the same key, calls `kernel.ensure_server` for the
server's group role `server_<schema>` and its schema, creates the registration's login
with `kernel.create_server_login`, and inserts the registration row. A namespace pinned
to another key is refused with `unapproved_software_statement`. A registration naming a
deployment registered before with other metadata replaces it in the same transaction,
as an instance's registration does: it writes the deployment's slug, metadata and
storage binding, and removes the deployment's registrations with their logins. When
the deployment belonged to another slug, that slug's namespace must be pinned to the
same key. A registration with the deployment's own metadata adds a replica beside
the others. The login is
`<schema>_<suffix>`, where the suffix is the last 14 hexadecimal digits of the client
identifier, and its password is 256 random bits. The response grants the login as
`veoveo_database`: `VEOVEO_SERVER_DATABASE_URL`, or the Hub's own URL without its
user, with the login and its password. The Hub keeps only the login's name.

A registration whose metadata declares surfaces, the SDK's `veoveo_surfaces`, is told
where the Hub serves them. A server that declares a public route gets
`veoveo_public_base`, `{issuer origin}/instances/{deployment}/{slug}`: the deployment
names the instance, so two branches of one server have different bases, and a branch
keeps its base across pushes because its instance keeps its deployment
([public routes](#public-routes)). A server that declares an app origin gets
`veoveo_app_origin`, `{slug}.{apps domain}` with the sandbox origin's scheme and port
([app origins](#app-origins)); a registration or update that declares one is refused
with `invalid_client_metadata` when the installation hosts no Apps or the slug is not a
DNS label. The response is checked before anything is stored.

An instance is one branch of a server repository, served from its own sandbox.
`registration::create_instance` gives it a new deployment ID and a random 256-bit
registration token, of which the Hub stores only the digest; the token stays valid
while the instance exists, until `registration::reissue_token` replaces it. Its one check is that the metadata names the instance's
deployment, otherwise `invalid_client_metadata`; the software statement is verified
against the key the metadata presents. It claims no namespace, pins no key, does not
expire and is not used up, so several instances of one slug register at once under
their own keys. They are the branches of one repository: a slug names one server's
schema, permissions and tools, so an instance whose slug a registered instance of
another repository serves is refused with `invalid_client_metadata`, saying so, and
the server that already serves it keeps serving. Every registration with the token replaces the instance's previous
one in one transaction: it writes the deployment's slug, metadata and storage
binding, removes the deployment's registrations and drops their logins, then calls
`kernel.ensure_server`, creates the new login and inserts its row. The existing
instance row is locked before any of these writes, and before creating its server's
role and schema in an external data environment. That external preparation still uses
a separate connection/database: the held installation transaction prevents concurrent
instance removal, but does not make the two databases atomic or roll back external
role/schema work if registration later fails.

### Data Environments

A data environment is the PostgreSQL database the servers of one branch name use, in
the installation's one PostgreSQL instance; `src/data_environment.rs` implements it.
Each instance names its database. Instances of the base branch name the installation
database, which also keeps all of the Hub's own state; there is no environment table,
template or control database. A database name is 1 to 63 bytes of `[a-z0-9_]`, and
any other name is refused.

`ensure_database` connects to the database, creates it as the installation owner,
which then owns it, when the connection reports it missing, and applies core's kernel
migrations to it. A creation that finds the
database created meanwhile, `duplicate_database` or a unique violation of
`pg_database`, counts as done, and the migrator's lock applies the migrations once, so
concurrent callers all succeed. `drop_database_if_unused` drops a database no
instance names with `DROP DATABASE … WITH (FORCE)`, and never the installation
database; the caller deletes the instances' sandboxes first. `FORCE` ends other
logins' sessions only when the owner has the privileges of `pg_signal_backend`.

Registering an instance outside the installation database first calls
`kernel.ensure_server` in its database, on a connection of its own, then runs the
registration transaction above. The grant names that database at the address and
with the settings of the server database URL. Roles belong to the instance, so the
group role and login serve both databases. A server writes the identity rows its
Tasks need itself. The Hub keeps no connection and no `LISTEN` in an environment's
database: Task get, update, cancel and subscriptions go to the instance, and the one
read of Task state, whether a Task still runs before it acts for its caller, opens a
pool of one connection to the database of the Task's deployment for that read.
Registration health reads liveness in the installation database, which does not see
an instance's server in a data environment, so it reports no instance; an instance's
health comes from its factory sandbox.

A data environment's database has core's audit and usage schemas but neither a sealer
nor prepared partitions: the Hub runs the audit sealer and prepares the usage ledger's
monthly partitions only in the installation database. Audit records a server writes
in a data environment therefore stay unsealed and are absent from the Hub's audit
console and exports, its usage records land in the ledger's default partition and are
absent from the Hub's daily totals, and both go with the database when it is dropped.

A server takes its group role, applies its own migrations in its schema and holds a
kernel instance on its login while it serves. An RFC 7592 update keeps the
registration's deployment and slug, and with them its login; another deployment or
slug is refused with `invalid_client_metadata`. Its software statement is verified
against the key the slug's namespace is pinned to, or for an instance against the key
the metadata presents. Changed metadata replaces the registration's and the
deployment's together with its update audit record in one transaction; an unchanged
update writes nothing and records no change; it never extends the registration's
issuance or lifetime. A superseded update whose client row is
already gone rolls back its pending deployment write and records no update.
Reads return the stored statement. A `DELETE` removes the row and drops the login in
one transaction, and the registration access token then answers HTTP 401.

A process can end without deregistering. Every replica's housekeeping loop runs every 5
seconds and writes only when a login's liveness changed. It sets `orphaned_at` on a
registration whose login it first finds without a live kernel instance, clears it when
an instance appears again, and removes the registrations orphaned for longer than
`VEOVEO_REGISTRATION_GRACE_SECONDS`, dropping their logins in the same transaction. It
never marks or removes an instance's registration: OpenShell restarts the instance's
process, and its next registration replaces the previous one. An
installation whose servers keep their instances writes nothing while idle. Each claim,
registration, declaration update, deregistration, removal and replacement appends its
existing `hub.registration` success audit in the same installation transaction as
its domain writes, through core's transactional append. Refused or missing operations
and unchanged updates record no change. Intentional instance removal records
`Deregister` for each registration it ends; expiry records `Expire`, and replacement
records `Replace`. All ended registrations are audited without imposing a count
limit: individual appends or bounded batches use the same transaction. An append
failure rolls back that transaction's registration, namespace, deployment and login
changes; the external data-environment preparation above remains non-atomic.

For an instance, failure to record the launch arrival rolls back the registration,
login and success audit together. Verify this by refusing the arrival write and
checking the stored rows and refreshed routes. A later local reload or response
construction can still fail after commit. Neither that error nor a response sent after concurrent removal
asserts that the registration is still live. Orphan-marker maintenance remains
separate from the transaction that removes expired registrations and audits them.

Every replica listens on the `hub` channel. A row inserted or deleted, or a
metadata change, wakes it to reload the one registration the notification names by
its client identifier. Every reconnection of the listener reloads all of them, because
PostgreSQL does not replay notifications. A change of `orphaned_at` wakes no one. A
replica routes each slug to its newest registration and replaces the catalog only when
the routed set or a declaration changes, so discovery caches stay intact otherwise.
Requests in flight finish on the catalog snapshot they started with. The health of a
server that is not an instance comes from liveness: healthy while the routed
registration's login holds a live instance, degraded from `orphaned_at` until
housekeeping removes it.

### Factory Sandboxes

An instance runs in its factory sandbox, one OpenShell sandbox in the workspace the
`factory` section names; `src/factory` implements it. The Hub creates, restarts,
recreates and deletes the sandbox, records what OpenShell cannot know, and reads the
rest from OpenShell. It runs no command inside a sandbox.

`Factory::apply(repository, branch, push, prepared)` applies one push: the Lore
repository ID, the branch, the revision with its pusher, and the revision's
`openshell/` as the caller read it, a checkout of `openshell/image/` and the text of
`openshell/policy.yaml`. It finds the instance of that repository and branch or
creates it in the branch's data environment: the installation database for the
current `execution.baseBranch`, otherwise `DatabaseName::of_branch`, the branch name's
ASCII letters and digits in lowercase with each other run as one underscore, cut to
fit, an underscore and the first eight hexadecimal digits of the name's SHA-256, at
most 63 bytes. It ensures that database, builds the image through the configured
`image::Build`, BuildKit's `ImageBuilder` unless a test supplies its own, named by the
sandbox, then creates, restarts or recreates the sandbox and records the revision.
Building changes nothing, so a failed build leaves the sandbox and what it serves as
they were. The caller applies the pushes of one instance one at a time.
`Factory::remove(repository, branch)` deletes the instance, if any.

The sandbox is named by the last two groups of the instance's deployment ID, 17
characters within OpenShell's 19 for a routable name. Every creation of an instance's
sandbox first gives the instance a new registration token and replaces its registration
provider, `<sandbox>-registration`, of the configured `registrationProfile` with that
token as `VEOVEO_REGISTRATION_SECRET`: a provider that could not be created, or the
provider of a sandbox that was replaced, leaves no token behind that no sandbox holds.
It likewise gives the instance's own client a new secret and replaces its Lore provider,
`<sandbox>-lore`, of the configured `loreProfile`. The Lore provider has no credential
of its own: the Hub configures the gateway's `oauth2_client_credentials` refresh of
`LORE_ACCESS_TOKEN` with the client, whose identifier is the deployment ID and whose
secret only the gateway keeps; the Hub stores the secret's digest. The sandbox then gets
the pushed image by digest, the factory template's size and driver configuration,
restart policy `always`, both providers, and the installation's base policy with the
network rules of the revision's `openshell/policy.yaml` added; a repository policy that
sets anything else or reuses a base rule's name is refused. It also attaches the
installation's providers that the revision requests in `openshell/providers.yaml`,
`providers:` and a list of at most 16 provider names, each a lowercase DNS label, once,
and that the control plane's `factory.providers` grants to the instance's repository:
each grant names a provider the installation created in the factory workspace, such as
`vv-factory-model`, and the Lore repository IDs it is granted to. Grants can change while
the Hub runs. Hub reads `factory.providers` from the active control
plane at each push it applies, as it reads the live control plane's other sections, so a
published grant, or a withdrawn one, takes effect at the instance's next push without a
restart. The template assignments below also take effect at the next push. The Hub reads
the remaining factory settings when it starts. A request never adds a
policy rule, so a branch gains only what the provider's own endpoints allow. The
instance's status names each requested provider its repository is not granted, as
`ungrantedProviders`, and the sandbox runs without it; a file that is not that form fails
the push at `create`, and a granted provider the workspace does not hold fails the
sandbox's creation. Its environment names
`VEOVEO_DEPLOYMENT_ID`, `LORE_IDENTITY`, `VEOVEO_PUBLIC_BASE_URL`
(`http://<sandbox>.internal:<port>`), `VEOVEO_PORT`, `VEOVEO_HUB_ISSUER` and
`VEOVEO_REVISION`, the revision the Hub applied. Its fixed start command clones
`<loreServer>/<repository>` into `/sandbox/src` when no checkout exists, runs
`lore sync --reset <branch>@$VEOVEO_REVISION` and then `exec ./openshell/run`; the
repository URL and branch are its arguments. So every start, a crash loop's and a
reboot's included, runs the revision the Hub applied: never a later one whose build or
policy the Hub refused, and never an older one the disk still holds. `@LATEST` would not
do: a push moves the branch head before the Hub has built or admitted it, so a start in
a crash loop would sync a revision the Hub may refuse. When Lore does not answer, the
sync does not finish, even for a revision the disk already holds, and its bound ends it.
When Lore answers but refuses, as when the instance's
latest pusher no longer holds a grant, the step fails. Either way the start exits and the
restart policy runs it again, so the instance serves only the revision the Hub applied,
once Lore serves it. Each Lore step runs under `timeout`, which
ends it after 120 seconds, and kills it 10 seconds later if it is still running. The
command then exits, and the restart policy `always` runs it again. So an instance whose
start finds Lore unavailable serves as soon as Lore answers, whatever order the
installation's workloads start in after a reboot, rather than waiting on a request that
is never answered. The image provides `timeout`, as GNU coreutils and BusyBox do. Lore
reads its access token from
`LORE_ACCESS_TOKEN`, the provider's placeholder, which the gateway replaces with the
real token in Lore's requests. Lore requires an identity with a token it cannot read,
which it reads from `LORE_IDENTITY`; that identity names only the checkout's local user,
and the Lore server authorizes the token alone, so the instance names itself with its
deployment ID. The global Lore profile is the one Computers use.

The factory template, which `factory.template` names by workspace and name, is the
single OpenShell workload template for all Factory instances. The installation owns
it. The Hub reads it on every push and creates the sandbox inline with the branch's
image. The template's CPU and memory become workload limits. The Hub passes its driver
configuration unchanged, including any shared resource requests and read-only mounts.
A missing template or one that names an image, environment or GPU fails the push at
`create`, leaving the existing sandbox in place.

Optional `factory.resourceOverrides` sets a memory limit for an ordinary instance
by exact Lore repository ID and branch name. Each pair appears once. Memory uses
positive whole bytes or the unit suffixes of OpenShell's memory option. The Hub reads
overrides from the active control plane on each applied push. Unmatched instances and
linked runners use the template as supplied. For an override, Hub replaces the
existing memory limit in the inline OpenShell Kubernetes driver configuration at
`containers.agent.resources.limits.memory`. It preserves CPU, resource requests, and
all other driver configuration. A template needs this existing agent limit and must
leave portable workload memory unset. OpenShell defaults native portable requests
to their limits and its Kubernetes driver fills absent quantities from driver
configuration, so setting a portable limit would change the reservation. Hub refuses
an incompatible template at `create`. Publishing or withdrawing an override does
not touch running workloads. On the next push the usual shape comparison determines
whether the instance needs recreation.

Lore's command line comes from the installation's Lore image, which the Hub's sandbox
and every factory sandbox mount read-only at `/opt/veoveo/lore`. The Hub runs it as
`/opt/veoveo/lore/usr/local/bin/lore`, and so does an instance's start command; that
path is the installation's contract, and no image the Hub builds or runs carries Lore.
A repository's `openshell/image/` holds only the toolchain that builds the branch, and
BuildKit builds it from that context alone.

Builds share no writable cache. Every build sets BuildKit's
`BUILDKIT_CACHE_MOUNT_NS` build option, which a `Dockerfile` cannot set, to
`image::CacheNamespace::of(repository, branch)`: the SHA-256, in 64 lowercase
hexadecimal digits, of the repository ID, a zero byte and the branch name. The
Dockerfile frontend prefixes it to every `RUN --mount=type=cache` id, so no branch
opens another's cache mount. BuildKit keys a cached step by its instruction and inputs
and not by what a cache mount held, so a cache mount's content must not outlive its
build: the Hub runs `buildctl prune --all --filter type==exec.cachemount` before every
build, whose failure fails the build as `failed{stage: build}`, and again after it,
whatever its outcome, logging a WARN when that prune fails. A prune spares a cache
mount a running build holds, and may empty one between two steps of a concurrent
build; layers stay cached, so an unchanged `openshell/image/` builds to the same
digest. The Hub's policy reaches BuildKit as plain TCP for `buildctl`, which carries
the prune as it carries the build.

BuildKit pulls a base image itself, but it asks `buildctl` for the registry's pull
token, and `buildctl` fetches that token from the registry's token service. The Hub's
policy lets `buildctl` fetch one from Docker Hub alone: `GET /token` at `auth.docker.io`,
inspected as REST. A branch's `openshell/image/` therefore takes its bases from Docker
Hub or from the installation's registry, which asks for no token. A base from another
registry fails the build at its first step with OpenShell's refusal, as does a Docker
Hub base whenever the policy lacks that endpoint, even though BuildKit could pull it.

The instance's client is no installed OAuth client. At `/oauth/token` a
`client_credentials` request whose client ID is an instance's deployment ID and whose
`client_secret` matches its digest receives the Lore token of the instance's latest
pusher for the instance's repository, issued by the one Lore deployment that registers
that repository ID: the token the deployment's one public token-exchange client would
obtain for that person, which the Lore contribution's profile admits against the
person's current [grant](#groups-and-sharing) on every issue. The client requests no resource and
holds no assignment of its own; a pusher without the grant is refused with
`invalid_grant`. It may request a `scope`, which names one repository by the deployment's
scope template, as Lore's per-request scope does for the repository each request names:
the instance's own repository, answered as without a scope, or a
[runner's](#linked-repositories) linked repository, answered with the token of the
tracked branch's latest pusher for that repository. Any other scope is refused with
`invalid_scope`. The token carries the pusher's actions; the instance only reads, which
any grant, a reader's included, allows. Before every sandbox creation and restart the Hub rotates the
credential, so the sandbox starts as the latest pusher.

Only on the gateway's explicit parked mint precondition during restart
does Factory replace its own instance client secret digest, configure
fresh custody on that same provider and request one mint with the replacement.
The issuer still checks the pusher's current grant. No human token, external
provider or sandbox policy changes. Other errors stop the rollout. Refresh
precedes retirement so a refused refresh alone cannot withdraw a running server.

A push applies to an existing instance by the image, the policy, the size, the driver
configuration and the providers its sandbox runs, which OpenShell reports as the
sandbox's spec: the policy in the canonical form OpenShell records at creation, which is
the form the Hub composes, the size and driver configuration as the Hub passed them, and
the providers as a set. The Hub never changes a sandbox's policy or providers in place;
OpenShell's `UpdateConfig` needs `config:write`, which the Hub's identity does not hold.
With the same image, policy, size, driver configuration and providers the Hub stops the
sandbox, gives it the start command and the environment with the pushed revision, and
starts it. It gives them through OpenShell's `SandboxUpdates/UpdateSandbox`, which
replaces a stopped sandbox's command and environment, keeping its disk, and needs only
the `sandbox:write` that stop and start need. The update names the resource version
OpenShell reports once the sandbox stopped, so it applies to that stopped sandbox, and
it replaces the whole environment, as creation sets it. A status observation can
advance that version during the update. On an explicit gRPC `ABORTED` the Hub may
retry the update twice, each time after a fresh read proves that the same sandbox
is still stopped with the same specification and a newer version. No stop,
credential rotation or start is replayed. A changed identity, command, environment
or policy, an ambiguous timeout or any other refusal ends the attempt.
So the warm disk keeps its build
output, and a start command the Hub changed since the sandbox's creation reaches it at
the same time. The installation's gateway enables sandbox updates with
`enable_sandbox_updates`, and its Kubernetes driver applies them; OpenShell's Docker
driver refuses command and environment changes. A gateway that refuses the update leaves
the sandbox stopped, recorded as `failed{stage: restart}`, and the next push restarts it.
OpenShell's stop answers once the sandbox's pod is gone and it is recorded stopped, and
the update answers once the driver applied it. OpenShell's stop works
from ready, from a failed program and from a crash loop's automatic restart, and resets
the restart count; its start runs the program at once. OpenShell refuses to stop a
sandbox while it is provisioning, or starting before its supervisor connects, other than
in an automatic restart, as after a create, a start or a gateway restart until the
supervisor connects. The Hub deletes such a sandbox and creates it as for another image, with an
empty disk. With another image or another policy, a factory template whose
size or driver configuration changed, or without a sandbox, the Hub deletes the
sandbox, waits until OpenShell no longer has it, and creates it from the new image,
policy and template with an empty disk, so a changed template reaches each instance at
its next push. A repository policy the Hub refuses is recorded as
`failed{stage: create}` and, like a failed build, leaves the sandbox as it was.
Deleting an instance deletes its sandbox and providers, then removes the instance and
its registrations with their logins in one transaction, then drops its database when
no other instance names it.

A replacement withdraws the old route before stopping its sandbox. After
OpenShell confirms the old process has stopped or disappeared, Factory
opens a new launch on the existing instance. The database assigns its ID.
Admitting an instance registration and authenticating a saved registration
both capture that ID. Check it again under the instance lock before replacing
a registration and when recording the admitted client's arrival. A request
admitted during a previous launch cannot establish readiness for this one.
No database transaction waits on a gateway call.

While Factory awaits the start response, keep an early registration private.
Commit the applied program, linked content and own tree together, promoting
any early arrival in that write. If application finishes first, the later
registration publishes readiness. A failed launch keeps the route withdrawn.
Use the existing registration change channel for both withdrawal and arrival.
Changing a link's repository or tracked branch requires a withdrawn
launch. Clear its old applied content and tree in the same write as the
new target, so a failed replacement cannot project old content under a
new grant. A runner keeping its own tree and content keeps its registration. Status
reports `servingRevision` and the runner's `servingLinkedRevision` together
only while OpenShell confirms readiness. Keep applied revisions available
for diagnosis. Exercise both arrival orders, an obsolete launch, a refused
start and withdrawal with an unchanged sibling.

For both a direct instance and a linked runner, hold the gateway's start
reply after the sandbox becomes ready. Register a new client during one
hold and resume the saved registration during another. While the reply
is held, status and inventory must show only the previous applied
revisions and no serving revision for that launch. Keep an independent
runner serving throughout. Verify the same boundary through tool discovery
and a read-only call, including a call by the withdrawn name. Releasing the
reply must make the exact new revisions visible together without a second
registration.

Every push that built records its pusher as the instance's latest pusher, and clears
when its server last registered or resumed before it restarts or creates the sandbox; a
runner whose sandbox keeps serving keeps it. A registration with the instance's token,
and an RFC 7592 read of an instance's registration, which is how the SDK resumes,
record that time. A step that succeeds records the pushed revision and clears the last
failure; a failed step records `failed{stage, message}` with stage `database`,
`build`, `capacity`, `create`, `restart` or `delete`, and the cause, such as
BuildKit's output or OpenShell's refusal, as its message. Status combines these with
OpenShell's phase, the main program's last exit code, the restart count and the
conditions, which include a scheduler's reason such as `Insufficient cpu`, and names
the sandbox and its workspace, which its output in the log store carries. OpenShell
removes a sandbox that never becomes ready, so an instance whose sandbox OpenShell no
longer has, while no push or removal is being applied to it, reports
`failed{stage: create}` saying so; the branch's next push creates it again. Factory reports the applied revision as serving only for a ready main
process whose OpenShell start time is no later than its authenticated
registration or resume. This also covers an independent native restart that
keeps the sandbox and deployment identifiers. A missing start time leaves
serving unconfirmed. A runner also needs its applied linked revision.
Check that a runner with applied content awaiting its first registration
reports null for both serving revisions.
A ready instance with a confirmed binding and a successful last step is
healthy. Starting, awaiting confirmation or still serving after a failed step
is degraded. A stopped or failed process is offline.

Before its first route snapshot and on each five-second registration
housekeeping round, Hub checks confirmed Factory registrations against
one paginated workspace listing. Each check has a five-second budget. An absent sandbox, terminal process
or newer main process retires only the observed serving timestamp, through
the same instance notification that withdraws the route and its cached lists.
OpenShell can already report `Starting` when Factory observes the last main
process's exit. That exit result retires its registration even if Factory
missed the terminal phase. A restart count or `Starting` alone cannot
establish an exit. Check both cases while the old endpoint still answers.
Keep a sibling callable and require fresh registration or authenticated
resume before the replacement can serve.
The launch identity and credentials remain available for resume. A failed
listing supplies no evidence of termination. Inventory and reconciliation
require a complete OpenShell listing before using any of its rows. Each
sandbox must have an ID and a unique name in the requested workspace.
A repeated continuation token, duplicate name or invalid identity fails
the check and leaves the registration timestamps intact. A direct read
must match the requested workspace and name. Only OpenShell's NotFound
establishes absence on that path. Exercise a malformed later page, a
conflicting direct read, recovery across pages and a confirmed removal.
Direct status and inventory use a sandbox observation only if the same
launch and registration still hold when OpenShell answers. Read the
current instance records after the call. Omit deleted instances. For a
new or changed process, report the current applied revisions, an unknown
sandbox phase and degraded health until the next observation. Omit the
obsolete sandbox ID and both serving revisions. Reserve a missing sandbox
for a confirmed absence. Check the phase and health in both cases.
An obsolete absence or exit cannot settle a wait. No transaction spans
the call. Direct status reads only the requested deployment. Inventory
and reconciliation take the pre-call snapshot in deployment order, with
one workspace listing for all instances.
Hold both replies across withdrawal and replacement. Check that a
healthy sibling remains confirmed and a fresh read confirms the new
registration without another push. Discovery performs no gateway lookup
per item.
Exercise a replacement behind an unchanged deployment, both registration
orders, missing process evidence and a delayed withdrawal after resume.

With `caps.instancesPerUser`, creating a sandbox
for an instance whose latest pusher is the latest pusher of more instances records a
warning naming the count and the cap; with `caps.enforce` the Hub refuses it as
`failed{stage: capacity}` instead.

`GET /factory/{profile}/instance?repository=…&branch=…&wait=…`, in the Lore
contribution, answers an instance's status to a caller with a current Lore grant on the repository
in its tenant, own or through a group, the same grant Lore tokens are issued from,
whether it calls itself or through a server that calls the Hub for it; the profile only
authenticates. Without the grant it answers 403, without an instance 404. With
`wait`, at most 60 seconds, it answers as soon as the applied revision serves, the
Hub's last step failed or the sandbox's program exited since its start, which OpenShell
reports as an error or a restart. Its answer also carries `watch`, the repository's
watcher and why the last subscription as them failed, and `prepareFailure`, why the
branch's latest push could not be read; without an instance its detail names those
causes. The route exists when the installation configures a factory.

A linked status request checks the caller's grant on the runner's target
repository before asking OpenShell. When no runner exists, use the target
of the recorded link failure. A parent grant alone can establish absence
when neither exists. Keep the admitted target through the wait. If a
runner for another repository answers under the same link, return a
conflict without its details. A new request needs its own grant check.
Show a recorded failure only for the admitted target, including in a
missing runner's error. A failed retarget can leave the previous runner
healthy and readable without granting access to the proposed target.
Test a delayed status across retargeting under an unchanged deployment
and confirm that the two repositories' readers see only their own data.

### Factory Inventory

`GET /factory/{profile}/instances` answers the factory in one read, from what the Hub
already holds: `hub.instance` and its deployments, one OpenShell `ListSandboxes` of the
factory workspace, the catalog's repositories and assignments, `hub.lore_watch` and the
failures it records, and Lore's own branches. It writes nothing and keeps nothing.

Each repository is one entry, since a repository is known before its server first
registers, with its title, its server when one has registered, its watch, who may reach
it, its instances and its branches. An instance answers its branch, link, health, and
its status as `GET /factory/{profile}/instance` reports it, with its server, database,
creation and serving times, its latest pusher and whether they still hold a grant, since
the instance's Lore token is issued as that person and Lore refuses one without a grant.

A live branch reports its name, latest revision and one state. For `served`,
at least one instance must exist, every instance must confirm that latest program
and there must be no link failure. Individual links can still serve when the whole
branch is unconfirmed. A branch is `pending` when service of the requested program
is unconfirmed despite an executable `openshell/run` and no recorded preparation
or link failure. A pending branch can have an offline instance. Report its health
and any failed step independently.

`no_run` means the latest revision has no executable `openshell/run`.
`name_refused` means the Hub cannot name an instance after that branch.
`prepare_failed` and `unreadable` include the reason. For `links_failed`, inspect
the reported failures alongside each runner's status. Comparing
a branch's latest revision with its instance's applied and serving revisions says whether
the branch is ahead of what serves. A repository nobody watches answers no branches: the
Hub follows only what someone watches. A repository whose branches Lore does not answer
says why, and the rest of the answer stands.

Keep the branch's `links_failed` state when a failure is private. Include
each `linkFailures` entry only when the caller's scope reaches its
linked repository. Check a parent reader with access to neither target,
one target and both, including the target of a failed retarget.

The answer also holds each database's size, the servers the installation registered, and
the caller's routes: for each server, the branch their selection or the base branch routes
them to and why that routes nothing when it does, from the same routing as their calls.

`scope=own`, the default, answers what the caller's grants reach, read in Lore as the
caller: a repository they hold a grant on, and a runner whose linked repository they hold
a grant on, as `GET /factory/{profile}/instance` admits them. A runner of a repository they
hold a grant on whose linked repository they hold none on answers its branch, link and
health only: the link's name is in the parent's tree, which they read anyway.

`scope=tenant` answers the tenant's whole factory, read in Lore as each repository's
watcher, and adds everyone's selections. It names people, repositories, branches and
revisions, and holds no file, log or row. It is an administrative read: the action policy
decides `admin_read`, and the admission is recorded as the `factory_read` operation.

It is the one administrative read a server may carry for its caller, so that an
administrator's console reaches it. A server acting for its caller reaches no
administrative route, since an administrative decision does not narrow to the permissions
its exchanged token carries; here there is nothing to narrow, as this route only reads
this inventory, so the caller's `admin_read`, in whichever profile the policy admits it, decides it when the
acting server is one the installation registered: an administrator's browser and Computer come
through the Computers' profile, and their administration through another. An instance acts with the code someone pushed, and is refused, as
it is on every administrative route.

The Lore contribution turns pushes into instances
(`src/bin/hub/contributions/lore/factory`). `PUT
/factory/{profile}/watch?repository=<id>` subscribes to the repository's Lore
notifications as the caller, answers 403 when Lore or the caller's grant refuses them
and 204 otherwise, and records the caller as the repository's watcher in
`hub.lore_watch`; a later watch replaces the watcher and its follower, which stops
between pushes. One follower per watched repository subscribes as its watcher, and again
five seconds after any subscription ends, including Lore ending a lagging subscriber's
stream with `ABORTED`; at startup the Hub resumes every recorded watch. A subscription
is idle between pushes, and connection tracking on the way to Lore forgets an idle
connection (Cilium's after 2 h 13 min), after which Lore's events are dropped without
either end noticing. So every connection to Lore sends HTTP/2 keepalive pings every 30
seconds and ends when one goes unanswered for 20 seconds: the pings keep the connection
known, and a dead one ends its subscription, which the follower then subscribes again.
Every subscription starts with a re-check of every branch: each live branch whose latest
revision its instance has not applied, or whose instance's or runners' sandbox runs
another start script, the start command without its arguments, than the Hub gives it, is
prepared as that revision's committer, and the instance of a deleted branch whose name no
live branch took is removed. So a Hub release that changes the start script brings every
instance to it when the Hub starts, each restarting once as a push restarts it. `BranchPushed`
prepares the pushed revision as its pusher; `BranchCreated` and `BranchDeleted`
re-check. Preparing reads `openshell/` at the revision as that person: the revision tree
lists the files, proved by the revision's signature, and Lore's own command line writes
`run`, `policy.yaml` and the `image/` subtree from a bare clone of that revision into a
temporary directory, with the sizes and executable bits the tree names. A revision with
an executable `openshell/run` is applied with `image/` as its image context and
`policy.yaml` as its policy; one without it removes the branch's instance, and so does
one without `openshell/`, whose walk Lore answers, after naming the revision, with
`NotFound` for the prefix: the Hub reads that as an empty `openshell/`, and a linked
repository's missing `openshell/` adds nothing. One push is applied to an instance at a
time. A failed read leaves the instance as it serves and is recorded in
`hub.lore_prepare_failure` until the branch's next push is prepared. Lore checks access
only when a subscription starts, so a watcher who lost access is noticed at the next
subscription, and the failure is recorded on the watch. When the Hub itself issues the
watcher no Lore token, because they hold no grant on the repository, the follower stops
until someone with access watches again. Lore's own refusal does not stop it: Lore
answers `PermissionDenied` to any token it cannot verify, as when it cannot yet reach
the Hub's keys after a restart, so the follower subscribes again, waiting twice as long
after each refusal in a row, from five seconds up to five minutes, and the first
subscription Lore admits clears the failure and re-checks every branch. Every Lore call
issues a new token for its person, so each acts under that person's current grant.

The Hub forwards to an instance through `nativeUpstreams`, which must name the
factory's gateway: an instance's deployment binds to its sandbox in the factory
workspace, at the port of the endpoint it registered, instead of to a control-plane
binding of its endpoint. When the registrations no longer name an instance's
deployment, every replica closes its forwarding listener and forgets its clients.

### Linked Repositories

A server repository may compose other repositories with Lore's links. A link at the top
level of a branch's revision, whose name is a lowercase DNS label, makes that branch
linked: the Hub runs one runner for each such link instead of the branch's instance. Any
other link would end the clone of a factory sandbox's checkout, which leaves out only
those links, so preparing refuses a revision that holds a link below its top level, or
one at its top level not named by a lowercase DNS label, whether or not the branch also
has top-level links or `openshell/run`: the refusal is recorded in
`hub.lore_prepare_failure` and the branch's instance or runners keep serving as they do.
Preparing reads the links from the revision's own tree, its top level and then each
top-level directory, without entering a top-level link, so every push of a branch with
`openshell/run` lists that tree once. The parent branch supplies the program and
chooses which repositories it links. A link name identifies a route on that branch.
The linked repository supplies the content and its grants determine who can use it.
People can group work by project, purpose or any other convention they choose.
A person needs no grant on the parent to reach a runner. A grant on the parent alone
gives no access to a linked repository.

The Hub reads a revision's links from its tree, as it reads `openshell/`: Lore's
thin-client `RevisionTree` lists each top-level link without entering it, with the
linked repository's ID and the revision it pins in its address and whether it follows
the parent's branch. Lore's link records the branch it tracks in one of two ways, and
the Hub reads each from where Lore keeps it:

- A link that follows the parent's branch, Lore's default, records no branch of its own
  and tracks the linked repository's branch with the parent branch's ID. Lore creates
  that branch when the link is added or the parent branch is created, named after the
  parent's branch, or `<name>-<id>` when the linked repository already had a branch of
  that name.
- A link added with `--disable-branching` tracks the branch of its pinned revision, which
  Lore resolved and recorded when the link was pinned. The Hub reads it with
  `RevisionInfo` of the pinned revision in the linked repository.

The Hub reads the linked repository as its watcher: the tracked branch, its name and
latest revision, and that revision's committer, its latest pusher until a push names
another. A link whose linked repository nobody watches, or whose watcher Lore or the
Hub refuses, gets no runner; the Hub records why in `hub.lore_runner_failure`, the
runner's status says so, and the link runs once someone with a grant watches the linked
repository, whose re-check retries it. A writer publishes a change by pushing to the
tracked branch of the linked repository. Runner status gives its ID and name,
including any suffix Lore assigned, so people and their Computers know where to push.

A runner is an instance keyed by the parent repository, the branch and the link name,
which also records the linked repository, the tracked branch's ID and name, that
branch's latest pusher and the revision of it last applied. Its sandbox is built as an
instance's is, from the parent's revision: the image, `run` and policy of the parent's
`openshell/`, read as the parent branch's latest pusher. Added to the parent's are the
network rules of the linked repository's `openshell/policy.yaml`, under the same limits
as a branch's, none of which may name a program under `/sandbox/link`, and the providers
that the linked repository's `openshell/providers.yaml` requests and `factory.providers`
grants to the linked repository; the parent's own provider requests apply to no runner.
The start command checks the parent's branch out at `/sandbox/src` under Lore's own
view, `--view` at the first clone and `.lore/view` on every start: `/*` leaves out every
entry at the revision's top level and `!/{entry}` brings back each of the parent's own
top-level entries, its files and directories, so every link, one added later included,
stays out without the view naming it, and Lore reaches no linked repository through the
parent, where a refused link would end the clone. An own top-level entry whose name
holds a character the view reads as a pattern is refused at prepare. It clones the linked repository into
`/sandbox/link` at the tracked branch's ID and runs
`lore sync --reset <tracked>@$VEOVEO_LINKED_REVISION` there, the tracked branch's
revision the Hub applied to the runner, which its environment names beside
`VEOVEO_REVISION`, the parent's. It then resets the parent's checkout as an instance's
start does, before `exec ./openshell/run`; each of its Lore steps is bounded as an
instance's are. A runner therefore serves the head of that branch, not the revision
the parent pins: a linked repository releases by pushing to its tracked branch, and the
parent changes only to add, retarget or remove a link. The command names the parent's
own top-level entries, never its links. Each runner records, beside the revisions it
applied, the SHA-256 of the parent revision's own tree, every entry Lore lists of it
without the links, by path, kind, mode, size and content address. A parent push whose own
tree and tracked revision are the ones a runner applied changes nothing for it: its
sandbox is neither recreated nor restarted, even when the rebuilt image names another
digest, as long as its command, policy, shape and providers are the same; the push is
recorded as applied, and the runner, serving the same program and linked revision, keeps
serving it: its status names the push's revision as serving. So adding or removing a
link touches only that link's runner. A
push that changes the own tree applies the new program to every runner, restarting each
one with its new command and environment, or recreating it when its image, policy,
shape or providers changed. A
recreation deletes the runner's sandbox before it creates the new one under the same
name, since a sandbox's name is fixed by its deployment and unique in its workspace, so
the runner serves nothing in between. Retargeting a link to another repository or
tracked branch keeps that deployment and its database. The Hub prepares the image,
policy, providers and template before changing the old sandbox. It then waits for the
old sandbox to be absent before atomically recording the complete new linked repository,
tracked branch ID and name, and linked pusher. Creation renews the registration token
and client secret and refreshes Lore credentials against that new target. A failed
preparation or deletion does not record the new target; deletion may already be in
progress. After confirmed deletion, a failed target write or creation can leave no
sandbox; it does not restore the previous serving worker. A later reconciliation or
push retries according to the recorded applied revision.

Within one Hub watcher, the parent repository, branch and link name identify a
runner's lock. A linked notification acquires it before rereading the current runner:
removal or a different linked repository or tracked branch makes the old notification
irrelevant, while a still-relevant notification uses the current parent revision and
pusher. The lock covers source preparation, native and stored effects, and publication
or clearing of the link's failure. A parent's link resolution, fallback to recorded
linked content and application use that same lock, as do runner removal and failure
clearing. Linked continuations and parent link resolution use the runner row read
inside their lock rather than a snapshot taken before a completed change. Cancellation
is checked before changing it or publishing its failure. A parent's ordinary
instance key, without a link, also guards all of that branch's preparation
publication, instance changes, runner membership retirement and link application
or status publication. Removal takes that same parent guard before touching the
instance or its runners. Lock order is parent then runner; a linked continuation
releases its runner guard before retrying a saved parent.

A saved link failure triggers a retry; its row is not authority for which parent
revision still owns the branch, since clearing a failure is best effort. Reading
immutable parent source, links and temporary files stays outside the parent guard.
After taking that guard, a saved retry asks native Lore for the saved revision's
branch by ID and requires the same ID and name, a live branch and exactly that
revision as its current head. A changed head/name, deletion, lookup error or
cancellation discards both successful preparation and preparation errors without
publishing or changing membership. It never removes by an obsolete name that
another branch may now use. No revision ordering is inferred from hashes. A valid
current-head first provision or retry uses the existing Factory reconciliation,
even if the failure was already cleared. Obsolete retries yield to the parent's
ordinary follower and its subscription/reconnect recheck; there is no new queue
or eventual-recovery guarantee. Native Lore may move again after the observation;
the guard serializes this Hub's effects, not Lore's head or another replica.
These are process-local parent and runner boundaries, not distributed ordering.

Changes to an instance's joined registration routing fields publish through the existing
kernel notification channel. Every replica reloads the joined registration and compares
the complete registered-server output, including branch, linked repository, declaration,
surfaces, issue time and liveness, before publishing a new catalog generation. Unchanged
complete output does not publish another generation. This is not an atomic ordering
guarantee between concurrent reloads and catalog publication.

It gives
the parent's program the tracked branch's Lore ID as `VEOVEO_TRACKED_BRANCH`, so the
program can name where a change to the linked repository is pushed; the program never
learns its link's name. The runner's program is the parent's, built and run under `/sandbox/src`; the linked
repository is content, its workflows and files, which that program reads and never code
of its own. No rule of a runner's policy names a program under `/sandbox/link`: the
installation's base policy admits programs under `/sandbox/src` alone to the Hub's
metadata and token endpoints and to the database, and the Hub refuses a linked
repository's rule whose binary path or glob can match a path under `/sandbox/link`
(`/**`, `/sandbox/**` or `/sandbox/link/…` among them), when it reads the tracked
branch: the link gets no runner, or its runner keeps serving what it applied, and
`hub.lore_runner_failure` says why until a push of the tracked branch, or of the parent,
runs it. A linked repository's rules therefore name programs of the image, such as
`/usr/local/bin/node`, or the parent's under `/sandbox/src`, and the refusal says so.
So nothing under `/sandbox/link` reaches the Hub, the database or a linked
repository's endpoints as a program of its own. Two limits remain the parent's:
OpenShell matches a rule against a program and the programs that started it, so a
program the parent's program starts from `/sandbox/link` runs with the parent's rules;
and the base policy's internet rule names every program. The runner's Lore provider
issues the token of the tracked branch's latest pusher, for the linked repository, as an
instance's issues its pusher's for its own repository; its checkout of the parent is
read through the same Lore provider's token for the parent, issued for the parent
branch's latest pusher. Lore's per-request scope picks between them, which the
instance's client answers ([above](#factory-sandboxes)): the installation's factory Lore
profile names the repository of each request by `lore-partition-bin`, as a Computer's
does.

The Hub follows both repositories. A push to the parent's branch reads its links again:
it removes the branch's ordinary instance, creates the runner of a new link, removes the
runner of a link that is gone, and applies the new program to every runner of the
branch; a push whose revision holds no link removes the runners and serves the branch
from its instance again. Moving a pin to another branch is a parent push, so the link is
read again. A push to a linked repository's tracked branch applies to each runner whose
link tracks it, as that push's pusher, and restarts only those runners. A linked
repository needs its own watch by someone with a grant on it; a runner whose linked
repository nobody watches any more says so in its status, and serves the tracked branch
as it last read it. Each subscription to a linked repository re-checks its runners as
it re-checks branches: a runner whose tracked branch moved applies its head.

Each runner has its own data environment, a database named by the branch and the link,
`DatabaseName::of_branch` of the branch name and the link name joined by a hyphen, on
the base branch too, so runners of one program never share a schema. A runner registers
as an instance of the parent's slug with its link: several instances of one slug
coexist when they are the runners of one parent repository, and an instance of another
repository is still refused that slug. A runner's status names its link, its linked
repository and tracked branch, and the revision of each that it applied.
`GET /factory/{profile}/instance?…&link=<name>` answers it to a caller with a grant on
the linked repository, or, for a link that has no runner, its `runnerFailure`; the
answer adds `linkedWatch`, the linked repository's watcher, and `runnerFailure`, why the
link could not run.

## Routing And Catalog

Hub returns zero client cache lifetime on every tool page, including empty
pages. A reused connection can explicitly read the current selection even
if it missed a change signal. The upstream discovery cache still coalesces
and reuses provider reads under the existing caller and registration rules.

For each [composed capability](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/DESIGN.md#composing-providers),
Hub decides which deployment the caller reaches. The selected server
declares what it provides. A repository assignment permits native operations
under its grants and cannot add a route or catalog entry. For a directory
declaration, [serving provenance](#serving-provenance-on-mcp-resources)
identifies the applied source. A newly readable push alone changes none
of those decisions.

The catalog combines the installation configuration with the registration snapshot.
A server's MCP surfaces follow its authorization declaration: tools when it declares
tool requirements, resources and completions when it declares resources or templates,
prompts when it declares prompts, and skills when it requires `skill://` files. A
server's URI scheme equals its slug, so resource URIs pass through unchanged and the Hub
routes them by scheme, `ui://{slug}/` or `skill://{slug}/`.
Tools are listed as `{slug}__{tool}`. A slug holds no two consecutive underscores, so a
name splits at its first `__`.

A server served by [runners](#linked-repositories) is listed once for each link of the
caller's selected branch whose linked repository the caller holds a
[grant](#groups-and-sharing) on, from that link's runner: its tools as
`{slug}__{link}__{tool}`, and its resources and templates as `{slug}://{link}/{rest}`,
which reach the runner as `{slug}://{rest}`, so the program never knows its link's name.
Its `ui://{slug}/` resources, its skills, its prompts and its app origin are one set for
the server, served by the first runner by link the caller reaches. A name or URI that names a link
the caller holds no grant on, or no link of the selected branch, or a linked server's
name without a link, is refused as a target the server did not declare, and the denial
is recorded as one. Each runner is discovered, watched and cached on its own, and policy
decides on the server's own names and URIs, which every runner of the server declares
alike; a view holding several runners that declare differently decides nothing for the
server. The caller's grant comes from the installation's sections, as their group
memberships do: the Lore section lists every assignment with its actions, and a person
reaches a runner through their own assignment or one of a group they belong to. Tasks
keep the runner that created them, as they keep an instance: a Task's route names the
runner's deployment, which its captured composition selects.

Each profile's discovery cache keys admitted descriptors by catalog generation,
server, complete current policy principal, invocation actor and authority, OAuth client,
retained execution composition, and the optional exchanged permission ceiling. No
delegation and a delegation carrying no permissions are distinct. The principal's and
actor's `authenticated_at` timestamps record HTTP re-verification and do not change
cache identity; fresh request audit observations do not change it either.
Each surface serializes its cache transitions under one mutex. Its synchronous
state methods receive lazy clock and request-ticket callbacks while the mutex is
held. Supplying these sources does not sample them: time is sampled only in a retry
check or failed completion, and a request ticket only after starting work passes its
guards. A completion is accepted only when its key and request ticket still name the
current in-flight fetch.
A higher catalog generation clears older contents, work and retry records; full key or
server invalidation removes their affected tickets too. A stale completion changes
nothing. Removing only cached descriptors leaves in-flight work and retry records
intact. Successful completion stores the complete descriptors and denied count;
failed completion retains cached descriptors and records when coalesced discovery may
retry. Each surface bounds cached entries, in-flight work and retry records at 4096:
new entries or retry records evict the smallest key at capacity, while starting work
at capacity is refused.

For tools, resources and templates that settle in parallel, a cache hit
only avoids starting another fetch. Assemble the response from entries
whose watches and registrations are still current after the wait. A
withdrawal during the wait removes both the old descriptors and their
denied count. Report the gap alongside the other providers. Exercise
this with one warm provider changing its list while another completes
its first read, then check the replacement on the next listing.

A registered server's tools, resources, templates and prompts change
with its declarations, which start a new generation. They can also change
while a server runs. Select only the registered surfaces for which discovery
advertises `listChanged`. One `subscriptions/listen` watches these surfaces for
the caller and deployment. Tool and prompt changes invalidate their respective
lists. Resource changes invalidate both resources and templates. Forward the
requested changes to client listeners and wake the affected catalog views.
A watch retains the admitted
snapshot for manifests and routing, while its validity and publication receiver use
the live catalog generation. Opening or reusing a watch rejects a stale generation
before changing the watch map, including after waiting for its mutex, and checks
the live generation again after upstream discovery before remembering an unchanging
server or keeping a stream. The request that first needs a watch opens it, its upstream
connection, discovery and listen, on a task of its own, which ends if the request is
dropped first: the watch outlives the request, so its client lifecycle does not run on
the request's stack, where the inbound request's handling is already deep.
Resource reads also allocate their handler future at the existing MCP server
boundary, as skill operations do. This bounds the nested request/discovery future
on the worker stack without changing routing, current-caller authorization, audit,
subscription ownership or cancellation. It does not increase runtime thread stacks.
A live publication makes an old watch inactive; the
watch invalidates its key's cached descriptors, in-flight tickets and retry records
and ends its stream even when the upstream is quiet. A deployment whose discovered
capabilities do not advertise the change is remembered by its deployment ID and the
live catalog generation and needs no watch. That observation is reused only for the
same deployment, including across admitted selections; another link's runner or
another selected deployment is discovered independently. Known limit: the watch
beside the cached lists is per catalog generation,
caller and authority, so a server that advertises the change, such as console, holds
one listen per caller, and those listens count toward the replica's cap of 256
discovery watches; a discovery beyond it fails until watches end. List pages use an opaque
cursor of at most 16 KiB that carries the surface and the last returned identity, so
each page uses the caller's current admission on any replica.

## Skills

A server serves the guidance for using it as skills (MCP Skills, SEP-2640), and the
Hub passes them through. An embedded skill has files at `skill://{slug}/{name}/{path}`.
A caller-scoped provider uses `skill://{slug}/~package/{package}/{name}/{path}`, so
different packages can use the same authored name. The manifest entry point for both
is `SKILL.md`. The SDK's registration admits requirements on `skill://`
only under the server's own slug, so the address alone routes a skill, and the Hub
rewrites neither entries nor bytes, whose digests therefore hold. A server whose
registration requires `skill://` files is asked for its skills; a linked server's skills
are one set, served by the first runner by link the caller reaches, as its Apps are.
`skill://veoveo/` is the Hub's own: `veoveo` is a reserved slug no server registers.

`skills/list` gathers, for each server the caller reaches, its `skills/list` from the
discovery cache under the `skills` surface, keyed and invalidated as the other surfaces
are, and offers an entry only when it is the server's own, valid, with a full manifest,
and the caller's policy admits `skills/list` on every one of its files as a resource of
the server: an entry with any file denied is left out whole and counted as denied. A
server that fails is left out and named under the `skills` surface, as for prompts. For a
Computer's own client the installation's own skills come first. The answer is private,
paged by skill address, and its one `mcp.discovery` record has the collection `skills`.

No declaration names a server's skills, so an instance's server coming up, by registering or
by resuming, also starts a new generation: `served_at` is part of what registrations route, and a trigger on
it notifies the `hub` channel. Every surface is asked again under the new generation, and every open listen
ends with a list-changed hint, as after a publication. So a push that changes a skill reaches a client that
keeps its entries. If a server stops, a previously cached listing can be used for its
remaining lifetime. A caller-scoped listing expires immediately.

`skills/get` routes by the address's slug. The caller's policy must admit `skills/get` on
the skill's `SKILL.md` before the server is asked, and then on every file of the manifest
the server answers; the answer is private with a TTL of zero. A refusal before the server
is asked commits its denial record; otherwise the Hub records `mcp.read` with the method
`skill_get` and the skill's address as its target, with the outcome. A skill file is read
with `resources/read` like any of the server's resources, under `resources/read` on that
file.

A server can declare the canonical scoped skill-file template for its own slug.
The Hub then asks it for its skills even without exact skill-file declarations.
It forwards each listing page to that provider as the current caller and does
not reuse its skill entries across requests. The aggregate offers a private
zero TTL when it includes a scoped provider or a provider that returns a
zero-lived listing. Ordinary cacheable skill catalogs remain keyed by
generation, caller, authority and server. The Hub applies the shortest
upstream page lifetime and reports the time still remaining after admission
and aggregate fan-in. All runners of a linked server share its skill namespace.
A caller-scoped provider therefore enumerates its source as the caller through
whichever runner handles the request. Hub checks the complete manifest and
current authorization for every file. The registered template
admits the route. The provider decides which actual skill source this caller
may read. The Hub does not accept a foreign skill authority or a path outside
a skill's manifest.

The installation's own skills are `computers.skills`: each skill name to its files, each
path relative to the skill's directory to its UTF-8 text. When the configuration loads,
each skill is read with core's `veoveo_skills::load::skill`, which refuses what a host
would refuse, and projected with every file's SHA-256 and size; a configuration with an
invalid skill is refused. They are served to callers whose token belongs to
`computers.oauthClient` on `/mcp/{computers.profile}` alone, as `skills/list` entries,
`skills/get` answers and `resources/read` of their files, each recorded as `mcp.read`
with the file's or skill's address as target; any other caller is told no skill or
resource is there. They change only with a publication.

## Authorization

`policy::decide` in `src/policy` makes every decision. A registered server's tools,
resources, templates, prompts and Tasks use its declared permissions and the
installation's authorization configuration. A held role grants a permission when
it allows the declared access kind and every effective risk. An optional
role `permissions` list also requires an exact name match. An omitted list allows
all matching names and an empty list allows none. Permission overrides apply before
the role check, and a denial takes precedence over every role. Each registration
binds permissions to the server's own namespace. A role may name a permission
before it is registered.

An ordinary role grant can select a named principal, a group, or
`{ "tenantUsers": {} }`. The tenant users subject requires a declared tenant
in the grant's `tenant` field and matches admitted users of that tenant. Service
principals and callers without the matching tenant cannot use it. The same role
evaluation applies to discovery, requests and forwarded permissions. Grants
leave principal, profile, tenant and resource admission in place.

An explicitly declared `Authenticated` route needs current principal/profile admission
and no additional permission; a target
the server did not declare is denied. Server-wide and Task targets retain their
requirement for at least one granted permission in that server's namespace.
A request on a server's app origin is the action `app_origin` on the target
`app_origin`, decided by the server's `app_origin` requirement as a tool's requirement
is. The Hub's own administrative actions are decided by the configuration's policy
rules. A grant or rule that names a group matches the caller's groups: their identity
provider's, and their Lore groups by ID ([groups and sharing](#groups-and-sharing)).

A project is a group. The Hub keeps no project of its own: no token binds one and no
membership admits a caller. Every request acts in its caller's tenant, the one their
identity names, which the configuration must define; a caller without one, or of
another, is refused at sign-in, at every token grant and at every request. The
invocation authority a request carries is that tenant, its profile's policy revision
and its provenance. Each remaining decision has one owner: Hub authorization decides tool
and resource permissions; Lore decides repository access from the Hub's tokens, which
carry the caller's assignments; the Hub decides access to a Task by its route and then
the server that holds it by its own; and each server decides its data from the
forwarded groups and its own grants, as Artifact does with its grants to people and
groups. Joining a group gives what is shared with it and leaving takes that away; a
person's own assignments and grants stay.

The ID-JAG grant's delegated invocation mode makes the OAuth client the actor and the
owner of what it does, so it is not for a person's work until outputs are owned by the
person who initiated it.

## Forwarded Identity

`mcp/upstream_authorized_http.rs` issues a fresh RFC 9068 token for each upstream HTTP
request. Its `aud` is the server's registered MCP endpoint, `client_id` the caller's
OAuth client, `act` the Hub's issuer, and `authorization_details` the permissions
granted in the server's namespace. A token for a [runner](#linked-repositories) adds a
second RFC 9396 detail, of type `https://veoveo.ai/oauth/repository`, whose `identifier`
is the linked repository's ID and whose `actions` are the caller's Lore actions on it,
the same set a Lore token for that repository would carry, so the server decides by the
grant Lore decides by; the SDK's verifier reads it. A token for a runner's app origin
carries it too. Ordinary tokens live at most 60 seconds and a `subscriptions/listen`
token at most 15 minutes, never longer than the caller's own token. The server verifies
them with the keys its registration response names in `veoveo_access_tokens`.

The issuer's RFC 8414 metadata names `{issuer}/jwks.json` as its `jwks_uri`. That JWK
Set lists the same keys: the public half of each forwarded-token key, with its RFC
7638 thumbprint as `kid`, `kty` `AKP`, `alg` `ML-DSA-87` and `use` `sig`, and no private member. A
server that meets a `kid` outside its registered keys reads the set again from there.
The set is served with `Cache-Control: no-cache`, so every read reaches the Hub.

The set lists the key `VEOVEO_FORWARDED_TOKEN_KEY_B64` names, which signs every
forwarded token, and then the public half of
`VEOVEO_FORWARDED_TOKEN_VERIFICATION_KEY_B64` when that is set. Startup refuses a
verification key equal to the signing key. A rolling rotation from key A to key B
takes three rollouts, each complete on every replica before the next begins:

1. Keep A as the signing key and set B as the verification key. Every replica then
   publishes A and B.
2. Make B the signing key and A the verification key. Replicas of either rollout
   publish both keys, so a server verifies a token from any of them, and a server that
   meets B's `kid` for the first time finds it at `jwks_uri`.
3. When 15 minutes, the longest lifetime of a forwarded token, have passed since the
   last replica stopped signing with A, remove the verification key.

## Calls Between Servers

`src/delegation.rs` implements the exchange of the SDK's [calls between
servers](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/2ae51d84ae066f0de12f285aa662da9c15b79e4f/crates/veoveo-hub-sdk/src/registration/DESIGN.md#calls-between-servers)
and the admission of the tokens it issues. A registered server authenticates at
`/oauth/token` with an RFC 7523 assertion signed by the key its registration pinned;
the Hub records the assertion's `jti` with the other replay identifiers. The
registration must hold the token exchange grant, which a server registers exactly when
it declares uses. The subject is a forwarded token addressed to that server, including
a previously delegated request, or one of the server's own delegating Tasks. The
SDK retains up to eight registered actors in standard RFC 8693 nested `act` claims.
The Hub preserves the original caller/client, actor, invocation authority and signed
request context independently of the current HTTP request's audit correlation.
Neither forwarding nor another exchange can extend the inherited signed deadline.

A Task is a subject while it runs. When the Hub records the route of a Task that
a server with declared uses created, the route keeps the caller it acts for in
`delegated_caller`: the OAuth client, actor, invocation authority and request
context the Hub authenticated for the person. A Task the person's own call created keeps
that caller as it is. A child Task, one that another server's call created for the
person, keeps the same caller with a delegation context: the servers the creating call
came through, the creating server last, and no Task, so the child's own Task constrains
its chain; its deadline is the route's expiry, at most seven days after the Hub recorded
it. The child acts for the person while it runs, after the Task that called it has
ended too, and counts its servers toward the chain's eight. A server creates such a Task in either of two ways: as
the answer to a Task tool's call, a `CreateTaskResult`, or as work an ordinary tool's
call starts in the background, which the call's `CallToolResult` names in
`_meta["io.modelcontextprotocol/related-task"]`. The Hub records both the same way, with
the same route, delegation, ownership and limits, and replaces the server's Task
identifier in that result with its own, so the person sees the Task among their Tasks
and can follow or cancel it; a result names at most one. For a Task an ordinary call
names, the Hub reads the Task from the server through the same upstream session, for its
time to live; a related task that is not one Task identifier, from a server that
declares no Tasks or that answers for another Task, is the server's protocol error.

A child Task's route also names its parent: the Task the creating call's chain was
constrained by, the creating server's own Task or the Task its chain came from, by its
server, deployment and the identifier its server issued, whether or not the child's
server declares uses. When the Hub records a child whose parent no longer runs, as when
the parent was cancelled while its call was answered, the child keeps no caller.
Cancelling a Task through `tasks/cancel` or the administrative route then cancels, as
the same caller, each unexpired route that names it as parent and theirs, at most eight
levels deep; a child the Hub cannot cancel is logged and does not change the answer. A
child an inline call created names no parent, and its person cancels it among their
Tasks. A retried projection keeps the route, caller and parent the first one recorded.

The signed context retains the chain's one Task constraint: the Task a person's own call
created, by its server and ID, independently of the immediate server actor, or a child
Task's own. Every exchange and admission of such a chain reads its unexpired native
route, compares the original caller/client, authority, request context and profile, and
that the servers the route recorded begin the chain presented, and requires core's
`tasks.task` in the database of the Task's deployment to hold the Task as queued,
running or waiting in the caller's tenant.
A Task stops acting for a caller
whose browser session the Hub revoked because one of its refresh tokens was
replayed: the exchange is refused with `invalid_grant` and a Task-bound token is no
longer admitted. A logout, a session that expired or a caller without a session
leaves the delegation in place until the Task ends, or for a session that expired, until
the Hub deletes it. A Task also stops acting for a caller who lost a group, or a role in
one, since the Task started. At each exchange the Hub computes the caller's groups as a
request would now: the identity provider's groups that the caller's session stored at
sign-in, which a refresh does not read again, with the memberships the current revision
configures, each with its role. When a group the saved caller held, or its role in one,
is not among them, as after a removal, the group's deletion or a change from owner to
member, the exchange is refused with `invalid_grant`, "the caller's groups changed since
the Task started". A caller whose session the Hub has deleted is refused with
`invalid_grant`, "the caller's session has ended", since its provider's groups are no
longer known; a caller whose token is bound to no session, such as a service, holds only
the groups the installation configures for it.
Groups and roles gained since are neither refused nor forwarded: the saved caller is still
what is forwarded.

The token carries the requested permissions that the server declared and the caller
holds now: the installation's roles and overrides are evaluated again at each
exchange, over each provider's current declaration, for the caller as authenticated.
Admission retains the existing boundary: the signed grant/deadline and current
caller/target policy apply; an already issued short-lived grant is not additionally
revoked merely because the calling server's registration or declared uses changed.
Every subsequent exchange checks its registered caller's current declaration again.
A request permission no registered server declares refuses the exchange with
`invalid_target`, whose description names each such permission. A token for a request
subject ends with the subject token; one for a Task lives at most five minutes and
until the route expires. Each exchange, and each refusal after client authentication,
writes a `hub.token_exchange` record whose target is the calling server and whose
actor is the caller once the subject is known.

At `/mcp/{profile}` the Hub first reads a bearer's unverified `iss`. A token it
issued itself is an exchanged token and is verified with the forwarded-token keys for
the profile's protected resource, whatever authorization servers the profile names;
for a Task subject the Task must still run. The admitted subject is the caller, with
its delegation: the acting server, the token's permissions and, for a Task subject, the
Task. Every policy decision for that subject, for tool calls, resource reads and
subscriptions alike, narrows the role-granted permissions to the token's. Administrative
routes refuse such a subject outright: their decision does not narrow to the token's
permissions, and no server declares them. An
explicit declared `Authenticated` route may carry zero permissions after current
principal/profile and managed-client admission; undeclared targets remain denied,
and server/Task targets retain the nonempty narrowed-grant requirement. A route whose
required permission the token does not carry is denied as a missing permission.
The forwarded token names the immediate calling server as prior actor and retains
earlier actors in its SDK delegation context. For a direct Task subject it names the
calling server's Task as `acting_task`; a later request retains that origin in the
signed context instead of assigning it to the immediate server. Every record of a
delegated request names the calling server, and its Task when the identifier is a core
Task identifier, in the envelope's `via`.


## Audit Records

The Hub records with the installation's registry: the SDK's MCP classes, core's
platform classes and its own `hub.*` classes, each declared with its OCSF class.
`hub.authentication` maps to OCSF Authentication (3002), `hub.token_exchange`
to Authentication's Service Ticket Request (3002, 4), `hub.registration` to Entity
Management (3004),
`hub.task_status` to API Activity Read (6003, 2), and the administrative classes to
API Activity (6003).

A record's reason is a code the Hub owns. A policy decision records its policy
reason code, such as `missing_permission` or `unknown_tool`, and an authentication its
authentication reason code, such as `invalid_bearer_token` or `refresh_token_replay`.
A failed administrative operation records the failed step, such as
`persist_jwt_revocation`, and a refused token exchange its OAuth error. Other outcomes
use `HubReason`: `invalid_request`, `internal_failure`, `not_found`,
`upstream_failure`, `upstream_denied`, `missing_scope`, `partition_denied`, `revoked`
and `unavailable`. A successful action records no reason.

Targets are URIs. The Hub names what it owns in the `veoveo` scheme:
`veoveo://hub`, `veoveo://servers/{server}`, `veoveo://profiles/{profile}`,
`veoveo://clients/{client}` and `veoveo://audit/installation` or `veoveo://audit/tenants/{tenant}` for an audit
partition. A resource is named by its own URI, a Task by core's UUID URN, and tools,
resource templates, prompts, discovery and Task routes by the SDK's MCP targets. The
details of caller records carry the invocation facts: the OAuth client, the principal
that delegated to the actor, the policy revision, and the actor's scopes and data
labels.

## Browser Operational Views

The installation can bind four exact `ui://{slug}/{page}` App addresses with
`VEOVEO_ACTORS_VIEWER_APP`, `VEOVEO_TASKS_VIEWER_APP`, `VEOVEO_USAGE_VIEWER_APP` and
`VEOVEO_OVERVIEW_VIEWER_APP`. Each is independently optional and distinct from the
Audit viewer and the other viewers. The Apps sandbox origin must be configured.
The Hub names no server or permission. The App's registered resource and tool
requirements admit each caller through the usual catalog and bridge.

The Hub signs the App's provenance only for an admitted direct call from the live
Computer browser session to its currently installed, non-factory deployment. The
read routes recheck this signed App, exact registration/client, current catalog
authorization to read the resource, and the browser's current session. Ordinary MCP,
Task delegations and another configured App confer no access to these routes. Each
GET under `/admin/{profile}/console/` admits its own bound App. Audit continues to
require its configured viewer and the administrator or auditor identity role, or
its existing programmatic audit scope. Logs and Audit permissions are independent
of these operational readers.

Each operational read defaults to `scope=own`. A normal member can read their
own Actors, Tasks, Usage and Overview data through the signed Apps.
The scope names the current actor's
tenant and profile, and own metadata only. `scope=tenant` additionally requires the
administrator identity role and a held installation role permitting the exact
registered App resource's named read with Sensitive, Administer and all
effective declared or overridden risks. One role must satisfy the whole
permission, and a deny override takes precedence. This is a scoped viewer
resource decision, recorded with its specific operational read and App target.
The general administrative policy remains separate. It does not cross tenants. A principal filter in an own view
must name the actor. Task metadata also requires containment of the route's data
labels in the reader's current labels. Own Task metadata requires the captured
principal, kind, issuer, subject and initiator to match the reader, in the same
profile. Child linkage follows the captured parent tuple with the same owner,
tenant and profile. The metadata supplies no authority to call or cancel a Task.
Lists are bounded and continue by a cursor bound to the admitted scope and filters.
Task pages seek the indexed tenant, profile and time/identifier position before
joining presentation data. An exact matching count is read separately from the
same scoped relation in the page statement, without windowing the page scan.
Known sign-in clients are selected by the tenant, actor and OAuth resource binding.

| Read | Metadata |
|---|---|
| `GET /admin/{profile}/console/actors` | Known tenant people, recorded user and service principals and applicable configured client-credentials principals. A `principal` filter opens one known actor; `search` filters the full known directory. Retained client IDs observed through sign-in families, configured clients and observed Task participation are separate evidence. `view=servers` lists distinct observed execution deployments within the same scope, optionally restricted by server or search. Deployments are participants. No email, session credentials or tokens. |
| `GET /admin/{profile}/console/tasks` | Retained canonical Task observations ordered newest first, filtered by `principal`, `server`, canonical `task`, `parent`, `trace`, or exclusive UTC time interval `from`/`to`. The owner, initiator, mode, server, deployment, parent and time describe the captured invocation. |
| `GET /admin/{profile}/console/usage` | Daily UTC rows for `from` through `to` (exclusive), optionally a principal. Quantities, estimate and actual phases, currencies and ledger record counts remain separate. |
| `GET /admin/{profile}/console/overview` | Bounded recent Task metadata and current UTC-day usage rows for the same admitted scope, with explicit coverage and truncation. |

Actor rows show current installation roles and how each applies through a direct,
tenant-wide or group grant. The caller's own view and an authorized tenant detail
show the selected servers' declared permissions, access, effective risks, granting
roles and installation denials. Use the same grant and risk evaluation as dispatch.
Use current tenant memberships and, for the reader, their own authenticated groups.
For another actor report installation evidence only. Never borrow the reader's
groups or infer another person's identity-provider claims from past sessions.
Omit inaccessible linked runners. The projection issues no credentials and makes
no upstream calls. Bound permission detail and mark any truncation. A role can
satisfy a declaration while a repository, resource or tenant operation still
requires an independent authorization decision.

For each observation the Hub may read only the typed status, Task kind, timestamps and
progress of the exact durable UUID in its deployment's known database. It verifies
server, deployment, tenant, owner and surface against that observation; Task inputs,
outputs, status messages, errors and runtime credentials stay out of the projection.
Per-Task billed amounts come from the same database's usage records attributable to
that exact source Task, principal, tenant and server. Estimates and actual amounts
keep separate currency and phase rows. An opaque upstream ID, missing record, retired
or unreachable environment is reported as unavailable. Reads neither invoke the
Task nor choose another deployment. Database scope is reported as installation,
separate data environment, or unknown. The daily ledger initially reads the
installation database; the response explicitly excludes isolated environment totals,
so it does not present an installation-wide aggregate of incomplete data.

Task routes expire according to existing dispatch retention rules. In the same
transaction as a newly recorded route, `hub.task_observation` retains the
canonical metadata, verified OAuth client, admitted request and trace IDs,
and the proven canonical parent when present. It records the database binding
of an instance when known and whether an installed deployment was selected.
Existing retained routes supply the initial observations without inferred
client, request or session attribution. Observations remain for the life of
the installation and carry no delegated caller, task authority fingerprint,
composition or opaque upstream identifier. Only a valid UUIDv7 source Task
identifier is retained for durable reads. The route table alone governs
routing and expiry. A reader sees whether the original route still lives.
A bounded client-reported OpenCode session identifier, when present in the
admitted MCP metadata, is reduced to a digest scoped to tenant, actor and
verified client. The digest is attribution and never identity or authority.
Reads recheck the same owner, labels, tenant and profile after route expiry;
parents themselves must be visible in that scope. Source lookups share a
bounded page deadline. Missing or unavailable status and cost remain explicit.

An owner may explicitly request `actors?view=sessions&scope=own` using the
same admitted Actors App and current Computer client and refresh family. It
reads one bounded page from the ready owner's native Computer program at the
fixed `/api/session?limit=50&order=desc` endpoint, with an eight-second deadline
and a 512 KiB body limit. The host reduces the response to scoped session and
reported parent digests, bounded reported agent/model names, timestamps and
outcome. The current actor and client must match the captured Task client to
correlate `tasks?session=<digest>`. Tenant reads cannot use this filter or see
reported-session digests. Session titles, raw identifiers, paths, transcripts,
credentials, native cursors and unverified usage do not enter the response.
The native Computer admission is checked before and after forwarding. The
existing refresh-family policy verifies the current resource, authorization
server, Hub access-token issuer, client and principal. The stored family
retains the original identity provider issuer. Owner comparison uses the
stable principal identifier, kind, tenant and subject, and requires the exact
family currently attached to that Computer. The
read neither starts a Computer nor grants an open proxy.

## Usage

The Hub keeps core's usage ledger writable and readable across servers. At
startup and then once a day it creates the ledger's monthly record partitions through
three months ahead, retrying a failed attempt after a minute.

`GET /admin/{profile}/usage/daily?scope=own|tenant&from=YYYY-MM-DD&to=YYYY-MM-DD`
returns daily totals from `usage.daily` for the days from `from` up to `to`, at most
366 days, by day, principal, server, kind and phase, with the money of usage that
carries it:

```json
{
  "rows": [
    {
      "day": "2026-10-13",
      "principal": "https://hub.example/oauth#acceptance-member",
      "server": "media",
      "kind": "media.generation",
      "phase": "actual",
      "quantity": "1",
      "money": { "amount": "0.05", "currency": "USD" },
      "records": 1
    }
  ],
  "nextCursor": "eyJzY29wZSI6Im93biIs..."
}
```

`scope=own`, the default, reads the caller's own totals in its tenant. `scope=tenant`
reads every principal's in the caller's tenant and is an administrative read: the
action policy decides `admin_read`, and the admission is recorded as the `usage_read`
operation. A page holds up to `limit` rows, 100 by default and at most 1000, and
`cursor` continues a page only for the scope, principal and days it came from. The
Hub reads the table directly as the installation owner; servers write the ledger
through core's confined functions.

## Upstream Transport

The workspace pins RMCP 3.12.1 from `VeoveoAI/rust-sdk`'s `veoveo/main` at
`8aef998adaaad529fe6445df22e2a7bb141fd5a9`, the revision `veoveo-hub-sdk` pins: upstream
`rmcp-v3.12.1` with the fork's changes its `VEOVEO_FORK.md` lists. An upstream's
HTTP rejection reaches the Hub typed: upstream rmcp reports 429 and 5xx without their
body (`StreamableHttpError::HttpStatus`), and the fork reports every other rejection
with its status and body (`StreamableHttpError::HttpResponse`); either is the upstream's
answer, which the caller receives with its status, and neither discards the server's
pooled client. The fork keeps exact Task subscription filters, and ends a client worker
whose first request failed with that error at DEBUG once the caller has received it,
since the caller decides what it means; a worker fatal no caller received stays ERROR. Each registered server has its own pooled HTTP
client. A server can restart behind its port forward while the forward keeps the
Hub's side of every pooled connection open, so those connections fail only when the
next request goes out. A request that fails in its connection, unsent or with its
response broken off, therefore discards that server's client, and later requests open
new connections through a new one. Other servers keep their pools. Upstream discovery
has a ten-second deadline, which covers both attempts, and one retry after a transport
failure, 200 ms later on the server's new client. Authorization challenges, malformed
responses and MCP errors fail at once, and no mutation is retried.

Except for the typed projections below, structured results, resource contents and
unknown metadata keep their upstream values. Upstream MCP errors keep their code,
message and data. A non-success HTTP
response without an MCP error keeps its status, and an unexpected redirect becomes
HTTP 502 without its location.

In `tools/list`, the SDK's `ai.veoveo/tool-resource-links` marker identifies
namespaced extensions with a fixed resource link. The Hub validates each
declared `resourceUri` as an address within the reached provider's own scheme
and projects it into that runner's linked namespace. A caller must be
allowed to discover the tool and read its linked resource. Invalid or
refused links are omitted from discovery. A malformed marker fails that
upstream's tool discovery because the Hub cannot identify which extensions
need resource admission. The SDK marker is consumed by the
Hub; it does not follow unmarked addresses in extension data. MCP Apps'
`_meta.ui` keeps its own projection.

The Hub advertises support for the SDK's
[Rhai extension](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/DESIGN.md#rhai)
in `server/discover` with empty settings. This describes the protocol the endpoint
understands. Each visible tool's `_meta["ai.veoveo/rhai"]` identifies an available
script context. The Hub accepts this reserved link only through the provider's
resource-link marker. It projects both `resourceUri` and the provider-local
`validationTool` into the same selected runner as the script tool. The validator
must be a distinct tool in that provider's admitted listing. A missing, malformed,
foreign or inaccessible target suppresses the whole link. The caller can still
discover an independently permitted script tool. Reading the context and calling
the validator each require fresh authorization. The Hub never interprets source
or runs a script during discovery. When a person asks to inspect the context,
check its convention and profile revision before showing its phases, limits
and effects. Leave independent discovery available if a context is invalid.

The aggregate advertises the SDK's [knowledge extension](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/DESIGN.md#knowledge)
with empty settings to declare support for collection markers, search
descriptors and typed hit projection. Each search remains an independently
admitted provider's operation. A client follows the selected provider's
actual search schema and collection templates. Discovery itself never
launches a search, embeds a record or distributes a query to other providers.

The Hub advertises the SDK's [ontology roles](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/DESIGN.md#ontology)
at revision 1. This states what the aggregate can project. The caller's current
tool and template listings determine which capabilities are available.

In `tools/list` a computation can carry the metric role. The Hub checks its
typed marker and resolves both the definition and evidence tools against
the same provider's complete caller-admitted listing. All three local names
must be distinct. Project both references through the computation's selected
runner. A malformed or repeated marker, a foreign or missing target, or a
refused tool removes the whole link. Preserve unrelated metadata and each
independently admitted tool. Runtime-specific parameters, source checks,
execution and verification remain with the provider and consumer.

For a concept resolver, admit its domain listing through the same selected
provider as the resolver. For a relationship reader, preserve the requested
direction and statement order. For an action reader, project only the native
targets admitted in the same provider's listing. The browser can inspect
those descriptors without running them. A read of eligible actions can only
narrow that set. Invocation still goes through ordinary tool admission and
the owner's current eligibility checks.

The [SDK](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/DESIGN.md#ontology)
and Hub agree on which fields in a typed request or result are resource
identifiers. For a linked tool call, remove the caller's Hub projection
metadata and supply the selected link. A provider uses that name to undo the
projection of a subject on a registered semantic reader. Reject an address
in a different runner. An unlinked call has no link. This hint carries no
authority. Keep the signed identity, repository grant, native read and
cursor binding intact. Forward no permission or claim in a projection hint.
Ordinary tool calls require no additional discovery requests.

Consume the SDK's typed result markers. Project provider-local identifiers
in search hits, domain and concept results, relationship pages and action
choices, including citations. Keep structured results, their MCP text
representation and resource links consistent. A caller can issue the next
read using the returned address unchanged. Preserve cross-provider references,
term IRIs, opaque cursors, revisions and history points. Recheck a target's
current selection and admission before returning its projected tool name.
For a marked actions result alone, reopen the selected provider's admitted
tool listing using the existing discovery cache and its bounded deadline.
Require each returned selection to match the originally requested subject,
revision and point after projection. Retain only choices that exactly match an available binding on the action
reader at that revision of the listing. An unresolved listing withholds
choices, and another provider cannot delay this read. Ordinary tool calls
perform no such listing. Check every JSON text mirror against the original
structured result and check knowledge resource links against the corresponding
hits before projecting them together. Fail a malformed marked result without
exposing its body. Never search
unmarked JSON for strings that resemble identifiers.

For the description role, in each provider's template catalog,
the Hub resolves the record and description as a pair from the same complete
caller-admitted template listing. It validates the SDK marker, provider scheme,
unique target and description media type before projecting both templates
through the selected runner. A denied, malformed, foreign or dangling reference
loses the ontology marker. Other extensions on a readable record remain visible.
The ordinary template listing grants no access to any instance.

For a read marked by the provider as a revision 1 ontology description, require
a single JSON-LD text body for the requested upstream URI. Check the typed node
and the provider's subject scheme. Project the subject and provider-local related
and evidence IDs through the same runner. Cross-provider resource IDs already
use their owners' public addresses. Vocabulary IRIs and predicates stay fixed.
Malformed marked responses fail the read without exposing the body. Unmarked
JSON-LD keeps its original text. The existing authorization, audit and zero
freshness requirements apply to each read.

The Hub checks resource policy before it reads. The read handler commits one
`mcp.read` audit record before it returns a result; a failed commit prevents delivery.

## Hosted Resource Issuance

An OAuth protected resource is admitted by the current catalog: either an MCP
profile or a typed `CatalogSection` contribution. Authorization requests, codes,
refresh families, revocation and current-session checks bind the actual resource
ID. Contributed resources have no fabricated MCP profile. Their broker client is
selected by resource, authorization server and identity provider. MCP retains its
profile-specific grant selection and its tenant check; a contributed owner decides
its own data.

The common `issuance` module owns signing, issuer, subject, audience, client,
family, timestamps and token purpose. A typed `TokenProfile` authorizes against its
section in the request's admitted catalog revision. The resulting private
`AuthorizedToken` binds that owner grant to the common resource/client/identity
context. Its encoded owner claims must have declared codecs and cannot replace
common claims. Signed purposes distinguish a login credential from a resource
credential and are parsed as a closed type. Existing MCP tokens retain their
existing claim shape without a purpose field. Protocol handlers remain responsible
for authenticating callers and admitting current session authority before issuance.

Native integration belongs only to a binary composition contribution, outside the
generic OAuth library; it supplies typed catalog records and claim encoding, not
an additional issuer process or a parallel grant database. Revision publication and
its existing transaction/audit boundary persist contributed records and a generic
revision-identity/digest success audit. A shared publication guard orders durable
publication and local catalog/HTTP-client adoption. Other replicas follow the
native active-pointer notification and initial/reconnect reconciliation stream,
using the same guard and admission. Failed adoption logs the error and stops the
hosted process rather than retaining an indefinitely stale issuer. Propagation is
asynchronous: in-flight requests retain their admitted revision, and native tokens
already issued retain their rights until expiry. There is no synchronous global
revocation claim.

Migration `0003_oauth_resource.sql` is an explicit development hard cut. It discards
hosted OAuth requests/codes, refresh families/tokens, browser sessions and pending
Computer login state. It clears only Computer authentication/readiness pointers,
retaining owner mappings, native workspace IDs and working storage. Tasks,
Artifacts, trusted configuration and unrelated storage are untouched. A fresh
ordinary login establishes new custody; there is no legacy binding or backfill.

## Public Routes

A server's public routes carry no Hub authentication and serve only callers that verify
themselves, such as a signed webhook. Each is a prefix its registration declares under
its mount, with the largest body it admits and its request rate. `src/surfaces` serves
every deployment's at `{issuer origin}/instances/{deployment}/{slug}/...`, the
deployment's `veoveo_public_base` followed by the rest of the prefix, so an instance's
routes need no tunnel route or Hub service of their own, and a branch keeps its URLs
across pushes. The path after the deployment is the server's own, `/{slug}/...`, and the
request reaches that deployment, live or orphaned, as long as it is registered:

1. The path must be one of nonempty segments with no dot segment and no encoded slash,
   dot or backslash, and it must lie within a declared prefix; anything else, an unknown
   deployment included, answers 404, so a server's own router reads the path as the Hub
   matched it and nothing outside its prefixes is reached.
2. Each prefix of each deployment has a token bucket in each replica that holds as many
   requests as its rate and refills at its rate; an empty bucket answers 429 with
   `Retry-After`.
3. A body declared or read beyond the prefix's limit answers 413; the Hub reads the body,
   at most 16 MiB, before it forwards.
4. The request goes over the deployment's upstream transport, its factory sandbox's
   forward for an instance, with its method, path, query and headers, minus hop-by-hop
   fields and `Cookie`, since the issuer's cookies are the Hub's sessions, and with
   `Host` set to the issuer's host, the public base's, which the server admits for its
   public routes. The answer comes back streamed, minus hop-by-hop fields and
   `Set-Cookie`, since no server sets a cookie on the issuer's origin.

The Hub records no audit of a public route request: no person makes it, and the server
verifies its caller.

A public route serves callers that verify themselves, so its path and query can hold a credential,
such as a share link's secret. A request's span and the log lines under it stop at
`/instances/{deployment}/{slug}/{route}/…`.

## Apps Host

The Hub is the installation's MCP Apps host, a web host by MCP Apps `2026-01-26`. An
App is a server's `ui://{slug}/{page}` resource with MIME `text/html;profile=mcp-app`.
The Hub finds it in the catalog the person sees, as any MCP client of the profile finds
it; nothing registers an App by hand, and the Hub names no App. `src/apps` holds the
host; the SDK's [Apps contract](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/src/apps/DESIGN.md)
fixes what any host does.

### App Origins

`VEOVEO_APPS_SANDBOX_ORIGIN` names the sandbox proxy's public origin,
`sandbox.{apps domain}`, such as `https://sandbox.apps.veoveo.example`; its host's
first label is `sandbox`, and the rest is the apps domain, whose wildcard
`*.{apps domain}` the installation routes to the Hub. For example,
`*.apps.veoveo.example` covers every registered app origin and the sandbox proxy.
One wildcard DNS, TLS and ingress configuration covers the apps domain. Without
`VEOVEO_APPS_SANDBOX_ORIGIN`, `/apps/` answers 404 and the Apps listener is not bound.

| Origin | Listener | What it serves |
|---|---|---|
| The issuer's | The Hub's | The canonical App address, host page or admitted direct-entry redirect, and bridge |
| `sandbox.{apps domain}` | The Apps listener | The sandbox proxy, and nothing else |
| `{token}.{content domain}` | The Apps listener | One item on the [content domain](#content-domain) |
| `{slug}.{apps domain}` | The Apps listener | A registered server's authenticated app origin for a signed-in person ([server app origins](#server-app-origins)), reached through admitted direct entry or `ui/open-link` |

The Hub's own listener never serves the proxy page or an app origin, and the Apps
listener reaches no route of the Hub's own. OpenShell's native ingress selects the Hub
sandbox's service by the service hostname and rewrites the upstream `Host`, so the Apps
listener reads the public name from `X-Forwarded-Host`, which the installation's tunnel
sets on the wildcard route from the name the browser asked for, replacing any value a
client sent, and which the ingress passes on. A request whose one `X-Forwarded-Host` is
`{slug}.{apps domain}`, with the sandbox origin's port, of a server whose registration
declares an app origin goes to that origin. The sandbox proxy answers `GET /` only when
the one `X-Forwarded-Host` names its configured authority. Other paths and unrecognized
hosts return 404. The Apps listener ignores the request's `Host`. The Apps
listener, on `VEOVEO_APPS_LISTEN_ADDRESS` and loopback-only by default like the Hub's, is
exposed as the Hub sandbox's OpenShell service `apps`, beside its `http` service, and the
route for `*.{apps domain}` names that service. The issuer's origin and the sandbox origin
come from configuration, and the host page uses the latter as the proxy frame's source
and as its `postMessage` target origin.

Startup refuses a sandbox origin that is not an `https` or `http` origin, whose host's
first label is not `sandbox` or whose apps domain is not a lowercase DNS name of at
least two labels, or whose apps domain is the issuer's host or a parent of it, since a
slug equal to the issuer's first label would then share the host page's origin. App
origins take the sandbox origin's scheme and port. The slug `sandbox` names the
proxy's origin, so registration refuses it, and no App path names it.

### Server App Origins

A server whose application needs its own cookies, storage and routes, such as an
existing web editor, declares an app origin in its registration's surfaces and the
permission that admits a person to it as its `app_origin` requirement. Its origin is
`{slug}.{apps domain}`; the origin is the server's alone, so its script reaches neither
the issuer, nor the sandbox origin, nor another server's origin. The Hub signs the person
in through the issuer, as identity-aware proxies do, and holds the session itself:

1. A page load on the app origin without an admitted session is sent with 303 to the
   issuer's `/app-origins/{slug}?path={path}&state={digest}`, carrying a new random
   state in the host-only cookie `__Host-veoveo-app-state` of the app origin, valid ten
   minutes, and its SHA-256 in `state`. `path` is the path and query to return to,
   absolute, without a scheme-relative start, backslash or control character, at most
   2 KiB. Any other request without a session answers 401.
2. On the issuer, the person's Computer session admits them as it admits an App's host
   page: without one, a page load signs in at `/computer`, and the sign-in returns to the
   same entry. A server that no registration declares an app origin for answers 404.
   The server's `app_origin` requirement must allow the person, decided as for a request
   on the origin (step 4): a bearer of the family through the Hub's profile
   authentication in process, so the decision sees the subject every request sees, its
   scopes and groups included; otherwise the entry answers 403. The Hub then stores a code, 256 random bits of which it
   keeps the SHA-256, bound to the state's digest, the server, the person's Computer and
   session family and the return path, valid 60 seconds, and sends the browser with 303
   to `https://{slug}.{apps domain}/_veoveo/session?code={code}`.
3. `/_veoveo/session` is the one path of every app origin that the Hub answers itself:
   a code is consumed once, only on its server's origin and only with the state cookie
   whose digest it is bound to, so a code that leaks opens nothing in another browser,
   and a code another browser started cannot be planted. It opens a session, 256 random
   bits whose SHA-256 the Hub keeps with the server, the Computer and the family, sets it
   in the host-only cookie `__Host-veoveo-app` until the family expires, clears the state
   cookie and returns to the path. Every redirect answers `private, no-store` and
   `Referrer-Policy: no-referrer`.
4. Each request with a session cookie is admitted again: the session must belong to
   this server, and its family is admitted as the Computer's own session admits it,
   unrevoked, unexpired and still the Computer's. The Hub issues the family a bearer that
   lives 60 seconds, as the bridge does, and admits it through the Hub's own profile
   authentication in process. Admitted to the person's execution, the request routes to
   the instance they selected for the server, which must declare the app origin; the
   server's `app_origin` requirement must allow them, or the request answers 403.
   Both the issuer's entry decision and ordinary requests evaluate current OAuth
   authority and policy in that captured selection, narrowed to the actual reached
   registration. An unselected branch's declaration neither grants access nor makes
   the selected slug ambiguous. For a linked branch, the existing caller repository
   grant chooses the reached runner first; authorization uses that runner's own
   declaration even when a sibling runner declares different requirements. Other
   servers and grants remain in the same selected catalog generation. It
   goes over that deployment's upstream transport with its method, path, query, headers
   and streamed body, minus hop-by-hop fields and the Hub's own cookies, with `Host` set
   to the app origin's host and the person's forwarded token, which lives 60 seconds and
   names the server's endpoint as its audience. The answer streams back minus hop-by-hop
   fields and any `Set-Cookie` of the Hub's own cookie names; the application's own
   cookies, on its own origin, pass both ways.

A program acting for a person, such as one that feeds a server's live state, holds no
browser session. A request without a session cookie that carries `Authorization: Bearer`
is admitted by that token instead. The token's audience names one of the installation's
profiles by its protected resource, and that profile's authentication admits it in
process, as the profile's MCP endpoint would. The request then goes on as in step 4, with
the server's `app_origin` requirement deciding and a forwarded token for the token's
subject. A page cannot set that header on its requests or on a WebSocket's opening, so a
bearer admits no request a browser makes for another site. A request with a session cookie
is admitted by its session alone, whatever else it carries. One with neither is refused as
in step 1.

A WebSocket ([RFC 6455](https://www.rfc-editor.org/rfc/rfc6455)) reaches the application
like any other request, and the Hub keeps it open the way it keeps a Computer program's:

- **Origin.** An opening with a session cookie must carry an `Origin` that is exactly the
  app origin. Every app origin is same-site with every other, so `SameSite=Lax` alone
  would let another server's page open one with the person's session. A bearer's opening
  needs no `Origin`.
- **The connection.** The Hub forwards the opening with its `Upgrade`, `Connection` and
  `Sec-WebSocket-*` fields. Once the server answers `101`, it joins the two connections
  byte for byte and reads nothing in them.
- **Re-admission.** While the connection is open the person is admitted again every five
  seconds, as in step 4, each read bounded to five seconds:
  - the session's family is still admitted, or the bearer is unrevoked and the family it
    was issued in, if any, is unrevoked and unexpired;
  - the instance is still the one they selected;
  - the server's `app_origin` requirement still allows them.

  A refusal, a failed read, or the end of the credential closes it, so a revocation
  reaches an open connection within ten seconds. A session ends with its family. A bearer
  issued in a refresh family, as a person's sign-in issues every token, ends with that
  family too, not with the token: a program renews its token in the family every quarter
  hour, and an open connection cannot take the new one, since the Hub reads nothing in it.
  Ending the connection with the token would break a program's live feed every quarter
  hour. A token taken from its program and used to open a connection therefore keeps it
  until the person signs out, or the family is revoked or expires, as a taken session
  cookie would. A bearer issued in no family ends with the token. The server learns who is
  on the connection from the forwarded token of its opening, and relies on it while the
  Hub keeps the connection open.
- **Limit.** A WebSocket holds one of the server's 64 forwards for as long as it is open
  ([forwarding](#private-computer-browser-ingress)). A server's WebSockets hold at most 32
  of them at once, so its requests always keep the rest; an opening beyond that answers
  503.

Any other answer that streams, such as server-sent events, is admitted again the same way
for as long as it streams, and ends on a refusal.

An App opens its server's app origin with MCP Apps' `ui/open-link`; it cannot frame it.
A frame nested in the App's frame inherits that frame's `sandbox="allow-scripts"` and
its opaque origin. The origin's session cookie is not sent and the application has
no storage. The host page carries the App's server's app origin when the server declares one, `computerApps`, `/computer/apps/`, and
`viewPages`, `/view/`. Its `ui/open-link` navigates the page to a URL of exactly that
origin, to a URL under `/computer/apps/` on the issuer's origin, a relative one
resolving there and its dot segments resolved first, which reaches the signed-in
person's own Computer alone, to a URL under `/view/` there, a
[file's page](#content-domain), to a [catalog record](#live-catalog), or to a URL under
`/apps/` there, `appPages`, another App's page, which admits the person as any page
does, and refuses every other target. An App page takes a query:
the host hands its pairs to the view once it has initialized, as the `arguments` of MCP Apps'
`ui/notifications/tool-input`, so one App can open another at a place. They are a stranger's text
to the view, which reads with them only as the person.

An App can opt into direct top-level entry at its own registered origin's root
through the SDK's `ai.veoveo/app-entry` declaration. The Hub derives destinations
from the caller's visible, unambiguous App resources after policy admission and
the installation's registered origins. The home page links straight to those
destinations. For `ui/open-link` the host matches an exact canonical App path
against the same destinations before it navigates. Only the bounded query goes
with the request. The frame supplies no destination origin. The browser visits
the application once, so Back restores the source App. The target's ordinary
session, selection and permission checks apply even if access has since changed.

A bookmark at the canonical Hub path still goes through the usual live App
admission. For a direct entry the Hub answers with a private, non-cacheable 303
to that same root with the validated query. No App frame or script runs in
transit. A malformed entry or missing registered origin is refused. Apps without
the declaration continue to open in their sandbox.

The host advertises the optional experimental capability `ai.veoveo/app-location`.
A view using that capability can change the query on its own App page in place. It
sends `ai.veoveo/app-location` with string-valued `arguments` and an `action` of
`push`, `replace` or `close`. The host encodes the arguments and changes only
the named query parameters. Close removes those parameters on a copied link, and
other query parameters stay in place. The location is limited to 3,072 bytes so it
fits the sign-in return cookie. The host retains the canonical App path and issuer origin and owns the browser
history entry. Opening a preview pushes an entry; choosing another item replaces that
entry. Closing a preview opened here returns to its preceding gallery entry. Closing
a preview reached from a copied link replaces the current entry with its gallery
location. An ordinary browser Back or Forward delivers the new arguments, including
an empty set, through `ui/notifications/tool-input`. The same input restores an App
after reload. The App interprets its own identities and applies the same authorization
to every named resource as it does when a person clicks through the gallery.

`hub.app_origin_code` and `hub.app_origin_session` hold the codes and sessions; a family's
or Computer's deletion removes them, and an expired or revoked family admits none.
Ending a person's sessions therefore ends their app origin sessions with them.

### Direct URL

`GET /apps/{slug}/{page}` opens `ui://{slug}/{page}`. The raw path parses into one
canonical URI: `{slug}` is a server slug other than `sandbox`, and `{page}` is one or
more segments of RFC 3986 unreserved characters, none empty, `.` or `..`, at most 512
bytes in all. Any other spelling, a percent-encoded one included, answers 404, so one
URL names one App. Browser code takes no authority from the path. The Hub admits
the address only when that exact resource, an App by its MIME type, is in the catalog
the person sees now under their own selection. An admitted self-contained App opens
its host page. An admitted direct-entry App redirects to its registered origin
as described above. An unavailable App answers 404.

The browser session is the person's Computer session: the host-only `__Host-computer`
cookie that [browser ingress](#private-computer-browser-ingress) admits, which selects
the person's live refresh family of the Computers' client and profile. Apps therefore
need the installation's `computers`, whose sign-in they use, though not a running
Computer sandbox. A document navigation without an admitted session goes to
`/computer` to sign in, with the host-only `__Host-computer-return` cookie, valid ten
minutes, naming the App's path and its encoded query. When that sign-in sets the
session, the callback validates the canonical App path and bounded query again,
clears the cookie and returns the browser there. Any other request without a session
answers 401.

The host page renders the App with the display mode `fullscreen`, the only one it
offers.

### Home Page

`GET /` is the way in: a page with a card for each App the person sees now under their own selection, by title, and one for their
Computer. It asks the catalog as an App's direct URL does, with the same session, so an App a person may not open is not on it and
the Hub names no server. A card links to the canonical Hub path for a self-contained App
or the registered origin's root for a direct-entry App. A document navigation without a
session signs in and returns here.
The trusted header identifies the signed-in account. The Hub reads the person record for
the admitted session principal in its tenant and shows the email when available. It uses
the recorded display name or the admitted family's display name, omitting identifiers
used as fallback names. If no readable label is available, it says so. A server's title,
description and icon and the account label reach the page only escaped, an icon only as
a `data:image/` URI. While visible, Home uses the live catalog's admission
and change stream in a signal-only mode (`POST /catalog/changes`). It runs
no list jobs and sends no provider identities or descriptors. Recheck the
private Home document on connection, on a new admission epoch and on a
resource invalidation affecting the selection, even after complete discovery.
Ignore other surfaces and fetch completions so that reading Home cannot
trigger a refresh loop. Subscribe before admission to cover a concurrent
registration. Use the same session rechecks and disconnect handling as Catalog.

Coalesce notices, cancel superseded reads, and retry partial results and lost
connections with bounded backoff. A scheduled upstream watch expiry still
invalidates cached lists. It tells Home to renew the document in place,
keeping the admitted links usable during the bounded read as during a partial
retry. Each navigation checks access again. A changed selection, an explicit
list change, a broken watch or lost notices clear obsolete cards immediately.
Clear personal data if admission or the read fails. Replace the entire
authorized view, including the account, on each current answer. A hidden
page disconnects and rechecks on return. Verify repeated credential renewal
without a gap in cards and compare withdrawal during the same session.
No browser request goes directly to providers to discover Apps.

Subscribe to catalog publication and principal selection before admitting
either browser stream. Recheck on the signed-in principal's change or a
gap in notifications. Keep the current jobs when the admitted composition
has not changed. Discard pending work on a changed epoch. The periodic
session check covers missed signals. No branch or principal goes to Home.

Use the live Catalog's coverage decoding on every MCP list page. A complete
empty list has no discovery notice. An incomplete list shows a neutral retry
without revealing provider names. An unresolved direct entry offers another
admission check only when that server is missing from coverage. It never
opens a frame or redirects on speculation. The bridge restricts both
resources and discovery failures to the App's own server. Retain Hub's
composition-bound cursors. Discard a Home, direct entry or bridge listing if
publication, a matching branch change or a missed signal invalidated it during
the read. A notice for a different principal cannot invalidate this answer.
Hold a second page across both cases. Verify a branch change with unchanged
registrations refreshes open browser streams before the next session check.
Exercise later-page failures, denied and empty lists, retry, recovery and
withdrawal with another App still usable. Hold a Catalog job open through
a registration change. A connected Home receives a refresh signal without
waiting for that job or learning which provider changed.
Hub-rendered App documents answer `Cache-Control: private, no-store, no-transform`.
Intermediaries must preserve the escaped account text and the document's script policy.

### Live catalog

Home links to `/catalog`, a trusted, read-only view of the signed-in person's
selected MCP profile. The page opens without consulting any upstream. A
searchable catalog groups admitted tools, resources, templates, prompts and
skills by provider. A contract opens on demand with its exact MCP descriptor,
input and output schemas where present, and extension declarations. Distinguish
the Hub profile's advertised protocol capabilities from provider declarations
on individual descriptors. A missing surface while discovery is incomplete is
unknown. Only a finished, admitted list can establish absence.

Organize the three views around the question a person is asking. **Capabilities**
opens on a provider directory with an interactive breakdown by kind. Use counts
and proportional marks to show the composition of the visible selection. **Contracts**
starts with the declared extensions, providers and operations that implement them.
Show a schema when its operation is selected. Preserve the same exact underlying
descriptor when moving between the two views. A partial count means “seen so far.”
The visible names, counts, extensions and connections all come from the current
selection. No provider name or extension roster is compiled into the page.

**Ontology** opens on one navigable class diagram, with a place for each declared
class, including isolated classes. Draw a class once and join its actual incoming
and outgoing predicates. Keep parallel predicates, self-links and disconnected
components distinguishable. A link between classes describes what the shape allows.
Opening a class focuses its neighborhood, its relationship names and the contributing
templates. Keep the other classes within reach. Zoom, fit, keyboard navigation and
a legible list help readers explore dense graphs. The provider filter changes the
diagram and its counts together. Preserve the selection only while the source still
admits it. Lay out the visible diagram for the available space without requesting
all possible records or assigning significance to a node's position.
Keep directed edges clear of unrelated nodes where the geometry permits.
Place predicate labels away from node bounds and earlier labels, with
readable wrapping and an exact text equivalent. For a crowded diagram,
preserve the edge and give its label space outside the node cluster.
A node's visible title should use available label space before truncation.
For a large connected component use the clear gaps between its layout
cells to route an obstructed edge with a bounded number of candidate
polylines. Limit corner visibility searches to small components. Every
admitted node, directed statement and label remains in the diagram, and
Fit restores the complete map when the selected neighborhood is enlarged.

Opening an authorized record brings its neighborhood into the first screen. A
person can follow a related node and return along the path of selections. Reopen
a previous location through the same current access checks. A browser history entry
can identify a request but cannot supply data, cached evidence or a grant. Provide
a visible route back to the class map. Lead with legible names, classes and
directed predicates. Put complete identifiers, source statements, templates and
raw data within reach on demand. Use the text equivalent for navigation as well
as inspection. Present an unavailable target as a gap. Do not display outgoing
mentions as a complete inventory of incoming references.

Before a selection, the Capabilities view gives a compact summary by
provider and kind. A person can narrow the listing to a provider or
one of its kinds and return from a descriptor to the summary. Count
the entries already admitted to the page and identify incomplete lists.
Do not display a zero for a surface whose absence has not been established.
Group only visible entries. A grouped name cannot identify a deployment
or authorize a read. Keep the active selection, keyboard focus, scroll
position and filters stable while new results arrive. The summary shares
the same updates as the listing and issues no further requests.
A selected capability leads with the provider's purpose and, for a tool,
a compact flow showing declared required input names, the operation and
declared return fields. Missing or composed schemas can have no simple
field list. Describe that limit without guessing types or constraints.
Show Task or execution hints only when the descriptor declares them.
Keep related, currently admitted descriptors and the raw MCP descriptor
available. Full schema tables, field constraints and extension declarations
belong in Contracts. One explicit link opens the same admitted descriptor
there, retaining the shared search when it still matches the selection.

The Contracts view groups the profile's extension settings, listed provider
declarations and route markers by their actual identifiers. On selection,
read a currently listed SDK `{scheme}://contract` through `resources/read`.
Check its projected URI, single JSON item and typed `ContractDeclaration`
against the owning provider. It identifies the contract and provider.
The live tool and resource lists describe what this person can use. A
visible Rhai link can similarly open its declared, readable context and
the validator's descriptor. Metric links lead to the declared definition
and evidence tool descriptors. Follow only exact, admitted references.
Discovery never invokes validators or computations. The file inspector can
request an explicit, non-evaluating check through the current Rhai declaration.
Only the validator bound by the selected descriptor is eligible. Check the
epoch, descriptor digest, resource, matching provider and link, read authority,
typed source and response. Recheck on completion. Never accept an RPC method,
destination, tool arguments for execution or a user-supplied validator name.

Connect an admitted App to its catalog entries through ordinary MCP Apps
declarations. Derive a same-origin path only from a listed App resource's
canonical `AppView`. A tool may refer to that App through its declared
`_meta.ui.resourceUri` on the same server. The Ontology view can then
offer the App linked to a visible concept resolver. Match the exact URI
to a unique, current App resource, including the ordinary shared view of
a linked server. A missing or ambiguous declaration yields no link.
Remove the link as soon as either declaration leaves discovery. Opening
the App is an explicit navigation through its normal host route, which
checks access and App policy anew. Discovery fetches no App document,
does not invoke the tool and never uses a provider-supplied web address.

A link to `/catalog` opens Capabilities. The `#contracts` and `#ontology`
fragments select those views. An explicit tab choice or record selection
updates the browser history. Back and Forward restore the view under
current access. A fragment neither supplies a credential nor initiates a
tool call. Keep searches, grants and returned data out of the address.

The browser uses the host's same-origin session. The host holds the short-lived
credential and goes through the person's in-process MCP path, including current
selection, linked runners, item policy, projection, pagination and required
audit. The browser cannot supply a profile, deployment, credential, RPC method
or upstream URL. The App bridge and the surfaces available to embedded Apps
stay unchanged. The document and all personal data are private and uncached.
The script loads from a content-addressed path on the issuer. Descriptors,
labels, URIs and graph values are untrusted text. No external schema, vocabulary,
icon or program is fetched.

The host opens `POST /catalog/stream` with an empty body and receives
newline-delimited JSON summaries, an admission epoch, per-slot updates and
heartbeats. `POST /catalog/detail` reopens a selected descriptor by its epoch,
surface, admitted provider, identity and digest. `POST /catalog/contract` and
`POST /catalog/rhai` use the same input to read the selected SDK declaration
or the tool's listed Rhai context. `POST /catalog/description` accepts an epoch,
the selected template surface and a native record URI. Every data endpoint
requires the issuer's origin and current browser session.

Discovery uses the registered providers the caller reaches. No provider
inventory is maintained for this view. For an isolation profile the host can
narrow a list to one provider inside an authenticated request. This restriction
can only remove candidates after selection. It is private to the host and never
accepted over MCP from the wire. Shared Apps, prompts and skills retain their
usual runner rules. Use the existing discovery cache, per-authority work claims,
invalidations and deadlines. Honor zero-lifetime caller-scoped results. A
profile requiring complete discovery retains its ordinary completeness rule.

The host streams compact results to the page as each provider and surface
finishes. Bound concurrency, per-provider waiting, response sizes and queues.
Give independent providers a turn before admitting more work for a
provider that already has a list in flight. In particular, several linked
runners of one server can appear together at the front of the queue.
Use the server slug for scheduling that first pass only. Keep each
runner's selection, grant, work claim, results and retry state distinct.
Fill spare capacity with independent runner work, with at most two
lists per selected runner and eight across the stream. A stuck runner
must not serialize siblings or prevent other providers from answering.
Coalesce duplicate work. Show partial results and pending or unavailable
surfaces separately. A failure does not withdraw other providers' results.
Retry gaps with bounded backoff and allow an explicit retry. Cancel obsolete
work on disconnect. Scoped work shared with other callers can finish only
under its original cache ticket.

The browser coalesces slot bursts into a display frame. Bound the visible pages
of sorted summaries, schema field previews, descriptions and evidence references.
Show exact descriptor and JSON-LD text on request. Invalidate withdrawn rows,
selected details and affected graph data immediately, including while a display
frame is pending. Preserve a person's descriptor selection across re-admission
only by its exact job and identity, using a fresh descriptor and digest. Keep
companion tool links current as their lists become available. A transient stream
failure clears displayed data and retries with a bounded delay. Only a refused
session produces a sign-in state.

Resolve the selected entry and filters before choosing between a directory
and its results. When discovery establishes that the selection disappeared,
return to the directory in that same update if no filters remain. Preserve
the reader's search and any still available filters. During rediscovery a
filter can wait for its provider or declaration, but only a current entry
can supply a label. Once all lists complete, discard absent filters so a
later registration cannot silently narrow the reader's view again.
Apply the same rule while another tab is visible. Only read the descriptor
again when the reader returns to a view that displays it.

At scheduled watch expiry, discard the expired cache entries and relist
under the current caller as usual. In the same admitted view, keep the
displayed entries while that list renews, for at most one admission interval.
The replacement watch opening and its list completions cannot extend this
deadline. Supersede outstanding work on every notice. Apply each current
result, including an empty list or failure, immediately. A broken watch,
explicit change or missed notice clears affected entries immediately.
The display never authorizes a request. Check an open detail across
unchanged renewals, a stalled renewal, a changed list and withdrawal during
renewal, including a late result for the previous selection.

A fresh list may arrive before its change subscription opens. Reconcile it
when the subscription opens. If the watch fails, keep the gap visible and
retry with a bounded delay even when the initial list succeeded. Reuse the
same opening attempt for concurrent requests with the same authority.

Registration, withdrawal and MCP list changes invalidate the affected view.
Reconcile on reconnection and periodically recheck session and selection where
there is no notification. Reject late pages, details and graph reads from an
obsolete selection or generation. Clear withdrawn entries and their open
details. A change notification for an already admitted generation and
authority preserves that stream's work and slot revisions. At the browser,
each stream reset starts a fresh set of slot revisions, even when the
admission digest repeats. On loss of admission clear personal data and stop
discovery. Only an
authorized descriptor or the existing bounded discovery status may identify
a provider to the browser. No failure carries private upstream diagnostics.

An App may use the existing `ui/open-link` operation to navigate to
`/catalog#record=` followed by one percent-encoded native record URI. The
host accepts only this exact bounded, same-origin catalog location, without
credentials, query or extra parameters. The fragment stays in the browser.
The link passes no RPC permission or response back to the App. Treat the
fragment as untrusted input and resolve it only after live discovery, just
like a record address entered by the person. Never infer a linked runner
from the name of a server.

The Ontology view offers the admitted record and description template pairs
marked by `ai.veoveo/ontology`, and concrete matching records when listed.
Preserve the SDK's optional SHACL shape when projecting a pair. Check
it with the SDK before use, including on the response to a description
request. In the absence of a selected record, draw the available classes
and their directed relationships from the admitted shapes alone. Label
them as declarations. For an inverse path the related class is the source.
Group by full term IRI, retain contributing providers and templates and
let a person focus on a class or filter by provider. Keep a text equivalent
and individual templates available. A class with no published relationships
can stand alone. An incomplete set of lists cannot establish absence.
Update or remove the affected declarations with their source markers.
Never manufacture instances, read records or call a tool to build this view.
Keep the class diagram separate from the graph of a selected record.
A pair can have whole path variables and one terminal reserved expansion.
The tail retains its component boundaries on both sides. Require a unique
matching record template, reject empty and traversal segments, and verify
both directions with the SDK before reading. Never turn an opaque query
or a fragment into part of a record path.
A person can enter a native record URI or follow a related record. For each
step recheck the unique current pair, bind it using the SDK, read only its
description through `resources/read` and verify the returned URI, media type,
JSON-LD profile and subject. Show directed predicates, types, reverse edges
and evidence references with a text equivalent and the original description.
Distinguish a mention from a separately verified description. Follow links
only on request and only through their own admitted pair. A failed read
cannot leave a previous result displayed for that selection. The view never
calls a tool, crawls records or builds a second graph store.

Keep the selected subject and arrow direction visible on a narrow screen.
Use vertical paths when a horizontal path would clip its targets. The
text equivalent retains each full identifier. A shortened node label
preserves the beginning and end of a long identifier. A change in viewport
size redraws the current data without another discovery or record request.

An individual record's grants can change without a template change. Recheck
only the selected description at bounded intervals while it is visible and
when returning to the page. Allow one outstanding read for that selection.
Clear the graph on expiry, refusal or loss of the selection. Discard responses
from a previous selection even when the user has since revisited the same URI.

Show the ontology roles the selected provider actually declares. Follow a
concept resolver to its domain listing and an action reader to its native
tool descriptors when those results become available. Explain the direction
and paging of a relationship reader from its declared contract. A provider
can associate a review App with a listed tool through MCP Apps. Offer the
ordinary App route only for an admitted, known App resource on that provider.
Opening a review App creates a separate, normally authorized App session.
Never invoke an action or run a search merely to render a catalog entry.

### Host Page And Sandbox Proxy

The host page and the proxy page are plain HTML, each with one small script, embedded in
the Hub without a build step. The trusted host reserves a slim header with a link to
Home and the same private account label. The fullscreen App uses the space below it
and receives the proxy frame's actual dimensions. The host removes the label when the
bridge or a listen reports sign-out. Only the trusted host renders this label. The App
configuration, bridge, proxy and full-page App origins carry no such label.
The host page carries the App's URI, title, validated
policy sources and proxy URL as JSON data in a `<script type="application/json">`
element, never as markup. Its policy is `default-src 'none'; script-src 'self';
connect-src 'self'; frame-src {sandbox origin}; img-src 'self' data:; base-uri 'none';
form-action 'none'; frame-ancestors 'none'`, and it answers `Referrer-Policy: no-referrer`
with the same cache policy as Home. Its script is at `/apps/host-{digest}.js`,
the first 16 bytes of the script's SHA-256 in hex, and answers `Cache-Control: public,
max-age=31536000, immutable`: a cache anywhere between the Hub and the browser may keep
it, and a new Hub's host pages, which no cache keeps, name its new script. A CDN rewrites
a shorter lifetime, such as Cloudflare's four-hour browser lifetime over `no-cache`, so
a script at a fixed path would outlive the Hub that served it.

1. The host page creates the proxy frame from the sandbox origin with
   `sandbox="allow-scripts allow-same-origin"`, as the specification asks of the
   proxy, and accepts a message only when its source is that frame's window and its
   origin the sandbox origin. One App cannot speak as another: each App has its own
   proxy frame in its own host page.
2. While the proxy loads, the host starts one `resources/read` for the admitted
   App's HTML through the bridge. Check both arrival orders. Send the HTML and
   the App's `csp` once in `ui/notifications/sandbox-resource-ready` only after
   a successful read and `ui/notifications/sandbox-proxy-ready` from that proxy.
   A refusal displays a host error. Ignore duplicate readiness, messages from
   other frames or origins and answers after the page closes. Never reuse a
   previous page's read.
3. The proxy creates the App's inner frame with `sandbox="allow-scripts"` and the HTML as
   its `srcdoc`. It never adds `allow-same-origin` and ignores a `sandbox` override, so
   the App has an opaque origin, no cookies and no storage. The proxy forwards every
   other message between the host page and the App, to the host only at the issuer's
   origin, and sends nothing of its own.
4. The host answers `ui/initialize` with protocol version `2026-01-26`, the
   `hostCapabilities` `serverTools` and `serverResources`, and a `hostContext` of
   `theme` from the browser's color scheme preference, `displayMode` `fullscreen`,
   `availableDisplayModes` `["fullscreen"]`, `containerDimensions`, `locale`,
   `timeZone` and `platform` `web`. After `ui/notifications/initialized` it sends
   `ui/notifications/host-context-changed` when the theme or the frame's size changes,
   and `ui/resource-teardown` when the page goes away. `ui/request-display-mode`
   answers `fullscreen`, `ping` answers at once, and any other request outside the
   bridge's answers `-32601`.

The host and sandbox proxy paint the home page's background for the browser's
preferred color scheme from the start. While the resource is being read, the
proxy frame occupies its full layout space and stays hidden. The host reveals
it on the App's `ui/notifications/initialized`, after the App has received the
theme. A static view that never initializes becomes visible two seconds after
resource delivery. Host errors remain visible outside the frame. Theme changes
update the background even while the App is loading.

The proxy holds no session or data, and its code is the same for every App. The
host prefixes its query with `digest`, the first 16 bytes of SHA-256 in hex
over the proxy document with its issuer and the complete CSP header. Only
that exact document and policy may be reused in the browser's private cache.
The bare sandbox page remains uncached. A mismatched digest fails before
delivery. Check a second visit with the same policy, a different issuer,
a changed policy and a refused App read. Every visit still requires fresh
host admission and its own bridge read.

The rest of the query names the App's validated sources, one `connect`, `resource`, `frame` or `base`
parameter per source, and `declared=1` when the App declares `_meta.ui.csp`. The Hub
validates them again by the rules below, except that a
`frame` source may be any server's app origin, and answers the page with the App's
policy as its `Content-Security-Policy` header, beside `frame-ancestors {issuer
origin}`. The App's `about:srcdoc` frame inherits that policy, so the App runs under it
from its first byte and nothing rewrites the App's HTML. A query that does not
validate answers 400.

### App Content Security Policy

The Hub builds an App's policy from the `_meta.ui.csp` of its listed resource, as the
specification constructs it:

```text
default-src 'none'; script-src 'self' 'unsafe-inline' {declared: 'wasm-unsafe-eval'} {resource};
style-src 'self' 'unsafe-inline' {resource}; img-src 'self' data: {resource};
font-src 'self' {resource}; media-src 'self' data: {resource};
connect-src {connect, or 'none'}; frame-src {frame, or 'none'};
base-uri {base, or 'self'}; object-src 'none'
```

`'self'` is the sandbox origin, which serves only the proxy page. Without
`_meta.ui.csp` every list is empty, and the policy is exactly the specification's
restrictive default. An App that declares `_meta.ui.csp`, even with every list empty,
also gets `'wasm-unsafe-eval'` in `script-src`, so it can compile WebAssembly, which
admits no JavaScript `eval`. The specification fixes the policy only when `ui.csp` is
omitted, and it forbids undeclared domains, which this keyword is not. Each declared
source is one exact origin: an `https` or `http` URL, or for `connectDomains`
also `wss` or `ws`, with a host and without user information, path, query, fragment or
wildcard, kept as `scheme://host[:port]`. `frameDomains` admits only the App's own
server's app origin. No list names the issuer's origin, the sandbox origin or another
name under the apps domain. An App whose `_meta.ui` does not parse, or whose
declaration breaks a rule, is not rendered: its host page answers 502 naming the rule.
The Hub honors neither `_meta.ui.permissions` nor `domain`: the App's frame has no
`allow` attribute, and every App runs on the one sandbox origin.

### Bridge

`POST /apps/{slug}/{page}` carries one JSON-RPC request of the App's view, which the host
page forwards after its own checks. It requires the admitted browser session, an
`Origin` that is exactly the issuer's origin, as the Computer's unsafe requests do,
and a JSON body of at most 256 KiB. It answers 401 without a session or once the
session no longer authenticates, 403 for another origin, 400 for a malformed request
and 413 for a larger one; otherwise 200 with the JSON-RPC response, the view's `id` in
it.

Each request runs through the Hub's ordinary MCP path as the person. The Hub signs an
access token of the session's refresh family, as a refresh of that family would: its
principal, client, scopes and `session-family`, valid 60 seconds and
never beyond the family. It sends the request with that token to its own
`/mcp/{computers.profile}` in process, and the token never leaves the process.
Authentication with its session-family check, selection, policy, routing and audit
then apply unchanged, so a revoked session or a denied permission fails the call as it
fails any client's, and every record names the browser request. The request names the
client `veoveo-hub-apps` with the Hub's version, declares the extension
`io.modelcontextprotocol/ui`, and keeps the view's own `_meta` and client
capabilities, apart from the protocol version and client information the Hub sets.

The host page opens only an App in the person's current catalog. After that, each
request stands on what fixes its answer and nothing else: the session, the App's own
server, and the person's authority, which the ordinary path applies as it does for any
client. The bridge reads no catalog to admit a request, so a page's hundredth call
costs what its first did. A person who loses an App keeps no more than they hold: an
open page's calls still pass or fail by their own permissions.

The bridge discards a pending resource list or read, including the App HTML,
when the caller changes selection or the catalog changes before the answer.
A lost selection notice also requires a fresh request. Hold the last list
page and a resource read across a switch and verify that neither answer
reaches the old view. A switch by another principal leaves both answers
intact. Keep tool and Task responses available for reconciliation, since
the operation may already have taken effect.

| View request | Admitted when | Sent as |
|---|---|---|
| `tools/call` | The Hub's call path finds the tool in that one server's discovered list, as the person sees it, and its `_meta.ui` links it to this exact App with a visibility that includes `app` (the SDK's `app_allows_tool`). The bridge names the App on the in-process request, where no client can write it | `tools/call` of `{slug}__{name}` |
| `resources/list` | Always | Answered by the bridge from a read of the catalog, which is what it asks for: every page of the person's resources, those of them that are the App's own server's, by the rule of `resources/read`, in one answer without a cursor |
| `resources/read` | The URI is the App's own server's: its scheme is the slug, or it starts with `ui://{slug}/` | `resources/read` |
| `tasks/get`, `tasks/update`, `tasks/cancel` | Always; the Hub's Task routes admit only the person's own Tasks | The same request |
| `subscriptions/listen` | It names only `resourceSubscriptions`, each of them the App's own server's ([live resources](#live-resources)) | The same request, answered with an event stream |
| `ping` | Always | Answered by the bridge |

Another method answers `-32601`; a refused tool or resource answers `-32602` naming
the reason, logged at INFO, and reaches no server. A name that routes nowhere, such as
a link the person does not reach, fails as it does for any client.

The one fact the call cannot learn from the person's authority is the App link, and
that is the server's own declaration, so it comes from discovery's list of that server:
the same list `tools/list` reads, with the same validity, a catalog generation and the
server's change stream. A hit costs a lookup; a miss reads that one server.

- **Names.** A view calls a tool by its own server's name for it, such as `resolve`;
  the Hub calls it by its catalog name, `{slug}__resolve`. A view of a linked server
  names a runner's tool with its link, `{link}__resolve`, which the Hub calls as
  `{slug}__{link}__resolve`. Any other name that holds `__` names no tool of the App.
- **Addresses.** A view's resource address travels unchanged, its query included, such
  as `{slug}://events?cursor=…`.
- **Lists.** MCP Apps names `tools/call` and `resources/read` for a view, and lets a
  host forward any other message whose method does not start with `ui/`; the bridge
  answers `resources/list` so a view finds its own server's resources. The catalog is
  the person's after the link projection, so a view of a linked server lists
  `{slug}://{link}/…` for exactly the links whose repositories grant the person, each
  of its runners' fixed resources once per link, and the server's Apps once. It lists
  no tools, templates or other server's resources.
- **Tasks.** Every request of an App declares the Tasks extension
  `io.modelcontextprotocol/tasks` among its client capabilities, so a Task-based tool
  answers with its Task (`resultType` `task`) where the session's OAuth client
  projects Tasks, as a `full_mcp` client does. Task results and `tasks/get`,
  `tasks/update` and `tasks/cancel` results and errors pass unchanged. The host page
  records the Tasks each view's `tools/call` created and forwards that view's Task
  requests only for those.
- **Numbers.** The bridge answers the MCP endpoint's JSON as the endpoint wrote it,
  integers through 2^64−1 exact. MCP Apps' `postMessage` transport carries JavaScript
  values, not JSON text, so the host page parses each answer once and posts the
  values: an integer beyond 2^53 reaches the view as JavaScript's nearest number, as
  it would if the view parsed the same JSON itself. A view that needs such an integer
  exactly receives it as a string from its server.
- **Policy.** A self-contained view runs its own inline script and style under the
  App's policy, whose `script-src` and `style-src` allow `'unsafe-inline'`. Its frame
  is `allow-scripts` only, so its forms do not submit.

### Live Resources

MCP Apps `2026-01-26` lets a host forward a view's methods outside `ui/`, and the host
forwards MCP's own `subscriptions/listen`: nothing is added to the `ui/` namespace. A
view sends it to its bridge, `POST /apps/{slug}/{page}`, as every request, and the
answer is the listen's stream, `text/event-stream` with one event per JSON-RPC message.
The bridge route carries it because a POST answered by an event stream is MCP's own
Streamable HTTP pattern, the one the Hub's endpoint answers a listen with; because that
route already holds the session, exact-`Origin` and size checks; and because a page may
itself end in any segment, so no suffix route such as `…/listen` names one App. The
host page reads the stream with `fetch`, since `EventSource` cannot POST.

- **Admission.** The App is in the person's catalog, and `params.notifications` names
  `resourceSubscriptions` and nothing else: 1 to 64 URIs, each the App's own server's
  by the rule of `resources/read`. A listen for list changes or Tasks, or for another
  server's resource, answers `-32602` and reaches no server.
- **Forwarding.** The bridge sends the listen, with the view's own request `id`, to the
  Hub's `/mcp/{computers.profile}` in process as the person, as it sends every request,
  so the profile's ordinary listen serves it: resource policy, the upstream listens on
  the selected deployments, URI projection, and completion with a hint when the catalog
  or the person's selection changes. Its bearer lives 15 minutes, the longest a
  listen's forwarded token lives, and never beyond the session's refresh family.
- **Relay.** Each message of the endpoint's stream becomes one event whose data is the
  message's JSON text unchanged: `notifications/subscriptions/acknowledged`, each
  `notifications/resources/updated` `{"uri": …}`, and the listen's final response, all
  of which name the view's request. A listen the endpoint refuses answers JSON, as any
  bridge request does. A comment every 15 seconds keeps the stream open through
  proxies. A notification carries no domain state: the view reads current state through
  an ordinary `resources/read`.
- **Limits.** One browser session, its refresh family, holds at most
  `VEOVEO_APPS_LISTENS_PER_SESSION` open listens on a replica, 8 by default; one more
  answers 429 and reaches no server. The bridge reads the session again every five
  seconds, under the five-second read bound of Computer streams, and ends the stream
  when the session no longer admits, as after a logout or a refresh-token replay, or
  when the listen's bearer expires. It then sends one final JSON-RPC error naming the
  listen and why, and the view may listen again.
- **Teardown.** The host page delivers the stream's messages into the frame unchanged,
  and only after `ui/notifications/initialized`. It ends the stream, by aborting the
  fetch, when the view sends `notifications/cancelled` naming the listen, when it tears
  the App down, and when the page goes away. Ending the stream drops the in-process
  listen, which ends its upstream listens on the servers.

## Content Domain

Untrusted content and every viewer run on `{token}.{content domain}`, another registrable
domain from the issuer's and the Apps domain's, so a browser sends none of the Hub's or an
App's cookies there and a hostile file reaches only its own item, read-only. The
installation names the domain with `VEOVEO_CONTENT_ORIGIN`, such as
`https://veoveo-content.example.net`. The Hub refuses to start with a domain at or under
the issuer's or the Apps domain's,
or without the Apps listener. Not an App: the MCP Apps specification governs Views, not
these. An App opens a file with `ui/open-link` on `/view/`, which the host admits as it admits
`/computer/apps/`. The module is `src/content/`.

### The Page

`GET /view/{owner}/{item}/{path}` on the issuer's origin opens one file for the signed-in
person. It takes the Computer session as an [App's direct URL](#direct-url) does: a document
navigation without one signs in and returns here, with the path re-spelled canonically,
every segment percent-encoded but its unreserved characters. It asks the owner whether the
person may read the item, so a person cannot mint a token for what they cannot read, and, for an
owner that keeps visits, records one. It mints the token and frames the file with

```text
sandbox="allow-scripts allow-same-origin allow-forms allow-popups allow-downloads"
allow="webgpu; autoplay"
```

under its own policy, whose `frame-src` names `https://*.{content domain}`. One frame rule for
every file, so a file cannot navigate the Hub's page away. The viewer follows the file's
extension, compared in lowercase:

| Type | The frame loads |
|---|---|
| An extension a server's [viewer](#viewers) takes | `/_veoveo/view/{path}`, which goes to that viewer |
| `.html`, `.htm`, `.xhtml`, a folder | `/{path}`, as itself |
| Unclaimed `.rhai` | `/_veoveo/view/{path}`, isolated script explorer |
| Everything else | `/_veoveo/view/{path}`, `file-viewer` |

While the page is open its script posts to the same URL every 15 minutes and whenever the
page shows again. The Origin must be exactly the issuer's. The answer is the frame's origin; a
refusal or another origin reloads the page, which signs in or mints anew.

### The Origin

`{token}.{content domain}` reaches the Apps listener through the tunnel, which sets
`X-Forwarded-Host` from the name the browser asked for. The listener takes such a host before
anything else, and a name there that is no known token answers 404, with no cookie and no
sign-in. Each GET or HEAD request reads the token, checks its expiry, admits the session's
family again, and has the owner decide whether the person may read the item, so revoking a grant
or ending the session stops the token on its next request. Then its path says what it wants:

| Path | Answer |
|---|---|
| `/_veoveo/viewer/...` | `file-viewer`'s files, from the mounted image at `VEOVEO_FILE_VIEWER_PATH` |
| `/_veoveo/viewers/{slug}/...` | That server's viewer route, by the rules below |
| `/_veoveo/view/{path}` | The viewer page of that file |
| Any other under `/_veoveo/` | 404 |
| Anything else | The item's file, from its owner |

Every answer carries `Content-Security-Policy: frame-ancestors {issuer} 'self'`, so only the
Hub frames it, or a page of the same item, which holds nothing more; `nosniff`; and
`Referrer-Policy: no-referrer`, since the origin itself holds the token. A file's answer takes
`Cache-Control: private, no-transform`, with no lifetime, so the browser revalidates by `ETag`
and every use is checked; and when its owner calls it `application/octet-stream` its
`Content-Type` comes from its extension, unknown staying that. Nothing is stripped from a file:
the origin's isolation is the protection. `file-viewer`'s files, which are published code, take
`private, max-age=86400`, the longest a token lives. Its page has a policy naming only its own
origin, `blob:` and `data:`, so that a rendered document reaches nothing else. All HTML there
takes `no-transform` as well, so intermediaries preserve the document and its script policy.

### Rhai source inspection

The existing Files link opens a read-only explorer for an unclaimed Rhai file.
A declared viewer keeps precedence. Keep highlighting, function navigation,
literal import traversal, ontology source references and source rendering on
the isolated item origin. Treat code as text. Never evaluate it. Identify
literal references as authored, distinct from the facts in a retained run.
Resolve imports relative to the entry directory, bound the closure, forbid
traversal and external fetches, and retain the native revision and contributing
identity for each file. A partial graph leaves the entry readable.

The issuer owns the runtime chooser, revision selection and validation action.
A version-aware owner supplies the immutable source location and comparison
address. Read each side of a comparison under a separately admitted item token.
Only exchange line fingerprints and change positions between the two views.
Use a private channel to the particular viewer. A frame cannot request a tool
call or navigate its host. Only a deliberate check sends the entry and pinned
modules to the chosen validator after a fresh read. Exclude content-domain
tokens from every source identity. Discard stale results on selection,
withdrawal, return or loss of access.

Use Catalog's live, scoped discovery for scripting tools. Show their phases,
bindings, limits, effects and validation diagnostics without coupling source
display to a working provider. A dropped stream clears its rows and results.
Reconnect with bounded backoff while visible. Only a fresh exact match on
the epoch, provider, tool and descriptor can restore the context. Never
retry validation automatically. A closed session ends discovery.
An explicit handoff of a pinned source URL uses
a declared input and its currently listed App. The App owns any further reads,
including matching readable runs. Keep execution controls separate. No script
directory, import or revision selection activates a provider.

`file-viewer` 3.3.3 is used as published, from its own image, mounted read-only into the Hub as
factory sandboxes mount Lore's; the Hub holds nothing of it.

### Tokens

A token is 160 bits in hex, one DNS label, naming one person's session and one item (for Lore, a
repository's branch). It behaves like a signed link: anyone holding the URL can read that item
until it expires, as that person. It lives one hour, extended while the Hub's page is open, for
at most 24 hours.

A person's browser reopening an item gets the same token while it lives, so that its cache of
the viewer and the files holds. The Hub stores a token only hashed, as its other opaque
credentials, so it cannot read one back. Instead a token is derived: HMAC-SHA-384, truncated, of
a random 128-bit nonce, the owner and the item, under the value of the session cookie. The row
keeps the nonce and the digest of that cookie and of the token. Only the browser holding the
cookie can recompute the token, the database alone cannot, and no installation secret is added.
Each browser session has its own tokens. An expired one is never extended or reissued: the next
mint draws a new nonce.

A page load on an expired token, or on one whose session ended, goes to `/view/`, which signs in
if needed and mints a new one, so a stale tab recovers on reload; for that the row stays seven
days past its expiry, after which the name is unknown. In the Hub's frame, which may not show the
Hub, it says so and the page's script reloads the page. Any other request answers 401.

`hub.content_token` holds these rows; a family's or Computer's deletion removes them, and the Hub
prunes a batch of old ones with each new token.

### Owners

The Hub reads items through `ContentOwner`, keyed by `{owner}`. An owner says what the URL's rest
names (an item and a path), whether a person may read an item, and answers a read of a path, which
it refuses as it would the item. `lore` is the Hub's [Lore contribution](#files-from-lore):
`/view/lore/{repository}/{branch}/{path}`, whose item is the repository and its branch, read as the
person with [`read`](#files-from-lore).

A server that declares content in its registration's surfaces, as the SDK's
[registration design](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/src/registration/DESIGN.md#surfaces)
has it, is an owner under its slug, so the Hub names no server: `/view/{slug}/{item}/{path}`, and
each of its items has its own origin. The Hub reads it as the person on the instance they selected,
as it reaches an [app origin](#server-app-origins), with a forwarded token, and the server decides
each read; no policy of the Hub's stands between them. Opening the page is `POST {route}{item}`, the
one request that may count as a visit; `HEAD {route}{item}` is what the page's renewals and everything
the Hub answers itself on the origin ask first; a file is `{route}{item}/{path}`, with `Range`,
`If-Range` and `If-None-Match` and nothing else of the browser's. Only a plain path goes there, so that
no spelling climbs out of the route with the person's token. An empty path is the item's top, which a
server may redirect to its file.

### Links

A server's link, one anybody holding it may read, has an origin too:
`{slug}-{token}.{content domain}`, one DNS label, whose token is 160 bits in hex that the server
draws from the link. The name says which server, so the Hub holds nothing about a link and keeps no
row: it asks the server on every request, through the public route `links` the server declares, with
none of the browser's identity. `HEAD {links}{token}` before what the Hub answers itself, and
`{links}{token}/{path}` for a file, by the [public route](#public-routes) rules, so a link's reads
count against that route's rate. Anything but success answers one 404: a link names nobody, and a
refusal says nothing. The server's own check is what revoking a link or its expiry ends at once.

A link's route is one of the server's public routes, and the Hub serves it nowhere but here: under
`/instances/` on the issuer's origin it answers 404, because a file there would run with a person's
session. A page of a link's origin that the Hub answers itself, such as `file-viewer`, is the same as
on a person's. `veoveo_content_origin`, in the registration response of a server that declares links,
names the domain, and the server builds the origin with the SDK's `ContentOrigin::link`.

### Viewers

A server declares a viewer in its registration's surfaces: the extensions it takes and one of its
public routes, as the SDK's [registration design](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/main/crates/veoveo-hub-sdk/src/registration/DESIGN.md#surfaces)
has it, so the Hub names no server. `/_veoveo/view/{path}` answers a file of such an extension
with a redirect to `/_veoveo/viewers/{slug}/?file=/{path}`, and `/_veoveo/viewers/{slug}/{rest}`
reaches `{route}{rest}` on the deployment the slug routes to, by the [public route](#public-routes)
rules, for GET and HEAD. The request carries no cookie, `Referer`, `Origin` or forwarded host, so
the server never sees a token. Of two servers taking one extension, the first by slug serves it.
The servers are those the person's selection routes to, as their tools reach them, so a factory
server's viewer is its instance of the person's branch or the base branch; a share link's origin,
which has no person, takes the base branch's.

## HTTP Surface

| Route | Purpose |
|---|---|
| `GET /livez`, `GET /readyz` | Process liveness, and readiness once the audit service runs; both skip `Host` validation |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata of the Hub's issuer, with `jwks_uri` and, when registration is configured, `registration_endpoint` |
| `GET /jwks.json` | The keys that verify forwarded tokens |
| `POST /oauth/register`, `GET`/`PUT`/`DELETE /oauth/register/{client_id}` | Server registration |
| `/oauth/authorize`, `/oauth/callback`, `/oauth/token`, `/oauth/revoke`, `/oauth/jwks.json` | Hosted authorization server |
| `POST /oauth/device_authorization`, `GET`/`POST /oauth/device` | RFC 8628 native public-client login and explicit browser approval through the existing identity broker |
| `/.well-known/oauth-authorization-server/oauth`, `/oauth/.well-known/openid-configuration`, `/.well-known/oauth-protected-resource/mcp/{profile}` | Hosted authorization server metadata at its RFC 8414 and OpenID discovery locations, and protected resource metadata |
| `/mcp/{profile}` | The profile's MCP endpoint |
| `/console-api/{profile}/session` | Console session bootstrap |
| `/admin/{profile}/...` | Configuration, audit, JWT revocation, ending a person's sessions, Task cancellation, server health and usage |
| `PUT`/`DELETE /selection/{profile}/{server}` | The caller's branch for a server, or back to the base branch; 204 |
| `PUT /factory/{profile}/watch?repository=<id>` | The Hub watches a Lore repository as the caller; 204, or 403 without the caller's grant |
| `GET /factory/{profile}/instances?scope=own\|tenant` | The factory as the caller may see it ([inventory](#factory-inventory)) |
| `POST /lore/repositories` | The caller creates a Lore repository and owns it; 201 with its ID and clone URL |
| `GET /lore/repositories` | The Lore repositories the caller holds a grant on, as [below](#repository-listing) |
| `GET /lore/repositories/{id}/files/{branch}/{path}` | A file of a Lore repository at the tip of a branch, or a folder's listing, read as the caller; a browser opening it goes to its `/view/lore/` page ([files](#files-from-lore)) |
| `GET /lore/repositories/{id}/tree/{branch}` | Everything on a branch's tip by one read of Lore, as the caller ([files](#files-from-lore)) |
| `GET /lore/repositories/{id}/links/@{signature}/{path}` | The repository and revision a native link mounts, as the caller ([files](#files-from-lore)) |
| `GET /lore/repositories/{id}/branches` | The live branches of a Lore repository, read as the caller ([what happened in a repository](#what-happened-in-a-repository)) |
| `GET /lore/repositories/{id}/history/{branch}` | A page of a branch's revisions, newest first, as the caller ([what happened in a repository](#what-happened-in-a-repository)) |
| `GET /lore/repositories/{id}/changes/{revision}` | What a revision changed, as the caller ([what happened in a repository](#what-happened-in-a-repository)) |
| `GET`/`PUT /lore/repositories/{id}/access` | Who may reach a repository; an owner shares it with a person or a group ([groups and sharing](#groups-and-sharing)) |
| `GET`/`POST /lore/groups`, `PUT /lore/groups/{name}/members`, `DELETE /lore/groups/{name}` | The caller's groups; creating one; an owner sets a membership or deletes the group |
| `POST /epic_urc.UrcAuthApi/LookupUserPermissions` | gRPC: the Lore repositories the token's person holds a grant on, own or through a group, for Lore's repository listing |
| `POST /ucs.auth.RebacApi/CreateResource` | gRPC: registers the repository Lore is about to create, its creator its owner |
| `POST /ucs.auth.RebacApi/DeleteResource` | gRPC: removes the repository Lore is about to delete, when an owner deletes it |
| `GET /` | The home page: the Apps the person sees ([home page](#home-page)) |
| `GET /catalog` | The person's searchable MCP contracts and ontology browser ([live catalog](#live-catalog)) |
| `GET /apps/{slug}/{page}` | The canonical address of `ui://{slug}/{page}` for the browser session: the sandboxed host page or an admitted direct-entry 303 ([Apps host](#apps-host)) |
| `POST /apps/{slug}/{page}` | That App's bridge: one JSON-RPC request of its view, run as the person; a `subscriptions/listen` answers with its event stream |
| `GET /apps/host-{digest}.js` | The host page's script, immutable ([host page](#host-page-and-sandbox-proxy)) |
| Any method, `/instances/{deployment}/{slug}/...` | A deployment's public route, within a prefix its registration declares ([public routes](#public-routes)) |
| `GET /app-origins/{slug}?path=…&state=…` | The entry of a server's app origin: a code for the browser holding the state ([server app origins](#server-app-origins)) |

Every route except the probes requires a `Host` header naming the issuer's host.

The Apps listener serves the sandbox proxy, servers' app origins and the content domain, which
`X-Forwarded-Host` tells apart:

| Route | Purpose |
|---|---|
| `GET /` | The sandbox proxy at `sandbox.{apps domain}`, under the App's policy its query names ([Apps host](#apps-host)) |
| `GET /_veoveo/session?code=…` on `{slug}.{apps domain}` | A code's redemption for a session on the app origin |
| Any other request on a registered `{slug}.{apps domain}` | The server's authenticated routes, WebSockets included, for the signed-in person or a bearer of a profile |

`GET /admin/{profile}/control-plane` answers the active control plane with its
revision ID, in the body as `revisionId` and as the strong entity tag
`ETag: "<revision id>"` (RFC 9110 §8.8.3), and `sha256`, the SHA-256 of the control
plane as Hub keeps and serves it: Hub's own serialization of `HubControlPlane`, with
every default written, which the revision records. `revisionId` and the entity tag are
present only when the served control plane is the active revision's.
`PUT /admin/{profile}/control-plane` publishes a complete control plane as the
successor of the revision its author read, which `If-Match: "<revision id>"` names
(RFC 9110 §13.1.1). A request without that precondition answers 428
`control-plane-precondition-required` (RFC 6585), and one whose revision is no longer
active answers 412 `control-plane-revision-changed`, naming the active revision in its
detail; nothing is published, and the request is audited as
rejected. The check and the commit are one: the revision is recorded as the successor
of the one `If-Match` names, so a publication that becomes active between them also
answers 412. A client reads the control plane again, applies its change to that
revision and publishes again, so what others published in between, such as a
repository someone created, is never overwritten by a stale document. A document
Hub refuses answers 400 `control-plane-invalid` with the reason in its detail.

`POST /admin/{profile}/control-plane/validate` answers what publishing the document in
its body would make active, and publishes nothing. It is authorized as the `PUT` is,
as `admin_write`, and validates and prepares the document exactly as a publication
does, against the control plane active now; it answers `controlPlane`, the document as
Hub would keep and serve it, with its `sha256`, `servers` and `profiles`. A document a
publication would refuse is refused alike, 400 `control-plane-invalid` with the
reason. An installer compares that `sha256` with the `GET`'s to learn whether
publishing would change anything, and compares the two documents to show what, without
reproducing Hub's serialization; it then publishes the same document with `If-Match`.
Each request is audited as the `control_plane_validation` operation; it takes no
`If-Match`, since it changes no revision.

`POST /admin/{profile}/tasks/{server}/{task_id}/cancel` cancels the caller's Task by
the identifier its server issued. The Hub reads no Task state for it: it finds the
caller's unexpired route of that Task, applies the checks and the policy decision of
`tasks/cancel` on the Task's captured composition, and forwards `tasks/cancel` to the
deployment that holds the Task, without an MCP session of its own, and cancels the
child Tasks the Task's calls created, as `tasks/cancel` does. It answers 204, 404
when no route of the caller's names the Task or the route refuses the caller, 403 when
policy refuses, and 502 when the server fails the request; each outcome is audited as
the administrative operation.

## Persistence

The Hub owns the `hub` schema. Its migrations in `migrations/` run after core's
kernel migrations and record their history in `hub._sqlx_migrations`, as
`sqlx.toml` declares. `src/store` reads and writes the schema through `HubStore`:
OAuth requests and codes, refresh families, JWT revocations, replay identifiers,
control-plane revisions and principals' selections. A publication also writes the identity rows of the
tenants it defines, and of the installation's enterprise, in core's `identity` schema; a
tenant a later revision omits keeps its row. Refresh rotation and control-plane
publication commit their audit records in the same transaction through the audit
envelope's transactional append; an audit record that cannot commit rolls the change
back.

Every replica runs an hourly retention pass that deletes expired authorization
requests and codes, JWT revocations, replay identifiers, refresh tokens and families
and Task routes, and a pass every minute that clears ended refresh delivery
envelopes. Each prune goes through core's batched maintenance: one statement changes at
most 1,000 rows in its own transaction, skipping rows another replica holds, and the
prune repeats it until a statement changes fewer.

The Hub's own statements, for registrations and Task routes, are `.sql` files
beside the modules that run them, checked at compile time through sqlx's `query_file!`
macros against the metadata in `.sqlx`; tests keep theirs under `tests/`. No Rust code
builds SQL text, except `CREATE DATABASE` and `DROP DATABASE`, which take no
parameter and run only outside transactions and functions; their text names a
validated database name. `.sqlx` also holds the metadata of the core crates' queries, because
the check and release builds compile them offline, from a cold target directory as well
as from the build host's cached one.

`tests/database_conformance.rs` holds the Hub's own statements to core's
[database rules](https://github.com/VeoveoAI/veoveo-core/blob/9be8fac678163aae5cc76b87987282f739d5c2bc/docs/DATABASE.md#server-schema-rules)
over the `hub`, `identity` and `kernel` schemas. The fixture applies the Hub's
migrations as the installation owner after the kernel migrations, as startup does, and
plans every statement as that owner. Refresh families and control-plane revisions are
read without a tenant predicate: a family is addressed by its identifier or a token
digest, and a revision configures the whole installation.
A Task route lookup names the caller's tenant, except the exchange's lookup of a
server's own Task by the identifier it issued, which finds the caller there.
Registration housekeeping and
reconciliation read every registration and every process instance of the installation
by design, and each such statement carries a `-- veoveo:` marker with its reason.
Factory inventory and reconciliation share one scan of deployment IDs,
launch IDs and registration times for the complete workspace. A direct
status request always uses the deployment key.

## Qualification

The tests that start the binary bind its loopback socket first and pass it to every Hub
process they start, so no port is chosen before it is bound and none is free while the
Hub restarts.

`tests/registration.rs` starts the binary against a fresh PostgreSQL database with a
generated local installation, registers the SDK's Observatory fixture server with the
SDK's registration client and calls the Hub as both acceptance callers. It checks the
pinned namespace, the refusal of the slug `hub`, the initial access token, the
database grant, which migrates the
server's schema as its group role and holds the server's kernel instance, role
decisions by risk, refusal of undeclared resources, that a skill is offered, got and
read only by a caller who may read every one of its files, with the digests its manifest
names, and that no ordinary caller reads the Hub's own skills, the permissions each forwarded
token carries, that three housekeeping rounds leave a live registration's row version
unchanged, that deregistration drops a registration's login, and that a process that
ends without deregistering loses its registration and login after the grace period.
The fixture server verifies every forwarded token with the keys it reads from the
issuer's `jwks_uri`, which equal those of its registration response. The Hub runs
with a verification key, so the test also checks that the set lists it after the
signing key and that every forwarded token carries the signing key's `kid`.

`tests/instance_registration.rs` starts the binary the same way and registers the
Observatory fixture's declaration as instances with tokens from `create_instance`.
It checks that two instances of one slug register under different keys as distinct
deployments that both route, that another repository's instance of that slug is
refused while they keep routing, that registering an instance again with a new key,
version, endpoint and declaration keeps its deployment, removes its previous
registration and drops that login, that an instance token whose metadata names
another deployment is refused, that any other token is checked as the registration
secret, whose namespace pin binds the namespace path only, and that housekeeping
neither orphans nor removes an instance registration whose login holds no live
kernel instance while it removes such a namespace registration. An RFC 7592 update
with a new key, version, endpoint and declaration replaces the instance registration's
metadata and its deployment's under the same registration and login, and one naming
another deployment is refused. A namespace registration of an existing deployment with
other declarations under the pinned key replaces the previous registration and drops
its login, an update under that key applies, and another key neither registers the
slug, for that deployment or another, nor updates the registration. The test sends
the updates itself, because the SDK's client updates only to the metadata it
registered.

`tests/data_environments.rs` starts the binary the same way and runs the SDK's Relay
fixture as two instances of one slug, one in the installation database and one in a
database `ensure_database` created, beside a Ledger namespace server. Each grant names
its instance's database at the installation database's address, and the server's
schema exists in each. For each instance, the administrative cancel of a queued Task
changes that Task's row in the instance's database, a Task created through the Hub
completes after its Ledger call from the Task, which the Hub admits only once it finds
the Task running in that database, the Task's rows are absent from the installation
database when the instance is elsewhere, and once the Task ended an exchange for it is
refused with `invalid_grant`. A second test, without the binary, runs four concurrent
`ensure_database` calls for one name, checks the kernel migrations applied once, and
checks that `drop_database_if_unused` drops that database, but neither one an instance
names nor the installation database.

`tests/selection.rs` starts the binary with base branch `dev`, registers instances of
the Ledger fixture on `dev` and on another branch, and calls them as the `member` and
`admin` callers. It checks that a selection serves its branch's tools to its principal while
the other principal keeps the base branch, that clearing returns to the base, that a
selected branch without an instance lists no tools of that server and refuses a call
with its cause, that a change completes only the changed principal's listens with a
tool-list hint, and that a Task started before a change completes on the instance it
started on, under its captured composition.

The synthetic Ledger server in `tests/linked.rs` registers two runners on a linked
branch. One caller has a write grant on a single linked repository and another
can read both. Each caller discovers only the permitted tools and resource
templates under `ledger__{link}__{tool}` and `ledger://{link}/…`. The fixture
checks that the selected runner receives the caller's repository grant and that
reads and Tasks stay with that runner. It also checks that a missing, unknown or
inaccessible link fails like an undeclared tool. This test uses synthetic
repositories and runs without a Lore server or sandbox.

`tests/factory.rs` applies pushes against an in-process fake OpenShell gateway
(`tests/factory/gateway.rs`), which answers the methods the factory sends with the
gateway's stop and start rules, and a fake image builder whose digest is the SHA-256 of
a `Dockerfile`. It checks a first push's data environment, provider token, image, the
factory template's size and driver configuration, restart policy, environment, start
command and composed policy; that a push of the same image and policy leaves a
provisioning sandbox to start and otherwise stops and starts it, a failed or
crash-looping one included, and that a push of another image, of a changed repository
policy or after the factory template's size or driver configuration changed recreates
it with a new token, while the same template published again as a new object restarts
it; that a missing factory template, or one that names an image, is recorded as a
failed creation and changes nothing else; that no push updates a
sandbox's configuration, which the fake gateway refuses as `PermissionDenied` like
OpenShell for the Hub's identity; that a failed build or a refused repository policy
is recorded and changes nothing else; that a
refused provider creation is followed by a new token; that a provider grant published
to the live control plane is attached at the instance's next push and a withdrawn one is
left out, with the same factory; that status reports phase, exit
code, restart count and a scheduling condition; and that caps warn above the cap and,
enforced, refuse. Against the binary, removing an instance whose Ledger fixture
registered into a data environment, and so served the applied revision, removes its
sandbox, provider, registration, login, instance and database; and with the factory on
the fake gateway over TLS, the status route refuses a caller without a grant, answers
404 without an instance, and its wait ends when the fixture registers, when the program
exits and when the fixture resumes. Against the binary too, the fake gateway, given the
Hub's token endpoint, mints each rotated Lore token with the instance's client: for the
first pusher, for the next pusher after a push, refused with `invalid_grant` once that
pusher's assignment is removed and recorded as the failed restart, and again for a
pusher who holds the grant; a wrong secret, a requested scope, the previous sandbox's
secret and a removed instance are refused. A Computer's client receives its owner's login
token, with no repository, without a scope, and with a repository's scope that
repository's token alone, with the owner's actions on it; a repository the owner holds no
grant on, another scope, a resource, a wrong or replaced secret and an instance's secret
are refused. A person who creates a repository through an in-process fake of Lore's
repository service, which tells the Hub's `RebacApi` of each creation as Lore does, owns it
at once: the answer comes once the revision is active, and the
repository's next token for their Computer holds it with `write` and `owner`; another creator, an
unregistered creation of theirs and a taken name answer as the creation route says.
Images and revisions are synthetic values; no OpenShell, Lore server, BuildKit or image
is involved.

`src/bin/hub/contributions/lore/factory/tests.rs` runs watching against an in-process
fake of Lore and the factory itself on the same fake gateway, a fake image builder and a
disposable database. The fake Lore admits only the people it holds a grant for and
serves each subscription from a channel the test feeds. Watching subscribes as the
watcher and re-checks every branch, applying the unapplied one as its committer,
building nothing for the applied one and removing the instances of a branch without
`openshell/run` and of a deleted branch; a push is read as its pusher and applied with
its image context and policy, or removes the instance; after `ABORTED` the next
subscription re-checks and applies the branch's new revision and nothing else; a watcher
who lost access is recorded as failed at the resubscription and the follower stops, and
the route answers 403, 400 and 204; a failed read is recorded for the branch until a
push is prepared; another process resumes every recorded watch as its watcher; and a
later watch replaces the follower. A revision with a following link and a pinned one
gets a runner for each and no instance: the following link tracks its linked
repository's branch of the parent branch's ID under its suffixed name, the pinned one
the branch of its pinned revision, each linked repository is read as its watcher and its
tracked head as its committer, each runner's command leaves both links out of the
parent's checkout and clones its linked repository at the tracked branch, under its
linked repository's network rules, and its status names the tracked branch; a push to a
tracked branch applies to its runner alone, as its pusher. A link whose linked
repository nobody watches gets no runner and its failure says so, until a watch of the
linked repository runs it; a push that drops a link removes its runner, and one without
links serves the branch from an instance again. A push that adds or removes a link, the
parent's own tree unchanged, creates or deletes that link's runner alone, and the other
runners keep their sandboxes and their serving revision, now the push's. A revision holding a link below its top
level, of a branch with or without top-level links or `openshell/`, or a top-level link
whose name is no DNS label, is refused at prepare with a recorded failure that names the
link, while the branch's instance keeps serving and no runner starts. A linked
repository's rule that names a program under `/sandbox/link` is refused when its tracked
branch is read: its link gets no runner until a push of that branch names the parent's
program instead, and a later push that names one again leaves the runner serving what it
applied, with its failure. The real Lore adapter is exercised only against a deployed
Lore; Lore's view keeping a clone and a reset sync of the parent from every excluded
link, and its clone and sync of a branch by ID, were probed against a local Lore server.

`tests/lore_catalog.rs` starts the binary with one Lore deployment whose resource IDs
are `urc-{id}` and asks `UrcAuthApi.LookupUserPermissions` over cleartext HTTP/2 on the
Hub's listener, as Lore's catalog asks it, with a repository token a configured
`client_secret_post` client obtained for one of its three synthetic assignments; a group
the client's principal belongs to is assigned a fourth repository and another action on
the first. It checks that the answer names all four in resource-ID order, once each with
the union of its actions, and not another person's, that Lore's walk of pages of two and
of one returns the same entries, that another resource type names none and a context
filter is refused, that no token, a malformed one, one signed by another key, one for
another audience, an expired one and the Hub's MCP token are refused as
`UNAUTHENTICATED`, that `CheckUserPermission` is unimplemented, and that a published
removal of an assignment, and then of the membership, leaves what they granted out of the
next answer to the same token. A second test calls `RebacApi` the way Lore's repository
service calls it, with the same token: a creation registers the repository, titled by its
name, with the caller as its owner, which the next listing names, and changes nothing
again; creating another person's repository, a call without a token and a resource ID of
another form are refused as `PERMISSION_DENIED`, `UNAUTHENTICATED` and
`INVALID_ARGUMENT`; deleting another person's repository or one the caller holds `admin`
on is refused as `PERMISSION_DENIED`; and the owner's deletion removes the repository
and every assignment on it, and changes nothing again. Unit tests in
`src/bin/hub/contributions/lore/tests.rs` check the grant rule: a person's own
assignment, one through a group in either role, the union of both on one repository,
nothing for the same principal in another tenant, and nothing through a membership the
next revision removed, read alike by the exchange, the listing and the status routes'
check. They check that admission refuses an assignment naming both subjects or neither,
an unknown group or one of another tenant, a repeated subject on a repository, a repeated
group ID, a name repeated in a tenant, an invalid name, a repeated member and an unknown
role, and that today's documents read and write as before. They check that a Computer's
client asks for its owner's login token without a scope and for one repository's token
with that repository's scope, refusing any other scope, that a repository its owner holds
no grant on is refused at admission, and that no token carries more than one repository.
They check that each level is its Lore actions in the token, `reader` none, `member`
`write` and `owner` `write` and `owner`, and that a level shows the actions that decide
it; that a reader's listing names the repository without actions and a reader reads the
access list but changes nothing; that a group's levels unite with a person's own; and
that a registered creator holds `write` and `owner`. They check the sharing changes: an
owner shares with a person and with a group, sets a
level that replaces an administrator's actions and removes it, and is refused, with
nothing changed, a change that would leave them without `owner`; someone without
`owner`, an unknown repository or group and another tenant's repository are refused; a
group's creator is its one member and owner, a name is taken once in a tenant, only an
owner sets memberships and no owner lowers or removes themselves; only an owner deletes
a group, which takes every assignment naming it, and not while it is a repository's one
owner; only an owner, own or
through a group and of the repository's tenant, deletes a repository, which takes every
assignment on it, and an unregistered one leaves nothing to remove; and what the changes
leave is admitted. They also check the listing's caller, tenant and deployment bounds,
filters, pages and refusals, and that only an exchange for one repository issues a
repository scope. No Lore server is involved. They check that a group's member holds it
by its ID as `write` and its owner as `admin`, and nobody else or in another tenant.
Unit tests in `src/catalog/tests.rs` check a subject's groups, with a section of their
own: the caller's own call holds its tenant's groups with their roles beside the
identity provider's, as principal and actor alike, and none of another tenant or
another person; the revision that removed the memberships leaves none, and the caller
still acts with its identity provider's groups; a caller of a tenant the installation
does not define, or of none, is refused; a server's call for the caller holds none; and
a role granted to a group's ID is held through it.

`tests/lore_sharing.rs` starts the binary with the native HTTP fixture's configuration,
records synthetic `hub.person` rows as a sign-in writes them, and calls the access and
group routes as the acceptance callers. It checks the exact answers: the creator's owner
entry, a share with a person named by an email in any case and the list that follows,
by email, the same person lowered to `reader`, without actions, and back, and a group
created with its creator as owner and its `id`, listed only to its members.
It checks the refusals by problem type: reading without a grant, sharing or changing a
group without being its owner, an email no one signed in with, whose detail asks for a
sign-in, the caller's own lowering or removal on a repository and in a group, bodies of
another shape, an unknown repository, group and group name, and a taken name. Sharing
the repository with a group and adding the `client_secret_post` client's principal to it
lets that principal's repository token be issued and Lore's listing name the repository
with `write` and `owner`, beside the repository it reads without actions; removing the
membership takes both away. An administrator's assignment with other actions is listed
with them, at the level they show, and replaced by the level an owner sets, and a
principal without a `hub.person` row is listed with a null email and name after the
people. Deleting the group, refused to a member who is not its owner, answers the
caller's remaining groups and takes its assignment off the repository, and a second
deletion answers `group-not-found`. No identity provider or Lore server is involved.

`tests/lore_file_urls.rs` starts the binary against a fake Lore over TLS that serves one
synthetic branch. A person through one profile, another person through a second profile
and Ledger's token exchanged for the first person read one file, folder and tree URL each
and get identical answers, and Lore's content is read with each reader's own Lore token.
Every `/lore` route then admits the same three bearers. It refuses with 401 and a `Bearer`
challenge a request without one, the forwarded token the Hub signed for Ledger's audience
and a profile's token with a forged signature. The person admitted through their profile
and through the exchange gets one answer on each route. A write carries an empty object,
which each route refuses after admitting it, so the check changes nothing.

`tests/oauth.rs` starts the binary the same way and checks over HTTP the token
endpoint's error code for a wrongly signed, expired, replayed or misaddressed
assertion, an unknown client, resource or scope and an unsupported grant, and the MCP
endpoint's challenge for a missing, malformed, expired, misaddressed, mistyped, wrongly
signed, revoked or under-scoped token. It follows the protected resource's RFC 9728
metadata to its authorization server's RFC 8414 metadata, checks each issuer, endpoint
and member §2 requires, verifies an issued token with the key at `jwks_uri`, and
compares the forwarded-token JWK Set with the configured key and the RFC 7638
thumbprint of each `kid`.

`tests/calls.rs` registers the SDK's Ledger and Relay fixture servers, Relay with a
durable Task on its own login, and checks calls between them as both acceptance
callers: the caller, client and acting server Ledger receives, the act chain of the
delegated token, narrowing of a sensitive permission to the admin, a Ledger Task
resolved through Relay's Task handle, a Relay Task that calls Ledger after the call
that created it returned and is refused once it ended, the token endpoint's refusal of
an undeclared use, another profile, another server's subject and a delegated subject,
the audit records of exchanges and delegated admissions with the calling server in
`via`, and the refusal naming the missing permission once Ledger deregisters.

`tests/browser_session.rs` logs a user in at a private Keycloak 26.8.1 server through
the authorization code flow with PKCE: the Hub's authorization endpoint, Keycloak's
login form, the Hub's callback and the code exchange; the callback records the person in
`hub.person` with Keycloak's name and email. It registers the Ledger and Relay fixtures
and leaves Relay's `relay_later` Tasks unclaimed, so each stays live while the test acts
for it. A Task created for the user's call exchanges and calls
Ledger, and its route keeps the user's session family. After the user logs out, the
Hub refuses the browser's access and refresh tokens, while a fresh exchange for the
Task succeeds and the Task-bound tokens are admitted. In a second session, presenting a
consumed refresh token again after the delivery window revokes the session: the Task's
exchange is refused with `invalid_grant`, and the Task-bound token issued before is
refused at the MCP endpoint. The test checks each step's audit record by class,
outcome, reason and actor, including `refresh_token_revoked` for the logout,
`refresh_token_replay` for the replay, `invalid_grant` for the refused exchange and
`invalid_bearer_token` for the refused token. `tests/session_family.rs` checks on real
families that only a replay, and not a logout, an expiry or a removed family, ends a
Task's delegation.

`tests/database_reconnect.rs` registers the Ledger fixture, which holds a kernel instance
on its own login, then ends every session of the installation owner's login, as a lost
connection between the Hub and PostgreSQL does. The Hub keeps running, its
kernel instance holds its lock again, readiness answers, a new token and a call to
Ledger through the Hub succeed, and past the grace period Ledger's registration
carries no orphan mark.

`tests/usage.rs` starts the binary with an action policy that lets the administrator
make administrative reads, waits for the partitions three months ahead, writes two
servers' usage to the ledger and checks the member's own totals over two pages, the
refused and recorded tenant read of the member, the administrator's tenant totals
across both servers, and the refusal of a cursor from another view and of an empty
range.

`tests/mcp_lifecycle.rs` checks the advertised version and resource capabilities, the
answers to `resources/subscribe` under `2026-07-28` and under `2025-11-25`, and the
acknowledgement of a `subscriptions/listen` filter. The upstream connection tests put a
port forward in front of an upstream that restarts on the same port: the forward keeps
the Hub's pooled connections open and closes each without an answer. Every
discovery and tool call after the restart succeeds, only the first discovery's first
attempt reaches a stale connection, and another server's pool keeps its connections. Unit and database tests cover the
catalog, policy evaluator, discovery cache, Task routes, refresh families, session
binding, the audit vocabulary and readers, and the control store.

## Contract Compliance

- Several deployments of one slug may hold registrations. A server without
  instances routes to its newest registration whose process lives; a server with
  instances routes each person to the instance of the branch their selection names,
  or else of the base branch, as [Execution Composition](#execution-composition-and-deployment-identity)
  describes.
- A namespace server stays registered only while its registration's login holds a
  live kernel instance; a server that never starts one is removed after the grace
  period. An instance's registration stays until the instance registers again.
- Servers are reached at their registered endpoint; dial-in is not implemented.
- Concrete resources a server adds at run time appear in `resources/list` after the
  next catalog generation; templates and reads are always current.
- Readiness and registration internals answer with RFC 9457 problem details. Other administrative handlers still answer some errors with a
  status and no body.


### Live native destinations and Computer defaults

The hosted catalog carries one prepared immutable routing/provisioning generation.
The administrative publication mutex covers preparation, durable revision/audit
publication and local adoption. Native gateway origin, CA path and management
credential environment are process bootstrap. Configure native transport at startup
(with an empty binding list if necessary); destination changes do not toggle the
installation between native-only transport and direct TCP. MCP request destinations (workspace,
sandbox and port), destination additions/removals, and Computer workload defaults
are live data. Prepare listeners, policy, secret locators and browser-client binding
before committing; failed preparation rejects the update without changing the active
revision or working runtime. The Computer template and provider profiles are read at
entry instead, below.

Unchanged destination listeners and HTTP clients are shared with the next revision.
Changed destinations get a new private socket/client; requests retain their old
snapshot until completion or ordinary cancellation. Removal prevents new routing,
without replaying a mutation or forcibly restarting unrelated services. Shared
client invalidation remains visible across unchanged generations. The existing
control-revision notification listener prepares/adopts on each replica and
reconciles on connection/reconnection; convergence is asynchronous. An unrecoverable
replica adoption failure follows normal process shutdown instead of serving stale
rights indefinitely. There is no zero-downtime or automatic Task migration claim.

Each Computer request selects a prepared default snapshot. Pending PKCE state
retains its initiating client/profile/context and admitted defaults with the
verifier, so a default update between entry and callback cannot exchange an old
code with a new client. Consumption is still single-use and browser-bound. Current
catalog grant/family authority is checked before custody; this does not grandfather
removed permissions. The current catalog still controls browser/session/client/grant
authority. The supplied refresh grant's actual client ID accompanies custody; it is
not inferred from an old provision snapshot. Refresh grants are supplied directly in
the native refresh material map, with secret names explicitly classified; the
workspace-Secret reference map is empty for this handoff. Forwarding capacity remains the current
process-wide budget, not a recorded per-user quota; old instance snapshots reuse that
gateway budget. Requests already using an older budget generation drain naturally when
the installation changes the limit. Unchanged runtime data reuses prepared state
without a new native RPC on a grant-only catalog update. The stable router can
enable/disable Computer routes from a prepared catalog without rebuilding the server
router.

#### Computer versions

A Computer version is everything a new sandbox gets from the installation: the
template, the policy, the Hub's Computer settings, and the supervisor and sandbox
runtime images the gateway's driver gives every sandbox, which a typed provision
snapshot holds (workload settings, native policy/template protobufs, selected
persistence backend, the driver's images, and each model provider's secret locator,
never access/refresh tokens or actual model credentials). A version with further model
providers adds their locators to the document its name digests; one without leaves it
as it was. Only the gateway's configuration
sets those images, and OpenShell refuses them in a template, so the Hub reads them from
the driver's capabilities in `GetGatewayInfo`, where it reads the backend.

Its name is the first twelve hexadecimal digits of the SHA-256, under the domain
`https://veoveo.ai/formats/computer-version` and a NUL byte, of a canonical document:
the template's spec with its environment as a sorted map, OpenShell's canonical policy
JSON, the settings without the skills, the forwarding capacity, the collection
setting, the gateway connection and the template's and policy file's names, and the
driver's images when it reports any. A supervisor or runtime change therefore names a
new version, which every running Computer is offered; a driver that reports none
leaves the version as it was. Protobuf maps encode in no fixed order, so neither
protobuf enters the digest as stored. The same inputs name the same version whatever
their names or object identity.

The template's annotation `veoveo.ai/release-note` is the version's release note,
written by whoever publishes the template; its first line is the version's summary.
OpenShell keeps a template's annotations through creation. What a version brings over
the one the Computer runs is what differs between them: its note, when that differs
from the note of the version the Computer runs or that one's is unknown, and, with or
without a note, the mechanical differences: a changed image, a changed supervisor or
sandbox runtime image (from none for a version recorded before the driver reported
them), and each network rule's endpoints (`host:port` and any path) added or
removed. A version that changes only through the policy, the Hub's Computer settings or
the driver's images keeps the template's note, which is then not new and is not listed
again.
The JSON status carries those differences as they are; the start and status pages say
them for people: "The Computer's software was updated" for a new image, "The platform
that runs your Computer was updated" for a new supervisor or runtime, and where the
Computer can now, or can no longer, connect, without image references or rule names.
The status page says what the Computer is doing in plain words (running, starting,
stopping, asleep after collection, or failed with its cause) and what the person can
do; the JSON keeps the sandbox's phase.

The installation's template is read when a Computer is entered, at most once in five
seconds across entries, and compared by its object ID and resource version: OpenShell
has no template update, so a changed template is a new object whose resource version
starts again at 1. The version is prepared again only on a change: the gateway's one
driver and its whole-workspace persistence, and the provider profiles: the Hub's,
each model provider's and Lore's. A missing
or invalid template or profile leaves Computers unavailable, with a page and a problem
that say why, and the Hub still starts; a Computer whose sandbox runs is still served.
The template no longer has to exist before the Hub.

A Computer records the version its sandbox was last created at as `provisioning`. A
Computer has a sandbox at some version, or none. Entry with none, or with one OpenShell
reports stopped or completed, creates one at the current version; entry with a ready
one serves it whatever its version; one still starting is awaited. A sandbox the Hub
can no longer serve safely, whose name, retention, template clone, command, policy,
providers, restart policy or base path differ from its recorded version, gets the
status page with Restart instead of being served. Hub has no stop or resume.

Restart, update, recovery and creation are one replacement, claimed on the Computer
row (`operation_id`, its start and the provision snapshot it creates) and run detached
from the request: delete the sandbox with `keep_workspace`, so the next sandbox of its
name adopts its home; replace the owner's template clone with one of the target version,
whose environment adds `COMPUTER_VERSION` beside `LORE_IDENTITY`; create the sandbox; wait
until it is ready and its listener answers; then record the target as `provisioning`.
Every native request ID derives from the operation's ID. The gateway answers a delete
only once the sandbox is gone, which a Pod's stop can make longer than one request,
for instance when a Computer's Pod outlives its 30 s grace, and it
finishes a delete it has accepted after the request ends; so the delete's answer is
awaited for one RPC deadline and then the sandbox's absence for at most five minutes,
and a replacement that times out names the phase, Pod and conditions that still run.
Absence means the old Pod is gone too: OpenShell deletes the Sandbox resource with
foreground propagation and reports the sandbox `Deleting` until its Pod has gone.
OpenShell keeps an adopted home through any failed create, and refuses a create while a Pod of the name still exists, with reason
`PREVIOUS_SANDBOX_TERMINATING`, which the replacement records as "the previous Computer
is still stopping; try again". The factory awaits the same absence.
One replacement runs at a time;
one older than eleven minutes belongs to a worker that ended without recording it, and
entry may claim another. A restart answers at once and deletes the sandbox only after
three seconds, so a caller inside the Computer, such as an agent restarting its own,
receives the answer first. A failure records its cause, time and target version on the
Computer, which keeps its recorded version; a sandbox not ready within 120 seconds is
named with its unmet conditions, such as the scheduler's `Insufficient cpu`. Restart
tries again, and Start the previous version creates the recorded one when it differs
from the version that failed. A completed update from one version to another
records an update notice, from the version the owner was last told of, which a status
read returns once; when the start page of that replacement showed its changes, none is
recorded. Each replacement logs its duration.

Migration `0024` adds the operation, failure and notice columns and drops the
per-Computer template and sandbox request IDs; installations reset Computers instead of
migrating them. `DeleteSandboxRequest.keep_workspace` comes with the OpenShell pin
`180b9e5a7`, whose Kubernetes driver keeps the volume; other drivers refuse the delete,
which a replacement then records as its failure.

#### Computer collection

With `computers.collectAfterSeconds` set (the installation example sets 7200), the Hub
deletes the sandbox of a Computer idle that long, keeping its home, and records the
Computer as collected (`collected_at`, migration `0025`). Idle means both: no browser
request through the Hub, and no network traffic from the sandbox. A working agent calls
its model through OpenShell's proxy whatever its client, so the second covers work
without a browser. A long job with no traffic is collected; that is the accepted cost.
Without the setting nothing is collected. It is not part of the Computer version.

An owner may keep their Computer on, so its own automations run while they are away: a
Computer kept on (`keep_on`) is never collected, and it stays kept on across restarts
and updates until its owner turns it off (`hub.computer.keep_on`, migration `0034`), and
the status page offers turning it on and off, and stopping a running Computer. The owner
stops it themselves with `POST /computer/stop`, through the same lifecycle path as a
collection, keeping its home and recording it as collected; their next entry starts it
again.

The proxy records, in memory, the time of each browser request it forwards to a
Computer. OpenShell records the sandbox's traffic as `SandboxStatus.last_activity_time`
(pin `5f630f42c`): the latest 10-second activity summary from the supervisor that held
an allowed proxied connection or L7 request, written at most once a minute and kept
across gateway restarts. A long-lived connection counts once, when it opens. A sandbox
with no recorded traffic counts from its creation. Both times count from no earlier
than the Hub's start: browser requests are lost when the Hub stops, so after a restart
every Computer is active from then, and a restart never collects in a burst.

Every five minutes a sweep reads each ready Computer with no replacement running and its
sandbox. It collects one whose sandbox is ready and both of whose idle times have reached
the setting, through the one lifecycle path: it claims the operation on the Computer row
with the recorded version, as a restart does, so entry shows the start page meanwhile
and no restart, update or creation runs beside it; it deletes the sandbox with
`keep_workspace` and waits until it is gone; then it ends the operation and records
`collected_at`. A sandbox that is not ready, such as one being created or deleted, and a
Computer whose replacement runs are never collected. A browser request between the
decision and the claim keeps the Computer. A collection that fails ends the operation
without a failure, so the Computer stays as it was for the next sweep; it logs WARN with
the cause. Each collection logs INFO with the Computer, its version, both idle durations
and how long the delete took.

A collected Computer is one with no sandbox. Its next entry creates one at the current
version, records that version and clears `collected_at`, and the update notice tells of
a version change as after any creation. The status reports `collected` until then.

The browser record is per Hub process. With several Hub replicas serving browser
requests, one replica would not see another's and could collect a Computer in use
through it; the record then belongs on the Computer row.

Migration `0006` defines the mandatory per-instance snapshot for a reset/reseeded
development application database. It deliberately has no backfill from current
defaults and does not attempt to migrate old Computer state. Native workload or
storage deletion is not performed by this schema change. Installation must add the
exact `GetGatewayInfo` POST and `config:read` to the dedicated control authority;
no native authorization implementation changes. Gateway and supervisor protocol
additions require matching maintained runtime images.

### Private Computer browser ingress

The optional live `computers` installation selects one public PKCE client,
profile, authenticated native OpenShell gateway, trusted workload
template, native policy file, fixed service command and global provider profiles.
The gateway authority has explicit workspace/provider/sandbox provisioning rights;
it never enters the Computer. The trusted bearer environment must hold a native
mediated reference whose management credential renews under OpenShell custody.
`raw_grpc_fresh` opens an authenticated call; it does not refresh a copied expiring
JWT.
Browser input selects no image, policy, secret,
provider profile or forwarding target. Both credential keys name native runtime
**environment aliases**, rather than logical profile credential names.

A Computer's `/sandbox` is its owner's home, and the Hub writes nothing into it: it
runs no command in a Computer. The installation's guidance for Computers' agents is
`computers.skills`, the Hub's own [skills](#skills), and the MCP server instructions of
`/mcp/{computers.profile}` only point at it. Every caller's instructions are the Hub's
one-line description. Explain how a client routes a resource through the
connection that advertised it. Keep the provider's URI unchanged. A tool
that takes a server name also needs the client’s configured name for this
connection. The client owns that name, so the Hub cannot prescribe a fixed
alias or derive one from a URI scheme. For callers whose token belongs to `computers.oauthClient`,
`server/discover` adds a section the Hub writes for the person whose Computer it is,
`## Who you work for`, and then `## Skills`, the address and description of each of the
installation's skills; other callers of the Hub never receive either. Each discovery
reads the current catalog, so an edit reaches a client on its next connection.

The person's section lets the agent know from its first turn, without a tool call, whom
it works for. It names who the person is with facts fixed for the Computer's life, from
the Hub's own records: their name and email as their last sign-in named them
(`hub.person`), their principal and their tenant with its title, this Computer's ID, and
that everything in it acts as them. A client reads the instructions once per
connection, so nothing that changes while the Computer runs is there: the agent reads
groups, repository access and the Computer's version live through the tools the skills
name. The section holds no token, no grant list and no server's name. When a record
cannot be read, discovery answers without the section, and the Hub logs why.

`GET /computer` admits the existing opaque host-only session cookie or starts an
ordinary PKCE authorization against this Hub's existing OAuth endpoints. A bounded
single-use database state binds the verifier to a separate initiating-browser
cookie. The callback exchanges the native code, verifies the actual signed access
JWT with the shared verifier, resolves current native subject authority, and binds
the browser only to a refresh-family ID of the exact tenant/principal owner.
No expired or fabricated JWT establishes a browser session. Cookies contain random
selectors; only their hashes are stored. Grant material is never stored in Hub
Computer rows, cookies or UI bundles.

A sign-in to a ready Computer whose family is still admitted hands nothing off: under
the row lock custody uses, the browser joins that family, and the sign-in's own grant
is dropped unused. Another browser, another device or a lost cookie therefore never
touches a running Computer. Custody is handed off only to a Computer without an
admitted family: at its first sign-in, and after its family was revoked or expired.

A precommitted pending handoff invalidates old browser admission before native
mutation. An owned worker locks that exact handoff, ensures a distinct owner
workspace, creates workspace-local providers and replaces their Hub refresh material.
ConfigureProviderRefresh **and** RotateProviderCredential must succeed before ready
publication. Each ConfigureProviderRefresh begins a new authorization epoch, and
OpenShell then no longer resolves the placeholders that the sandbox's running processes
were given, so custody replaces a sandbox that exists, keeping its home, before the
browser enters. Entry creates a missing one with the owner's template clone and
nonsecret external base path. The existing managed runtime access
value is never replaced with UpdateProvider; no operator credential export occurs.
`computers.modelProvider` is the default model vendor's key, the workspace-local
`computer-model`, and `computers.additionalModelProviders` lists further vendors' keys,
each `{name, profile, credentialKey, secret}`: the workspace-local provider's name, which
the installation's policy binds by `credential_binding`; its global static profile; the
runtime environment alias of its one credential; and a declared trusted Env
ProviderApiKey secret, its seed. A name is a lowercase DNS label, distinct among them
and from `computer-hub`, `computer-model` and `computer-lore`. A static profile's
credential is required, names one environment variable, neither mints nor refreshes, and
is sent as a bearer `Authorization` header or as one named header (`auth_style:
header`), as each model vendor's API takes its key. The list is optional and left out
when empty, so a control-plane revision or a recorded Computer from before it is still
admitted as it is stored, and a Computer without further vendors keeps its version.
Custody, and every replacement before it creates the sandbox, writes each of its
version's model providers in the owner's workspace from the key its secret resolves to
now. A missing one is created: `computer-model` with the Computer's
`model_provider_request`, and each further provider with a request ID derived from that
and its name. An existing one's key is set with UpdateProvider, which a static model key
admits since no refresh owns it, with a request ID derived from the operation and the
provider's name, so custody's own replacement repeats it as the same mutation. So a
version that adds a vendor, and a vendor key the installation rotates, which the Hub
reads when it starts, reach a Computer when it next enters or is replaced, and the
sandbox it then gets starts its processes with that key. Every sandbox attaches the
Hub's provider, `computer-model`, each further provider in its listed order and Lore's.
Native global profiles and exact refresh recipient are checked before custody.
The selected backend is read with native `GetGatewayInfo` (requiring `config:read`
and `platform_admin`). Docker's trusted driver configuration must select native
`persist_workspace=true`. Its matching negotiated `openshell/docker` compute
extension must use protocol major 1 and advertise
`openshell.compute.update-sandbox-configuration`, which that implementation
advertises only for persistent workspace storage. A different driver, another
configured name, an unnegotiated peer or a template's obsolete
`persistent_workspace` flag supplies no such proof. This certifies same-ID
storage across native stop/resume and image updates, not new-ID home adoption;
Docker continues to refuse `keep_workspace`. Kubernetes uses its native
automatic per-sandbox `/sandbox` PVC. Reusable Computer defaults
must not contain explicit mounts at/below `/sandbox`: a static claim could share
private owner data or disable whole-workspace persistence. Read-only configuration
PVCs outside that workspace remain supported by native admission. This is the
current automatic-persistence contract, not a new authorization rule. Unknown
backends fail closed. Create also sets native persistent retention, the admitted
policy/command and `Always` restart policy.
Native gateway lifecycle owns missing-runtime recovery and runtime identities.

The owner reaches Lore with that one login. Each handoff gives the Computer's own OAuth
client a new secret, whose identifier is the Computer's native name and whose digest
the handoff's precommitted beginning stores on the Computer; the token endpoint reads
it while the worker holds the row lock. The worker ensures workspace-local
`computer-lore` of the configured `loreProvider` profile, hands the client to the
gateway's `oauth2_client_credentials` refresh and rotates it; every sandbox attaches
it with the other providers and names the owner's principal in the clone's
`LORE_IDENTITY`. At `/oauth/token` a `client_credentials` request whose client ID is
a Computer's native name and whose `client_secret` matches the stored digest receives
a Lore token of the Computer's owner for the installation's one Lore deployment. With a
`scope` that names one repository by the deployment's scope template, it is the token of
that repository, which the deployment's public client would obtain by exchange, admitted
against the owner's [assignments](#groups-and-sharing) on every issue; a repository the
owner holds no grant on is refused with `invalid_scope`, as the exchange refuses it, and so
is any other scope. Without a `scope`, it is the owner's login token, which names them and
carries no repository, for Lore's listing and the requests that name no repository. The
client requests no resource. OpenShell asks for the repository each Lore request names,
under the Computer's provider profile, so no token grows with the number of repositories
and the Computer never holds one. A native name is never UUID-shaped, so a Computer's
client and an instance's are never taken for each other.

An assignment or group change needs no renewal: every repository token lives the
deployment's token lifetime, so a change reaches each Computer within it. No process
claims a revision's activation any longer, and migration `0028` drops the claim's
column from `hub.control_active`.
A replacement and browser entry also wait for a successful native ForwardTcp target
connection under the existing 120-second startup bound. The gateway must return
ForwardTcp success after the native relay claim, not before target connection.
Document navigation awaits a sandbox OpenShell is starting and waits on its actual
forwarding connection. Warm asset/API requests open only their real forwarding connection;
there is no extra health endpoint or per-request probe. Retry classification uses
native status codes, never error text; authorization/invalid-target failures stop
immediately. A successful TCP connection does not prove application protocol health.

The custody worker survives HTTP disconnection. Native operations and readiness waits
are bounded; a crash or ambiguous failure leaves the durable handoff pending and
requires reauthorization. The row lock serializes cooperating Hub workers, while
native request IDs preserve each admitted native mutation's semantics. This is
not exactly-once grant custody across a crash after provider consumption. No
provider health/status assertion substitutes for proof of which family was handed
off. No alternate token store, provisioning controller or reconciliation daemon is
introduced.

Mounted requests admit the exact Computer owner before opening authenticated native
ForwardTcp to its fixed loopback port. The installation may name further programs of the
Computer version in `computers.apps`, each a name, a lowercase DNS label, and a loopback
port: `/computer/c/{computer}/apps/{name}/{*path}` reaches that port with the same
admission, headers and limits, and the program serves under that path. The Computer's
own program keeps every other path, a program its version does not name among them. A
further program receives its path as the Computer's program does, after the Computer's
base path, as `/apps/{name}/…`; it shares the forwarding limit, waits for its own
listener on a page load, and its mount without the slash is redirected to it. The
programs are part of the Computer version, so a Computer serves those of the version it
was created at. `GET /computer/apps/{name}/{*path}`, with its query, is the stable way
in that names no Computer: it signs the person in as `GET /computer` does, returning
there after the sign-in, starts their Computer when it is not ready, on the start page,
and then redirects to that path of their own Computer, so a link to it reaches whoever
follows it in their own Computer and nobody else's. It answers `404` for a program the
installation does not name. HTTP entities remain encoded streams; hop-by-hop and
Connection-nominated headers, incoming credentials/cookies/forwarded identity, backend
cookies and CORS headers do not cross this boundary. Unsafe HTTP and WebSocket requests
require exactly the public origin; Origin is then removed before the trusted loopback
backend. WebSocket upgrades preserve the byte stream. Each active connection has an
independent family-expiry deadline and fresh native family/client/profile/membership
checks every five seconds, with a five-second DB read bound. Errors fail closed;
revocation observation is at most ten seconds under normally scheduled checks. Dropping
a response or upgrade cancels its native stream and releases a bounded connection
permit. Proxy responses are private/no-store.

A ForwardTcp, a Computer's or a server's, holds one HTTP/2 stream to the gateway for
the whole life of the connection it carries, and the Hub sandbox's supervisor admits at
most 32 concurrent streams on one connection to the gateway: a stream beyond them waits,
unannounced, until another ends. Forwards therefore ride gateway connections of their
own, apart from the native RPCs, at most 32 forwards on each, each opened at its first
forward and kept. Computers have `computers.forwardingConnectionLimit` forwards and
servers 64, so that limit, never a connection's streams, is what refuses a forward. A
Computer request beyond its limit is refused at once. A connection to a server holds its
forward only while it carries a request or a stream, because the Hub keeps no idle
connection to a server; one beyond the 64 waits up to ten seconds for another to end,
then is refused with a WARN. A forward the gateway refuses logs WARN with the gateway's
status.
The online-only native app must be used; mounted UI caches are convenience, not a
same-origin browser security boundary or a guarantee about previously loaded data.

The Computer's routes:

| Route | Behavior |
|---|---|
| `GET /computer` | The way in: sign-in, creation of a missing sandbox, the start page while the sandbox is created or started, then the Computer; the status page when a failure or a sandbox the Hub can no longer serve needs the owner |
| `GET /computer/status` | The owner's status page, or the status as JSON for a bearer |
| `POST /computer/restart`, `POST /computer/previous` | A replacement at the current version, or of the recorded version after a failure: for the owner's session, from this origin only, then `/computer`; for a bearer, `202` with the status, `409` while one runs, `503` when no Computer can start |
| `POST /computer/keep-on`, `POST /computer/stop` | The owner keeps their Computer on, with `{"keepOn": true}` or `false`, or the status page's form `keepOn=true` or `false`, or stops it now, keeping its home and its keep-on: for the owner's session, from this origin only, then the status page, since `/computer` would start it again; for a bearer, `204`, and for a stop `409` while an operation holds a running sandbox |
| `GET /computer/apps/{name}/{*path}` | The stable way into a further program of the person's own Computer: sign-in, start, then that path of their Computer |
| `GET /computer/version` | Public: the current version and its release note's first line only, for a server that names it in a tool description |
| `GET /computer/callback` | The sign-in's code exchange and custody, then `/computer`, or the App whose sign-in it was ([Apps host](#apps-host)) |

The start page, shown on every creation, names the version it starts and lists what
it brings over the recorded one, and reloads itself every two seconds until the
Computer is ready. The status page names the version the Computer runs and the
sandbox's phase, an update and what it brings, a running restart, the last failure and
its cause, a blocking sandbox, and an update not yet told; it offers Restart and,
after a failure, Start the previous version when the recorded version is not the one
that failed. Both are plain HTML, with no script or
style and a CSP of `default-src 'none'; form-action 'self'`.

Each action path takes either caller. A request with an `Authorization` header is a
bearer's, which the Hub admits for `computers.profile`, the one Computers profile, as
any profile route admits its bearers: the Computer's own Hub credential
(`COMPUTER_HUB_REFERENCE`, a token of the Computers' client) or a registered server
calling the Hub for a caller who reached it through that profile. It serves the
caller's own ready Computer, found by tenant and principal. Without one, the owner's
browser session cookie decides; a browser without a session goes to `/computer` to
sign in. Status JSON (`version`, `sandbox`, `current`, `currentUnavailable`,
`updateAvailable`, `whatsNew`, `restart`, `failure`, `blocked`, `updated`) and the page
both return an update notice once.

An initial authorization refusal on a browser document navigation redirects to
`/computer`, and so does a navigation that finds the Computer's sandbox missing,
stopped or being replaced; one whose last replacement failed with no sandbox left, or
whose sandbox the Hub can no longer serve safely, goes to `/computer/status`. A navigation is a
GET with `Sec-Fetch-Mode: navigate` and, when the browser names it, `Sec-Fetch-Dest:
document`. Entry never replays the stale mount or chat URL, and it returns to the
Computer only once it runs. API/fetch, event-stream and WebSocket requests retain `401`
or `503`, malformed routes retain `404`, and other operational failures retain `503`
rather than redirecting into a recovery loop.

`POST /computer/logout` is parameterless and same-origin. Only a fresh admitted
BrowserSession selects its owner and actual native family. A conditional transaction
locks the current ready/no-handoff Computer, rejects stale owner/family bindings,
revokes using ClientRevocation, clears successor delivery envelopes, and commits a
native `hub.authentication` Revoke record with BrowserSession method. A newer
handoff cannot be revoked by the old cookie. The cookie is cleared only after that
operation succeeds (or when there is no current admitted session).

An administrator ends every session of a person with
`DELETE /admin/{profile}/people/{email}/sessions`, as when the person's access changes in
the identity provider, whose roles, groups and data labels a session keeps from its
sign-in. It names the person of the caller's tenant who signed in with that email, needs
`admin_write` and is audited as the `sessions_end` operation on
`veoveo://people/{tenant}/{principal}`. One transaction locks the person's Computer first,
as custody does, and clears its Lore client, so no secret mints a Lore token for it; it
revokes each of the person's unexpired families with `administrator_revocation` and clears
their successor deliveries. The Hub then stops the person's Computer as collection does:
its sandbox is deleted, its home kept, and its next entry, after a sign-in, creates it
again with a new Lore client. Every request of those families is refused from then on;
the Computer's Lore tokens go with its sandbox, since they never leave it; and the next
sign-in brings what the identity provider names then. The answer names the person, the
sessions ended and the Computer: `stopped`, `notRunning`, `busy` while a replacement holds
it, which then starts without a session or a Lore client, or `none`. It is 404
`person-not-found` when no one of the tenant signed in with that email, and 502
`computer-not-stopped` when the sandbox could not be removed, after the sessions ended;
ending them again is harmless. A Lore token issued outside a Computer keeps its rights
until it expires under the deployment's token lifetime, a forwarded token for at most 60
seconds, and a Task the authority of the call that created it.

The native audit declaration flow updates a changed class's documenting schema
in place before startup records are written. The added `browser_session` method
uses that existing flow; it does not require a Core/SDK pin, database reset or
record rewrite. Other owners' declarations and stored evidence remain intact.
Generic stored-record reading and sealing do not deserialize this owner enum.
Coordinate Hub versions: an older binary can re-declare older documentation, and
an older consumer explicitly decoding this enum may reject the new method.

### Native contributed credential lifecycle

The executable binds one typed contribution and its claim codecs at composition.
Its admitted section contains deployment endpoint/audience, native recipient,
finite login scopes, repository scope and resource-ID templates, token lifetime,
repository registrations, groups, and exact assignments of native actions to a
principal or a group of the repository's tenant.
None of these records is compiled into OAuth routing or captured by the adapter.
The common signer fixes identity, issuer, audience, client, family, timestamps and
signed purpose; owners cannot override those claims. Encoding/signing unavailability
is a server failure, while a refused owner target is an authorization denial.

A public device client selects one resource and its finite login scopes. Device,
user and initiating-browser capabilities are stored only as digests. Explicit
browser approval uses the existing enterprise broker, nonce and upstream PKCE,
with a typed device destination instead of a fabricated downstream code redirect.
Polling is persisted and row-locked, enforces the five-second initial interval
and `slow_down`, and consumes approval once. Expired records are removed in
bounded batches. Discovery advertises the actual device endpoint.

Native public RFC 8693 exchange is separate from registered-server delegation.
It verifies a common-signer Login token, current family/client/resource binding
and finite login scopes, then dispatches the target to the current typed owner.
Only the owner interprets its configured repository scope template and exact
assignment. Resource-purpose tokens cannot become login issuance authority.
Refresh retains the original identity/family binding and dispatches current owner
admission; rights are not copied into the family. Explicitly configured
`client_secret_post` factory clients authenticate through the existing secret
resolver and request the same owner target, with no human session or inferred
service-account/administrator repository permission. Existing private-key clients
and registered-server delegation keep their original proof contracts.

Every Lore token names its person by Hub principal ID in its `identity` claim, so the
pusher a Lore branch event names is a Hub principal. A repository token's `resources`
hold one entry, for the repository its `scope` names, with the person's native actions
on it as `permission`; a login token holds none. `root_domains` names the private Lore
recipient's host. The actions are Lore's own, by Lore's names, and Lore checks one on
every operation that changes a repository, from the token alone: `write` to write and to
push to an unprotected branch, `push-protected` to push to a protected branch, `owner`
or `admin` to protect branches and delete the repository (Lore also lets `write` do that
for the repository's recorded creator), `obliterate` and `migrate` for those operations.
Any entry for the repository reads it, so an assignment without actions is read-only. No
action implies another: `owner` holds no `push-protected`. Assignments carry levels of
these actions (below): a reader none, a member `write`, an owner `write` and `owner`; an
administrator may publish any of `write`, `owner`, `admin`, `push-protected`,
`obliterate` and `migrate`. Only an explicit assignment, to the person or to a group they
belong to, grants a repository.
Creating a repository, through the Hub or with Lore, makes its creator the owner; no
other grant is automatic, and no administrator role grants repositories.
Removing an assignment or a membership stops further issuance, while tokens already
issued keep their rights until they expire under the deployment's token lifetime.

Whoever creates a repository owns it, in one step. `POST /lore/repositories`
with `{"name"}` and an optional `"id"` takes any authenticated caller with a tenant,
directly or through a server that calls the Hub for them, with no administrator role
and no quota. The Hub creates the repository in the one Lore deployment as the
caller, with a Lore login token it issues for them through the deployment's public
client, so Lore records them as creator. It then publishes one revision that
registers the repository, titled by its name, and assigns the caller the owner level,
`write` and `owner`. The Hub prepares no personal repository of its own. The publication takes the process's
publication lock and is built again on a revision conflict. The route answers 201
with `{id, name, remote}`, where `remote` is `<deployment endpoint>/<id>`, once the
revision is active in this process, so the caller's next repository token holds it. Lore
answers a repeat
creation of the same ID and name with the existing record, so a call with the `id`
of a repository Lore records the caller as creating registers it, such as after a
failed publication; that failure answers 503 with the repository's `id`. Another
creator answers 409 `repository-claimed`, a registered repository without the
caller's owner assignment answers 409 `repository-registered`, since a creator never
restores an assignment an administrator removed, and a registered repository the
caller owns answers 200 unchanged. Lore tells the Hub of the creation as it makes it, as
it tells the Hub of every repository it creates ([below](#repositories-lore-creates-and-deletes)),
so that revision is published before the route's own, which then changes nothing; the
route answers 201 for a repository it found unregistered. Owners share it as
[below](#groups-and-sharing), an owner deletes it with Lore, and Lore lists repositories
through the Hub as [below](#repository-listing).

#### Native transport through the public origin

`GET /lore/transport` upgrades to an RFC 6455 WebSocket for a directly
authenticated person with a tenant. Admission uses the existing Hub profile
bearer and requires the `lore-grpc` subprotocol. It accepts no browser origin,
cookie credentials, query or caller-supplied destination. Registered servers
and exchanged calls cannot open this listener. The executable contribution
reads the sole native deployment in the active catalog. An authenticated GET
without an upgrade returns that deployment's native endpoint and configured
issuer, with `Cache-Control: no-store` and a strong ETag of those fields. An
upgrade must present exactly that ETag as `If-Match`. Missing preconditions
answer 428 and a changed target answers 412, before any dial. An upgrade opens a TLS
connection to its admitted gRPC authority using native trust roots and `h2`
ALPN. The Hub sends no Hub token or HTTP request headers to Lore.

Binary WebSocket messages carry pieces of the native plaintext HTTP/2 stream.
The protocol requires the HTTP/2 client preface before forwarding any bytes.
The Hub bounds messages, buffering, connections, dial time and stalled writes.
The stream ends when either peer closes, the Hub shuts down, the admitting
bearer expires, or the connection reaches its lifetime limit. A new stream is
admitted independently against the current catalog. Lore authenticates and
authorizes native gRPC requests as before, including per-repository credentials.
The bridge does not inspect or log the native request bodies or credentials.

#### Files from Lore

A file in a Lore repository is a URL, for any server and any preview. Nothing is checked
out, stored or buffered on the way, so a push is live on the next request. A server
reaches it for its caller or its Task through `hub_bearer`; the bytes pass through the
Hub once, from Lore to the caller. The route is in
`src/bin/hub/contributions/lore/files.rs`, whose `read` answers for any person a route
can name, so another route calls it rather than repeating it. The
[content domain](#content-domain) reaches it the same way, through `lore/content.rs`.

`GET /lore/repositories/{id}/files/{branch}/{path}` takes the authenticated
caller with a grant on the repository, as the [access list](#groups-and-sharing) does.
`{branch}` alone, or with a trailing `/`, is the top level. Each read:

1. Issues the person's Lore token for the repository (`person::issue`), which admits
   their current grant.
2. Finds the branch by name with `BranchGet`, and lists the folder that holds the path
   at its latest revision with `RevisionTree`, which walks only folders. Only an exact
   name matches.
3. For a file, reads `GET {httpEndpoint}/v1/repository/{id}/content/{address}` with the
   token and streams the answer as it arrives.

`GET /lore/repositories/{id}/tree/{branch}` answers the same caller with every entry
of the tip, by its whole path, type, size and address, from one `RevisionTree` that is not limited
to a folder, and names the tip in `Lore-Revision`. A link is listed and not entered, so what it
answers depends only on the repository and the revision, and a server may keep it by revision.

No `/lore` route names a profile, so a file, a folder and a repository each have one URL
for whoever reads them: a server may keep it in what it stores and hand it to someone else,
such as a scene's model that every viewer reads as themselves, and a person may share it.
The URL names what is read and the bearer names who reads. A token is issued for one
profile's protected resource, which its `aud` names, and the configuration gives no two
profiles one protected resource, so `authenticate_audience` reads that claim before
verifying it, only to choose the profile, and the profile's own authentication then admits
or refuses the bearer: its signature, issuer, audience, scopes, and for a token the Hub
issued in an exchange, the profile the exchange named. A token a server exchanged for its
caller with the caller's profile as the resource therefore reads the same URL for any
caller. A request without a bearer, or whose audience names no profile or more than one, is
answered 401 with a challenge that names no profile's metadata, since none is chosen; a
client learns where to sign in at a profile's MCP endpoint.

A shared URL carries no access of its own. Whoever opens it reads as themselves and Lore's
grants decide, as owners set them in [groups and sharing](#groups-and-sharing), so taking a
person's or a group's access away ends their reads at their next request, and nothing is
kept per link. A browser opening a file or a folder holds no bearer: a `GET` whose
`Sec-Fetch-Dest` is `document` and that has no `Authorization` is answered `303 See Other`
to the same item's `/view/lore/{id}/{branch}/{path}`, which signs the person in and shows it
on the content domain, read as them ([the page](#the-page)). Any other request without a
bearer is answered 401.

A `{branch}` of `@{signature}` names that revision instead of a branch's tip, on the files and
tree routes and on the `/view/lore/` page, by the same calls, so the person's token still decides.
`Lore-Revision` names it, and a revision the repository does not hold answers 404
`lore-file-not-found`. It is how a server shows what a file was before a change, and whatever is
handed a branch can read it unchanged, such as the Thumb and USD servers.

A successful file response also gives `Content-Location` as a same-origin
path to the exact file in the repository that contributed its bytes. The path
uses its pinned revision and one URL-encoded segment per source path segment.
Direct and linked reads follow the same rule. The logical request URL remains
the base for relative paths, and `Lore-Revision` continues to identify the
original root revision. Folder listings and unsuccessful file responses carry
no canonical file location.

Files beneath native links use their logical path in the original repository.
The shared file reader walks ordinary parent folders and stops at each mount. It
resolves that mount with the native metadata procedure below, admits the target
under the same caller and tenant, and continues beneath the exact target revision
and mounted source path. It never forwards a parent-only token to the target or
reads as a pusher. Every contributing grant is checked before content, a folder
listing, or a conditional 304 is returned. Repeated/cyclic resolutions and chains
longer than sixteen mounts fail closed. `Lore-Revision` remains the frozen root
revision, including when the original URL named a moving branch. The same reader
serves the file route and content-domain previews, so relative USD dependencies
retain their ordinary source URLs. The whole-tree route still lists links without
entering them.

A reader that needs the mount identities themselves can resolve them explicitly.
`GET /lore/repositories/{id}/links/@{signature}/{path}` takes a
repository-relative mount path in that exact parent revision. It authenticates
the same caller as the files route. The parent grant admits the lookup of the
link. Its native target repository and pinned revision determine a second grant
check in the caller's tenant. With both grants, the response identifies the
parent repository, its revision, the mount path and the target repository,
revision and source path. The source path comes from Lore's mounted node.
Two mounts of distinct directories in the same target revision have distinct
source paths. The branch's current tip has no bearing on this response.

The response has this shape. `target.path` is `/` for the root, or a
repository-relative path such as `robots/go2` for a subtree.

```json
{
  "repository": "<parent repository ID>",
  "revision": "<parent revision signature>",
  "path": "library",
  "target": {
    "repository": "<target repository ID>",
    "revision": "<target revision signature>",
    "path": "/"
  }
}
```

Missing parent or target access ends the request before returning the resolved
mount. A caller can read beneath it with the original logical files URL, or use the
ordinary files route under the target repository and exact target revision. Both
paths check the person's current contributing grants on their own. Responses containing resolved mounts are
private. The factory's checkout and the pusher's access have no part in these
reads.

The mount read first finds the link in the exact parent's own folder tree. Its
address names the target repository and signature. After independently admitting
both current grants, the Hub gives Lore's unchanged command line separate
repository-scoped tokens to clone only each revision's metadata into a fresh
private shared store. An exclusion view materializes no source files. An offline
`link info` on the parent checkout supplies the native source path; its target
identity and signature must agree with the tree before the Hub answers. Native
commands have bounded runtime and output, and the temporary store is removed at
request end. No pusher checkout, stored credential or custom Lore decoder is used.
The one-hop route accepts a mount below ordinary parent directories, but refuses
a lookup crossing another mount. A consumer resolves that intermediate mount
first, then asks its exact target repository for the next one under fresh grants.

Lore's rules decide each read, since the token is the person's and Lore checks it on
both calls. A refusal by either answers 403 `repository-access-forbidden`, a path or
branch that is not there 404 `lore-file-not-found`, and Lore failing 503
`lore-files-unavailable`. A repository unknown in the caller's tenant answers 404
`repository-not-found`, and one they hold no grant on 403, before Lore is asked.

Every answer, a refusal as well, says `X-Content-Type-Options: nosniff` and
`Cache-Control: private, no-transform`. A file or a folder names the branch's tip it was read
at in `Lore-Revision`, so a server that keeps something made from a file can say from which
revision. A file's `ETag` is its content address, and an
`If-None-Match` that holds it answers 304 after the checks above, without reading the
content. `Range` goes to Lore, which answers 206 or 416 for one range and the whole file
for what it does not understand; `If-Range` keeps the range only for the file's own
`ETag`. Nothing else of the request reaches Lore. In particular no query does, since
Lore's route would let it choose the answer's content type. A file answers
`application/octet-stream`, whatever it is named.

A folder answers `{"repository", "branch", "path", "entries": [{"name", "type", "size",
"address"}]}`, entries by name, `type` being `file`, `directory` or `link`, and only a
file having an `address`. `size` is the bytes under a folder. A link lists as the folder
it links to, when the person may read that repository. Linked file content is read
from the independently admitted target while the public URL and revision remain
those of the frozen logical root.

The path is the raw URL path, percent-decoded one segment at a time, so `%2F` never
separates. A segment that cannot be a name in a tree answers 404 without asking Lore: an
empty one, `.`, `..`, one holding `/`, `\` or NUL, or one that is not UTF-8 once decoded.
A name that merely begins with periods, such as `..hidden`, is a name. `{branch}` is one
segment, so `feature%2Fx` names the branch `feature/x`.

A Lore deployment names the origin with `httpEndpoint`, which is Lore's `[server.http]`
with a `[server.http.certificate]`. A person's token goes there, so it must be one `https`
origin, trusted through the same system roots as `endpoint`. A deployment without it
answers 503 `lore-files-unavailable`. Its client follows no redirect and decodes nothing.

#### What happened in a repository

Three routes say what people did in a repository, for a server that shows it. Each takes the
authenticated caller with a grant on the repository, issues their Lore token under that grant and
reads with it alone, so Lore's rules decide; a refusal, a missing repository or a repository
without a grant answer as the [files route](#files-from-lore) does. The Hub keeps nothing. The
routes are in `src/bin/hub/contributions/lore/revisions.rs`. A revision never changes, so a server
may keep what they say of one.

`GET .../branches` answers `{"repository", "branches": [{"id", "name", "latest", "forkedAt",
"created"}]}` from one `BranchList`, by name and without deleted branches. `latest` is the tip,
absent while the branch has no revision, and `forkedAt` the revision the branch started from, absent
on a root. A branch that has no revision of its own yet has the one it forked from as its tip.

`GET .../history/{branch}` answers `{"repository", "branch", "revisions": [...], "next"}`, newest
first. `?from={signature}` starts there rather than at the tip, and `?count=` asks for 1 to 50,
30 by default. `next` is what to pass as `from` for the page after this one, absent at the branch's
start. Each revision is `{"revision", "branchId", "number", "message", "at", "by", "parent",
"merged"}`: `branchId` is the branch it was made on, `at` is in milliseconds since the epoch, `by`
names who committed it, `{"principal", "name", "email"}` for a person who signed in and the
identity Lore holds as `name` otherwise. `parent` is the revision before it, which may be on the
branch it forked from, and `merged` what it merged, `{"revision", "branch"}`. Lore's `RevisionInfo`
answers one revision at a time, so a page is that many reads of Lore, one after the next, since
each names the one before it.

`GET .../changes/{revision}` answers `{"repository", "revision", "against", "changes": [...],
"truncated"}` from Lore's `RevisionDiff` against the revision's parent, or against
`?against={signature}`. The first revision of a repository has no parent, so everything in it
answers as added, and `against` is absent. A change is `{"path", "fromPath", "action", "type",
"addressFrom", "addressTo", "link"}`, `action` being `added`, `removed`, `changed`, `moved` or
`copied` and `type` being `file` or `link`. Folders are left out, since their files say the same,
and so is what lies inside a link, which that repository's own history says. `truncated` says the
list stopped at 2000 changes. Lore refusing a diff as too large answers 413
`lore-changes-too-large`.

A link's change has `link`: `{"reached", "repository", "title", "from", "to", "tracking"}`, the
revisions it pinned before and after. Lore reports a link's move to anyone who reads the parent, but
as the [factory inventory](#factory-inventory) has it, a person holding no grant on the linked
repository sees that its name changed and nothing of the repository: `reached` is false, and neither
`link` nor the change has an address, a repository, a title or a revision.

#### Groups and sharing

The Lore section holds groups beside repositories and assignments. A group has a random
32-hex `id`, a `tenant`, a `name` unique in its tenant (1 to 64 of `a`–`z`, `0`–`9` and
`-`, starting with a letter) and `members`, each a principal of the tenant with the role
`member` or `owner`. An assignment names exactly one subject: a `principal`, or a `group`
of the repository's tenant, at the same levels for either. A person's actions on a
repository are the union of their own assignment's and those of every group of the tenant
they belong to; holding any of those assignments is holding a grant on the repository,
and one without actions, a reader's, grants it read-only. Every reader of grants uses that one
rule: repository tokens, for a Computer, an exchange or a factory instance's pusher, the
listing, and the watch and status routes; the selection route reads no grant. Groups are
catalog objects of kind `lore.group`. An assignment keeps its `principal` member and adds
`group`, and admission refuses one that names both or neither, one whose group is not of
the repository's tenant, a second assignment of one subject on a repository, a repeated
group ID, a name repeated in a tenant and a repeated member.

These groups are a person's groups everywhere, not only in Lore. When the Hub
authenticates a request (`resolve_authenticated_subject` in `src/catalog.rs`), it adds to
the principal's `groups`, beside its identity provider's, the `id` of each group of the
principal's tenant they belong to in that catalog revision, and to its `group_roles` their
role in it: `member` as `write` and `owner` as `admin`, as a repository's member writes
and its owner also shares and deletes. From there the existing contracts carry them,
and nothing else changes:

| Contract | Carries | Decides |
|---|---|---|
| The installation's roles, grants and policy rules, in `policy::decide` | the subject's `groups` | a role granted to one of them is held through it, so the caller's `tools/list`, admission and forwarded permissions follow it |
| The forwarded token, RFC 9068 | `groups`, which the SDK requires to equal the embedded actor's | each server's own decisions over groups |
| The invocation claim `https://veoveo.ai/claims/invocation` | the actor's `group_roles` | the SDK's `Principal::group_memberships`, by which Artifact caps a group grant |
| Token exchange, RFC 8693 | the caller as the forwarded token or the Task's route retains it, groups included | the roles evaluated again at each exchange |
| A server's call for a caller | no groups: its actor is the server, and the SDK refuses a server actor with groups | nothing through groups, as before |

The installation names only what exists before it is published: people and its identity
provider's groups. Its roles and rules therefore never name a
Lore group, which people make and delete at runtime. A Lore group is named by the grants
people make at runtime: Lore's assignments, and each server's own, such as Artifact's.
Whether a person may call a billed or other risky tool is their role's to decide, never a
Lore group's.

What is granted to a group is therefore held by whomever its owners add. A group granted
`write` on an artifact lets every member write, and one granted `admin` lets its owners
administer and its members write; the Hub's decision over the tool's declared risks comes
first. A membership change applies from the next request. A forwarded token keeps the
groups of its request until it expires, at most 15 minutes for `subscriptions/listen`, and
a Task keeps those of the call that created it, as it keeps that call's authority. Tokens
the Hub issues to clients, and the sign-ins they are issued from, keep only the identity
provider's groups. Outside Lore a group is named by its `id`, never its name: anyone may
create a group, so a grant naming a name could be taken by whoever creates it first, and a
name could equal an identity provider's group. The kernel reads memberships through its
sections: `CatalogSection::group_memberships` lists a section's memberships, none unless
it holds groups, and the catalog keeps them by tenant and principal beside its objects,
once per revision; the Lore section lists its groups' members. Only the subject of a
request (`HubCatalog::with_group_memberships`) reads them, so no token the Hub issues to
a client carries them.

People are named by email. At every sign-in the Hub records the person in `hub.person`:
tenant, principal, display name and email, which is the identity provider's `email`
claim, or its `preferred_username` when that is an address, in lowercase; without either
the person has no email. An email belongs to one person of a tenant; a sign-in with
another person's email takes it over, and a sign-in that names no tenant records no one.
A person who has never signed in cannot be named. The table is the Hub's own
(`src/person.rs`, migration `0029`), and the Lore contribution resolves an email to a
person, and a principal to an email and a name, through it.

Each route below takes any authenticated caller with a tenant, directly or through a
server that calls the Hub for them, authenticated as a creation is, and names a
repository of the installation's one Lore deployment. Each change publishes one revision
under the process's publication lock, built again on a revision conflict, like a
creation, and answers once the revision is active in this process; a change that
changes nothing publishes nothing and answers the same. The routes are in
`src/bin/hub/contributions/lore/sharing.rs`, and what a caller may change is decided by
the section alone (`sharing/changes.rs`). Fields that need two words are camelCase.

| Route | Who | Behavior |
|---|---|---|
| `GET /lore/repositories/{id}/access` | a holder of a grant on it | The access list |
| `PUT /lore/repositories/{id}/access` | an owner of it | `{"person": "<email>", "access": …}` or `{"group": "<name>", "access": …}`, exactly one of `person` and `group`, with `access` `reader`, `member`, `owner` or `none`. Sets that subject's assignment, or removes it, and answers the access list |
| `POST /lore/groups` | anyone | `{"name": "<name>"}`: creates the group with the caller as its one member, its owner; 201 with the group |
| `GET /lore/groups` | anyone | `{"groups": [<group>]}`: the groups the caller belongs to, by name |
| `PUT /lore/groups/{name}/members` | an owner of the group | `{"person": "<email>", "role": "member", "owner" or "none"}`: sets or removes that membership, and answers the group |
| `DELETE /lore/groups/{name}` | an owner of the group | Deletes the group and every assignment naming it, and answers the caller's groups as `GET` does. A grant outside Lore naming its `id` holds nothing afterwards: no group is given that ID again |

The access list is `{"repository": "<id>", "access": [<entry>]}`, each entry an
assignment on the repository: `{"person": {"email", "name"}, "access", "actions"}` or
`{"group": {"name"}, "access", "actions"}`, people by email and then groups by name. A
group is `{"id", "name", "members": [{"email", "name", "role"}]}`, its members by email. A
person is named by the email and display name of their last sign-in; one with no
`hub.person` row, such as a principal an administrator assigned, has both `null` and is
listed after the people who signed in. `actions` is the assignment's native action set
as the section stores it, in its canonical order, and `access` its level: `owner` when
the actions hold `owner`, `member` when they hold `write`, otherwise `reader`. An owner
sets a level, which replaces whatever actions an administrator published: `reader`, an
assignment without actions, which clones and pulls and pushes nothing; `member`, `write`,
which also pushes to unprotected branches; or `owner`, `write` and `owner`, which also
shares the repository, protects its branches and deletes it. A protected branch takes
`push-protected`, which only an administrator publishes. Groups, assignments and memberships are listed by
email and name. A group also shows its `id`, which grants outside Lore name it by; other
IDs stay internal.

Refusals are RFC 9457 problems whose title and detail say what to do. A caller without
a tenant answers 403 `sharing-forbidden`. An unknown repository, one of another tenant
included, answers 404 `repository-not-found`; reading the access of a repository without
a grant on it 403 `repository-access-forbidden`, and changing it without `owner` 403
`repository-owner-required`. An email no one of the tenant has signed in with answers 404
`person-not-found`, which asks for that person to sign in once, an unknown group 404
`group-not-found`, a group change by someone who is not its owner 403
`group-owner-required`, and a taken group name 409 `group-exists`. A change that would
leave the caller without `owner` on the repository, own or through a group, answers 409
`repository-owner-kept`, and one that would lower or remove the caller's own owner role
in a group 409 `group-owner-kept`, and deleting a group that is the one owner of a
repository 409 `group-owns-repository`, so neither is ever left without an owner by these
routes. A body of another shape answers 400 `invalid-request`, an invalid group name 400
`invalid-group-name`, and a failed read or publication 503 `sharing-unavailable`.

The native HTTP fixture approves a synthetic identity through trusted fixture
state, checks actual hosted HTTP/JWT/persistence/live-publication behavior, and
restarts against a stale seed; its identity is synthetic, not an Entra sign-in.

#### Repository listing

Lore lists repositories through its `auth_service` catalog: for `lore repository list`
it forwards the caller's token to `UrcAuthApi.LookupUserPermissions` at its
`repository_catalog_url`, and only then. The Hub answers that one method as gRPC on its
own listener, at `/epic_urc.UrcAuthApi/LookupUserPermissions`; the installation routes
Lore there. The token must be a Lore token this Hub issued: `at+jwt`, signed by a Lore
deployment's authorization server, for that deployment's audience and unexpired, as a
login or a repository token. A missing token, one the Hub did not issue and one for
another audience answer `UNAUTHENTICATED`. The answer is the token's person's grants on
that deployment in the person's tenant in the active control plane, own and through
groups, not the token's `resources`, so a listing follows a change at once: one
`ResourcePermission` per repository, its `resource_id` rendered by the deployment's
resource-ID template (`urc-{id}` in the installation, the form Lore's catalog parses) and
its `permission` the person's native actions on it.

Lore sends `resource_filter = "urc"`, no `context_filter` and no `page_size`, and
follows `next_page_token` until it is absent. The Hub answers the entries whose
resource ID begins with the filter and `-`, every entry for an empty filter, in
resource-ID order. A positive `page_size` bounds a page, and none or 0 means every
entry. `next_page_token` is the last resource ID of a page that more entries follow,
and a `page_token` continues after that ID, so an assignment published between two
pages lands in its place and nothing repeats. A `context_filter`, a negative
`page_size` and a `page_token` that is no resource ID of the deployment answer
`INVALID_ARGUMENT`. Authorization does not change: Lore authorizes every request from
the token's `resources` and its `auth_url` stays unset, so the Hub is asked only when
something lists, creates or deletes, and the Hub answers none of `UrcAuthApi`'s other
methods.

`GET /lore/repositories` answers a person the same grants through the Hub, for
a viewer or a server that browses: the authenticated caller with a tenant gets
`{"repositories": [{"id", "name", "access"}]}`, by ID, `access` being the level their
actions show, as [the access list](#groups-and-sharing) names it. Lore is not asked.

#### Repositories Lore creates and deletes

Lore tells the endpoint its catalog lists from of each repository it creates and deletes,
with the caller's token: `RebacApi.CreateResource` with the repository's resource ID and
name before it stores a repository, and `DeleteResource` with its resource ID before it
removes one. So `lore repository create` makes the record the creation route makes. The
Hub answers both as gRPC on its own listener, at `/ucs.auth.RebacApi/CreateResource` and
`/ucs.auth.RebacApi/DeleteResource`, and admits the same tokens as the listing.

A creation publishes the revision the creation route publishes: the repository,
registered in the token's person's tenant and titled by its name, and their owner
assignment, `write` and `owner`. A repository registered as theirs already changes nothing; one registered
without their own owner assignment answers `PERMISSION_DENIED`, so Lore stores nothing.
A deletion by a person whose actions on the repository, own or through a group, hold
`owner` removes its registration and every assignment on it; anyone else's answers
`PERMISSION_DENIED`, which Lore takes as the refusal of the deletion, and a repository the
Hub does not register leaves nothing to remove. A resource ID that names no repository of
the deployment answers `INVALID_ARGUMENT`, and a publication that fails `UNAVAILABLE`,
so Lore stores or removes nothing then.

## Patched URL dependency boundary

The Hub and its exact Core and SDK dependencies share url 2.5.9, including the
upstream nested-blob origin recursion fix for RUSTSEC-2026-0592. The source-pin
transition uses independently qualified non-default Core and SDK revisions. It
changes no caller authorization or native Lore credential semantics. The complete
Hub Mac and Linux check stages, including dependency audit, remain release gates.


#### Serving provenance on MCP resources

Project a requested native source on the caller's ordinary MCP resource list.
Discard provider assertions of origin. Bind each admitted descriptor to its own
selected serving deployment after catalog caching. Require the current repository
grant. A linked runner uses its applied linked revision and tracked branch. Exclude
orphaned and superseded instances. Hub has no knowledge of directory names or
extension profiles. Every native file read separately requires authorization.

Give every Hub resource list page zero client cache lifetime, including empty and
partial results. A recheck on the same connection must observe withdrawal,
revocation, restoration and a newly applied revision immediately. Hub keeps
its incremental provider cache and projects serving identity after that cache.
The [linked fixture](tests/linked.rs) checks the same reader both directly
and through the SDK's delegated catalog on an independent server. Compare
all declared roots across publication kinds after a grant change, including
the roots that must disappear for only one reader.

#### Exact text repository metadata discovery

The caller's repository listing may supply both `metadataKey` and `metadataText`.
This is a generic exact typed-text predicate, not a service-specific catalog. Hub
uses stock native RepositoryList with the current caller's login token, then checks
its own current read grants before reading each listed repository's metadata with
that repository's freshly issued caller token. The stock record supplies the actual
default branch and immutable metadata hash. A zero hash means no metadata; an absent
key or a non-string value does not match. No experimental list filter, header or
response extension is required. Plain HTTP repository listing keeps its existing
catalog behavior.

Native repository scopes remain Lore-owned lock/branch metadata. The Hub's
stock repository list and repository-scoped pointer/content reads do not expand
permissions or select another scope. Official repository rename and scope RPCs
are not replaced by Hub endpoints. An authority without a repository rename
operation must refuse it before Lore changes its native name; the Hub must not
acknowledge a rename while retaining a different catalog identity.

Only the hash-addressed metadata blob is fetched through the existing authorized
native content route, never source trees or binary metadata references. Its address
has the native zero context. Address/content integrity comes from authenticated
native Lore, as in the existing file reader; fragmented metadata is reconstructed
by Lore, not independently rehashed or decoded as CAS fragments in Hub.
The bounded reader follows Lore's documented metadata v1 layout and native stored
String tag (not the differently numbered wire tags), validates the complete entry
chain including any tail after a matching key, and rejects unsupported versions,
unknown queried types, malformed queried strings and incomplete reads. Unrelated
values are not interpreted and duplicate keys retain native first-key semantics.
Qualification compares it to stock-written blobs and native keyed reads, including metadata above the native
single-fragment threshold; this is not a replacement content codec.

Discovery has one 30-second deadline, at most 4,096 native records (16 MiB total) and eight
concurrent metadata reads, each capped at Lore's 1 MiB metadata bound. Requests
follow no redirects. Only the requested matching key/text and authorized repository
fields are projected, with no-store responses. A failed or unreadable listed
metadata blob fails discovery instead of claiming it was untagged. A readable held
grant omitted by the stock list is checked through stock RepositoryMetadataGet under its scoped caller token. Only native NotFound or a
zero pointer may be skipped; a nonzero pointer omitted from the list fails
discovery, so a corrupt existing repository is not called untagged. Logs contain
static failure stages and status codes, not metadata, repository names, tokens or content URLs. Reads do not
form a cross-repository snapshot; concurrent metadata updates are observed at the
immutable pointers supplied by that list. There are no source clones, cached caller
credentials, filename inference or fallback listing when filtered discovery fails.
