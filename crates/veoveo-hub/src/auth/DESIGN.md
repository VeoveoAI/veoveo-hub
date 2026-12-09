# Hub Token And Session Authority

## Standards And Protocols

| Standard | Profile |
|---|---|
| OAuth 2.0, RFC 6749 | Authorization code with PKCE, refresh, client credentials and the ID-JAG grant, for clients the installation configures; RFC 8693 token exchange for registered servers, described in the [Hub design](../../DESIGN.md#calls-between-servers) |
| JWT assertions, RFC 7521 and RFC 7523 | `private_key_jwt` client authentication and identity assertion grants |
| Resource indicators, RFC 8707 | `resource` names the protected resource a token is for |
| JWT access tokens, RFC 9068 | Every caller access token: the hosted authorization server's carry `typ` `at+jwt`, and profile authentication accepts no other type |
| JWT, RFC 7519, and JWS, RFC 7515, with ML-DSA in JOSE, RFC 9964 | Access tokens the hosted authorization server signs and the client assertions of the clients it authenticates are ML-DSA-87 (`alg` `ML-DSA-87`, FIPS 204), signed and verified by core's `veoveo-jose`; an outside identity provider's tokens in RS, PS or ES384 algorithms, verified by jsonwebtoken. ML-DSA-87 is the CNSA 2.0 signature of [the architecture's cryptography profile](https://github.com/VeoveoAI/veoveo-docs/blob/main/ARCHITECTURE.md#cryptography); RS and PS stay only for providers that sign no other way, such as Entra |
| JWK Set, RFC 7517, and JWK Thumbprint, RFC 7638 | ML-DSA-87 keys are RFC 9964 `AKP` keys; the `kid` of the hosted authorization server's key is its RFC 7638 thumbprint over `alg`, `kty` and `pub`, which the configuration repeats as `accessTokenKeyId` |
| Token revocation, RFC 7009, and OAuth security BCP, RFC 9700 | Refresh-family rotation, replay detection and revocation |
| Veoveo access token claims | Collision-resistant names under `https://veoveo.ai/claims/`: `principal`, `principal-display-name`, `principal-kind`, `session-family`, `invocation-mode`, `initiator`, `delegation`, `tenant`, `data-labels` and `principal-assurances`; `managed-execution` is reserved and never accepted from a token |
| PostgreSQL 19 | Refresh families, replay guards, JWT revocations and audit records shared by every replica, in the Hub's `hub` schema and core's `audit` schema |

The forwarded tokens the Hub sends to registered servers are a separate profile,
defined by the SDK's [server registration protocol](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/2ae51d84ae066f0de12f285aa662da9c15b79e4f/crates/veoveo-hub-sdk/src/registration/DESIGN.md#forwarded-identity).

## Access Tokens

An external authorization server omits the paired local signing fields. Its
client-credentials registrations name the actual single confidential authentication
method, such as `client_secret_post`; Hub admission needs no local client secret or
caller JWKS. The external issuer owns authentication and renewal. Public clients,
mixed grant shapes and mismatched resources/scopes remain invalid. Hosted
client-credentials registrations select exactly one supported method:
`private_key_jwt` with trusted caller JWKS, or `client_secret_post` with an explicit
`OAuthClientSecret` reference resolved by the Hub. Missing secret bindings, wrong
secret purposes and mixed methods are rejected during admission. Registered-server
delegation retains its separate proof requirements. Local issuance requires both
configured signing authority and this Hub's own issuer and token endpoint;
leftover signing material cannot authorize an external issuer here.

The hosted authorization server's issuer is `{issuer}/oauth`. It signs access tokens
with the ML-DSA-87 PKCS#8 key (RFC 9881) the configuration names as `accessTokenSigningKey`. The
token header carries `typ` `at+jwt`, as RFC 9068 §2.1 requires, and the key's RFC 7638
thumbprint as `kid`; startup refuses a configuration whose `accessTokenKeyId` differs
from the thumbprint. `/oauth/jwks.json` publishes the public key as an `AKP` JWK, and
the Hub verifies its own tokens with the same key.

A key set the Hub reads, from a file or an outside `jwks_uri`, holds `AKP` keys and an
outside provider's RSA and EC keys side by side. A token whose `alg` is `ML-DSA-87` is
verified only with an `AKP` key and an empty context; any other `alg` must be one the
verifier allows and match its key's `alg`. ES256 and EdDSA are no longer accepted from
anyone.

Profile authentication follows RFC 9068 §4 for every authorization server a profile
names: a token whose `typ` is neither `at+jwt` nor `application/at+jwt` is refused
before its signature is checked. Verification requires the signed `exp` to be in the
future; clock-skew tolerance never extends it. An expired bearer receives HTTP 401
with the profile's challenge before any upstream discovery, and the denial is recorded
as an authentication event.

## Token Endpoint

`/oauth/token` reads one `application/x-www-form-urlencoded` form. A client that
authenticates with an RFC 7523 assertion may omit `client_id`, as RFC 7521 §4.2
allows: the assertion's `sub` names the client, and verification against that
client's keys requires `iss` and `sub` to name it. An assertion authenticates once:
its `jti` is recorded on every replica until the assertion expires. Its `aud` is the
token endpoint URL.

Errors carry the codes of RFC 6749 §5.2 and RFC 8707 §2, with HTTP 400 and
`Cache-Control: no-store`:

| Request | `error` |
|---|---|
| Not one form, a repeated parameter or no `grant_type` | `invalid_request` |
| An unknown client, or an assertion that is malformed, wrongly signed, expired, replayed or addressed elsewhere | `invalid_client` |
| An authenticated client that may not use the grant, or whose own authority is unavailable | `unauthorized_client` |
| An authorization code, refresh token or identity assertion whose principal belongs to no tenant the installation defines | `invalid_grant` |
| A grant the resource does not support | `unsupported_grant_type` |
| A resource that is unknown or that the client may not request | `invalid_target` |
| A scope the client may not request | `invalid_scope` |
| A token exchange whose `resource` is not the subject's profile, or whose permission no registered server provides | `invalid_target` |
| A token exchange requesting a permission the server did not declare in `uses` | `invalid_authorization_details` |

The token and revocation endpoints accept no HTTP authentication scheme, so
`invalid_client` keeps the 400 of RFC 6749 §5.2. A 401 would have to carry a challenge
for such a scheme. A token exchange the Hub cannot judge, because its database is
unavailable, answers HTTP 503 with `server_error`.

## Sessions

An authorization-code exchange creates a refresh family before it signs the access
token. When the client supports refresh, the token carries the family identity in the
`session-family` claim, and each rotation keeps it. Client-credentials and ID-JAG
exchanges create no family.

After JWT validation and tenant resolution, authentication reads a bound family
and checks its authorization server, profile, client, principal, tenant, scope and
lifetime. A missing, expired or revoked family denies the request; a
database failure returns HTTP 503 within a five-second deadline. Logout and refresh
replay revoke the family on every replica, which also denies its outstanding access
tokens, as RFC 7009 §2.1 allows. The family predicate lives in `policy::session`.

A Task a caller started keeps acting for that caller after a logout and after the
family expires, until the Task ends or the Hub deletes the expired family. A family
revoked because a refresh token was replayed, which suggests the session was stolen,
also ends the delegation of the caller's running Tasks: `HubState::caller_session` reads
the family at each Task exchange and at each admission of a Task-bound token, for its
revocation reason and for the identity provider's groups stored at sign-in, which the
caller's current groups are computed from (see
[Calls Between Servers](../../DESIGN.md#calls-between-servers)), including
request-origin exchanges later in that Task's signed actor chain. The
native Task route/profile and original caller must still agree, independently of the
immediate calling server. Ordinary logout continues not to revoke Tasks. Request-only
chains retain the existing signed-request expiry and current-policy semantics; this
extension does not change their browser-session policy.

Refresh tokens reference their family with `ON DELETE CASCADE`, so deleting a family
removes its tokens in the same transaction. Revocation keeps the family until expiry
so that replay stays detectable. The store keeps each token's SHA-256 digest, never the
token. Rotation locks the family's row, so concurrent presentations of one token
serialize across replicas: the first rotates it and commits its audit record in the same
transaction, a presentation inside the successor's delivery window receives the same
successor from its envelope, sealed with AES-256-GCM under `VEOVEO_REFRESH_DELIVERY_KEY_B64`,
and a later one revokes the family.

## Request Context And Audit

The Hub assigns a request identity before authentication and carries it in
`HubRequestContext.audit`. Forwarded tokens sign the request ID, W3C trace and span
identifiers and the peer address with the access-token subject. A server uses these
signed values and never trusts an unsigned request-ID header.
Nested request delegation retains this original signed context. Each Hub HTTP hop
still has its own audit correlation; that fresh observation must not replace the
original caller context when the Hub signs a downstream request.

Authentication records identify the verified principal with its scopes and data
labels. API activity records identify the invocation actor: a delegated request names
the OAuth service as actor and the user as `delegating_principal`. Anonymous failures
never acquire a principal from unverified claims.

## Claim Admission

JWT JSON with duplicate keys is rejected before any value is built. Every fixed claim
name is reserved, and an extension registry that reserves one of them is refused. This
binary binds an empty extension registry, so a token that carries any reserved
extension claim fails admission, and unrelated unknown claims are ignored.
