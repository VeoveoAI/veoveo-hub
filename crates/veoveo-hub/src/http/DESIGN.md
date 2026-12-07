# Hub HTTP Admission

## Standards And Protocols

| Standard | Profile |
|---|---|
| HTTP, RFC 9110 | Axum request admission for every profile-scoped route |
| Bearer tokens, RFC 6750 | Profile JWT authentication from the `Authorization` header only, with current invocation authority, session and revocation checks, and the §3 `WWW-Authenticate: Bearer` challenge |
| Protected resource metadata, RFC 9728 | Every challenge names the profile's metadata URL in `resource_metadata` (§5.1) |
| Problem details, RFC 9457 | The body of every challenge and of an unavailable authorization server |

## Profile Authentication

`authenticate_profile` admits every route under `/mcp/{profile}`, `/admin/{profile}` and
`/console-api/{profile}`. It reads the profile from the
registered `{profile}` segment of the matched route and its raw spelling in the
original URI, so an encoded alias fails before bearer verification. Catalog
replacement changes the next request's authentication and policy through the shared
catalog handle.

Authentication records credential denials before dispatch. A verified bearer resolves
the caller's OAuth client, tenant and invocation authority, synchronizes the
principal into the platform directory and continues with an `AuthenticatedSubject`.
The middleware fails closed when the audit writer or the database is unavailable.

A denial answers with the profile's challenge, which names `resource_metadata` and
the profile's required scopes in `scope`:

| Request | Status | `error` |
|---|---|---|
| No `Authorization` header, or a scheme other than `Bearer` | 401 | none, as RFC 6750 §3.1 asks |
| A bearer credential that is not an RFC 6750 `b64token` | 400 | `invalid_request` |
| A token that fails verification: malformed, wrongly typed or signed, expired, for another issuer or audience, revoked, or with a revoked session or authority | 401 | `invalid_token` |
| A valid token without every scope the profile requires | 403 | `insufficient_scope` |

When the keys of the profile's authorization server cannot be loaded, the answer is
HTTP 503, because the token was never judged.

## Audience Authentication

`authenticate_audience` admits every route under `/lore`, which names no profile, so that
its URL is the same for every reader. A token is issued for one profile's protected resource, which its `aud`
names, and the control plane gives no two profiles one protected resource. The middleware
reads that claim before verifying the token, only to choose the profile. Then
`authenticate_for_profile` judges the bearer exactly as on the profile's own routes. That
means the same verification, scopes, exchange admission, audit and caller.

Before a profile is chosen, the answer is a bearer challenge that names no metadata:

| Request | Status | `error` |
|---|---|---|
| No `Authorization` header, or a scheme other than `Bearer` | 401 | none |
| A bearer credential that is not an RFC 6750 `b64token` | 400 | `invalid_request` |
| A bearer that is no JWT, or whose `aud` names no profile or more than one | 401 | `invalid_token` |
