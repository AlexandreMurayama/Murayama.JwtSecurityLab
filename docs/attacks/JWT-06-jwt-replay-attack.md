JWT-06 — JWT Replay Attack

Overview

This scenario demonstrates a JWT replay attack, in which an attacker reuses a legitimate, still-valid bearer token to repeat an operation.

Unlike attacks that modify a token or bypass cryptographic validation, the attacker does not need to forge the JWT, change its claims, recover the signing key, or bypass signature verification. The captured token is valid and is simply submitted again before it expires.

The vulnerable endpoint validates the JWT normally but does not track whether the token has already been used for the operation. The secure counterpart uses the JWT ID (jti) as a one-time-use identifier and rejects subsequent attempts to reuse the same token.

Vulnerability

JWT bearer tokens are reusable by design for normal authenticated API access. This becomes a security problem when a token authorizes an operation that is intended to be performed only once and the application does not implement an additional replay-control mechanism.

In this lab, the vulnerable operation is:

POST /api/vulnerable/replay/redeem

The endpoint uses the application's default secure JWT authentication scheme. Therefore, the token must still have a valid signature, trusted issuer, expected audience, and valid lifetime.

However, after authentication succeeds, the endpoint performs no check to determine whether that exact token was already used.

Attack Flow

Legitimate user authenticates
|
v
Application issues a valid JWT
|
|  jti = unique-token-id
v
Attacker obtains/captures the bearer token
|
+------------------------------+
|                              |
v                              v
First request                    Replayed request
same JWT                         same JWT
|                              |
v                              v
200 OK                           200 OK
operation accepted               operation accepted again

The token is not modified between requests.

Token Identification with jti

The secure token-generation service includes a unique JWT ID:

new Claim(
JwtRegisteredClaimNames.Jti,
Guid.NewGuid().ToString())

A new jti is generated whenever a new JWT is issued.

For example:

jti = 88c0eb80-7de0-46b5-9cf7-c1784e382609

If the same token is replayed, its jti remains unchanged. This provides an identifier that can be used by application logic to detect reuse.

jti by itself does not prevent replay. The application must store or otherwise track consumed identifiers and enforce an appropriate replay policy.

Vulnerable Implementation

The vulnerable endpoint is protected by the application's normal JWT authentication:

app.MapPost("/api/vulnerable/replay/redeem",
(ClaimsPrincipal user) =>
{
var jti = user.FindFirst("jti")?.Value;

            return Results.Ok(new
            {
                message = "Reward redeemed successfully.",
                warning = "This endpoint does not prevent JWT replay.",
                username = user.Identity?.Name,
                jti
            });
        })
    .RequireAuthorization();

The authentication middleware verifies the token, but the endpoint only reads the jti. It does not determine whether that identifier was already consumed.

Exploitation

1. Obtain a legitimate token

Authenticate as a normal user:

curl -s -X POST http://192.168.171.1:5227/api/auth/login \
-H "Content-Type: application/json" \
-d '{"username":"alice","password":"Password123!"}'

Store the returned token:

TOKEN='LEGITIMATE_JWT'

2. Perform the operation

curl -i -X POST \
http://192.168.171.1:5227/api/vulnerable/replay/redeem \
-H "Authorization: Bearer $TOKEN"

Observed result:

HTTP/1.1 200 OK

Example response:

{
"message": "Reward redeemed successfully.",
"warning": "This endpoint does not prevent JWT replay.",
"username": "alice",
"jti": "88c0eb80-7de0-46b5-9cf7-c1784e382609"
}

3. Replay exactly the same token

Without modifying the JWT, submit the same request again:

curl -i -X POST \
http://192.168.171.1:5227/api/vulnerable/replay/redeem \
-H "Authorization: Bearer $TOKEN"

Observed result:

HTTP/1.1 200 OK

The repeated operation is accepted because no application-level replay control is enforced.

Secure Counterpart

The lab also implements:

POST /api/secure/replay/redeem

This endpoint still relies on the standard secure JWT validation, but adds one-time-use control for this specific operation.

A singleton JwtReplayCache stores the jti values that have already been consumed.

public bool TryRegisterToken(string jti, DateTime expiresAt)
{
RemoveExpiredTokens();
return _usedTokens.TryAdd(jti, expiresAt);
}

ConcurrentDictionary.TryAdd() is used so registration is atomic. The first request can register the identifier; subsequent requests using the same jti fail registration.

The endpoint obtains both jti and exp, then attempts to register the token:

if (!replayCache.TryRegisterToken(jti, expiresAt))
{
return Results.Conflict(new
{
message = "JWT replay detected.",
warning = "This token has already been used.",
jti
});
}

Defensive Test

A fresh legitimate JWT was used against the protected endpoint.

First use

curl -i -X POST \
http://192.168.171.1:5227/api/secure/replay/redeem \
-H "Authorization: Bearer $SECURE_TOKEN"

Observed:

HTTP/1.1 200 OK

Response:

{
"message": "Reward redeemed successfully.",
"protection": "JWT replay protection is enabled.",
"username": "alice",
"jti": "db3c99d3-713e-458f-aaa7-7e7149187601"
}

Replay of the same token

The identical JWT was submitted again:

curl -i -X POST \
http://192.168.171.1:5227/api/secure/replay/redeem \
-H "Authorization: Bearer $SECURE_TOKEN"

Observed:

HTTP/1.1 409 Conflict

Response:

{
"message": "JWT replay detected.",
"warning": "This token has already been used.",
"jti": "db3c99d3-713e-458f-aaa7-7e7149187601"
}

The same jti in both responses demonstrates that the second request reused the same JWT.

Result Comparison

Scenario

First Request

Same JWT Replayed

Result

Vulnerable endpoint

200 OK

200 OK

Replay accepted

Replay-protected endpoint

200 OK

409 Conflict

Replay detected

The 409 Conflict response is intentionally explicit for this educational lab. A production system may choose a different status code or less descriptive response depending on its security and API design requirements.

Why the Attack Works

The vulnerable implementation correctly authenticates the JWT but assumes that successful authentication is sufficient to authorize repeated execution of the operation.

JWT validation answers questions such as:

Is the signature valid?

Was the token issued by a trusted issuer?

Is it intended for this audience?

Is it still within its valid lifetime?

Those checks do not answer:

Has this particular token already been used for this one-time operation?

Without additional state or another replay-resistant mechanism, a valid bearer token can be presented again until it expires.

Impact

The impact depends on what the replayable token or request authorizes. Potential consequences include repeated execution of sensitive operations, duplicate transactions, repeated redemption of one-time actions, or unauthorized repetition of state-changing requests.

The attack becomes particularly relevant if a bearer token is exposed through insecure storage, logs, browser or client compromise, network interception where transport protection is absent or defeated, or another token-disclosure vulnerability.

Root Cause

The root cause is not weak cryptography.

The vulnerable endpoint lacks an application-level mechanism to distinguish the first authorized use of the JWT from subsequent reuse of the same bearer token.

The vulnerable flow is therefore:

Valid JWT
|
v
Standard authentication succeeds
|
v
Operation executed
|
v
No consumed-token state recorded
|
v
Same JWT can execute operation again

Remediation

Replay mitigation must match the application's threat model and the semantics of the protected operation.

For one-time or high-risk operations, possible controls include:

Assign a unique jti and track consumed identifiers when one-time token semantics are required.

Keep access-token lifetimes appropriately short.

Protect bearer tokens in transit with TLS and avoid exposing them in logs or insecure storage.

Use refresh-token rotation and reuse detection where refresh tokens are involved.

Provide revocation or server-side state where immediate invalidation is a requirement.

Consider sender-constrained approaches such as DPoP or mutual TLS where appropriate to the architecture and threat model.

Apply transaction-level idempotency or nonce mechanisms when the security property belongs to the operation rather than to the access token itself.

A jti claim alone is only an identifier. It becomes a replay control only when the server enforces state or another mechanism around it.

Lab Implementation Limitation

JwtReplayCache intentionally uses an in-memory ConcurrentDictionary because this project is an educational security lab.

This design is sufficient to demonstrate replay detection in a single running API instance, but it is not a complete production architecture.

In a multi-instance deployment, each process would otherwise maintain an independent cache. A production implementation requiring shared replay state would need an appropriate distributed/stateful design with expiration, concurrency, availability, and failure behavior considered explicitly.

The cache entries in this lab are removed after the corresponding JWT expiration time because an expired JWT should already be rejected by the normal lifetime validation.

Security Classification

This scenario primarily demonstrates a bearer-token replay weakness and insufficient protection against token reuse for a one-time operation.

Relevant security categories include:

CWE-294 — Authentication Bypass by Capture-replay

OWASP API2:2023 — Broken Authentication

OWASP A07:2021 — Identification and Authentication Failures

The exact classification of replay in a real system can vary according to whether the replay affects authentication, authorization, session management, or transaction-level business logic.

Evidence

Screenshots captured during the controlled lab test:

docs/screenshots/JWT-06/
├── 01-vulnerable-endpoint-accepts-first-request.png
├── 02-vulnerable-endpoint-accepts-replayed-token.png
└── 03-secure-endpoint-detects-replay.png

The evidence demonstrates that the vulnerable endpoint accepts repeated use of the bearer token, while the protected endpoint detects reuse of the same jti.

Key Takeaway

A JWT can be completely valid and still be abused through replay.

Cryptographic verification establishes the token's integrity and validity, but it does not inherently provide one-time-use semantics. When a business operation requires replay resistance, that property must be explicitly designed and enforced by the application or by an appropriate sender-constrained or transaction-level security mechanism.