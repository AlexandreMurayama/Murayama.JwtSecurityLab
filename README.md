<div align="center">

# 🔐 Murayama JWT Security Lab

### Hands-on JWT Security, Exploitation & Defensive Validation Lab

A deliberately vulnerable ASP.NET Core application designed to demonstrate common JSON Web Token security failures, exploitation techniques, and secure implementation practices.

[🇧🇷 Português](README-PT-BR.md) | 🇺🇸 English

</div>

---

## 📌 Overview

**Murayama JWT Security Lab** is a hands-on application security project focused on understanding how JSON Web Token vulnerabilities arise, how they can be exploited, and how secure JWT validation prevents them.

The project provides isolated vulnerable scenarios alongside correctly configured ASP.NET Core JWT authentication.

Rather than only describing JWT attacks theoretically, each scenario can be reproduced against the local lab and includes technical documentation and evidence.

The current scenarios demonstrate six different failures or security weaknesses in the JWT trust model and token usage:

- accepting modified claims without validating the signature;
- accepting unsigned tokens using `alg:none`;
- using a predictable HMAC signing secret that can be recovered offline;
- accepting expired tokens when lifetime validation is disabled;
- accepting tokens from an untrusted issuer or intended for a different audience;
- allowing a legitimate bearer token to be replayed against a one-time operation.

> ⚠️ This project is intentionally vulnerable and was created exclusively for education, security research, portfolio demonstration, and authorized testing.

---

## 🎯 Objectives

The project was created to practice and demonstrate:

- JWT structure and claim analysis;
- authentication versus authorization behavior;
- cryptographic signature validation;
- JWT tampering;
- `alg:none` attacks;
- HMAC secret security;
- offline JWT secret recovery;
- token forgery;
- vertical privilege escalation;
- secure JWT configuration in ASP.NET Core;
- offensive and defensive application security analysis;
- reproducible security testing and technical documentation.

---

## 🛠️ Technologies

- **C#**
- **.NET 10**
- **ASP.NET Core Minimal APIs**
- **Microsoft.AspNetCore.Authentication.JwtBearer**
- **Microsoft.IdentityModel.Tokens**
- **JSON Web Tokens (JWT)**
- **HS256 / HMAC-SHA256**
- **Kali Linux**
- **Hashcat**
- **Python / PyJWT**
- **curl**
- **Git / GitHub**

---

## 🧪 Lab Scenarios

### JWT-01 — Signature Validation Bypass

A deliberately vulnerable endpoint reads JWT claims without cryptographically validating the token signature.

An attacker can modify:

```text
role = User
```

to:

```text
role = Admin
```

without possessing the signing key.

#### Result

```text
Secure endpoint + tampered token
→ 401 Unauthorized

Vulnerable endpoint + tampered token
→ 200 OK
```

**Impact:**

- authorization bypass;
- vertical privilege escalation;
- attacker-controlled claims trusted by the application.

📄 [Technical write-up](docs/attacks/JWT-01-signature-validation-bypass.md)

---

### JWT-02 — `alg:none` Authentication Bypass

This scenario demonstrates the danger of accepting unsigned JWTs.

The attacker replaces:

```json
{
  "alg": "HS256",
  "typ": "JWT"
}
```

with:

```json
{
  "alg": "none",
  "typ": "JWT"
}
```

The administrative role is forged and the signature is removed.

#### Result

```text
Secure endpoint + alg:none token
→ 401 Unauthorized

Vulnerable endpoint + alg:none Admin token
→ 200 OK
```

**Impact:**

- unsigned token acceptance;
- authentication/authorization bypass;
- vertical privilege escalation.

📄 [Technical write-up](docs/attacks/JWT-02-alg-none-bypass.md)

---

### JWT-03 — Weak HMAC Secret

The third scenario uses a JWT implementation that correctly validates signatures but relies on a deliberately predictable HS256 signing secret.

A legitimate JWT is captured and used in an offline dictionary attack.

After recovering the HMAC secret, a new JWT containing:

```text
role = Admin
```

is generated and cryptographically signed.

Unlike JWT-01 and JWT-02, the forged token has a **valid signature**.

#### Result

```text
Legitimate Alice/User JWT
→ valid signature
→ 403 Forbidden

Forged Alice/Admin JWT
→ valid signature
→ 200 OK
```

**Impact:**

- HMAC signing-key recovery;
- arbitrary JWT generation;
- token forgery;
- vertical privilege escalation.

📄 [Technical write-up](docs/attacks/JWT-03-weak-hmac-secret.md)

---

### JWT-04 — Token Expiration Bypass

This scenario demonstrates what happens when an application correctly validates a JWT signature but fails to enforce the token lifetime.

The token contains a valid signature, issuer, and audience, but its `exp` claim indicates that it has already expired.

The vulnerable authentication scheme deliberately uses:

```csharp
ValidateLifetime = false;
```

#### Result

```text
Secure endpoint + expired JWT
→ 401 Unauthorized

Vulnerable endpoint + same expired JWT
→ 200 OK
```

**Impact:**

- expired credentials remain usable;
- stolen tokens may remain useful beyond their intended lifetime;
- session expiration policies can be bypassed.

📄 [Technical write-up](docs/attacks/JWT-04-token-expiration-bypass.md)

---

### JWT-05 — Issuer / Audience Validation Bypass

This scenario demonstrates what happens when an application validates the JWT signature and lifetime but fails to enforce the expected issuer and audience.

The token is correctly signed and has not expired, but its `iss` and `aud` claims belong to a different trust context.

The vulnerable authentication scheme deliberately uses:

```csharp
ValidateIssuer = false;
ValidateAudience = false;
```

#### Result

```text
Secure endpoint + wrong issuer/audience JWT
→ 401 Unauthorized

Vulnerable endpoint + same JWT
→ 200 OK
```

**Impact:**

- tokens intended for another application may be accepted;
- trust boundaries between services can be bypassed;
- cross-service token reuse may become possible.

📄 [Technical write-up](docs/attacks/JWT-05-issuer-audience-validation-bypass.md)

---

### JWT-06 — JWT Replay Attack

This scenario demonstrates how a legitimate, still-valid bearer token can be reused to repeat an operation when the application does not enforce replay protection.

Unlike the previous scenarios, the JWT is not modified or forged. Its signature, issuer, audience, and lifetime remain valid. The vulnerable endpoint accepts the same token repeatedly because it does not track whether the token's unique `jti` has already been consumed. The secure counterpart registers the `jti` in an in-memory replay cache and rejects subsequent use of the same JWT.

#### Result

```text
Vulnerable endpoint + legitimate JWT
→ 200 OK

Vulnerable endpoint + same JWT replayed
→ 200 OK

Secure replay-protected endpoint + legitimate JWT
→ 200 OK

Secure replay-protected endpoint + same JWT replayed
→ 409 Conflict
```

**Impact:**

- repeated execution of sensitive operations;
- duplicate transactions or one-time actions;
- abuse of captured bearer tokens while they remain valid.

📄 [Technical write-up](docs/attacks/JWT-06-jwt-replay-attack.md)

---

## 🔬 Attack Comparison

| ID | Vulnerability | Signature State | Result |
|---|---|---|---|
| JWT-01 | Signature Validation Bypass | Invalid | Modified claims are trusted |
| JWT-02 | `alg:none` Bypass | Missing | Unsigned JWT is trusted |
| JWT-03 | Weak HMAC Secret | **Valid** | Attacker signs arbitrary JWTs |
| JWT-04 | Token Expiration Bypass | **Valid** | Expired JWT remains accepted |
| JWT-05 | Issuer / Audience Validation Bypass | **Valid** | Token from wrong trust context is accepted |
| JWT-06 | JWT Replay Attack | **Valid** | Same legitimate token is accepted repeatedly |

Together, the scenarios demonstrate an important JWT security principle:

```text
JWT-01
Signature exists but is not trusted correctly
            ↓
Tampered JWT accepted

JWT-02
Signature is completely removed
            ↓
Unsigned JWT accepted

JWT-03
Signing secret is recovered
            ↓
Attacker generates legitimately signed JWTs

JWT-04
Token is authentic but expired
            ↓
Application ignores token lifetime
            ↓
Expired JWT accepted

JWT-05
Token is valid but belongs to another trust context
            ↓
Application ignores issuer and audience
            ↓
Wrong-context JWT accepted

JWT-06
Token is legitimate and still valid
            ↓
Same bearer token is reused
            ↓
Application does not track prior use
            ↓
Sensitive operation is executed again
```

---

## 🏗️ Authentication Architecture

The application contains separate JWT security paths.

### Secure JWT

The default authentication scheme performs normal JWT validation:

```text
JWT
 │
 ├── Signature validation
 ├── Issuer validation
 ├── Audience validation
 ├── Lifetime validation
 │
 ▼
Authenticated identity
 │
 ▼
Authorization
```

### Vulnerable JWT Scenarios

Deliberately vulnerable endpoints demonstrate what happens when individual security assumptions fail.

JWT-03 uses an isolated authentication scheme named:

```text
WeakJwt
```

This scheme still performs cryptographic validation, but the signing secret itself is deliberately predictable.

---

## 🔐 Secure JWT Validation

The secure authentication configuration validates:

```csharp
ValidateIssuer = true;
ValidateAudience = true;
ValidateIssuerSigningKey = true;
ValidateLifetime = true;
```

The signing key is explicitly configured server-side.

This prevents simple JWT payload modification and unsigned-token attacks from succeeding against the secure endpoint.

---

## 📂 Project Structure

```text
Murayama.JwtSecurityLab/
│
├── docs/
│   ├── attacks/
│   │   ├── JWT-01-signature-validation-bypass.md
│   │   ├── JWT-02-alg-none-bypass.md
│   │   ├── JWT-03-weak-hmac-secret.md
│   │   ├── JWT-04-token-expiration-bypass.md
│   │   ├── JWT-05-issuer-audience-validation-bypass.md
│   │   └── JWT-06-jwt-replay-attack.md
│   │
│   └── screenshots/
│       ├── JWT-01/
│       ├── JWT-02/
│       ├── JWT-03/
│       ├── JWT-04/
│       ├── JWT-05/
│       └── JWT-06/
│
├── src/
│   └── Murayama.JwtSecurityLab.Api/
│       ├── DTOs/
│       ├── Models/
│       ├── Services/
│       │   └── JwtReplayCache.cs
│       ├── Settings/
│       ├── Program.cs
│       └── Murayama.JwtSecurityLab.Api.csproj
│
├── tests/
├── .gitignore
├── Murayama.JwtSecurityLab.slnx
├── README.md
└── README-PT-BR.md
```

Local pentest artifacts, temporary tokens, wordlists, and other testing files are intentionally excluded from source control.

---

## ▶️ Running the Lab

### Requirements

Install:

- .NET 10 SDK
- Git

Optional tools used for the security exercises:

- Kali Linux
- Hashcat
- Python 3
- PyJWT
- curl

### Clone

```bash
git clone <repository-url>
cd Murayama.JwtSecurityLab
```

### Build

```bash
dotnet build
```

### Run

From the API project directory:

```bash
cd src/Murayama.JwtSecurityLab.Api
dotnet run
```

For testing from another machine or VM in an isolated lab network:

```bash
dotnet run --urls "http://0.0.0.0:5227"
```

> Exposing the development server to other network interfaces should only be done on a trusted and isolated lab network.

---

## 🌐 Main Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Application health check |
| `POST` | `/api/auth/login` | Standard JWT authentication |
| `GET` | `/api/profile` | Authenticated profile |
| `GET` | `/api/admin` | Secure Admin resource |
| `GET` | `/api/vulnerable/admin` | JWT-01 vulnerable endpoint |
| `GET` | `/api/vulnerable/alg-none/admin` | JWT-02 vulnerable endpoint |
| `POST` | `/api/weak-auth/login` | JWT-03 authentication |
| `GET` | `/api/vulnerable/weak-secret/admin` | JWT-03 vulnerable resource |
| `GET` | `/api/vulnerable/expired-token/profile` | JWT-04 vulnerable endpoint |
| `GET` | `/api/vulnerable/issuer-audience/profile` | JWT-05 vulnerable endpoint |
| `POST` | `/api/vulnerable/replay/redeem` | JWT-06 replay-vulnerable endpoint |
| `POST` | `/api/secure/replay/redeem` | JWT-06 replay-protected endpoint |

---

## 📚 Documentation

Each vulnerability has its own technical write-up containing:

- vulnerability overview;
- vulnerable implementation;
- attack scenario;
- reproduction steps;
- exploitation commands;
- observed results;
- root-cause analysis;
- impact;
- remediation;
- security classification;
- supporting evidence.

Available write-ups:

- [JWT-01 — Signature Validation Bypass](docs/attacks/JWT-01-signature-validation-bypass.md)
- [JWT-02 — `alg:none` Authentication Bypass](docs/attacks/JWT-02-alg-none-bypass.md)
- [JWT-03 — Weak HMAC Secret](docs/attacks/JWT-03-weak-hmac-secret.md)
- [JWT-04 — Token Expiration Bypass](docs/attacks/JWT-04-token-expiration-bypass.md)
- [JWT-05 — Issuer / Audience Validation Bypass](docs/attacks/JWT-05-issuer-audience-validation-bypass.md)
- [JWT-06 — JWT Replay Attack](docs/attacks/JWT-06-jwt-replay-attack.md)

---

## 🛡️ Security Lessons

The lab demonstrates that secure JWT authentication requires more than simply generating signed tokens.

Applications must:

- always verify JWT signatures;
- reject unsigned tokens;
- enforce trusted algorithms server-side;
- use cryptographically strong signing keys;
- protect signing keys from disclosure;
- validate issuer, audience, and expiration;
- perform authorization only after successful authentication;
- avoid trusting attacker-controlled claims before validation;
- rotate signing keys when compromise is suspected;
- apply replay-resistant controls for one-time or high-risk operations when required.

A JWT should only be trusted after the entire validation policy succeeds.

---

## ⚠️ Security Disclaimer

This repository intentionally contains vulnerable code.

It was created exclusively for:

- cybersecurity education;
- application security research;
- controlled security laboratories;
- portfolio demonstration;
- authorized penetration testing.

Do not deploy the vulnerable configurations to production environments.

Do not use the techniques documented in this repository against systems without explicit authorization.

---

## 🚧 Project Status

The project is under active development.

Completed scenarios:

- [x] JWT-01 — Signature Validation Bypass
- [x] JWT-02 — `alg:none` Authentication Bypass
- [x] JWT-03 — Weak HMAC Secret
- [x] JWT-04 — Token Expiration Bypass
- [x] JWT-05 — Issuer / Audience Validation Bypass
- [x] JWT-06 — JWT Replay Attack

Additional JWT security scenarios, automated tests, and defensive improvements may be added in future iterations.

---

## 👤 Author

**Alexandre Murayama**

Cybersecurity | Application Security | Secure Software Development

This project is part of a hands-on cybersecurity portfolio focused on combining software engineering experience with practical application security and offensive security techniques.