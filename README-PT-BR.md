<div align="center">

# 🔐 Murayama JWT Security Lab

### Laboratório Prático de Segurança, Exploração e Validação Defensiva de JWT

Uma aplicação ASP.NET Core deliberadamente vulnerável, desenvolvida para demonstrar falhas comuns de segurança em JSON Web Tokens, técnicas de exploração e práticas de implementação segura.

🇧🇷 Português | [🇺🇸 English](README.md)

</div>

---

## 📌 Visão Geral

O **Murayama JWT Security Lab** é um projeto prático de segurança de aplicações focado em compreender como vulnerabilidades em JSON Web Tokens surgem, como podem ser exploradas e como uma validação segura de JWT pode preveni-las.

O projeto fornece cenários vulneráveis isolados juntamente com uma implementação corretamente configurada de autenticação JWT no ASP.NET Core.

Em vez de apenas descrever ataques JWT de forma teórica, cada cenário pode ser reproduzido no laboratório local e possui documentação técnica e evidências.

Os cenários atualmente implementados demonstram seis falhas ou fragilidades diferentes no modelo de confiança e utilização de JWT:

- aceitação de claims modificadas sem validação da assinatura;
- aceitação de tokens não assinados utilizando `alg:none`;
- utilização de um segredo HMAC previsível que pode ser recuperado offline;
- aceitação de tokens expirados quando a validação de tempo de vida está desabilitada;
- aceitação de tokens de um issuer não confiável ou destinados a outra audience;
- reutilização de um bearer token legítimo em uma operação de uso único.

> ⚠️ Este projeto é intencionalmente vulnerável e foi criado exclusivamente para fins educacionais, pesquisa em segurança, demonstração de portfólio e testes autorizados.

---

## 🎯 Objetivos

O projeto foi criado para praticar e demonstrar:

- estrutura e análise de claims JWT;
- diferença entre autenticação e autorização;
- validação de assinatura criptográfica;
- adulteração de JWT;
- ataques com `alg:none`;
- segurança de segredos HMAC;
- recuperação offline de segredos JWT;
- falsificação de tokens;
- escalação vertical de privilégios;
- configuração segura de JWT no ASP.NET Core;
- análise ofensiva e defensiva de segurança de aplicações;
- testes de segurança reproduzíveis e documentação técnica.

---

## 🛠️ Tecnologias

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

## 🧪 Cenários do Laboratório

### JWT-01 — Bypass da Validação de Assinatura

Um endpoint deliberadamente vulnerável lê as claims do JWT sem validar criptograficamente a assinatura do token.

Um atacante pode modificar:

```text
role = User
```

para:

```text
role = Admin
```

sem possuir a chave de assinatura.

#### Resultado

```text
Endpoint seguro + token adulterado
→ 401 Unauthorized

Endpoint vulnerável + token adulterado
→ 200 OK
```

**Impacto:**

- bypass de autorização;
- escalação vertical de privilégios;
- confiança da aplicação em claims controladas pelo atacante.

📄 [Documentação técnica](docs/attacks/JWT-01-signature-validation-bypass.md)

---

### JWT-02 — Bypass de Autenticação com `alg:none`

Este cenário demonstra o risco da aceitação de JWTs não assinados.

O atacante substitui:

```json
{
  "alg": "HS256",
  "typ": "JWT"
}
```

por:

```json
{
  "alg": "none",
  "typ": "JWT"
}
```

A role administrativa é forjada e a assinatura é removida.

#### Resultado

```text
Endpoint seguro + token alg:none
→ 401 Unauthorized

Endpoint vulnerável + token Admin com alg:none
→ 200 OK
```

**Impacto:**

- aceitação de tokens não assinados;
- bypass de autenticação/autorização;
- escalação vertical de privilégios.

📄 [Documentação técnica](docs/attacks/JWT-02-alg-none-bypass.md)

---

### JWT-03 — Segredo HMAC Fraco

O terceiro cenário utiliza uma implementação JWT que valida corretamente as assinaturas, mas depende de um segredo de assinatura HS256 deliberadamente previsível.

Um JWT legítimo é capturado e utilizado em um ataque de dicionário offline.

Após recuperar o segredo HMAC, um novo JWT contendo:

```text
role = Admin
```

é criado e assinado criptograficamente.

Diferentemente dos JWT-01 e JWT-02, o token forjado possui uma **assinatura válida**.

#### Resultado

```text
JWT legítimo Alice/User
→ assinatura válida
→ 403 Forbidden

JWT forjado Alice/Admin
→ assinatura válida
→ 200 OK
```

**Impacto:**

- recuperação da chave de assinatura HMAC;
- geração arbitrária de JWTs;
- falsificação de tokens;
- escalação vertical de privilégios.

📄 [Documentação técnica](docs/attacks/JWT-03-weak-hmac-secret.md)

---

### JWT-04 — Bypass de Expiração do Token

Este cenário demonstra o que acontece quando uma aplicação valida corretamente a assinatura do JWT, mas não aplica a validação do tempo de vida do token.

O token possui assinatura, issuer e audience válidos, porém sua claim `exp` indica que ele já expirou.

O esquema de autenticação vulnerável utiliza deliberadamente:

```csharp
ValidateLifetime = false;
```

#### Resultado

```text
Endpoint seguro + JWT expirado
→ 401 Unauthorized

Endpoint vulnerável + mesmo JWT expirado
→ 200 OK
```

**Impacto:**

- credenciais expiradas permanecem utilizáveis;
- tokens roubados podem continuar válidos além do período esperado;
- políticas de expiração de sessão podem ser contornadas.

📄 [Documentação técnica](docs/attacks/JWT-04-token-expiration-bypass.md)

---

### JWT-05 — Bypass da Validação de Issuer / Audience

Este cenário demonstra o que acontece quando uma aplicação valida a assinatura e o tempo de vida do JWT, mas não aplica o issuer e a audience esperados.

O token está corretamente assinado e não expirou, porém suas claims `iss` e `aud` pertencem a outro contexto de confiança.

O esquema de autenticação vulnerável utiliza deliberadamente:

```csharp
ValidateIssuer = false;
ValidateAudience = false;
```

#### Resultado

```text
Endpoint seguro + JWT com issuer/audience incorretos
→ 401 Unauthorized

Endpoint vulnerável + mesmo JWT
→ 200 OK
```

**Impacto:**

- tokens destinados a outra aplicação podem ser aceitos;
- fronteiras de confiança entre serviços podem ser contornadas;
- reutilização de tokens entre serviços pode se tornar possível.

📄 [Documentação técnica](docs/attacks/JWT-05-issuer-audience-validation-bypass.md)

---

### JWT-06 — Ataque de Replay de JWT

Este cenário demonstra como um bearer token legítimo e ainda válido pode ser reutilizado para repetir uma operação quando a aplicação não implementa proteção contra replay.

Diferentemente dos cenários anteriores, o JWT não é modificado nem falsificado. Sua assinatura, issuer, audience e tempo de vida permanecem válidos. O endpoint vulnerável aceita repetidamente o mesmo token porque não controla se o identificador único `jti` daquele JWT já foi consumido. A contraparte segura registra o `jti` em um cache de replay em memória e rejeita utilizações posteriores do mesmo JWT.

#### Resultado

```text
Endpoint vulnerável + JWT legítimo
→ 200 OK

Endpoint vulnerável + mesmo JWT reutilizado
→ 200 OK

Endpoint protegido contra replay + JWT legítimo
→ 200 OK

Endpoint protegido contra replay + mesmo JWT reutilizado
→ 409 Conflict
```

**Impacto:**

- execução repetida de operações sensíveis;
- duplicação de transações ou ações de uso único;
- abuso de bearer tokens capturados enquanto permanecem válidos.

📄 [Documentação técnica](docs/attacks/JWT-06-jwt-replay-attack.md)

---

## 🔬 Comparação dos Ataques

| ID | Vulnerabilidade | Estado da Assinatura | Resultado |
|---|---|---|---|
| JWT-01 | Bypass da Validação de Assinatura | Inválida | Claims modificadas são aceitas |
| JWT-02 | Bypass com `alg:none` | Ausente | JWT não assinado é aceito |
| JWT-03 | Segredo HMAC Fraco | **Válida** | Atacante assina JWTs arbitrários |
| JWT-04 | Bypass de Expiração do Token | **Válida** | JWT expirado continua sendo aceito |
| JWT-05 | Bypass da Validação de Issuer / Audience | **Válida** | Token de outro contexto de confiança é aceito |
| JWT-06 | Ataque de Replay de JWT | **Válida** | Mesmo token legítimo é aceito repetidamente |

Em conjunto, os cenários demonstram um princípio importante de segurança JWT:

```text
JWT-01
A assinatura existe, mas não é validada corretamente
                    ↓
           JWT adulterado aceito

JWT-02
A assinatura é completamente removida
                    ↓
          JWT não assinado aceito

JWT-03
O segredo de assinatura é recuperado
                    ↓
    Atacante gera JWTs legitimamente assinados

JWT-04
O token é autêntico, porém está expirado
                    ↓
A aplicação ignora o tempo de vida
                    ↓
           JWT expirado aceito

JWT-05
O token é válido, mas pertence a outro contexto de confiança
                    ↓
A aplicação ignora issuer e audience
                    ↓
JWT de contexto incorreto aceito

JWT-06
O token é legítimo e ainda está válido
                    ↓
O mesmo bearer token é reutilizado
                    ↓
A aplicação não controla o uso anterior
                    ↓
A operação sensível é executada novamente
```

---

## 🏗️ Arquitetura de Autenticação

A aplicação possui caminhos separados para os diferentes cenários de segurança JWT.

### JWT Seguro

O esquema de autenticação padrão realiza a validação normal do JWT:

```text
JWT
 │
 ├── Validação da assinatura
 ├── Validação do issuer
 ├── Validação da audience
 ├── Validação do tempo de vida
 │
 ▼
Identidade autenticada
 │
 ▼
Autorização
```

### Cenários JWT Vulneráveis

Endpoints deliberadamente vulneráveis demonstram o que acontece quando determinadas premissas de segurança falham.

O JWT-03 utiliza um esquema de autenticação isolado chamado:

```text
WeakJwt
```

Esse esquema ainda realiza validação criptográfica, porém o próprio segredo de assinatura é deliberadamente previsível.

---

## 🔐 Validação Segura de JWT

A configuração segura de autenticação valida:

```csharp
ValidateIssuer = true;
ValidateAudience = true;
ValidateIssuerSigningKey = true;
ValidateLifetime = true;
```

A chave de assinatura é configurada explicitamente no servidor.

Isso impede que modificações simples no payload do JWT e ataques com tokens não assinados funcionem contra o endpoint seguro.

---

## 📂 Estrutura do Projeto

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

Artefatos locais de pentest, tokens temporários, wordlists e outros arquivos utilizados durante os testes são intencionalmente excluídos do controle de versão.

---

## ▶️ Executando o Laboratório

### Requisitos

Instale:

- .NET 10 SDK
- Git

Ferramentas opcionais utilizadas nos exercícios de segurança:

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

### Executar

A partir do diretório do projeto da API:

```bash
cd src/Murayama.JwtSecurityLab.Api
dotnet run
```

Para realizar testes a partir de outra máquina ou VM em uma rede isolada de laboratório:

```bash
dotnet run --urls "http://0.0.0.0:5227"
```

> A exposição do servidor de desenvolvimento para outras interfaces de rede deve ser realizada apenas em uma rede de laboratório confiável e isolada.

---

## 🌐 Principais Endpoints

| Método | Endpoint | Finalidade |
|---|---|---|
| `GET` | `/api/health` | Verificação de saúde da aplicação |
| `POST` | `/api/auth/login` | Autenticação JWT padrão |
| `GET` | `/api/profile` | Perfil autenticado |
| `GET` | `/api/admin` | Recurso Admin seguro |
| `GET` | `/api/vulnerable/admin` | Endpoint vulnerável do JWT-01 |
| `GET` | `/api/vulnerable/alg-none/admin` | Endpoint vulnerável do JWT-02 |
| `POST` | `/api/weak-auth/login` | Autenticação do JWT-03 |
| `GET` | `/api/vulnerable/weak-secret/admin` | Recurso vulnerável do JWT-03 |
| `GET` | `/api/vulnerable/expired-token/profile` | Endpoint vulnerável do JWT-04 |
| `GET` | `/api/vulnerable/issuer-audience/profile` | Endpoint vulnerável do JWT-05 |
| `POST` | `/api/vulnerable/replay/redeem` | Endpoint vulnerável a replay do JWT-06 |
| `POST` | `/api/secure/replay/redeem` | Endpoint do JWT-06 protegido contra replay |

---

## 📚 Documentação

Cada vulnerabilidade possui sua própria documentação técnica contendo:

- visão geral da vulnerabilidade;
- implementação vulnerável;
- cenário de ataque;
- passos para reprodução;
- comandos de exploração;
- resultados observados;
- análise da causa raiz;
- impacto;
- remediação;
- classificação de segurança;
- evidências de suporte.

Documentações disponíveis:

- [JWT-01 — Bypass da Validação de Assinatura](docs/attacks/JWT-01-signature-validation-bypass.md)
- [JWT-02 — Bypass de Autenticação com `alg:none`](docs/attacks/JWT-02-alg-none-bypass.md)
- [JWT-03 — Segredo HMAC Fraco](docs/attacks/JWT-03-weak-hmac-secret.md)
- [JWT-04 — Bypass de Expiração do Token](docs/attacks/JWT-04-token-expiration-bypass.md)
- [JWT-05 — Bypass da Validação de Issuer / Audience](docs/attacks/JWT-05-issuer-audience-validation-bypass.md)
- [JWT-06 — Ataque de Replay de JWT](docs/attacks/JWT-06-jwt-replay-attack.md)

---

## 🛡️ Lições de Segurança

O laboratório demonstra que uma autenticação JWT segura exige mais do que simplesmente gerar tokens assinados.

As aplicações devem:

- sempre verificar as assinaturas JWT;
- rejeitar tokens não assinados;
- impor os algoritmos confiáveis no lado do servidor;
- utilizar chaves de assinatura criptograficamente fortes;
- proteger as chaves de assinatura contra exposição;
- validar issuer, audience e expiração;
- realizar autorização somente após autenticação bem-sucedida;
- não confiar em claims controladas pelo atacante antes da validação;
- rotacionar as chaves de assinatura quando houver suspeita de comprometimento;
- aplicar controles resistentes a replay em operações de uso único ou de alto risco quando necessário.

Um JWT só deve ser considerado confiável depois que toda a política de validação for satisfeita.

---

## ⚠️ Aviso de Segurança

Este repositório contém código intencionalmente vulnerável.

Ele foi criado exclusivamente para:

- educação em cibersegurança;
- pesquisa em segurança de aplicações;
- laboratórios de segurança controlados;
- demonstração de portfólio;
- testes de penetração autorizados.

Não implante as configurações vulneráveis em ambientes de produção.

Não utilize as técnicas documentadas neste repositório contra sistemas sem autorização explícita.

---

## 🚧 Status do Projeto

O projeto está em desenvolvimento ativo.

Cenários concluídos:

- [x] JWT-01 — Bypass da Validação de Assinatura
- [x] JWT-02 — Bypass de Autenticação com `alg:none`
- [x] JWT-03 — Segredo HMAC Fraco
- [x] JWT-04 — Bypass de Expiração do Token
- [x] JWT-05 — Bypass da Validação de Issuer / Audience
- [x] JWT-06 — Ataque de Replay de JWT

Novos cenários de segurança JWT, testes automatizados e melhorias defensivas poderão ser adicionados em futuras iterações.

---

## 👤 Autor

**Alexandre Murayama**

Cybersecurity | Application Security | Secure Software Development

Este projeto faz parte de um portfólio prático de cibersegurança focado em combinar experiência em engenharia de software com técnicas práticas de segurança de aplicações e segurança ofensiva.