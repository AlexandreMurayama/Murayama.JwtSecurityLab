using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Murayama.JwtSecurityLab.Api.DTOs;
using Murayama.JwtSecurityLab.Api.Models;
using Murayama.JwtSecurityLab.Api.Services;
using System.Security.Claims;
using Murayama.JwtSecurityLab.Api.Settings;

var builder = WebApplication.CreateBuilder(args);

// Registra os serviços utilizados pela API.
builder.Services.AddOpenApi();

builder.Services.Configure<JwtSettings>(
    builder.Configuration.GetSection(JwtSettings.SectionName));

builder.Services.Configure<WeakJwtSettings>(
    builder.Configuration.GetSection(WeakJwtSettings.SectionName));

var jwtSettings = builder.Configuration
    .GetSection(JwtSettings.SectionName)
    .Get<JwtSettings>()
    ?? throw new InvalidOperationException("JWT settings not configured.");

var weakJwtSettings = builder.Configuration
    .GetSection(WeakJwtSettings.SectionName)
    .Get<WeakJwtSettings>() 
    ?? throw new InvalidOperationException("Weak JWT settings not configured.");

builder.Services.AddSingleton<JwtService>();

builder.Services.AddSingleton<VulnerableJwtService>();

builder.Services.AddSingleton<NoneAlgorithmJwtService>();

builder.Services.AddSingleton<WeakJwtService>();

// JWT-06: cache em memória utilizado para detectar reutilização de tokens.
builder.Services.AddSingleton<JwtReplayCache>();

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)

    // Esquema JWT seguro - autenticação padrão da aplicação
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtSettings.Issuer,

            ValidateAudience = true,
            ValidAudience = jwtSettings.Audience,

            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(jwtSettings.Key)),

            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };
    })

    // JWT-03 - Segredo HMAC deliberadamente fraco
    .AddJwtBearer("WeakJwt", options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = weakJwtSettings.Issuer,

            ValidateAudience = true,
            ValidAudience = weakJwtSettings.Audience,

            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(weakJwtSettings.Key)),

            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };
    })
    .AddJwtBearer("ExpiredJwt", options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtSettings.Issuer,

            ValidateAudience = true,
            ValidAudience = jwtSettings.Audience,

            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(jwtSettings.Key)),

            // INTENCIONALMENTE VULNERÁVEL:
            // JWTs expirados são aceitos por este esquema de autenticação.
            ValidateLifetime = false,

            ClockSkew = TimeSpan.Zero
        };
    })
    .AddJwtBearer("InvalidIssuerAudienceJwt", options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            // INTENCIONALMENTE VULNERÁVEL:
            // Tokens de qualquer issuer e destinados a qualquer audience são aceitos.
            ValidateIssuer = false,
            ValidateAudience = false,

            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(jwtSettings.Key)),

            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.UseAuthentication();
app.UseAuthorization();

// Usuários em memória utilizados exclusivamente pelos cenários do laboratório.
var users = new[]
{
    new User
    {
        Id = 1,
        Username = "alice",
        Password = "Password123!",
        Role = "User"
    },
    new User
    {
        Id = 2,
        Username = "admin",
        Password = "Admin123!",
        Role = "Admin"
    }
};

// Endpoint de verificação de saúde da aplicação.
app.MapGet("/api/health", () =>
{
    return Results.Ok(new
    {
        status = "healthy",
        application = "Murayama.JwtSecurityLab.Api",
        timestamp = DateTime.UtcNow
    });
});

// Autenticação padrão: gera um JWT utilizando a configuração segura.
app.MapPost("/api/auth/login",
    (LoginRequest request, JwtService jwtService) =>
    {
        var user = users.FirstOrDefault(u =>
            u.Username == request.Username &&
            u.Password == request.Password);

        if (user is null)
        {
            return Results.Unauthorized();
        }

        var token = jwtService.GenerateToken(user);

        return Results.Ok(new
        {
            accessToken = token
        });
    });


// JWT-03: autenticação isolada que utiliza um segredo HMAC deliberadamente fraco.
app.MapPost("/api/weak-auth/login",
    (LoginRequest request, WeakJwtService weakJwtService) =>
    {
        var user = users.FirstOrDefault(u =>
            u.Username == request.Username &&
            u.Password == request.Password);

        if (user is null)
        {
            return Results.Unauthorized();
        }

        var token = weakJwtService.GenerateToken(user);

        return Results.Ok(new
        {
            accessToken = token
        });
    });


// Endpoint protegido pelo esquema JWT seguro padrão.
app.MapGet("/api/profile",
    (HttpContext context) =>
    {
        var username = context.User.Identity?.Name;

        var role = context.User.Claims
            .FirstOrDefault(c => c.Type.EndsWith("/role"))
            ?.Value;

        return Results.Ok(new
        {
            username,
            role
        });
    })
    .RequireAuthorization();

// Recurso administrativo seguro: exige autenticação e a role Admin.
app.MapGet("/api/admin",
    () =>
    {
        return Results.Ok(new
        {
            message = "Administrative resource accessed successfully."
        });
    })
    .RequireAuthorization(policy =>
        policy.RequireRole("Admin"));

// JWT-01: lê as claims sem validar criptograficamente a assinatura do JWT.
app.MapGet("/api/vulnerable/admin",
    (HttpContext context, VulnerableJwtService vulnerableJwtService) =>
    {
        var authorization = context.Request.Headers.Authorization.ToString();

        if (string.IsNullOrWhiteSpace(authorization) ||
            !authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return Results.Unauthorized();
        }

        var token = authorization["Bearer ".Length..].Trim();

        var principal =
            vulnerableJwtService.ReadTokenWithoutValidatingSignature(token);

        if (principal is null)
        {
            return Results.Unauthorized();
        }

        var role = principal.Claims
            .FirstOrDefault(c =>
                c.Type == ClaimTypes.Role ||
                c.Type.EndsWith("/role"))
            ?.Value;

        if (role != "Admin")
        {
            return Results.Forbid();
        }

        return Results.Ok(new
        {
            message = "Vulnerable administrative resource accessed.",
            warning = "JWT signature was not validated."
        });
    });

// JWT-02: demonstra a aceitação insegura de tokens não assinados com alg:none.
app.MapGet("/api/vulnerable/alg-none/admin",
    (HttpContext context, NoneAlgorithmJwtService noneAlgorithmJwtService) =>
    {
        var authorization = context.Request.Headers.Authorization.ToString();

        if (string.IsNullOrWhiteSpace(authorization) ||
            !authorization.StartsWith(
                "Bearer ",
                StringComparison.OrdinalIgnoreCase))
        {
            return Results.Unauthorized();
        }

        var token = authorization["Bearer ".Length..].Trim();

        var principal =
            noneAlgorithmJwtService.ReadTokenAllowingNone(token);

        if (principal is null)
        {
            return Results.Unauthorized();
        }

        var role = principal.Claims
            .FirstOrDefault(c =>
                c.Type == ClaimTypes.Role ||
                c.Type.EndsWith("/role"))
            ?.Value;

        if (role != "Admin")
        {
            return Results.Forbid();
        }

        return Results.Ok(new
        {
            message = "Administrative resource accessed.",
            warning = "Unsigned JWT using alg:none was accepted."
        });
    });


// JWT-03: recurso protegido por um JWT corretamente validado, porém assinado com segredo fraco.
app.MapGet("/api/vulnerable/weak-secret/admin",
        () =>
        {
            return Results.Ok(new
            {
                message = "Administrative resource accessed with weak HMAC secret.",
                warning = "JWT was signed using a weak and guessable HMAC secret."
            });
        })
    .RequireAuthorization(policy =>
    {
        policy.AuthenticationSchemes.Add("WeakJwt");
        policy.RequireRole("Admin");
    });


// JWT-04: aceita JWT expirado porque a validação de lifetime está desabilitada.
app.MapGet("/api/vulnerable/expired-token/profile",
        (ClaimsPrincipal user) =>
        {
            return Results.Ok(new
            {
                message = "Expired JWT accepted.",
                warning = "Token lifetime validation is disabled.",
                username = user.Identity?.Name,
                role = user.FindFirst(ClaimTypes.Role)?.Value
            });
        })
    .RequireAuthorization(policy =>
    {
        policy.AuthenticationSchemes.Add("ExpiredJwt");
        policy.RequireAuthenticatedUser();
    });


// JWT-05: aceita JWT mesmo quando issuer e audience não pertencem ao contexto confiável.
app.MapGet("/api/vulnerable/issuer-audience/profile",
        (ClaimsPrincipal user) =>
        {
            return Results.Ok(new
            {
                message = "JWT with untrusted issuer/audience accepted.",
                warning = "Issuer and audience validation are disabled.",
                username = user.Identity?.Name,
                role = user.FindFirst(ClaimTypes.Role)?.Value
            });
        })
    .RequireAuthorization(policy =>
    {
        policy.AuthenticationSchemes.Add("InvalidIssuerAudienceJwt");
        policy.RequireAuthenticatedUser();
    });



// JWT-06: endpoint vulnerável a replay.
// O JWT passa pela validação segura padrão, porém a aplicação não controla
// se o mesmo token já foi utilizado anteriormente nesta operação.
app.MapPost("/api/vulnerable/replay/redeem",
        (ClaimsPrincipal user) =>
        {
            // O jti identifica de forma única o JWT quando essa claim está presente.
            // Neste endpoint ele é apenas lido e retornado; não existe controle de reutilização.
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


// JWT-06: contraparte protegida contra replay.
// O JWT continua sendo validado normalmente pelo esquema seguro.
// Além disso, o jti é registrado para impedir a reutilização do mesmo token.
app.MapPost("/api/secure/replay/redeem",
        (ClaimsPrincipal user, JwtReplayCache replayCache) =>
        {
            // Recupera o identificador único do JWT.
            var jti = user.FindFirst("jti")?.Value;

            // Recupera a data de expiração do token.
            var expClaim = user.FindFirst("exp")?.Value;

            // Um token utilizado neste endpoint deve possuir jti e exp.
            if (string.IsNullOrWhiteSpace(jti) ||
                string.IsNullOrWhiteSpace(expClaim) ||
                !long.TryParse(expClaim, out var expUnix))
            {
                return Results.Unauthorized();
            }

            // Converte a expiração Unix do JWT para UTC.
            var expiresAt =
                DateTimeOffset.FromUnixTimeSeconds(expUnix).UtcDateTime;

            // A primeira utilização registra o jti.
            // Se TryRegisterToken retornar false, o mesmo JWT
            // já foi utilizado anteriormente.
            if (!replayCache.TryRegisterToken(jti, expiresAt))
            {
                return Results.Conflict(new
                {
                    message = "JWT replay detected.",
                    warning = "This token has already been used.",
                    jti
                });
            }

            return Results.Ok(new
            {
                message = "Reward redeemed successfully.",
                protection = "JWT replay protection is enabled.",
                username = user.Identity?.Name,
                jti
            });
        })
    .RequireAuthorization();


app.Run();
