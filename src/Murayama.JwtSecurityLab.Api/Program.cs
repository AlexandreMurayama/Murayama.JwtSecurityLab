using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Murayama.JwtSecurityLab.Api.DTOs;
using Murayama.JwtSecurityLab.Api.Models;
using Murayama.JwtSecurityLab.Api.Services;
using System.Security.Claims;
using Murayama.JwtSecurityLab.Api.Settings;

var builder = WebApplication.CreateBuilder(args);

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

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)

    // Secure JWT scheme - default authentication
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

    // JWT-03 - Deliberately weak HMAC secret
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

            // INTENTIONALLY VULNERABLE:
            // Expired JWTs are accepted by this authentication scheme.
            ValidateLifetime = false,

            ClockSkew = TimeSpan.Zero
        };
    })
    .AddJwtBearer("InvalidIssuerAudienceJwt", options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            // INTENTIONALLY VULNERABLE:
            // Tokens from any issuer and intended for any audience are accepted.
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

app.MapGet("/api/health", () =>
{
    return Results.Ok(new
    {
        status = "healthy",
        application = "Murayama.JwtSecurityLab.Api",
        timestamp = DateTime.UtcNow
    });
});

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


app.Run();