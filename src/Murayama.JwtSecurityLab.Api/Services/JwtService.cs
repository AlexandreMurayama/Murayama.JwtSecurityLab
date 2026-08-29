using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Murayama.JwtSecurityLab.Api.Models;
using Murayama.JwtSecurityLab.Api.Settings;

namespace Murayama.JwtSecurityLab.Api.Services;

public class JwtService
{
    private readonly JwtSettings _settings;

    public JwtService(IOptions<JwtSettings> options)
    {
        _settings = options.Value;
    }

    public string GenerateToken(User user)
    {
        // Claims que serão incluídas no JWT.
        var claims = new[]
        {
            // Identificador do usuário.
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),

            // Nome do usuário autenticado.
            new Claim(JwtRegisteredClaimNames.UniqueName, user.Username),

            // Identificador único do token.
            // Será utilizado no JWT-06 para demonstrar e detectar reutilização do mesmo JWT.
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),

            // Papel utilizado pelo controle de autorização da aplicação.
            new Claim(ClaimTypes.Role, user.Role)
        };

        // Cria a chave simétrica utilizada para assinar o token.
        var key = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(_settings.Key));

        // Define o algoritmo de assinatura HMAC SHA-256.
        var credentials = new SigningCredentials(
            key,
            SecurityAlgorithms.HmacSha256);

        // Cria o JWT com issuer, audience, claims, expiração e assinatura.
        var token = new JwtSecurityToken(
            issuer: _settings.Issuer,
            audience: _settings.Audience,
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(_settings.ExpirationMinutes),
            signingCredentials: credentials);

        // Serializa o JWT para o formato utilizado no header Authorization: Bearer.
        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}