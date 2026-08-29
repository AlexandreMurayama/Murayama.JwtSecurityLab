using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace Murayama.JwtSecurityLab.Api.Services;

public class VulnerableJwtService
{
    public ClaimsPrincipal? ReadTokenWithoutValidatingSignature(string token)
    {
        var handler = new JwtSecurityTokenHandler();

        if (!handler.CanReadToken(token))
        {
            return null;
        }

        var jwt = handler.ReadJwtToken(token);

        var identity = new ClaimsIdentity(
            jwt.Claims,
            authenticationType: "VulnerableJwt"
        );

        return new ClaimsPrincipal(identity);
    }
}