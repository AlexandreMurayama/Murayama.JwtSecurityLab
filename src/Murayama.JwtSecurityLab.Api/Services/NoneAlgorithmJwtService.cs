using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace Murayama.JwtSecurityLab.Api.Services;

public class NoneAlgorithmJwtService
{
    public ClaimsPrincipal? ReadTokenAllowingNone(string token)
    {
        var handler = new JwtSecurityTokenHandler();

        if (!handler.CanReadToken(token))
        {
            return null;
        }

        var jwt = handler.ReadJwtToken(token);

        if (!string.Equals(
                jwt.Header.Alg,
                "none",
                StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var identity = new ClaimsIdentity(
            jwt.Claims,
            authenticationType: "AlgNone"
        );

        return new ClaimsPrincipal(identity);
    }
}