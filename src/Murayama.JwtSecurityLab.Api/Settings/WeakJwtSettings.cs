namespace Murayama.JwtSecurityLab.Api.Settings;

public class WeakJwtSettings
{
    public const string SectionName = "WeakJwt";

    public string Key { get; init; } = string.Empty;
    public string Issuer { get; init; } = string.Empty;
    public string Audience { get; init; } = string.Empty;
    public int ExpirationMinutes { get; init; }
}