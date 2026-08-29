namespace Murayama.JwtSecurityLab.Api.DTOs;

public record LoginRequest(
    string Username,
    string Password
);