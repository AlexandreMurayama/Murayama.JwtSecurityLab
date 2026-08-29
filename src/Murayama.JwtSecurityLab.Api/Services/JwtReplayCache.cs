using System.Collections.Concurrent;

namespace Murayama.JwtSecurityLab.Api.Services;

/// <summary>
/// Mantém em memória os identificadores (jti) dos JWTs que já foram
/// utilizados em operações protegidas contra replay.
/// </summary>
public class JwtReplayCache
{
    // ConcurrentDictionary permite acesso seguro caso múltiplas
    // requisições sejam processadas simultaneamente.
    private readonly ConcurrentDictionary<string, DateTime> _usedTokens = new();

    /// <summary>
    /// Tenta registrar um JWT como utilizado.
    ///
    /// Retorna true quando o jti ainda não havia sido utilizado.
    /// Retorna false quando o jti já existe no cache, indicando replay.
    /// </summary>
    public bool TryRegisterToken(string jti, DateTime expiresAt)
    {
        // Remove registros expirados para evitar crescimento indefinido
        // do cache durante a execução do laboratório.
        RemoveExpiredTokens();

        // TryAdd é atômico:
        // somente a primeira requisição utilizando determinado jti
        // conseguirá registrá-lo.
        return _usedTokens.TryAdd(jti, expiresAt);
    }

    /// <summary>
    /// Remove do cache os identificadores de tokens que já expiraram.
    /// Depois da expiração, esses JWTs não poderiam mais passar pela
    /// validação normal de lifetime da aplicação.
    /// </summary>
    private void RemoveExpiredTokens()
    {
        var now = DateTime.UtcNow;

        foreach (var token in _usedTokens)
        {
            if (token.Value <= now)
            {
                _usedTokens.TryRemove(token.Key, out _);
            }
        }
    }
}