using QuickBooksOAuth.Api.Models;

namespace QuickBooksOAuth.Api.Services;

public interface IQuickBooksAuthService
{
    string GetAuthorizationUrl(out string state);
    Task<QuickBooksToken> ExchangeCodeForTokensAsync(string code, string realmId, string? appUserId = null);  // ← updated
    Task<QuickBooksToken> RefreshTokensAsync(string realmId);
    Task RevokeTokensAsync(string realmId);
    Task<QuickBooksToken?> GetStoredTokenAsync(string realmId);
    

    string GetClientId();
    string GetRedirectUri();
    string GetScopes();
    string GetAuthEndpoint();
}