using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MongoDB.Driver;
using QuickBooksOAuth.Api.Models;
using QuickBooksOAuth.Api.Settings;

namespace QuickBooksOAuth.Api.Services;

public class QuickBooksAuthService : IQuickBooksAuthService
{
    private readonly QuickBooksSettings _settings;
    private readonly IMongoCollection<QuickBooksToken> _collection;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<QuickBooksAuthService> _logger;

    public QuickBooksAuthService(
        IOptions<QuickBooksSettings> settings,
        IMongoClient mongoClient,
        IConfiguration config,
        IHttpClientFactory httpClientFactory,
        ILogger<QuickBooksAuthService> logger)
    {
        _settings = settings.Value;
        _httpClientFactory = httpClientFactory;
        _logger = logger;

        var db = mongoClient.GetDatabase(
            config["MongoDB:DatabaseName"] ?? "QuickBooksOAuth");
        _collection = db.GetCollection<QuickBooksToken>(
            config["MongoDB:TokensCollection"] ?? "tokens");

        var indexModel = new CreateIndexModel<QuickBooksToken>(
            Builders<QuickBooksToken>.IndexKeys.Ascending(t => t.RealmId),
            new CreateIndexOptions { Unique = true });
        _collection.Indexes.CreateOne(indexModel);
    }

    // ── Debug helpers ──────────────────────────────────────────────────────
    public string GetClientId() => _settings.ClientId;
    public string GetRedirectUri() => _settings.RedirectUri;
    public string GetScopes() => _settings.Scopes;
    public string GetAuthEndpoint() => _settings.AuthorizationEndpoint;

    // ── Build authorization URL ────────────────────────────────────────────
    public string GetAuthorizationUrl(out string state)
    {
        state = Guid.NewGuid().ToString("N");

        var query = new Dictionary<string, string>
        {
            ["client_id"] = _settings.ClientId,
            ["response_type"] = "code",
            ["scope"] = _settings.Scopes,
            ["redirect_uri"] = _settings.RedirectUri,
            ["state"] = state
        };

        var queryString = string.Join("&",
            query.Select(kv =>
                $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));

        var fullUrl = $"{_settings.AuthorizationEndpoint}?{queryString}";
        _logger.LogInformation("QB Auth URL: {Url}", fullUrl);
        return fullUrl;
    }

    // ── Exchange auth code for tokens ──────────────────────────────────────
    public async Task<QuickBooksToken> ExchangeCodeForTokensAsync(
        string code, string realmId, string? appUserId = null)
    {
        try
        {
            _logger.LogInformation(
                "Exchanging code for tokens. RealmId: {RealmId}, AppUserId: {UserId}",
                realmId, appUserId ?? "null");

            var tokenResponse = await PostToTokenEndpointAsync(
                new Dictionary<string, string>
                {
                    ["grant_type"] = "authorization_code",
                    ["code"] = code,
                    ["redirect_uri"] = _settings.RedirectUri
                });

            // Try ID token first for user info
            var userInfo = ParseIdToken(tokenResponse.IdToken);

            // If email is still null, call UserInfo endpoint directly
            if (string.IsNullOrEmpty(userInfo.Email))
            {
                _logger.LogInformation(
                    "Email not in ID token — calling UserInfo endpoint.");
                userInfo = await FetchUserInfoAsync(tokenResponse.AccessToken);
            }

            _logger.LogInformation(
                "UserInfo — Email: {Email}, GivenName: {GivenName}, FamilyName: {FamilyName}",
                userInfo.Email ?? "null",
                userInfo.GivenName ?? "null",
                userInfo.FamilyName ?? "null");

            await UpsertTokenAsync(realmId, tokenResponse, userInfo, appUserId);

            _logger.LogInformation(
                "Token upserted for RealmId: {RealmId}", realmId);

            return await GetStoredTokenAsync(realmId)
                ?? throw new InvalidOperationException(
                    "Token not found after upsert.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "ExchangeCodeForTokensAsync failed. RealmId: {RealmId}", realmId);
            throw;
        }
    }

    // ── Refresh access token ───────────────────────────────────────────────
    public async Task<QuickBooksToken> RefreshTokensAsync(string realmId)
    {
        var existing = await GetStoredTokenAsync(realmId)
            ?? throw new InvalidOperationException(
                $"No token found for realmId: {realmId}");

        if (existing.IsRefreshTokenExpired)
            throw new InvalidOperationException(
                "Refresh token expired. User must re-authenticate.");

        var tokenResponse = await PostToTokenEndpointAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = existing.RefreshToken
            });

        var now = DateTime.UtcNow;

        var update = Builders<QuickBooksToken>.Update
            .Set(t => t.AccessToken, tokenResponse.AccessToken)
            .Set(t => t.RefreshToken, tokenResponse.RefreshToken)
            .Set(t => t.AccessTokenExpiry, now.AddSeconds(tokenResponse.ExpiresIn))
            .Set(t => t.RefreshTokenExpiry, now.AddSeconds(
                tokenResponse.XRefreshTokenExpiresIn))
            .Set(t => t.UpdatedAt, now);

        var filter = Builders<QuickBooksToken>.Filter.Eq(t => t.RealmId, realmId);
        var opts = new FindOneAndUpdateOptions<QuickBooksToken>
        {
            ReturnDocument = ReturnDocument.After
        };

        return await _collection.FindOneAndUpdateAsync(filter, update, opts)
            ?? throw new InvalidOperationException("Failed to update token.");
    }

    // ── Revoke tokens ──────────────────────────────────────────────────────
    public async Task RevokeTokensAsync(string realmId)
    {
        var existing = await GetStoredTokenAsync(realmId)
            ?? throw new InvalidOperationException(
                $"No token found for realmId: {realmId}");

        var client = _httpClientFactory.CreateClient();
        var request = new HttpRequestMessage(
            HttpMethod.Post, _settings.RevokeEndpoint);

        var credentials = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(
                $"{_settings.ClientId}:{_settings.ClientSecret}"));

        request.Headers.Authorization =
            new AuthenticationHeaderValue("Basic", credentials);
        request.Content = new StringContent(
            JsonSerializer.Serialize(new { token = existing.RefreshToken }),
            Encoding.UTF8, "application/json");

        var response = await client.SendAsync(request);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync();
            _logger.LogWarning(
                "QB revoke returned {Status}: {Body}", response.StatusCode, body);
        }

        var filter = Builders<QuickBooksToken>.Filter.Eq(t => t.RealmId, realmId);
        await _collection.DeleteOneAsync(filter);

        _logger.LogInformation(
            "Tokens revoked and deleted for realmId: {RealmId}", realmId);
    }

    // ── Get stored token ───────────────────────────────────────────────────
    public async Task<QuickBooksToken?> GetStoredTokenAsync(string realmId)
    {
        var filter = Builders<QuickBooksToken>.Filter.Eq(t => t.RealmId, realmId);
        return await _collection.Find(filter).FirstOrDefaultAsync();
    }

    // ── Private: call QB UserInfo endpoint ────────────────────────────────
    private async Task<OidcUserInfo> FetchUserInfoAsync(string accessToken)
    {
        try
        {
            var client = _httpClientFactory.CreateClient();
            var request = new HttpRequestMessage(
                HttpMethod.Get, _settings.UserInfoEndpoint);

            request.Headers.Authorization =
                new AuthenticationHeaderValue("Bearer", accessToken);
            request.Headers.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));

            var response = await client.SendAsync(request);
            var json = await response.Content.ReadAsStringAsync();

            _logger.LogInformation(
                "UserInfo endpoint [{Status}]: {Body}",
                (int)response.StatusCode, json);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "UserInfo call failed [{Status}]: {Body}",
                    response.StatusCode, json);
                return new OidcUserInfo();
            }

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            return new OidcUserInfo
            {
                Sub = GetJsonString(root, "sub"),
                Email = GetJsonString(root, "email"),
                GivenName = GetJsonString(root, "givenName"),
                FamilyName = GetJsonString(root, "familyName")
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "FetchUserInfoAsync failed.");
            return new OidcUserInfo();
        }
    }

    // ── Private: post to QB token endpoint ────────────────────────────────
    private async Task<TokenResponse> PostToTokenEndpointAsync(
        Dictionary<string, string> body)
    {
        var client = _httpClientFactory.CreateClient();
        var request = new HttpRequestMessage(
            HttpMethod.Post, _settings.TokenEndpoint);

        var credentials = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(
                $"{_settings.ClientId}:{_settings.ClientSecret}"));

        request.Headers.Authorization =
            new AuthenticationHeaderValue("Basic", credentials);
        request.Headers.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
        request.Content = new FormUrlEncodedContent(body);

        var response = await client.SendAsync(request);
        var json = await response.Content.ReadAsStringAsync();

        _logger.LogInformation(
            "Token endpoint [{Status}]: {Body}",
            (int)response.StatusCode, json);

        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException(
                $"Token request failed [{response.StatusCode}]: {json}");

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        var result = new TokenResponse
        {
            AccessToken = GetJsonString(root, "access_token"),
            RefreshToken = GetJsonString(root, "refresh_token"),
            IdToken = GetJsonString(root, "id_token"),
            TokenType = GetJsonString(root, "token_type"),
            Scope = GetJsonString(root, "scope"),
            ExpiresIn = GetJsonInt(root, "expires_in"),
            XRefreshTokenExpiresIn = GetJsonInt(root, "x_refresh_token_expires_in")
        };

        _logger.LogInformation(
            "Token parsed — Access: {A}, Refresh: {R}, ExpiresIn: {E}, IdToken: {I}",
            string.IsNullOrEmpty(result.AccessToken) ? "EMPTY" : "OK",
            string.IsNullOrEmpty(result.RefreshToken) ? "EMPTY" : "OK",
            result.ExpiresIn,
            string.IsNullOrEmpty(result.IdToken) ? "EMPTY" : "OK");

        return result;
    }

    // ── Private: parse OIDC ID token ──────────────────────────────────────
    private OidcUserInfo ParseIdToken(string? idToken)
    {
        if (string.IsNullOrEmpty(idToken))
        {
            _logger.LogWarning("ID token is null — OIDC fields will be null.");
            return new OidcUserInfo();
        }

        try
        {
            var handler = new JwtSecurityTokenHandler();
            var jwt = handler.ReadJwtToken(idToken);

            var info = new OidcUserInfo
            {
                Sub = jwt.Claims
                    .FirstOrDefault(c => c.Type == "sub")?.Value,
                Email = jwt.Claims
                    .FirstOrDefault(c => c.Type == "email")?.Value,
                GivenName = jwt.Claims
                    .FirstOrDefault(c => c.Type == "given_name")?.Value,
                FamilyName = jwt.Claims
                    .FirstOrDefault(c => c.Type == "family_name")?.Value
            };

            _logger.LogInformation(
                "ID token parsed — Sub: {Sub}, Email: {Email}",
                info.Sub ?? "null",
                info.Email ?? "null");

            return info;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to parse ID token.");
            return new OidcUserInfo();
        }
    }

    // ── Private: upsert token into MongoDB ────────────────────────────────
    private async Task UpsertTokenAsync(
        string realmId,
        TokenResponse tr,
        OidcUserInfo ui,
        string? appUserId)
    {
        var now = DateTime.UtcNow;

        var filter = Builders<QuickBooksToken>.Filter
            .Eq(t => t.RealmId, realmId);

        var update = Builders<QuickBooksToken>.Update
            .Set(t => t.AccessToken, tr.AccessToken)
            .Set(t => t.RefreshToken, tr.RefreshToken)
            .Set(t => t.AccessTokenExpiry, now.AddSeconds(tr.ExpiresIn))
            .Set(t => t.RefreshTokenExpiry, now.AddSeconds(
                tr.XRefreshTokenExpiresIn))
            .Set(t => t.TokenType, tr.TokenType ?? "Bearer")
            .Set(t => t.Scope, tr.Scope)
            .Set(t => t.UserId, ui.Sub)
            .Set(t => t.Email, ui.Email)
            .Set(t => t.GivenName, ui.GivenName)
            .Set(t => t.FamilyName, ui.FamilyName)
            .Set(t => t.AppUserId, appUserId)
            .Set(t => t.UpdatedAt, now)
            .SetOnInsert(t => t.RealmId, realmId)
            .SetOnInsert(t => t.CreatedAt, now);

        var options = new UpdateOptions { IsUpsert = true };
        await _collection.UpdateOneAsync(filter, update, options);

        _logger.LogInformation(
            "UpsertTokenAsync done — RealmId: {RealmId}, Email: {Email}",
            realmId, ui.Email ?? "null");
    }

    // ── JSON helpers ───────────────────────────────────────────────────────
    private static string GetJsonString(JsonElement root, string key)
    {
        return root.TryGetProperty(key, out var el)
            ? el.GetString() ?? string.Empty
            : string.Empty;
    }

    private static int GetJsonInt(JsonElement root, string key)
    {
        return root.TryGetProperty(key, out var el) && el.TryGetInt32(out var val)
            ? val : 0;
    }

    // ── Inner DTOs ─────────────────────────────────────────────────────────
    private sealed class TokenResponse
    {
        public string AccessToken { get; set; } = string.Empty;
        public string RefreshToken { get; set; } = string.Empty;
        public string? IdToken { get; set; }
        public string? TokenType { get; set; }
        public string? Scope { get; set; }
        public int ExpiresIn { get; set; }
        public int XRefreshTokenExpiresIn { get; set; }
    }

    private sealed class OidcUserInfo
    {
        public string? Sub { get; set; }
        public string? Email { get; set; }
        public string? GivenName { get; set; }
        public string? FamilyName { get; set; }
    }
}