using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using MongoDB.Driver;
using QuickBooksOAuth.Api.DTOs;
using QuickBooksOAuth.Api.Models;
using QuickBooksOAuth.Api.Settings;

namespace QuickBooksOAuth.Api.Services;

public class UserService : IUserService
{
    private readonly IMongoCollection<AppUser> _users;
    private readonly JwtSettings _jwt;
    private readonly ILogger<UserService> _logger;

    public UserService(
        IMongoClient mongoClient,
        IConfiguration config,
        IOptions<JwtSettings> jwtOptions,
        ILogger<UserService> logger)
    {
        _jwt = jwtOptions.Value;
        _logger = logger;

        var db = mongoClient.GetDatabase(config["MongoDB:DatabaseName"]);
        _users = db.GetCollection<AppUser>(
            config["MongoDB:UsersCollection"] ?? "users");

        // Unique index on email
        var index = new CreateIndexModel<AppUser>(
            Builders<AppUser>.IndexKeys.Ascending(u => u.Email),
            new CreateIndexOptions { Unique = true });
        _users.Indexes.CreateOne(index);
    }

    // ── Register ───────────────────────────────────────────────────────────
    public async Task<AuthResponseDto> RegisterAsync(RegisterDto dto)
    {
        var existing = await _users
            .Find(u => u.Email == dto.Email.ToLower())
            .FirstOrDefaultAsync();

        if (existing != null)
            throw new InvalidOperationException("Email is already registered.");

        var user = new AppUser
        {
            Email = dto.Email.ToLower(),
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(dto.Password),
            FirstName = dto.FirstName,
            LastName = dto.LastName,
            Role = "user",
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        };

        await _users.InsertOneAsync(user);
        _logger.LogInformation("New user registered: {Email}", user.Email);

        return await GenerateAndSaveTokensAsync(user);
    }

    // ── Login ──────────────────────────────────────────────────────────────
    public async Task<AuthResponseDto> LoginAsync(LoginDto dto)
    {
        var user = await _users
            .Find(u => u.Email == dto.Email.ToLower())
            .FirstOrDefaultAsync();

        if (user == null || !BCrypt.Net.BCrypt.Verify(dto.Password, user.PasswordHash))
            throw new UnauthorizedAccessException("Invalid email or password.");

        _logger.LogInformation("User logged in: {Email}", user.Email);
        return await GenerateAndSaveTokensAsync(user);
    }

    // ── Refresh JWT ────────────────────────────────────────────────────────
    public async Task<AuthResponseDto> RefreshJwtAsync(string refreshToken)
    {
        var user = await _users
            .Find(u => u.RefreshToken == refreshToken)
            .FirstOrDefaultAsync();

        if (user == null || !user.IsRefreshTokenValid)
            throw new UnauthorizedAccessException("Invalid or expired refresh token.");

        return await GenerateAndSaveTokensAsync(user);
    }

    // ── Logout — clears refresh token ─────────────────────────────────────
    public async Task LogoutAsync(string userId)
    {
        var update = Builders<AppUser>.Update
            .Set(u => u.RefreshToken, null)
            .Set(u => u.RefreshTokenExpiry, null)
            .Set(u => u.UpdatedAt, DateTime.UtcNow);

        await _users.UpdateOneAsync(
            Builders<AppUser>.Filter.Eq(u => u.Id, userId), update);
    }

    // ── Get user by ID ─────────────────────────────────────────────────────
    public async Task<AppUser?> GetByIdAsync(string userId)
    {
        return await _users
            .Find(Builders<AppUser>.Filter.Eq(u => u.Id, userId))
            .FirstOrDefaultAsync();
    }

    // ── Link QuickBooks realm to user ──────────────────────────────────────
    public async Task LinkRealmAsync(string userId, string realmId)
    {
        var update = Builders<AppUser>.Update
            .Set(u => u.RealmId, realmId)
            .Set(u => u.UpdatedAt, DateTime.UtcNow);

        await _users.UpdateOneAsync(
            Builders<AppUser>.Filter.Eq(u => u.Id, userId), update);
    }

    // ── Private: generate access + refresh tokens and persist ─────────────
    private async Task<AuthResponseDto> GenerateAndSaveTokensAsync(AppUser user)
    {
        var accessToken = GenerateAccessToken(user);
        var refreshToken = GenerateRefreshToken();
        var accessTokenExpiry = DateTime.UtcNow.AddMinutes(_jwt.AccessTokenExpiryMinutes);
        var refreshTokenExpiry = DateTime.UtcNow.AddDays(_jwt.RefreshTokenExpiryDays);

        // Persist refresh token
        var update = Builders<AppUser>.Update
            .Set(u => u.RefreshToken, refreshToken)
            .Set(u => u.RefreshTokenExpiry, refreshTokenExpiry)
            .Set(u => u.UpdatedAt, DateTime.UtcNow);

        await _users.UpdateOneAsync(
            Builders<AppUser>.Filter.Eq(u => u.Id, user.Id), update);

        return new AuthResponseDto
        {
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            AccessTokenExpiry = accessTokenExpiry,
            UserId = user.Id!,
            Email = user.Email,
            FirstName = user.FirstName,
            LastName = user.LastName,
            Role = user.Role,
            LinkedRealmId = user.RealmId
        };
    }

    private string GenerateAccessToken(AppUser user)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwt.SecretKey));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub,   user.Id!),
            new Claim(JwtRegisteredClaimNames.Email, user.Email),
            new Claim(ClaimTypes.Role,               user.Role),
            new Claim("firstName",                   user.FirstName),
            new Claim("realmId",                     user.RealmId ?? ""),
            new Claim(JwtRegisteredClaimNames.Jti,   Guid.NewGuid().ToString())
        };

        var token = new JwtSecurityToken(
            issuer: _jwt.Issuer,
            audience: _jwt.Audience,
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(_jwt.AccessTokenExpiryMinutes),
            signingCredentials: creds);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static string GenerateRefreshToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(64);
        return Convert.ToBase64String(bytes);
    }
}