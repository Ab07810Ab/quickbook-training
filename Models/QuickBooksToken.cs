using System.Text.Json.Serialization;
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace QuickBooksOAuth.Api.Models;

public class QuickBooksToken
{
    [BsonId]
    [BsonRepresentation(BsonType.ObjectId)]
    public string? Id { get; set; }

    [BsonElement("realmId")]
    public string RealmId { get; set; } = string.Empty;

    // Add inside the QuickBooksToken class, after RealmId
    [BsonElement("appUserId")]
    public string? AppUserId { get; set; }

    // OAuth tokens
    [BsonElement("accessToken")]
    public string AccessToken { get; set; } = string.Empty;

    [BsonElement("refreshToken")]
    public string RefreshToken { get; set; } = string.Empty;

    [BsonElement("accessTokenExpiry")]
    public DateTime AccessTokenExpiry { get; set; }

    [BsonElement("refreshTokenExpiry")]
    public DateTime RefreshTokenExpiry { get; set; }

    // OIDC user info parsed from ID token
    [BsonElement("userId")]
    public string? UserId { get; set; }
    [BsonIgnoreIfNull]
    [BsonElement("email")]
    public string? Email { get; set; }
    [BsonIgnoreIfNull]
    [BsonElement("givenName")]
    public string? GivenName { get; set; }
    [BsonIgnoreIfNull]
    [BsonElement("familyName")]
    public string? FamilyName { get; set; }

    [BsonElement("tokenType")]
    public string TokenType { get; set; } = "Bearer";

    [BsonElement("scope")]
    public string? Scope { get; set; }

    [BsonElement("createdAt")]
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    [BsonElement("updatedAt")]
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    // Computed helpers
    [BsonIgnore]
    public bool IsAccessTokenExpired => DateTime.UtcNow >= AccessTokenExpiry;

    [BsonIgnore]
    public bool IsRefreshTokenExpired => DateTime.UtcNow >= RefreshTokenExpiry;
}