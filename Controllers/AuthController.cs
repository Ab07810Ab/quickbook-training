using System.Runtime.Intrinsics.X86;
using System.Security.Claims;
using DnsClient;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Win32;
using QuickBooksOAuth.Api.Services;

namespace QuickBooksOAuth.Api.Controllers;

[ApiController]
[Route("auth")]
public class AuthController : ControllerBase
{
    private readonly IQuickBooksAuthService _authService;
    private readonly IUserService _userService;
    private readonly ILogger<AuthController> _logger;
    private readonly IMemoryCache _cache;
    private const string StatePrefix = "QB_State_";
    private const string UserPrefix = "QB_User_";
    private const string CodePrefix = "QB_Code_";

    public AuthController(
        IQuickBooksAuthService authService,
        IUserService userService,
        ILogger<AuthController> logger,
        IMemoryCache cache)
    {
        _authService = authService;
        _userService = userService;
        _logger = logger;
        _cache = cache;
    }
    // ── Private: extract userId from JWT token string ──────────────────────
    private string? GetUserIdFromToken(string token)
    {
        try
        {
            var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
            var jwt = handler.ReadJwtToken(token);

            return jwt.Claims.FirstOrDefault(c => c.Type == "sub")?.Value
                ?? jwt.Claims.FirstOrDefault(c => c.Type == ClaimTypes.NameIdentifier)?.Value;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to parse token from query string.");
            return null;
        }
    }

    // ── GET /auth/connect ──────────────────────────────────────────────────
    // ── GET /auth/connect ──────────────────────────────────────────────────
    [HttpGet("connect")]
    public IActionResult Connect([FromQuery] string? token = null)
    {
        try
        {
            // Try JWT from Authorization header first
            var appUserId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                            ?? User.FindFirstValue("sub");

            // If not from header, try token passed as query param (for browser use)
            if (string.IsNullOrEmpty(appUserId) && !string.IsNullOrEmpty(token))
            {
                appUserId = GetUserIdFromToken(token);
                _logger.LogInformation(
                    "Resolved userId from query token: {UserId}", appUserId ?? "null");
            }

            var url = _authService.GetAuthorizationUrl(out var state);

            // Cache state for CSRF validation
            _cache.Set(StatePrefix + state, state, TimeSpan.FromMinutes(10));

            // Cache userId so Callback can link the realm after redirect
            if (!string.IsNullOrEmpty(appUserId))
            {
                _cache.Set(UserPrefix + state, appUserId, TimeSpan.FromMinutes(10));
                _logger.LogInformation(
                    "Stored userId {UserId} for state {State}", appUserId, state);
            }
            else
            {
                _logger.LogWarning("No userId found — realmId will not be linked to a user.");
            }

            return Redirect(url);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Connect failed");
            return StatusCode(500, new { message = ex.Message });
        }
    }

    // ── GET /auth/callback ─────────────────────────────────────────────────
    [HttpGet("callback")]
    public async Task<IActionResult> Callback(
        [FromQuery] string code,
        [FromQuery] string state,
        [FromQuery] string realmId,
        [FromQuery] string? error = null)
    {
        if (!string.IsNullOrEmpty(error))
            return BadRequest(new { error, message = "QuickBooks authorization denied." });

        _logger.LogInformation(
            "Callback — Code: {Code}, State: {State}, RealmId: {RealmId}",
            code, state, realmId);

        // Validate state
        var stateCacheKey = StatePrefix + state;
        if (!_cache.TryGetValue(stateCacheKey, out string? cachedState)
            || cachedState != state)
        {
            _logger.LogWarning("State mismatch. Received: {State}", state);
            return BadRequest(new
            {
                message = "Invalid state parameter. Possible CSRF attack."
            });
        }
        _cache.Remove(stateCacheKey);

        // Guard duplicate callback calls
        var codeCacheKey = CodePrefix + code;
        if (_cache.TryGetValue(codeCacheKey, out _))
        {
            _logger.LogWarning("Duplicate callback for code: {Code}", code);
            return BadRequest(new { message = "Authorization code already used." });
        }
        _cache.Set(codeCacheKey, true, TimeSpan.FromMinutes(5));

        // Retrieve userId stored during Connect
        _cache.TryGetValue(UserPrefix + state, out string? appUserId);
        _cache.Remove(UserPrefix + state);

        _logger.LogInformation(
            "Resolved appUserId from cache: {UserId}", appUserId ?? "null");

        try
        {
            var token = await _authService.ExchangeCodeForTokensAsync(
                code, realmId, appUserId);

            _logger.LogInformation("Tokens stored for realmId: {RealmId}", realmId);

            // Link realmId to the app user
            if (!string.IsNullOrEmpty(appUserId))
            {
                await _userService.LinkRealmAsync(appUserId, realmId);
                _logger.LogInformation(
                    "Linked realmId {RealmId} to userId {UserId}", realmId, appUserId);
            }

            return Ok(new
            {
                message = "QuickBooks connected successfully.",
                realmId = token.RealmId,
                email = token.Email,
                givenName = token.GivenName,
                expiresAt = token.AccessTokenExpiry,
                linkedTo = appUserId ?? "anonymous"
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Token exchange failed for realmId: {RealmId}", realmId);
            return StatusCode(500, new
            {
                message = "Token exchange failed.",
                detail = ex.Message
            });
        }
    }

    // ── POST /auth/refresh ─────────────────────────────────────────────────
    [Authorize]
    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh([FromQuery] string? realmId)
    {
        if (string.IsNullOrEmpty(realmId))
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                         ?? User.FindFirstValue("sub");
            if (!string.IsNullOrEmpty(userId))
            {
                var user = await _userService.GetByIdAsync(userId);
                realmId = user?.RealmId;
            }
        }

        if (string.IsNullOrEmpty(realmId))
            return BadRequest(new
            {
                message = "realmId is required or user has no linked QB account."
            });

        try
        {
            var token = await _authService.RefreshTokensAsync(realmId);
            return Ok(new
            {
                message = "QB tokens refreshed successfully.",
                realmId = token.RealmId,
                expiresAt = token.AccessTokenExpiry
            });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Token refresh failed for realmId: {RealmId}", realmId);
            return StatusCode(500, new
            {
                message = "Token refresh failed.",
                detail = ex.Message
            });
        }
    }

    // ── POST /auth/revoke ──────────────────────────────────────────────────
    [Authorize]
    [HttpPost("revoke")]
    public async Task<IActionResult> Revoke([FromQuery] string? realmId)
    {
        if (string.IsNullOrEmpty(realmId))
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                         ?? User.FindFirstValue("sub");
            if (!string.IsNullOrEmpty(userId))
            {
                var user = await _userService.GetByIdAsync(userId);
                realmId = user?.RealmId;
            }
        }

        if (string.IsNullOrEmpty(realmId))
            return BadRequest(new
            {
                message = "realmId is required or user has no linked QB account."
            });

        try
        {
            await _authService.RevokeTokensAsync(realmId);

            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                         ?? User.FindFirstValue("sub");
            if (!string.IsNullOrEmpty(userId))
                await _userService.LinkRealmAsync(userId, string.Empty);

            return Ok(new
            {
                message = "QB tokens revoked and connection removed.",
                realmId
            });
        }
        catch (InvalidOperationException ex)
        {
            return NotFound(new { message = ex.Message });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Revoke failed for realmId: {RealmId}", realmId);
            return StatusCode(500, new
            {
                message = "Revoke failed.",
                detail = ex.Message
            });
        }
    }

    // ── GET /auth/status ───────────────────────────────────────────────────
    [Authorize]
    [HttpGet("status")]
    public async Task<IActionResult> Status([FromQuery] string? realmId)
    {
        if (string.IsNullOrEmpty(realmId))
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                         ?? User.FindFirstValue("sub");
            if (!string.IsNullOrEmpty(userId))
            {
                var user = await _userService.GetByIdAsync(userId);
                realmId = user?.RealmId;
            }
        }

        if (string.IsNullOrEmpty(realmId))
            return BadRequest(new
            {
                message = "realmId is required or user has no linked QB account."
            });

        var token = await _authService.GetStoredTokenAsync(realmId);
        if (token is null)
            return NotFound(new
            {
                message = "No QB connection found for this realmId."
            });

        return Ok(new
        {
            realmId = token.RealmId,
            appUserId = token.AppUserId,
            email = token.Email,
            givenName = token.GivenName,
            accessTokenExpiry = token.AccessTokenExpiry,
            refreshTokenExpiry = token.RefreshTokenExpiry,
            isAccessTokenExpired = token.IsAccessTokenExpired,
            isRefreshTokenExpired = token.IsRefreshTokenExpired
        });
    }

    // ── DELETE /auth/disconnect ────────────────────────────────────────────
    [Authorize]
    [HttpDelete("disconnect")]
    public async Task<IActionResult> Disconnect()
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? User.FindFirstValue("sub");

        if (string.IsNullOrEmpty(userId))
            return Unauthorized();

        var user = await _userService.GetByIdAsync(userId);
        if (user?.RealmId is null or "")
            return NotFound(new { message = "No QB account linked to this user." });

        try
        {
            await _authService.RevokeTokensAsync(user.RealmId);
            await _userService.LinkRealmAsync(userId, string.Empty);
            return Ok(new { message = "QuickBooks disconnected successfully." });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Disconnect failed for userId: {UserId}", userId);
            return StatusCode(500, new
            {
                message = "Disconnect failed.",
                detail = ex.Message
            });
        }
    }
}


