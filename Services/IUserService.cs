using QuickBooksOAuth.Api.DTOs;
using QuickBooksOAuth.Api.Models;

namespace QuickBooksOAuth.Api.Services;

public interface IUserService
{
    Task<AuthResponseDto> RegisterAsync(RegisterDto dto);
    Task<AuthResponseDto> LoginAsync(LoginDto dto);
    Task<AuthResponseDto> RefreshJwtAsync(string refreshToken);
    Task LogoutAsync(string userId);
    Task<AppUser?> GetByIdAsync(string userId);
    Task LinkRealmAsync(string userId, string realmId);
}