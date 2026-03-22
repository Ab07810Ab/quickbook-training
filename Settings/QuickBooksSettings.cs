namespace QuickBooksOAuth.Api.Settings;

public class QuickBooksSettings
{
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;
    public string RedirectUri { get; set; } = string.Empty;
    public string Environment { get; set; } = "sandbox";
    public string Scopes { get; set; } = string.Empty;

    public string AuthorizationEndpoint => Environment == "production"
        ? "https://appcenter.intuit.com/connect/oauth2"
        : "https://appcenter.intuit.com/connect/oauth2";

    public string TokenEndpoint =>
        "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer";

    public string RevokeEndpoint =>
        "https://developer.api.intuit.com/v2/oauth2/tokens/revoke";

    public string UserInfoEndpoint =>
        "https://sandbox-accounts.platform.intuit.com/v1/openid_connect/userinfo";
}