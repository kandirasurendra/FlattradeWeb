using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using System.Web;
using OtpNet;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;
using Microsoft.Extensions.Logging;

namespace FlattradeWeb
{
    public class AuthService
    {
        private static readonly string Host = "https://auth.flattrade.in";
        private static readonly string ApiHost = "https://authapi.flattrade.in";

        private static readonly Dictionary<string, string> Routes = new Dictionary<string, string>
        {
            ["session"] = $"{ApiHost}/auth/session",
            ["ftauth"] = $"{ApiHost}/ftauth",
            ["apitoken"] = $"{ApiHost}/trade/apitoken"
        };

        private static readonly Dictionary<string, string> DefaultHeaders = new Dictionary<string, string>
        {
            ["Accept"] = "application/json",
            ["Accept-Language"] = "en-US,en;q=0.5",
            ["Host"] = "authapi.flattrade.in",
            ["Origin"] = Host,
            ["Referer"] = $"{Host}/"
        };

        private readonly HttpClient _httpClient;
        private readonly ILogger<AuthService> _logger;

        public AuthService(HttpClient httpClient, ILogger<AuthService> logger = null)
        {
            _httpClient = httpClient;
            _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<AuthService>.Instance;

            // Set default headers
            foreach (var header in DefaultHeaders)
            {
                if (!_httpClient.DefaultRequestHeaders.Contains(header.Key))
                    _httpClient.DefaultRequestHeaders.Add(header.Key, header.Value);
            }
        }

        private static string EncodeItem(string item)
        {
            using var sha256 = SHA256.Create();
            var bytes = Encoding.UTF8.GetBytes(item);
            var hash = sha256.ComputeHash(bytes);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }

        public async Task<string> GetAuthCodeAsync(string user, string password, string totpKey, string apiKey, string apiSecret)
        {
            // Step 1: Get session id (sid)
            var sessionResponse = await _httpClient.PostAsync(Routes["session"], null);
            if (!sessionResponse.IsSuccessStatusCode)
            {
                var errorText = await sessionResponse.Content.ReadAsStringAsync();
                _logger.LogWarning("Session request failed: {Error}", errorText);
                return null;
            }

            var sid = await sessionResponse.Content.ReadAsStringAsync();

            // Step 2: Post to ftauth
            var totp = new Totp(Base32Encoding.ToBytes(totpKey));
            var panDob = totp.ComputeTotp();

            var ftauthPayload = new
            {
                UserName = user,
                Password = EncodeItem(password),
                App = "",
                ClientID = "",
                Key = "",
                APIKey = apiKey,
                PAN_DOB = panDob,
                Sid = sid
            };

            var ftauthContent = new StringContent(JsonSerializer.Serialize(ftauthPayload), Encoding.UTF8, "application/json");
            var ftauthResponse = await _httpClient.PostAsync(Routes["ftauth"], ftauthContent);

            if (!ftauthResponse.IsSuccessStatusCode)
            {
                var errorJson = await ftauthResponse.Content.ReadAsStringAsync();
                _logger.LogWarning("Ftauth request failed: {Error}", errorJson);
                return null;
            }

            var ftauthJson = await ftauthResponse.Content.ReadAsStringAsync();
            using var ftauthDoc = JsonDocument.Parse(ftauthJson);
            if (!ftauthDoc.RootElement.TryGetProperty("RedirectURL", out var redirectUrlElement))
            {
                _logger.LogWarning("RedirectURL not found in ftauth response");
                return null;
            }

            var redirectUrl = redirectUrlElement.GetString();
            if (string.IsNullOrEmpty(redirectUrl))
            {
                _logger.LogWarning("RedirectURL is empty");
                return null;
            }

            // Parse query params from redirect URL
            var uri = new Uri(redirectUrl);
            var queryParams = HttpUtility.ParseQueryString(uri.Query);
            var code = queryParams["code"];
            if (string.IsNullOrEmpty(code))
            {
                _logger.LogWarning("Code parameter not found in redirect URL");
                return null;
            }

            _logger.LogInformation("Received code: {Code}", code);

            // Step 3: Post to apitoken
            var apiSecretEncoded = EncodeItem($"{apiKey}{code}{apiSecret}");
            var apiTokenPayload = new
            {
                api_key = apiKey,
                request_code = code,
                api_secret = apiSecretEncoded
            };

            var apiTokenContent = new StringContent(JsonSerializer.Serialize(apiTokenPayload), Encoding.UTF8, "application/json");
            var apiTokenResponse = await _httpClient.PostAsync(Routes["apitoken"], apiTokenContent);

            if (!apiTokenResponse.IsSuccessStatusCode)
            {
                var errorJson = await apiTokenResponse.Content.ReadAsStringAsync();
                _logger.LogWarning("ApiToken request failed: {Error}", errorJson);
                return null;
            }

            var apiTokenJson = await apiTokenResponse.Content.ReadAsStringAsync();
            using var apiTokenDoc = JsonDocument.Parse(apiTokenJson);
            if (!apiTokenDoc.RootElement.TryGetProperty("token", out var tokenElement))
            {
                _logger.LogWarning("Token not found in apitoken response");
                return null;
            }

            return tokenElement.GetString();
        }
        
    }
}
