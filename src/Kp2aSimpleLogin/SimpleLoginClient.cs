// This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Kp2aSimpleLogin
{
  /// <summary>
  /// Security-hardened SimpleLogin REST API client:
  /// - Explicitly enforces HTTPS via SimpleLoginUrlValidator
  /// - Disables automatic redirects (AllowAutoRedirect = false) so Authentication header cannot leak
  /// - Enforces request timeouts and bounded response payload sizes (2 MB)
  /// - Parses SimpleLogin error responses and HTTP 429 rate-limit headers cleanly
  /// </summary>
  public sealed class SimpleLoginClient : IDisposable
  {
    public const int DefaultMaxResponseBytes = 2 * 1024 * 1024;
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);

    private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
    {
      PropertyNameCaseInsensitive = true
    };

    private readonly Uri _baseUri;
    private readonly string _apiKey;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly int _maxResponseBytes;

    public SimpleLoginClient(
        string? instanceUrl,
        string apiKey,
        HttpMessageHandler? customHandler = null,
        TimeSpan? timeout = null,
        int maxResponseBytes = DefaultMaxResponseBytes)
    {
      _baseUri = SimpleLoginUrlValidator.ValidateInstanceUrlOrThrow(instanceUrl);
      if (string.IsNullOrWhiteSpace(apiKey))
        throw new ArgumentException("SimpleLogin API key is required.", nameof(apiKey));
      _apiKey = apiKey.Trim();
      _maxResponseBytes = maxResponseBytes > 0 ? maxResponseBytes : DefaultMaxResponseBytes;

      if (customHandler != null)
      {
        _httpClient = new HttpClient(customHandler, disposeHandler: false);
        _ownsHttpClient = true;
      }
      else
      {
        var handler = new HttpClientHandler
        {
          AllowAutoRedirect = false
        };
        _httpClient = new HttpClient(handler, disposeHandler: true);
        _ownsHttpClient = true;
      }

      _httpClient.Timeout = timeout ?? DefaultTimeout;
    }

    public Uri BaseUri => _baseUri;

    public Task<SimpleLoginAliasOptions> GetAliasOptionsAsync(string? hostname = null, CancellationToken ct = default)
    {
      string path = "/api/v5/alias/options";
      if (!string.IsNullOrWhiteSpace(hostname))
        path += "?hostname=" + Uri.EscapeDataString(hostname.Trim());
      return SendJsonAsync<SimpleLoginAliasOptions>(HttpMethod.Get, path, body: null, ct);
    }

    public async Task<List<SimpleLoginMailbox>> GetMailboxesAsync(CancellationToken ct = default)
    {
      var resp = await SendJsonAsync<SimpleLoginMailboxesResponse>(HttpMethod.Get, "/api/v2/mailboxes", body: null, ct).ConfigureAwait(false);
      return resp.Mailboxes ?? new List<SimpleLoginMailbox>();
    }

    public Task<List<SimpleLoginDomain>> GetDomainsAsync(CancellationToken ct = default) =>
        SendJsonAsync<List<SimpleLoginDomain>>(HttpMethod.Get, "/api/v2/setting/domains", body: null, ct);

    public Task<SimpleLoginAccountSettings> GetAccountSettingsAsync(CancellationToken ct = default) =>
        SendJsonAsync<SimpleLoginAccountSettings>(HttpMethod.Get, "/api/setting", body: null, ct);

    public Task<SimpleLoginAccountSettings> UpdateAccountSettingsAsync(UpdateAccountSettingsRequest request, CancellationToken ct = default) =>
        SendJsonAsync<SimpleLoginAccountSettings>(HttpMethod.Patch, "/api/setting", request, ct);

    public Task<SimpleLoginAlias> CreateCustomAliasAsync(
        CreateCustomAliasRequest request,
        string? hostname = null,
        CancellationToken ct = default)
    {
      string path = "/api/v3/alias/custom/new";
      if (!string.IsNullOrWhiteSpace(hostname))
        path += "?hostname=" + Uri.EscapeDataString(hostname.Trim());
      return SendJsonAsync<SimpleLoginAlias>(HttpMethod.Post, path, request, ct);
    }

    public Task<SimpleLoginAlias> CreateRandomAliasAsync(
        SimpleLoginRandomMode? mode = null,
        string? hostname = null,
        string? note = null,
        CancellationToken ct = default)
    {
      var queryParts = new List<string>();
      if (mode.HasValue)
        queryParts.Add("mode=" + (mode.Value == SimpleLoginRandomMode.Uuid ? "uuid" : "word"));
      if (!string.IsNullOrWhiteSpace(hostname))
        queryParts.Add("hostname=" + Uri.EscapeDataString(hostname.Trim()));

      string path = "/api/alias/random/new";
      if (queryParts.Count > 0)
        path += "?" + string.Join("&", queryParts);

      var body = new CreateRandomAliasRequest { Note = note };
      return SendJsonAsync<SimpleLoginAlias>(HttpMethod.Post, path, body, ct);
    }

    public async Task<List<SimpleLoginAlias>> ListAliasesAsync(
        int pageId = 0,
        string? query = null,
        SimpleLoginAliasListFilter filter = SimpleLoginAliasListFilter.All,
        CancellationToken ct = default)
    {
      var queryParts = new List<string> { "page_id=" + Math.Max(0, pageId).ToString(CultureInfo.InvariantCulture) };
      switch (filter)
      {
        case SimpleLoginAliasListFilter.Enabled:
          queryParts.Add("enabled=true");
          break;
        case SimpleLoginAliasListFilter.Disabled:
          queryParts.Add("disabled=true");
          break;
        case SimpleLoginAliasListFilter.Pinned:
          queryParts.Add("pinned=true");
          break;
      }

      string path = "/api/v2/aliases?" + string.Join("&", queryParts);
      object? body = string.IsNullOrWhiteSpace(query) ? null : new { query = query.Trim() };
      var resp = await SendJsonAsync<SimpleLoginAliasesResponse>(HttpMethod.Post, path, body ?? new { }, ct).ConfigureAwait(false);
      return resp.Aliases ?? new List<SimpleLoginAlias>();
    }

    public Task<SimpleLoginAlias> GetAliasAsync(int aliasId, CancellationToken ct = default) =>
        SendJsonAsync<SimpleLoginAlias>(HttpMethod.Get, $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}", body: null, ct);

    public async Task<bool> ToggleAliasAsync(int aliasId, CancellationToken ct = default)
    {
      var resp = await SendJsonAsync<SimpleLoginToggleResponse>(
          HttpMethod.Post,
          $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}/toggle",
          body: new { },
          ct).ConfigureAwait(false);
      return resp.Enabled;
    }

    public Task UpdateAliasAsync(int aliasId, UpdateAliasRequest request, CancellationToken ct = default) =>
        SendVoidAsync(HttpMethod.Patch, $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}", request, ct);

    public Task DeleteAliasAsync(int aliasId, CancellationToken ct = default) =>
        SendVoidAsync(HttpMethod.Delete, $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}", body: null, ct);

    public async Task<List<SimpleLoginActivity>> GetAliasActivitiesAsync(int aliasId, int pageId = 0, CancellationToken ct = default)
    {
      string path = $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}/activities?page_id={Math.Max(0, pageId).ToString(CultureInfo.InvariantCulture)}";
      var resp = await SendJsonAsync<SimpleLoginActivitiesResponse>(HttpMethod.Get, path, body: null, ct).ConfigureAwait(false);
      return resp.Activities ?? new List<SimpleLoginActivity>();
    }

    public async Task<List<SimpleLoginContact>> GetAliasContactsAsync(int aliasId, int pageId = 0, CancellationToken ct = default)
    {
      string path = $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}/contacts?page_id={Math.Max(0, pageId).ToString(CultureInfo.InvariantCulture)}";
      var resp = await SendJsonAsync<SimpleLoginContactsResponse>(HttpMethod.Get, path, body: null, ct).ConfigureAwait(false);
      return resp.Contacts ?? new List<SimpleLoginContact>();
    }

    public Task<SimpleLoginContact> CreateAliasContactAsync(int aliasId, string contactEmail, CancellationToken ct = default) =>
        SendJsonAsync<SimpleLoginContact>(
            HttpMethod.Post,
            $"/api/aliases/{aliasId.ToString(CultureInfo.InvariantCulture)}/contacts",
            new CreateContactRequest { Contact = contactEmail.Trim() },
            ct);

    public async Task<bool> ToggleContactAsync(int contactId, CancellationToken ct = default)
    {
      var resp = await SendJsonAsync<SimpleLoginContactToggleResponse>(
          HttpMethod.Post,
          $"/api/contacts/{contactId.ToString(CultureInfo.InvariantCulture)}/toggle",
          body: new { },
          ct).ConfigureAwait(false);
      return resp.BlockForward;
    }

    public Task DeleteContactAsync(int contactId, CancellationToken ct = default) =>
        SendVoidAsync(HttpMethod.Delete, $"/api/contacts/{contactId.ToString(CultureInfo.InvariantCulture)}", body: null, ct);

    private Uri BuildEndpointUri(string relativePath)
    {
      string baseStr = _baseUri.AbsoluteUri.TrimEnd('/');
      string rel = relativePath.StartsWith('/') ? relativePath : "/" + relativePath;
      return new Uri(baseStr + rel, UriKind.Absolute);
    }

    private async Task<T> SendJsonAsync<T>(HttpMethod method, string relativePath, object? body, CancellationToken ct)
    {
      string raw = await SendCoreAsync(method, relativePath, body, ct).ConfigureAwait(false);
      if (string.IsNullOrWhiteSpace(raw))
        throw new SimpleLoginApiException("SimpleLogin returned an empty response.", 502);

      try
      {
        var result = JsonSerializer.Deserialize<T>(raw, JsonOptions);
        if (result == null)
          throw new SimpleLoginApiException("SimpleLogin returned an unreadable JSON payload.", 502);
        return result;
      }
      catch (JsonException ex)
      {
        throw new SimpleLoginApiException("Invalid JSON response from SimpleLogin.", 502, inner: ex);
      }
    }

    private async Task SendVoidAsync(HttpMethod method, string relativePath, object? body, CancellationToken ct)
    {
      await SendCoreAsync(method, relativePath, body, ct).ConfigureAwait(false);
    }

    private async Task<string> SendCoreAsync(HttpMethod method, string relativePath, object? body, CancellationToken ct)
    {
      using var req = new HttpRequestMessage(method, BuildEndpointUri(relativePath));
      req.Headers.TryAddWithoutValidation("Authentication", _apiKey);
      req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

      if (body != null)
      {
        string json = JsonSerializer.Serialize(body, JsonOptions);
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
      }

      using HttpResponseMessage resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
      int statusCode = (int)resp.StatusCode;

      if (statusCode >= 300 && statusCode <= 399)
      {
        throw new SimpleLoginApiException(
            $"SimpleLogin server returned an unexpected redirect (HTTP {statusCode}). Redirects are blocked to protect your API key.",
            statusCode);
      }

      string payload = await ReadBoundedStringAsync(resp, ct).ConfigureAwait(false);

      if (!resp.IsSuccessStatusCode)
      {
        int? retryAfter = ParseRetryAfterSeconds(resp);
        string errMsg = ExtractErrorMessage(payload, statusCode, retryAfter);
        throw new SimpleLoginApiException(errMsg, statusCode, retryAfter);
      }

      return payload;
    }

    private async Task<string> ReadBoundedStringAsync(HttpResponseMessage resp, CancellationToken ct)
    {
      if (resp.Content == null)
        return string.Empty;

      if (resp.Content.Headers.ContentLength.HasValue && resp.Content.Headers.ContentLength.Value > _maxResponseBytes)
      {
        throw new SimpleLoginApiException(
            $"SimpleLogin response exceeded maximum allowed size ({_maxResponseBytes} bytes).",
            (int)resp.StatusCode);
      }

      using Stream stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
      using var ms = new MemoryStream();
      byte[] buffer = new byte[8192];
      int total = 0;
      int read;
      while ((read = await stream.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) > 0)
      {
        total += read;
        if (total > _maxResponseBytes)
        {
          throw new SimpleLoginApiException(
              $"SimpleLogin response exceeded maximum allowed size ({_maxResponseBytes} bytes).",
              (int)resp.StatusCode);
        }
        ms.Write(buffer, 0, read);
      }

      return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static int? ParseRetryAfterSeconds(HttpResponseMessage resp)
    {
      var retry = resp.Headers.RetryAfter;
      if (retry == null)
        return null;
      if (retry.Delta.HasValue)
        return Math.Max(1, (int)Math.Ceiling(retry.Delta.Value.TotalSeconds));
      if (retry.Date.HasValue)
        return Math.Max(1, (int)Math.Ceiling((retry.Date.Value - DateTimeOffset.UtcNow).TotalSeconds));
      return null;
    }

    private static string ExtractErrorMessage(string payload, int statusCode, int? retryAfterSeconds)
    {
      if (!string.IsNullOrWhiteSpace(payload))
      {
        try
        {
          using var doc = JsonDocument.Parse(payload);
          if (doc.RootElement.ValueKind == JsonValueKind.Object)
          {
            if (doc.RootElement.TryGetProperty("error", out var errProp) && errProp.ValueKind == JsonValueKind.String)
            {
              string? errStr = errProp.GetString();
              if (!string.IsNullOrWhiteSpace(errStr))
                return errStr.Trim();
            }
            if (doc.RootElement.TryGetProperty("message", out var msgProp) && msgProp.ValueKind == JsonValueKind.String)
            {
              string? msgStr = msgProp.GetString();
              if (!string.IsNullOrWhiteSpace(msgStr))
                return msgStr.Trim();
            }
          }
        }
        catch
        {
        }
      }

      if (statusCode == 401)
        return "SimpleLogin rejected the API key (HTTP 401). Check your linked credential entry.";
      if (statusCode == 429)
      {
        return retryAfterSeconds.HasValue
            ? $"SimpleLogin rate limit reached (HTTP 429). Retry after {retryAfterSeconds.Value}s."
            : "SimpleLogin rate limit reached (HTTP 429). Please wait and try again.";
      }

      return $"SimpleLogin request failed (HTTP {statusCode}).";
    }

    public void Dispose()
    {
      if (_ownsHttpClient)
        _httpClient.Dispose();
    }
  }
}
