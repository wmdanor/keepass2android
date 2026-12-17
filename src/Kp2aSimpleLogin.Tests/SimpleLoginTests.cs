using System.Net;
using System.Text;
using Kp2aSimpleLogin;
using Xunit;

namespace Kp2aSimpleLogin.Tests;

public class SimpleLoginUrlValidatorTests
{
  [Theory]
  [InlineData(null, "https://app.simplelogin.io/")]
  [InlineData("", "https://app.simplelogin.io/")]
  [InlineData("https://app.simplelogin.io/", "https://app.simplelogin.io/")]
  [InlineData("https://sl.example.org/subpath/", "https://sl.example.org/subpath")]
  [InlineData("https://sl.example.org:8443", "https://sl.example.org:8443/")]
  public void TryValidateInstanceUrl_AcceptsValidHttpsUrls(string? input, string expected)
  {
    Assert.True(SimpleLoginUrlValidator.TryValidateInstanceUrl(input, out Uri? uri, out string? error), error);
    Assert.NotNull(uri);
    Assert.Equal(expected, uri!.AbsoluteUri);
  }

  [Theory]
  [InlineData("http://app.simplelogin.io")]
  [InlineData("http://localhost:7777")]
  [InlineData("file:///etc/passwd")]
  [InlineData("javascript:alert(1)")]
  [InlineData("https://user:pass@app.simplelogin.io")]
  [InlineData("https://app.simplelogin.io?foo=bar")]
  [InlineData("https://app.simplelogin.io#frag")]
  [InlineData("not a url")]
  [InlineData("https://app.simplelogin.io\r\nX-Injected: 1")]
  public void TryValidateInstanceUrl_RejectsInsecureOrMalformedUrls(string input)
  {
    Assert.False(SimpleLoginUrlValidator.TryValidateInstanceUrl(input, out _, out string? error));
    Assert.False(string.IsNullOrWhiteSpace(error));
  }

  [Theory]
  [InlineData("https://accounts.github.com/login", "accounts.github.com")]
  [InlineData("github.com/settings", "github.com")]
  [InlineData("http://WWW.Example.CO.UK/path", "www.example.co.uk")]
  [InlineData("androidapp://com.example.app", null)]
  [InlineData("cmd://echo hi", null)]
  [InlineData("", null)]
  public void ExtractHostname_WorksAsExpected(string input, string? expected)
  {
    Assert.Equal(expected, SimpleLoginUrlValidator.ExtractHostname(input));
  }

  [Theory]
  [InlineData("accounts.github.com", "github")]
  [InlineData("www.bbc.co.uk", "bbc")]
  [InlineData("example.com", "example")]
  public void SuggestPrefixFromHostname_ExtractsCleanLabel(string host, string expected)
  {
    Assert.Equal(expected, SimpleLoginUrlValidator.SuggestPrefixFromHostname(host));
  }
}

public class SimpleLoginNoteAndMetadataTests
{
  [Fact]
  public void BuildAndParseNote_RoundTripsWithKp2aAndKeepassXcHeaders()
  {
    var meta = new SimpleLoginNoteMetadata
    {
      Title = "GitHub Account",
      Url = "https://github.com",
      Vault = "Personal",
      Group = "Root/Dev",
      EntryUuid = "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      UserNote = "Main dev login\nLine 2"
    };

    string built = SimpleLoginNoteHelper.BuildNote(meta);
    Assert.Contains("[KeePass2Android]", built);
    Assert.Contains("Entry-UUID: A1B2C3D4E5F60718293A4B5C6D7E8F90", built);
    Assert.Contains("---\nMain dev login\nLine 2", built);

    Assert.True(SimpleLoginNoteHelper.TryParseNote(built, out var parsed));
    Assert.NotNull(parsed);
    Assert.Equal("GitHub Account", parsed!.Title);
    Assert.Equal("https://github.com", parsed.Url);
    Assert.Equal("Personal", parsed.Vault);
    Assert.Equal("Root/Dev", parsed.Group);
    Assert.Equal("A1B2C3D4E5F60718293A4B5C6D7E8F90", parsed.EntryUuid);
    Assert.Equal("Main dev login\nLine 2", parsed.UserNote);

    // Must parse KeePassXC header interchangeably
    string xcNote = built.Replace("[KeePass2Android]", "[KeePassXC]");
    Assert.True(SimpleLoginNoteHelper.TryParseNote(xcNote, out var xcParsed));
    Assert.Equal("[KeePassXC]", xcParsed!.Header);
    Assert.Equal("A1B2C3D4E5F60718293A4B5C6D7E8F90", xcParsed.EntryUuid);
  }

  [Fact]
  public void BuildNote_RespectsPrivacyToggles()
  {
    var meta = new SimpleLoginNoteMetadata
    {
      Title = "Bank",
      Url = "https://bank.example",
      Vault = "SecretVault",
      Group = "Finance/Private",
      EntryUuid = "11112222333344445555666677778888"
    };
    var opts = new SimpleLoginNoteOptions
    {
      IncludeTitle = true,
      IncludeUrl = false,
      IncludeVault = false,
      IncludeGroup = false,
      IncludeEntryUuid = true
    };

    string note = SimpleLoginNoteHelper.BuildNote(meta, opts);
    Assert.Contains("Title: Bank", note);
    Assert.Contains("Entry-UUID: 11112222333344445555666677778888", note);
    Assert.DoesNotContain("SecretVault", note);
    Assert.DoesNotContain("Finance/Private", note);
    Assert.DoesNotContain("bank.example", note);
  }

  [Fact]
  public void VaultConfig_RoundTripsCustomDataWithoutStoringSecrets()
  {
    var store = new Dictionary<string, string>(StringComparer.Ordinal);
    var cfg = new SimpleLoginVaultConfig
    {
      CredentialEntryUuid = "{a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90}",
      ApiKeyFieldName = "SimpleLogin_API_Key",
      InstanceUrlOverride = "https://sl.selfhosted.example",
      DefaultCreationMode = SimpleLoginCreationMode.Random,
      DefaultRandomMode = SimpleLoginRandomMode.Uuid,
      DefaultSuffix = ".abcde@simplelogin.com",
      DefaultMailboxIds = new List<int> { 7, 12, 7 },
      PrefixSource = SimpleLoginPrefixSource.Title,
      NoteOptions = new SimpleLoginNoteOptions { IncludeVault = false, IncludeGroup = false }
    };

    SimpleLoginMetadata.WriteConfig(cfg, (k, v) =>
    {
      if (v == null) store.Remove(k);
      else store[k] = v;
    });

    var restored = SimpleLoginMetadata.ReadConfig(k => store.TryGetValue(k, out var v) ? v : null);
    Assert.Equal("A1B2C3D4E5F60718293A4B5C6D7E8F90", restored.CredentialEntryUuid);
    Assert.Equal("SimpleLogin_API_Key", restored.ApiKeyFieldName);
    Assert.Equal("https://sl.selfhosted.example", restored.InstanceUrlOverride);
    Assert.Equal(SimpleLoginCreationMode.Random, restored.DefaultCreationMode);
    Assert.Equal(SimpleLoginRandomMode.Uuid, restored.DefaultRandomMode);
    Assert.Equal(".abcde@simplelogin.com", restored.DefaultSuffix);
    Assert.Equal(new[] { 7, 12 }, restored.DefaultMailboxIds);
    Assert.Equal(SimpleLoginPrefixSource.Title, restored.PrefixSource);
    Assert.False(restored.NoteOptions.IncludeVault);
    Assert.False(restored.NoteOptions.IncludeGroup);
    Assert.True(restored.NoteOptions.IncludeEntryUuid);
  }

  [Fact]
  public void DetectApiKeyFieldName_PrefersDedicatedApiKeyFieldOverPassword()
  {
    var fields = new Dictionary<string, string>
    {
      ["Password"] = "account-login-password",
      ["API Key"] = "sl-api-key-value"
    };
    Assert.Equal("API Key", SimpleLoginMetadata.DetectApiKeyFieldName(fields));

    var passwordOnly = new Dictionary<string, string>
    {
      ["Password"] = "sl-api-key-value"
    };
    Assert.Equal("Password", SimpleLoginMetadata.DetectApiKeyFieldName(passwordOnly));
  }
}

public class SimpleLoginClientTests
{
  private sealed class MockHttpHandler : HttpMessageHandler
  {
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
    public List<HttpRequestMessage> Requests { get; } = new();
    public List<string> RequestBodies { get; } = new();

    public MockHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
    {
      _responder = responder;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
      Requests.Add(request);
      RequestBodies.Add(request.Content != null ? await request.Content.ReadAsStringAsync(cancellationToken) : string.Empty);
      return _responder(request);
    }
  }

  private static HttpResponseMessage JsonResponse(HttpStatusCode code, string json) =>
      new HttpResponseMessage(code)
      {
        Content = new StringContent(json, Encoding.UTF8, "application/json")
      };

  [Fact]
  public void Constructor_RejectsHttpUrl()
  {
    Assert.Throws<ArgumentException>(() => new SimpleLoginClient("http://app.simplelogin.io", "key123"));
  }

  [Fact]
  public async Task Send_BlocksRedirectsToPreventApiKeyLeak()
  {
    var handler = new MockHttpHandler(_ =>
    {
      var resp = new HttpResponseMessage(HttpStatusCode.Found);
      resp.Headers.Location = new Uri("https://evil.example/steal");
      return resp;
    });

    using var client = new SimpleLoginClient("https://app.simplelogin.io", "test-api-key", handler);
    var ex = await Assert.ThrowsAsync<SimpleLoginApiException>(() => client.GetMailboxesAsync());
    Assert.Equal(302, ex.StatusCode);
    Assert.Contains("redirect", ex.Message, StringComparison.OrdinalIgnoreCase);
  }

  [Fact]
  public async Task Send_EnforcesMaxResponseSize()
  {
    var handler = new MockHttpHandler(_ => JsonResponse(HttpStatusCode.OK, "{\"mailboxes\":\"" + new string('a', 2048) + "\"}"));
    using var client = new SimpleLoginClient("https://app.simplelogin.io", "test-api-key", handler, maxResponseBytes: 256);

    var ex = await Assert.ThrowsAsync<SimpleLoginApiException>(() => client.GetMailboxesAsync());
    Assert.Contains("maximum allowed size", ex.Message, StringComparison.OrdinalIgnoreCase);
  }

  [Fact]
  public async Task Send_ParsesRateLimit429AndApiErrors()
  {
    var handler = new MockHttpHandler(_ =>
    {
      var resp = JsonResponse((HttpStatusCode)429, "{\"error\":\"Too many requests\"}");
      resp.Headers.Add("Retry-After", "45");
      return resp;
    });

    using var client = new SimpleLoginClient("https://app.simplelogin.io", "test-api-key", handler);
    var ex = await Assert.ThrowsAsync<SimpleLoginApiException>(() => client.GetAliasOptionsAsync("github.com"));
    Assert.True(ex.IsRateLimited);
    Assert.Equal(45, ex.RetryAfterSeconds);
    Assert.Equal("Too many requests", ex.Message);
  }

  [Fact]
  public async Task GetAliasOptionsAndCreateCustomAlias_SendsAuthHeaderAndParsesResponses()
  {
    var handler = new MockHttpHandler(req =>
    {
      Assert.True(req.Headers.TryGetValues("Authentication", out var authVals));
      Assert.Equal("my-secret-key", authVals!.Single());

      if (req.Method == HttpMethod.Get && req.RequestUri!.PathAndQuery == "/api/v5/alias/options?hostname=github.com")
      {
        return JsonResponse(HttpStatusCode.OK, """
        {
          "can_create": true,
          "prefix_suggestion": "github",
          "suffixes": [
            { "suffix": ".12345@simplelogin.com", "signed_suffix": ".12345@simplelogin.com.sig", "is_custom": false, "is_premium": false }
          ],
          "recommendation": { "alias": "github.old@simplelogin.com", "hostname": "github.com" }
        }
        """);
      }

      if (req.Method == HttpMethod.Post && req.RequestUri!.PathAndQuery == "/api/v3/alias/custom/new?hostname=github.com")
      {
        return JsonResponse(HttpStatusCode.Created, """
        {
          "id": 42,
          "email": "github.12345@simplelogin.com",
          "enabled": true,
          "pinned": false,
          "disable_pgp": false,
          "note": "[KeePass2Android]\nTitle: GitHub",
          "mailboxes": [{ "id": 7, "email": "me@proton.me" }]
        }
        """);
      }

      return JsonResponse(HttpStatusCode.NotFound, "{\"error\":\"Unexpected route\"}");
    });

    using var client = new SimpleLoginClient("https://app.simplelogin.io", "my-secret-key", handler);

    var opts = await client.GetAliasOptionsAsync("github.com");
    Assert.True(opts.CanCreate);
    Assert.Equal("github", opts.PrefixSuggestion);
    Assert.Single(opts.Suffixes);
    Assert.Equal("github.old@simplelogin.com", opts.Recommendation?.Alias);

    var alias = await client.CreateCustomAliasAsync(new CreateCustomAliasRequest
    {
      AliasPrefix = "github",
      SignedSuffix = ".12345@simplelogin.com.sig",
      MailboxIds = new List<int> { 7 },
      Note = "[KeePass2Android]\nTitle: GitHub"
    }, "github.com");

    Assert.Equal(42, alias.Id);
    Assert.Equal("github.12345@simplelogin.com", alias.Email);
    Assert.True(alias.Enabled);
  }

  [Fact]
  public async Task AliasLifecycleAndContacts_AllEndpointsWork()
  {
    var handler = new MockHttpHandler(req =>
    {
      string pq = req.RequestUri!.PathAndQuery;
      if (req.Method == HttpMethod.Post && pq == "/api/alias/random/new?mode=uuid&hostname=example.com")
        return JsonResponse(HttpStatusCode.Created, "{\"id\":99,\"email\":\"rand@sl.test\",\"enabled\":true}");
      if (req.Method == HttpMethod.Post && pq == "/api/v2/aliases?page_id=0&pinned=true")
        return JsonResponse(HttpStatusCode.OK, "{\"aliases\":[{\"id\":99,\"email\":\"rand@sl.test\",\"enabled\":true,\"pinned\":true}]}");
      if (req.Method == HttpMethod.Post && pq == "/api/aliases/99/toggle")
        return JsonResponse(HttpStatusCode.OK, "{\"enabled\":false}");
      if (req.Method == HttpMethod.Patch && pq == "/api/aliases/99")
        return JsonResponse(HttpStatusCode.OK, "{\"ok\":true}");
      if (req.Method == HttpMethod.Get && pq == "/api/aliases/99/activities?page_id=0")
        return JsonResponse(HttpStatusCode.OK, "{\"activities\":[{\"action\":\"forward\",\"from\":\"a@b.com\",\"to\":\"me@x.com\",\"timestamp\":1700000000}]}");
      if (req.Method == HttpMethod.Post && pq == "/api/aliases/99/contacts")
        return JsonResponse(HttpStatusCode.Created, "{\"id\":5,\"contact\":\"support@example.com\",\"reverse_alias\":\"ra+1@sl.test\",\"reverse_alias_address\":\"ra+1@sl.test\",\"block_forward\":false}");
      if (req.Method == HttpMethod.Post && pq == "/api/contacts/5/toggle")
        return JsonResponse(HttpStatusCode.OK, "{\"block_forward\":true}");
      if (req.Method == HttpMethod.Delete && pq == "/api/contacts/5")
        return JsonResponse(HttpStatusCode.OK, "{\"deleted\":true}");
      if (req.Method == HttpMethod.Delete && pq == "/api/aliases/99")
        return JsonResponse(HttpStatusCode.OK, "{\"deleted\":true}");

      return JsonResponse(HttpStatusCode.BadRequest, $"{{\"error\":\"Unhandled {req.Method} {pq}\"}}");
    });

    using var client = new SimpleLoginClient("https://app.simplelogin.io", "key", handler);

    var created = await client.CreateRandomAliasAsync(SimpleLoginRandomMode.Uuid, "example.com", "note");
    Assert.Equal(99, created.Id);

    var listed = await client.ListAliasesAsync(0, "rand", SimpleLoginAliasListFilter.Pinned);
    Assert.Single(listed);

    Assert.False(await client.ToggleAliasAsync(99));
    await client.UpdateAliasAsync(99, new UpdateAliasRequest { Pinned = true, Name = "Example" });

    var acts = await client.GetAliasActivitiesAsync(99);
    Assert.Single(acts);
    Assert.Equal("forward", acts[0].Action);

    var contact = await client.CreateAliasContactAsync(99, "support@example.com");
    Assert.Equal("ra+1@sl.test", contact.ReverseAliasAddress);
    Assert.True(await client.ToggleContactAsync(5));
    await client.DeleteContactAsync(5);
    await client.DeleteAliasAsync(99);
  }
}
