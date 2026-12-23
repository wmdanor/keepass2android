#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using keepass2android;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class SaveLoginTests
  {
    private static readonly PublicSuffixList PublicSuffixes = LoadPublicSuffixes();

    private static PublicSuffixList LoadPublicSuffixes()
    {
      using var reader = new StreamReader(Path.Combine(AppContext.BaseDirectory, "Assets", "publicsuffix.txt"));
      return new PublicSuffixList(reader);
    }

    private static bool IsSameSite(string query, string key, string value) =>
      EntryLinkMatcher.IsSameSiteOrApp(query, new Dictionary<string, string> { [key] = value }, PublicSuffixes);

    private static SavedLogin Saved(string user, string password, bool canUpdate = true) =>
      new SavedLogin { UserName = user, Password = password, CanUpdatePassword = canUpdate };

    [Theory]
    [InlineData("account.proton.me", "https://mail.proton.me/u/1/inbox")]
    [InlineData("https://account.proton.me", "proton.me")]
    [InlineData("proton.me", "https://mail.proton.me")]
    [InlineData("login.shop.co.uk", "https://www.shop.co.uk")]
    public void OtherSubdomainIsTheSameSite(string query, string saved)
    {
      Assert.True(IsSameSite(query, "URL", saved));
    }

    [Theory]
    [InlineData("bob.github.io", "https://alice.github.io")]
    [InlineData("evil.co.uk", "https://shop.co.uk")]
    [InlineData("notproton.me", "https://proton.me")]
    [InlineData("10.0.0.1", "http://20.0.0.1")]
    [InlineData("10.0.0.1", "http://10.0.0.2")]
    [InlineData("router", "http://nas")]
    [InlineData("com", "https://example.com")]
    [InlineData("", "")]
    public void OtherOwnerIsNotTheSameSite(string query, string saved)
    {
      Assert.False(IsSameSite(query, "URL", saved));
    }

    [Fact]
    public void AppsMatchOnlyThemselves()
    {
      Assert.True(IsSameSite("androidapp://me.proton.mail", "AndroidApp1", "androidapp://me.proton.mail"));
      Assert.False(IsSameSite("androidapp://me.proton.mail", "AndroidApp1", "androidapp://me.proton.calendar"));
      Assert.False(IsSameSite("mail.proton.me", "AndroidApp1", "androidapp://account.proton.me"));
      Assert.False(IsSameSite("mail.proton.me", "Notes", "https://proton.me"));
    }

    [Fact]
    public void SuggestionsStayStricterThanTheSaveCheck()
    {
      var fields = new Dictionary<string, string> { ["URL"] = "https://mail.proton.me" };
      Assert.True(EntryLinkMatcher.IsSameSiteOrApp("account.proton.me", fields, PublicSuffixes));
      Assert.Equal(0, EntryLinkMatcher.GetMatchScore("account.proton.me", fields, PublicSuffixes));
    }

    [Theory]
    [InlineData("a.b.proton.me", "proton.me")]
    [InlineData("proton.me", "proton.me")]
    [InlineData("a.shop.co.uk", "shop.co.uk")]
    [InlineData("x.alice.github.io", "alice.github.io")]
    [InlineData("host.example.unknowntld", "example.unknowntld")]
    [InlineData("a.www.ck", "www.ck")] // !www.ck
    [InlineData("co.uk", null)]
    [InlineData("me", null)]
    [InlineData("localhost", null)]
    [InlineData("192.168.1.10", null)]
    public void RegistrableDomain(string host, string? expected)
    {
      Assert.Equal(expected, PublicSuffixes.GetRegistrableDomain(host));
    }

    [Theory]
    [InlineData("igor", "secret")]
    [InlineData(" Igor ", "secret")]
    [InlineData("", "secret")] // asked for on another screen
    [InlineData("igor", "")]
    public void ExistingLoginIsRecognized(string user, string password)
    {
      var plan = SaveLoginPlan.Create(user, password, new[] { Saved("other", "x"), Saved("igor", "secret") });
      Assert.Equal(SaveLoginAction.AlreadySaved, plan.Action);
      Assert.Equal(new[] { 1 }, plan.Entries);
    }

    [Fact]
    public void ChangedPasswordUpdatesOnlyTheSameUser()
    {
      var plan = SaveLoginPlan.Create("igor", "new", new[] { Saved("other", "x"), Saved("igor", "secret") });
      Assert.Equal(SaveLoginAction.UpdatePassword, plan.Action);
      Assert.Equal(new[] { 1 }, plan.Entries);
    }

    [Fact]
    public void ChangedPasswordWithoutUserLetsTheUserChoose()
    {
      var plan = SaveLoginPlan.Create(null, "new", new[] { Saved("a", "x"), Saved("b", "y") });
      Assert.Equal(SaveLoginAction.UpdatePassword, plan.Action);
      Assert.Equal(new[] { 0, 1 }, plan.Entries);
    }

    [Fact]
    public void NewLoginsAreCreated()
    {
      Assert.Equal(SaveLoginAction.CreateNew, SaveLoginPlan.Create("igor", "secret", Array.Empty<SavedLogin>()).Action);
      Assert.Equal(SaveLoginAction.CreateNew, SaveLoginPlan.Create("igor", "secret", new[] { Saved("other", "secret") }).Action);
      Assert.Equal(SaveLoginAction.CreateNew, SaveLoginPlan.Create("", "", new[] { Saved("igor", "secret") }).Action);
      Assert.Equal(SaveLoginAction.CreateNew, SaveLoginPlan.Create("igor", "SECRET", new[] { Saved("igor", "secret", canUpdate: false) }).Action);
    }
  }
}
