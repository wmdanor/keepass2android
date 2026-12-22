using System.Collections.Generic;
using keepass2android;
using Xunit;

namespace Kp2aModern.Tests
{
  public class EntryLinkMatcherTests
  {
    private static int Score(string query, string key, string value) =>
      EntryLinkMatcher.GetMatchScore(query, new Dictionary<string, string> { [key] = value });

    [Theory]
    // The visited domain is only a part of the saved one
    [InlineData("le.com", "https://google.com")]
    [InlineData("le.com", "https://www.apple.com/account")]
    [InlineData("oogle.com", "google.com")]
    // The saved domain is only a part of the visited one
    [InlineData("notgoogle.com", "https://google.com")]
    [InlineData("google.com.evil.example", "https://google.com")]
    [InlineData("google.com-login.example", "https://google.com")]
    // The visited domain appears outside of the saved host
    [InlineData("evil.example", "https://google.com/?next=evil.example")]
    [InlineData("evil.example", "https://evil.example@google.com/")]
    [InlineData("google.com", "https://evil.example\\@google.com/")]
    [InlineData("google.com", "https://evil.example?@google.com/")]
    // A saved subdomain isn't valid for its parent or for a sibling
    [InlineData("google.com", "https://accounts.google.com")]
    [InlineData("mallory.github.io", "https://alice.github.io")]
    // Too short to be a parent domain
    [InlineData("google.com", "com")]
    [InlineData("evil.localhost", "localhost")]
    [InlineData("com", "https://google.com")]
    [InlineData("", "https://google.com")]
    [InlineData("google.com", "")]
    [InlineData("https://", "https://")]
    public void WebsiteDoesNotMatchOtherHosts(string query, string saved)
    {
      Assert.Equal(0, Score(query, "URL", saved));
      Assert.Equal(0, Score(query, "KP2A_URL_1", saved));
    }

    [Theory]
    [InlineData("google.com", "https://google.com")]
    [InlineData("google.com", "google.com/login")]
    [InlineData("google.com", "https://www.google.com/")]
    [InlineData("www.google.com", "https://google.com")]
    [InlineData("accounts.google.com", "https://google.com")]
    [InlineData("https://accounts.google.com/signin?x=1", "google.com")]
    [InlineData("GOOGLE.com", "https://Google.Com.")]
    [InlineData("example.com", "https://user:pw@example.com:8443/path")]
    [InlineData("https://192.168.1.1", "http://192.168.1.1:8080/admin")]
    [InlineData("localhost", "http://localhost:3000")]
    [InlineData("https://[2001:db8::1]/", "https://[2001:db8:0::1]:443/")]
    [InlineData("xn--mnchen-3ya.de", "https://münchen.de")]
    public void WebsiteMatchesSameHostAndSubdomains(string query, string saved)
    {
      Assert.True(Score(query, "URL", saved) > 0);
      // Written by Keepass2Android and by KeePassXC, which uses no number for the first one
      Assert.True(Score(query, "KP2A_URL_1", saved) > 0);
      Assert.True(Score(query, "KP2A_URL", saved) > 0);
    }

    [Fact]
    public void CloserMatchesScoreHigher()
    {
      int exact = Score("login.shop.example.com", "URL", "https://login.shop.example.com");
      int near = Score("login.shop.example.com", "URL", "https://shop.example.com");
      int far = Score("login.shop.example.com", "URL", "https://example.com");
      Assert.Equal(EntryLinkMatcher.ExactMatch, exact);
      Assert.True(exact > near && near > far && far > 0);
    }

    [Theory]
    [InlineData("AndroidApp1", "androidapp://com.example.app")]
    [InlineData("AndroidApp", "com.example.app")]
    [InlineData("AndroidApp_2", "com.example.app")]
    [InlineData("URL", "androidapp://com.example.app")]
    [InlineData("KP2A_URL_1", "androidapp://com.example.app")]
    public void AppMatchesOnlyTheWholePackageName(string key, string value)
    {
      Assert.Equal(EntryLinkMatcher.ExactMatch, Score("androidapp://com.example.app", key, value));
      Assert.Equal(0, Score("androidapp://com.example", key, value));
      Assert.Equal(0, Score("androidapp://com.example.app.beta", key, value));
      Assert.Equal(0, Score("androidapp://", key, value));
    }

    [Fact]
    public void AppsAndWebsitesDoNotMatchEachOther()
    {
      Assert.Equal(0, Score("com.example.app", "AndroidApp", "com.example.app"));
      Assert.Equal(0, Score("com.example.app", "URL", "androidapp://com.example.app"));
      Assert.Equal(0, Score("androidapp://example.com", "URL", "https://example.com"));
    }

    [Theory]
    [InlineData("Title")]
    [InlineData("Notes")]
    [InlineData("UserName")]
    [InlineData("AndroidApp Signature")]
    [InlineData("AndroidApplication")]
    [InlineData("My KP2A_URL_1")]
    public void OtherFieldsAreIgnored(string key)
    {
      Assert.Equal(0, Score("example.com", key, "https://example.com"));
      Assert.Equal(0, Score("androidapp://com.example.app", key, "androidapp://com.example.app"));
    }
  }
}
