using System.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class SecurityPolicyTests
  {
    [Theory]
    [InlineData("MainPreferenceFragment")]
    [InlineData("SettingsFragmentApp")]
    [InlineData("QuickUnlockPreferenceFragment")]
    [InlineData("keepass2android.settings.SettingsFragmentDatabase")]
    [InlineData(null)]
    public void Settings_QuickLocked_BlocksEveryScreen(string? screen)
    {
      Assert.False(SettingsAccessPolicy.IsScreenAllowed(screen, databaseIsUnlocked: false, quickLocked: true));
    }

    [Theory]
    [InlineData("SettingsFragmentDatabase")]
    [InlineData("keepass2android.settings.SettingsFragmentDatabase")]
    [InlineData("keepass2android.settings.KeyDerivFuncPreferenceFragment")]
    [InlineData("keepass2android.Outer+SettingsFragmentDatabase")]
    public void Settings_DatabaseScreens_RequireUnlockedDatabase(string screen)
    {
      Assert.False(SettingsAccessPolicy.IsScreenAllowed(screen, databaseIsUnlocked: false, quickLocked: false));
      Assert.True(SettingsAccessPolicy.IsScreenAllowed(screen, databaseIsUnlocked: true, quickLocked: false));
    }

    [Fact]
    public void Settings_AppScreens_AreAvailableWithoutDatabase()
    {
      Assert.True(SettingsAccessPolicy.IsScreenAllowed("SettingsFragmentApp", databaseIsUnlocked: false, quickLocked: false));
      Assert.True(SettingsAccessPolicy.IsScreenAllowed(null, databaseIsUnlocked: false, quickLocked: false));
    }

    [Theory]
    [InlineData("secret", false, true)]
    [InlineData(null, false, true)] // Android 10+ in the background
    [InlineData("", false, true)]
    [InlineData("copied in another app", false, false)]
    [InlineData("SECRET", false, false)]
    [InlineData("secret", true, false)]
    [InlineData(null, true, false)]
    public void Clipboard_ClearsSecretEvenIfUnreadable(string? currentClip, bool superseded, bool expected)
    {
      Assert.Equal(expected, ClipboardClearPolicy.ShouldClear(currentClip, "secret", superseded));
    }

    [Theory]
    [InlineData("example.com", "https://example.com")]
    [InlineData("  www.example.com/a:b ", "https://www.example.com/a:b")]
    [InlineData("example.com:8443/login", "https://example.com:8443/login")]
    [InlineData("localhost:8080", "https://localhost:8080")]
    [InlineData("192.168.1.1:8080", "https://192.168.1.1:8080")]
    [InlineData("http://nas.local", "http://nas.local")]
    [InlineData("ssh://user@host", "ssh://user@host")]
    [InlineData("androidapp://com.example.app", "androidapp://com.example.app")]
    [InlineData("tel:12345", "tel:12345")]
    [InlineData("mailto:a@example.com", "mailto:a@example.com")]
    public void EntryUrl_AllowsWebAndAppLinks(string raw, string expected)
    {
      Assert.True(EntryUrlPolicy.TryGetLaunchableUrl(raw, out string url));
      Assert.Equal(expected, url);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("  ")]
    [InlineData("javascript:alert(1)")]
    [InlineData("JavaScript:1")]
    [InlineData(" file:///data/data/x")]
    [InlineData("content://some.provider/x")]
    [InlineData("intent://x#Intent;scheme=https;end")]
    [InlineData("android-app://com.example/https/x")]
    [InlineData("data:text/html,x")]
    [InlineData("otpauth://totp/a?secret=JBSWY3DP")]
    [InlineData("cmd://calc.exe")]
    [InlineData("java\nscript:alert(1)")]
    public void EntryUrl_BlocksDangerousSchemes(string? raw)
    {
      Assert.False(EntryUrlPolicy.TryGetLaunchableUrl(raw, out _));
    }

    [Fact]
    public void PasswordHealthCache_IsForgottenOnLock()
    {
      // unique value: other test classes share the static cache
      const string password = "cache-clear-regression-7f3a";
      PasswordHealthEvaluator.EvaluateCached(password);
      Assert.True(PasswordHealthEvaluator.IsCached(password));

      PasswordHealthEvaluator.ClearCache();

      Assert.False(PasswordHealthEvaluator.IsCached(password));
    }

    [Fact]
    public void SftpAuto_DoesNotOfferDisabledKeysOfOtherHosts()
    {
      var entries = new[]
      {
        new SshKeyCandidateInfo { UuidHex = "A1", Title = "Enabled", AttachmentName = "k", AllowUseOfSshKey = true },
        new SshKeyCandidateInfo { UuidHex = "A2", Title = "Work, disabled", AttachmentName = "k", AllowUseOfSshKey = false },
        new SshKeyCandidateInfo { UuidHex = "A3", Title = "Disabled", AttachmentName = "k", AllowUseOfSshKey = false, Url = "sftp://nas.home" }
      };

      var auto = ModernSftpVaultKeyHelper.SelectCandidates(entries, ModernSftpVaultKeyHelper.AutoSelector, "nas.home", "me");
      Assert.Equal(new[] { "A1", "A3" }, auto.Select(c => c.UuidHex));

      // an explicitly chosen key always works, and so does a vault without any enabled key
      Assert.Single(ModernSftpVaultKeyHelper.SelectCandidates(entries, "A2", "nas.home", "me"));
      Assert.Equal(2, ModernSftpVaultKeyHelper.SelectCandidates(entries.Skip(1), ModernSftpVaultKeyHelper.AutoSelector, "other", "me").Count);
    }
  }
}
