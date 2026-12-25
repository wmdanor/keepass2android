using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class SecurityPolicyTests
  {
    [Theory]
    [InlineData("AndroidManifest_modern_net.xml")]
    [InlineData("AndroidManifest_modern_nonet.xml")]
    public void AppData_IsNotPartOfAndroidBackups(string manifest)
    {
      XElement application = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "Manifests", manifest)).Root!.Element("application")!;
      Assert.Equal("false", application.Attribute(XName.Get("allowBackup", "http://schemas.android.com/apk/res/android"))?.Value);
    }

    [Theory]
    [InlineData("AndroidManifest_modern_net.xml", "keepasswm")]
    [InlineData("AndroidManifest_modern_nonet.xml", "keepasswm_nonet")]
    public void Manifest_SharesNoIdentifierWithKp2aModern(string manifest, string part)
    {
      XNamespace android = "http://schemas.android.com/apk/res/android";
      XElement root = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "Manifests", manifest)).Root!;
      string packageId = "io.github.wmdanor." + part;
      Assert.Equal(packageId, root.Attribute("package")?.Value);

      // Android refuses to install an app if another one already owns one of its provider authorities or permissions
      Assert.All(root.Descendants("provider"),
          p => Assert.StartsWith(packageId + ".", p.Attribute(android + "authorities")!.Value));
      // The code builds these names from AppNames.PackagePart
      Assert.All(root.Elements("permission"),
          p => Assert.StartsWith("keepass2android." + part + ".permission.", p.Attribute(android + "name")!.Value));
    }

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

    [Theory]
    [InlineData("correct horse", "correct horse", true)]
    [InlineData("p\u00e4ssw\u00f6rd", "p\u00e4ssw\u00f6rd", true)]
    [InlineData("correct horse", "Correct horse", false)]
    [InlineData("correct horse", "correct horse ", false)]
    [InlineData("correct horse", "", false)]
    [InlineData("correct horse", null, false)]
    public void MasterPasswordCheck_ComparesWithCurrentKey(string current, string? entered, bool expected)
    {
      byte[] keyData = SHA256.HashData(Encoding.UTF8.GetBytes(current));
      Assert.Equal(expected, MasterPasswordCheck.Matches(keyData, entered));
    }

    [Fact]
    public void MasterPasswordCheck_MissingKeyData_NeverMatches()
    {
      Assert.False(MasterPasswordCheck.Matches(null, ""));
      Assert.False(MasterPasswordCheck.Matches(new byte[0], ""));
    }

    [Theory]
    [InlineData("http://example.com/dav", true)]
    [InlineData("HTTP://example.com:8080/db.kdbx", true)]
    [InlineData("http://8.8.8.8/dav", true)]
    [InlineData("http://172.32.0.1/", true)]
    [InlineData("http://local.example.com/", true)]
    [InlineData("http://[2001:4860:4860::8888]/", true)]
    [InlineData("http://bad host/", true)]
    [InlineData("https://example.com/dav", false)]
    [InlineData("http://192.168.1.10/dav", false)]
    [InlineData("http://10.0.0.5:5005/", false)]
    [InlineData("http://172.16.4.1/", false)]
    [InlineData("http://100.100.1.1/", false)]
    [InlineData("http://[fd12::1]/", false)]
    [InlineData("http://[::1]/", false)]
    [InlineData("http://nas/dav", false)]
    [InlineData("http://nas.local/dav", false)]
    [InlineData("http://box.tail1234.ts.net/", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Cleartext_WarnsOnlyForPublicHosts(string? url, bool expected)
    {
      Assert.Equal(expected, CleartextTransportPolicy.ShouldWarnForUrl(url));
    }

    [Fact]
    public void TaskRemoval_StoppedAppRemovedFromRecents_IsDetectedOnLastActivity()
    {
      var detector = new TaskRemovalDetector();
      foreach (int id in new[] { 1, 2 })
      {
        detector.OnCreated(id);
        detector.OnStarted(id);
        detector.OnStopped(id, isFinishing: false);
      }
      Assert.False(detector.OnDestroyed(2, isFinishing: true));
      Assert.True(detector.OnDestroyed(1, isFinishing: true));
    }

    [Theory]
    [InlineData(true, true)] // the activity finished itself, e.g. after autofill or with the back button
    [InlineData(false, false)] // rotation, or Android freed memory
    public void TaskRemoval_OtherEnds_AreIgnored(bool finishingAtStop, bool finishingAtDestroy)
    {
      var detector = new TaskRemovalDetector();
      detector.OnCreated(1);
      detector.OnStarted(1);
      detector.OnStopped(1, finishingAtStop);
      Assert.False(detector.OnDestroyed(1, finishingAtDestroy));
    }

    [Fact]
    public void TaskRemoval_FinishedAfterReturningToTheApp_IsIgnored()
    {
      var detector = new TaskRemovalDetector();
      detector.OnCreated(1);
      detector.OnStarted(1);
      detector.OnStopped(1, isFinishing: false);
      detector.OnStarted(1);
      detector.OnStopped(1, isFinishing: true);
      Assert.False(detector.OnDestroyed(1, isFinishing: true));
    }

    [Theory]
    [InlineData("example.com", "http", false, true)]
    [InlineData("http://example.com", "https", false, true)]
    [InlineData(" http://example.com", "http", false, true)]
    [InlineData("example.com", "https", true, false)]
    [InlineData("https://example.com", "http", true, false)]
    [InlineData("nas.local", "http", false, false)]
    public void Cleartext_UsesSelectedSchemeUnlessTyped(string typed, string scheme, bool encrypted, bool warns)
    {
      string url = CleartextTransportPolicy.ResolveUrl(typed, scheme);
      Assert.Equal(encrypted, CleartextTransportPolicy.IsEncrypted(url));
      Assert.Equal(warns, CleartextTransportPolicy.ShouldWarnForUrl(url));
    }

    [Theory]
    [InlineData(false, false, true, false)] // locked by hand in the app: it closes
    [InlineData(false, false, false, true)] // locked from the notification or by another part while it is not shown
    [InlineData(false, true, true, true)]
    [InlineData(false, true, false, true)]
    [InlineData(true, false, true, true)]
    [InlineData(true, false, false, true)]
    public void AppClosesOnlyIfTheUserLockedItWhileLookingAtIt(bool byTimeout, bool byScreenOff, bool visible, bool returnsToUnlock)
    {
      Assert.Equal(returnsToUnlock, LockExitPolicy.ReturnsToUnlock(byTimeout, byScreenOff, visible));
    }

    [Fact]
    public void VaultSummary_WorksWithRedactedProtectedAttributes()
    {
      // Mirrors ModernTemplateDbAdapter.ToUnprotectedAttributeDictionary:
      // protected keys retain IsProtected = true with an empty Value.
      var attrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
      {
        ["Card Number"] = new ModernStringValue { Value = "4111 2222 3333 4444", IsProtected = false },
        ["CVV"] = new ModernStringValue { Value = string.Empty, IsProtected = true },
        ["PIN"] = new ModernStringValue { Value = string.Empty, IsProtected = true },
        ["Password"] = new ModernStringValue { Value = string.Empty, IsProtected = true }
      };

      var summary = new ModernVaultEntrySummary
      {
        Title = "Corporate Visa",
        GroupName = "Cards",
        Attributes = attrs
      };

      // Card-like subtitle detection still works via key presence of CVV/Card Number
      Assert.Equal("•••• 4444", ModernVaultFilterEngine.BuildEntrySubtitle(summary));

      // Template extraction preserves protected field metadata without needing secret values
      var edit = ModernTemplateSchema.BuildTemplateEditFromEntry("Corporate Visa", 66, null, attrs, null, null);
      Assert.Contains(edit.Fields, f => f.Key == "CVV" && f.IsProtected && string.IsNullOrEmpty(f.DefaultValue));
      Assert.Contains(edit.Fields, f => f.Key == "PIN" && f.IsProtected && string.IsNullOrEmpty(f.DefaultValue));
    }

    [Theory]
    [InlineData("password123")]
    [InlineData("Tr0ub4dor&3!p\u00e4ssw\u00f6rd")]
    [InlineData("{REF:P@I:49DD48DBFF149445B3392CE90EA75309}")]
    [InlineData("{ref:P@T:Other}")]
    [InlineData("")]
    public void PasswordHealthUtf8_MatchesStringEvaluationAndDigest(string password)
    {
      byte[] utf8 = Encoding.UTF8.GetBytes(password);
      Assert.Equal(
          password.StartsWith("{REF:", StringComparison.OrdinalIgnoreCase),
          PasswordHealthEvaluator.IsFieldReference(utf8));
      Assert.Equal(
          PasswordHealthEvaluator.ComputeDigestKey(password),
          PasswordHealthEvaluator.ComputeDigestKey(utf8));
      Assert.Equal(
          PasswordHealthEvaluator.Evaluate(password),
          PasswordHealthEvaluator.EvaluateUtf8(utf8));
      Assert.Equal(
          PasswordHealthEvaluator.EvaluateCached(password),
          PasswordHealthEvaluator.EvaluateCachedUtf8(utf8));
    }

    [Fact]
    public void PasswordHealthUtf8_TruncatesLongPasswordsConsistentlyAndClearsCache()
    {
      string longPwd = new string('X', 200) + "!9aZ#utf8-long-test";
      byte[] utf8 = Encoding.UTF8.GetBytes(longPwd);

      var strResult = PasswordHealthEvaluator.Evaluate(longPwd);
      var utf8Result = PasswordHealthEvaluator.EvaluateCachedUtf8(utf8);
      Assert.Equal(strResult, utf8Result);
      Assert.True(PasswordHealthEvaluator.IsCached(longPwd));

      PasswordHealthEvaluator.ClearCache();
      Assert.False(PasswordHealthEvaluator.IsCached(longPwd));
    }

    [Fact]
    public void TemplateEdit_RoundTripPreservesProtectedDefaultValues()
    {
      // Mirrors GetTemplateEdit (single opened template uses full attributes).
      var attrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
      {
        [ModernTemplateSchema.TitleKey] = new ModernStringValue { Value = "Guest Wi-Fi", IsProtected = false },
        [ModernTemplateSchema.TemplateMarkerKey] = new ModernStringValue { Value = "1", IsProtected = false },
        [ModernTemplateSchema.TemplatePositionPrefix + "SSID"] = new ModernStringValue { Value = "0", IsProtected = false },
        [ModernTemplateSchema.TemplateTitlePrefix + "SSID"] = new ModernStringValue { Value = "SSID", IsProtected = false },
        [ModernTemplateSchema.TemplateTypePrefix + "SSID"] = new ModernStringValue { Value = "Inline", IsProtected = false },
        ["SSID"] = new ModernStringValue { Value = "CorpGuest", IsProtected = false },
        [ModernTemplateSchema.TemplatePositionPrefix + ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = "1", IsProtected = false },
        [ModernTemplateSchema.TemplateTitlePrefix + ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = "Password", IsProtected = false },
        [ModernTemplateSchema.TemplateTypePrefix + ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = "Protected Inline", IsProtected = false },
        [ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = "shared-wifi-secret", IsProtected = true }
      };

      var fields = ModernTemplateSchema.ParseTemplateSchema(attrs);
      var edit = new ModernTemplateDefinitionEdit
      {
        Name = "Guest Wi-Fi Renamed",
        IconNumber = 1,
        Notes = string.Empty,
        Fields = fields
      };

      Assert.True(ModernTemplateSchema.SerializeTemplateAttributes(edit, out var serialized, out string? error));
      Assert.Null(error);
      Assert.True(serialized.TryGetValue(ModernTemplateSchema.PasswordKey, out var savedPwd));
      Assert.True(savedPwd!.IsProtected);
      Assert.Equal("shared-wifi-secret", savedPwd.Value);
    }

    [Fact]
    public void SaveAsTemplate_WithMaskedProtectedAttributes_PreservesPasswordAndProtectedMultiline()
    {
      // Mirrors ModernTemplateDbAdapter.ToUnprotectedAttributeDictionary(entry, detectProtectedMultiline: true)
      var attrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
      {
        [ModernTemplateSchema.TitleKey] = new ModernStringValue { Value = "Production SSH", IsProtected = false },
        [ModernTemplateSchema.UserNameKey] = new ModernStringValue { Value = "deploy", IsProtected = false },
        [ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = string.Empty, IsProtected = true, HasValue = true },
        [ModernTemplateSchema.UrlKey] = new ModernStringValue { Value = string.Empty, IsProtected = false, HasValue = false },
        ["Recovery Codes"] = new ModernStringValue { Value = string.Empty, IsProtected = true, HasValue = true, IsMultiline = true },
        ["API Token"] = new ModernStringValue { Value = string.Empty, IsProtected = true, HasValue = true, IsMultiline = false }
      };

      var edit = ModernTemplateSchema.BuildTemplateEditFromEntry("Production SSH", 0, null, attrs, null, null);
      Assert.Contains(edit.Fields, f => f.Key == ModernTemplateSchema.UserNameKey && string.IsNullOrEmpty(f.DefaultValue));
      Assert.Contains(edit.Fields, f => f.Key == ModernTemplateSchema.PasswordKey && f.IsProtected && string.IsNullOrEmpty(f.DefaultValue));
      Assert.DoesNotContain(edit.Fields, f => f.Key == ModernTemplateSchema.UrlKey);
      Assert.Contains(edit.Fields, f => f.Key == "Recovery Codes" && f.FieldType == ModernFieldType.ProtectedMultiline && f.IsProtected);
      Assert.Contains(edit.Fields, f => f.Key == "API Token" && f.FieldType == ModernFieldType.ProtectedInline && f.IsProtected);
    }

    [Fact]
    public void ParseTemplateSchema_PlainTemplateFallback_RespectsHasValueForMaskedProtectedFields()
    {
      // Plain template without _etm_position_* attributes
      var populatedAttrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
      {
        [ModernTemplateSchema.UserNameKey] = new ModernStringValue { Value = "admin", IsProtected = false, HasValue = true },
        [ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = string.Empty, IsProtected = true, HasValue = true }
      };
      var populatedFields = ModernTemplateSchema.ParseTemplateSchema(populatedAttrs);
      Assert.Contains(populatedFields, f => f.Key == ModernTemplateSchema.PasswordKey && f.IsProtected);

      // Empty protected password (HasValue = false) must not be added
      var emptyAttrs = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal)
      {
        [ModernTemplateSchema.UserNameKey] = new ModernStringValue { Value = "admin", IsProtected = false, HasValue = true },
        [ModernTemplateSchema.PasswordKey] = new ModernStringValue { Value = string.Empty, IsProtected = true, HasValue = false }
      };
      var emptyFields = ModernTemplateSchema.ParseTemplateSchema(emptyAttrs);
      Assert.DoesNotContain(emptyFields, f => f.Key == ModernTemplateSchema.PasswordKey);
    }

    [Fact]
    public void CachingFileStorage_MigrateCacheFilesForPathChange_PreservesCacheAndSidecars()
    {
      string tempDir = Path.Combine(Path.GetTempPath(), "kp2a-sftp-migrate-" + Guid.NewGuid().ToString("N"));
      Directory.CreateDirectory(tempDir);
      try
      {
        const string oldPath = "sftp://u@nas/my vault.kdbx";
        const string newPath = "sftp://u@nas/my%20vault.kdbx";
        string oldBase = Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(oldPath))) + ".cache";
        string newBase = Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(newPath))) + ".cache";

        string[] suffixes = new[] { "", ".version", ".baseversion", ".ownversion", ".unmerged0" };
        foreach (string suffix in suffixes)
          File.WriteAllText(Path.Combine(tempDir, oldBase + suffix), "payload" + suffix);

        string unrelated = Path.Combine(tempDir, "other.cache");
        File.WriteAllText(unrelated, "keep");

        keepass2android.Io.CachingFileStorage.MigrateCacheFilesForPathChange(tempDir, null, oldPath, newPath);

        foreach (string suffix in suffixes)
        {
          Assert.False(File.Exists(Path.Combine(tempDir, oldBase + suffix)));
          Assert.Equal("payload" + suffix, File.ReadAllText(Path.Combine(tempDir, newBase + suffix)));
        }
        Assert.Equal("keep", File.ReadAllText(unrelated));
      }
      finally
      {
        Directory.Delete(tempDir, recursive: true);
      }
    }
  }
}
