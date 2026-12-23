using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class ReleaseUpdateTests
  {
    private const string SampleShaA = "597ad1117578b6e42279718149058b0e1a5cc2f6f621799ca7da056bef4183ad";
    private const string SampleShaB = "34d0f2b5e46aa4e0ac82f3ac8ee9a6b9890d443a1622caa6453d9c12f7194d9d";
    private const string SampleShaOffline = "0937cee41fea8d0c8f1718882c1a7d1a3939feb3debfd46d204c328eae32fcb2";

    [Theory]
    [InlineData("https://api.github.com/repos/wmdanor/keepass2android/releases?per_page=25", true)]
    [InlineData("https://api.github.com/repos/wmdanor/keepass2android/releases", true)]
    [InlineData("https://api.github.com/repos/wmdanor/keepasswm-android/releases?per_page=25", true)]
    [InlineData("https://api.github.com/repos/wmdanor/keepasswm-desktop/releases", false)]
    [InlineData("https://api.github.com/repositories/1/releases", false)]
    [InlineData("http://api.github.com/repos/wmdanor/keepass2android/releases", false)]
    [InlineData("https://api.github.com/repos/other/keepass2android/releases", false)]
    [InlineData("https://api.github.com.evil.example/repos/wmdanor/keepass2android/releases", false)]
    [InlineData("https://api.github.com:8443/repos/wmdanor/keepass2android/releases", false)]
    [InlineData("https://user:pass@api.github.com/repos/wmdanor/keepass2android/releases", false)]
    public void TrustedReleasesApiUri_ValidatesStrictly(string rawUrl, bool expected)
    {
      Assert.True(Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri));
      Assert.Equal(expected, ModernReleaseUpdateHelper.IsTrustedReleasesApiUri(uri));
    }

    [Theory]
    [InlineData("https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", true)]
    [InlineData("https://github.com/wmdanor/keepasswm-android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", true)]
    [InlineData("https://github.com/attacker/keepasswm-android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", false)]
    [InlineData("http://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", false)]
    [InlineData("https://github.com/attacker/keepass2android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", false)]
    [InlineData("https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.18/other.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", false)]
    [InlineData("https://evil.example/wmdanor/keepass2android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk", "v1.17-wm.18", "keepasswm-1.17-wm.18-arm64.apk", false)]
    [InlineData("https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.18/..%2Fevil.apk", "v1.17-wm.18", "../evil.apk", false)]
    public void TrustedInitialDownloadUri_EnforcesOwnerRepoTagAndAsset(string url, string tag, string asset, bool expected)
    {
      Assert.True(Uri.TryCreate(url, UriKind.Absolute, out Uri? uri));
      Assert.Equal(expected, ModernReleaseUpdateHelper.IsTrustedInitialDownloadUri(uri, tag, asset));
    }

    [Theory]
    [InlineData("https://release-assets.githubusercontent.com/github-production-release-asset/1234/abc?sig=xyz", true)]
    [InlineData("https://objects.githubusercontent.com/github-production-release-asset-2e65be/1234", true)]
    [InlineData("https://github-releases.githubusercontent.com/1234/file.apk", true)]
    [InlineData("https://github.com/wmdanor/keepass2android/releases/download/pr-9/keepasswm-pr-9-arm64.apk", true)]
    [InlineData("https://github.com/wmdanor/keepasswm-android/releases/download/pr-9/keepasswm-pr-9-arm64.apk", true)]
    [InlineData("https://github.com/evil/keepass2android/releases/download/pr-9/keepasswm-pr-9-arm64.apk", false)]
    [InlineData("https://raw.githubusercontent.com/wmdanor/keepass2android/modern-ui/a.apk", false)]
    [InlineData("http://release-assets.githubusercontent.com/github-production-release-asset/1234/abc", false)]
    [InlineData("https://release-assets.githubusercontent.com.evil.example/file.apk", false)]
    [InlineData("https://release-assets.githubusercontent.com:8443/file.apk", false)]
    [InlineData("https://cdn.thirdparty.example/kp2a.apk", false)]
    public void TrustedDownloadRedirectUri_AllowsOnlyOfficialGitHubAssetHosts(string url, bool expected)
    {
      Assert.True(Uri.TryCreate(url, UriKind.Absolute, out Uri? uri));
      Assert.Equal(expected, ModernReleaseUpdateHelper.IsTrustedDownloadRedirectUri(uri));
    }

    [Theory]
    [InlineData("wmdanor", true)]
    [InlineData("WMDANOR", true)]
    [InlineData("github-actions[bot]", true)]
    [InlineData("wmdanor-fork", false)]
    [InlineData("dependabot[bot]", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void TrustedPublisherLogin_AllowsOnlyOwnerAndRepoActionsBot(string? login, bool expected)
    {
      Assert.Equal(expected, ModernReleaseUpdateHelper.IsTrustedPublisherLogin(login));
    }

    [Theory]
    [InlineData("keepass2android", 2)]
    [InlineData("keepasswm-android", 1)]
    public async Task GetReleases_FindsTheRepositoryBeforeAndAfterItsRename(string currentName, int expectedRequests)
    {
      var requested = new List<Uri>();
      using HttpResponseMessage resp = await ModernReleaseUpdateHelper.GetReleasesAsync(uri =>
      {
        Assert.True(ModernReleaseUpdateHelper.IsTrustedReleasesApiUri(uri));
        requested.Add(uri);
        bool found = uri.AbsolutePath == $"/repos/wmdanor/{currentName}/releases";
        return Task.FromResult(new HttpResponseMessage(found ? HttpStatusCode.OK : HttpStatusCode.NotFound));
      });

      Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
      Assert.Equal(expectedRequests, requested.Count);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, 2)]
    [InlineData(HttpStatusCode.TooManyRequests, 1)]
    public async Task GetReleases_ReportsTheErrorWhenNoNameWorks(HttpStatusCode status, int expectedRequests)
    {
      int requests = 0;
      using HttpResponseMessage resp = await ModernReleaseUpdateHelper.GetReleasesAsync(_ =>
      {
        requests++;
        return Task.FromResult(new HttpResponseMessage(status));
      });

      Assert.Equal(status, resp.StatusCode);
      Assert.Equal(expectedRequests, requests);
    }

    [Theory]
    [InlineData("keepasswm-android", 1, 0)]
    [InlineData("other-repository", 0, 1)]
    public void ParseReleasesJson_AcceptsOnlyThisRepository(string repository, int accepted, int rejected)
    {
      string json = $$"""
      [
        {
          "tag_name": "v1.17-wm.90",
          "draft": false,
          "prerelease": false,
          "html_url": "https://github.com/wmdanor/{{repository}}/releases/tag/v1.17-wm.90",
          "author": { "login": "github-actions[bot]" },
          "body": "**Version:** `1.17-wm.90+298ba21` (Android build `25890`)",
          "assets": [
            {
              "name": "keepasswm-1.17-wm.90-arm64.apk",
              "size": 37724749,
              "digest": "sha256:{{SampleShaA}}",
              "browser_download_url": "https://github.com/wmdanor/{{repository}}/releases/download/v1.17-wm.90/keepasswm-1.17-wm.90-arm64.apk",
              "uploader": { "login": "github-actions[bot]" }
            }
          ]
        }
      ]
      """;

      ModernReleaseCatalog catalog = ModernReleaseUpdateHelper.ParseReleasesJson(json);

      Assert.Equal(accepted, catalog.StableReleases.Count);
      Assert.Equal(rejected, catalog.RejectedCount);
    }

    [Fact]
    public void ParseReleasesJson_ParsesStableAndPreviewAndIgnoresLegacyOrDraft()
    {
      string json = $$"""
      [
        {
          "tag_name": "v1.17-wm.18",
          "name": "KeePassWM 1.17-wm.18 (298ba21)",
          "draft": false,
          "prerelease": false,
          "published_at": "2026-12-18T00:57:03Z",
          "target_commitish": "298ba2108cb801089bcc3c2af31c7e5962478c99",
          "html_url": "https://github.com/wmdanor/keepass2android/releases/tag/v1.17-wm.18",
          "author": { "login": "github-actions[bot]" },
          "body": "**Version:** `1.17-wm.18+298ba21` (Android build `25818`)\n**Commit:** `298ba2108cb801089bcc3c2af31c7e5962478c99`\n\n### Changes in this build\n- `298ba21` Fix raw template UUID\n- `7a54a6a` Inherit PR governance\n\n### SHA-256 Checksums\n```text\n{{SampleShaA}}  keepasswm-1.17-wm.18-arm64.apk\n{{SampleShaOffline}}  keepasswm-offline-1.17-wm.18-arm64.apk\n```",
          "assets": [
            {
              "name": "keepasswm-offline-1.17-wm.18-arm64.apk",
              "size": 30275917,
              "digest": "sha256:{{SampleShaOffline}}",
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.18/keepasswm-offline-1.17-wm.18-arm64.apk",
              "uploader": { "login": "github-actions[bot]" }
            },
            {
              "name": "keepasswm-1.17-wm.18-arm64.apk",
              "size": 37724749,
              "digest": "sha256:{{SampleShaA}}",
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.18/keepasswm-1.17-wm.18-arm64.apk",
              "uploader": { "login": "github-actions[bot]" }
            }
          ]
        },
        {
          "tag_name": "pr-9",
          "name": "PR #9 Preview (abcdef1)",
          "draft": false,
          "prerelease": true,
          "published_at": "2026-12-20T12:00:00Z",
          "target_commitish": "abcdef1234567890abcdef1234567890abcdef12",
          "html_url": "https://github.com/wmdanor/keepass2android/releases/tag/pr-9",
          "author": { "login": "wmdanor" },
          "body": "Temporary preview APKs for PR #9\n\n**PR Title:** feat(modern): Verified in-app GitHub updater\n**Commit:** `abcdef1234567890abcdef1234567890abcdef12`\n**Version:** `1.17-wm.19+abcdef1` (Android build `25819`)\n\n### SHA-256 Checksums\n```text\n{{SampleShaB}}  keepasswm-pr-9-arm64.apk\n```",
          "assets": [
            {
              "name": "keepasswm-pr-9-arm64.apk",
              "size": 38000000,
              "digest": "sha256:{{SampleShaB}}",
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/pr-9/keepasswm-pr-9-arm64.apk",
              "uploader": { "login": "wmdanor" }
            }
          ]
        },
        {
          "tag_name": "modern-ui-latest",
          "name": "Legacy rolling tag",
          "draft": false,
          "prerelease": true,
          "author": { "login": "github-actions[bot]" },
          "assets": []
        },
        {
          "tag_name": "v1.17-wm.99",
          "name": "Draft release",
          "draft": true,
          "prerelease": false,
          "author": { "login": "wmdanor" },
          "assets": []
        }
      ]
      """;

      ModernReleaseCatalog catalog = ModernReleaseUpdateHelper.ParseReleasesJson(json, isOfflineFlavor: false);

      Assert.Equal(0, catalog.RejectedCount);
      Assert.Single(catalog.StableReleases);
      Assert.Single(catalog.PreviewReleases);

      ModernReleaseInfo stable = catalog.LatestStable!;
      Assert.Equal(ModernReleaseChannel.Stable, stable.Channel);
      Assert.Equal("v1.17-wm.18", stable.TagName);
      Assert.Equal(25818, stable.VersionCode);
      Assert.Equal("1.17-wm.18+298ba21", stable.VersionName);
      Assert.Equal("298ba21", stable.ShortCommitSha);
      Assert.Equal("keepasswm-1.17-wm.18-arm64.apk", stable.AssetName);
      Assert.True(ModernReleaseUpdateHelper.VerifySha256Hex(stable.ExpectedSha256Hex, SampleShaA));
      Assert.Contains("Fix raw template UUID", stable.SummaryText);

      ModernReleaseInfo preview = catalog.PreviewReleases[0];
      Assert.Equal(ModernReleaseChannel.Preview, preview.Channel);
      Assert.Equal("pr-9", preview.TagName);
      Assert.Equal(9, preview.PullRequestNumber);
      Assert.Equal("feat(modern): Verified in-app GitHub updater", preview.PullRequestTitle);
      Assert.Equal(25819, preview.VersionCode);
      Assert.Equal("abcdef1", preview.ShortCommitSha);
      Assert.True(ModernReleaseUpdateHelper.VerifySha256Hex(preview.ExpectedSha256Hex, SampleShaB));
    }

    [Fact]
    public void ParseReleasesJson_RejectsUntrustedAuthorOrUploaderOrTamperedDigest()
    {
      string json = $$"""
      [
        {
          "tag_name": "v1.17-wm.20",
          "draft": false,
          "prerelease": false,
          "author": { "login": "evil-collaborator" },
          "body": "**Version:** `1.17-wm.20+1111111` (Android build `25820`)",
          "assets": [
            {
              "name": "keepasswm-1.17-wm.20-arm64.apk",
              "size": 37000000,
              "digest": "sha256:{{SampleShaA}}",
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.20/keepasswm-1.17-wm.20-arm64.apk",
              "uploader": { "login": "wmdanor" }
            }
          ]
        },
        {
          "tag_name": "v1.17-wm.21",
          "draft": false,
          "prerelease": false,
          "author": { "login": "wmdanor" },
          "body": "**Version:** `1.17-wm.21+2222222` (Android build `25821`)",
          "assets": [
            {
              "name": "keepasswm-1.17-wm.21-arm64.apk",
              "size": 37000000,
              "digest": "sha256:{{SampleShaA}}",
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.21/keepasswm-1.17-wm.21-arm64.apk",
              "uploader": { "login": "untrusted-uploader" }
            }
          ]
        },
        {
          "tag_name": "v1.17-wm.22",
          "draft": false,
          "prerelease": false,
          "author": { "login": "github-actions[bot]" },
          "body": "**Version:** `1.17-wm.22+3333333` (Android build `25822`)\n{{SampleShaB}}  keepasswm-1.17-wm.22-arm64.apk",
          "assets": [
            {
              "name": "keepasswm-1.17-wm.22-arm64.apk",
              "size": 37000000,
              "digest": "sha256:{{SampleShaA}}",
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.22/keepasswm-1.17-wm.22-arm64.apk",
              "uploader": { "login": "github-actions[bot]" }
            }
          ]
        },
        {
          "tag_name": "v1.17-wm.23",
          "draft": false,
          "prerelease": false,
          "author": { "login": "github-actions[bot]" },
          "body": "**Version:** `1.17-wm.23+4444444` (Android build `25823`)",
          "assets": [
            {
              "name": "keepasswm-1.17-wm.23-arm64.apk",
              "size": 37000000,
              "browser_download_url": "https://github.com/wmdanor/keepass2android/releases/download/v1.17-wm.23/keepasswm-1.17-wm.23-arm64.apk",
              "uploader": { "login": "github-actions[bot]" }
            }
          ]
        },
        {
          "tag_name": "v1.17-wm.24",
          "draft": false,
          "prerelease": false,
          "author": { "login": "github-actions[bot]" },
          "body": "**Version:** `1.17-wm.24+5555555` (Android build `25824`)",
          "assets": [
            {
              "name": "keepasswm-1.17-wm.24-arm64.apk",
              "size": 37000000,
              "digest": "sha256:{{SampleShaA}}",
              "browser_download_url": "https://evil.example/keepasswm-1.17-wm.24-arm64.apk",
              "uploader": { "login": "github-actions[bot]" }
            }
          ]
        }
      ]
      """;

      ModernReleaseCatalog catalog = ModernReleaseUpdateHelper.ParseReleasesJson(json);
      Assert.Empty(catalog.StableReleases);
      Assert.Empty(catalog.PreviewReleases);
      Assert.Equal(5, catalog.RejectedCount);
    }

    [Fact]
    public void EvaluateInstallState_HandlesUpgradeInstalledReinstallAndDowngrade()
    {
      var rel = new ModernReleaseInfo
      {
        Channel = ModernReleaseChannel.Stable,
        TagName = "v1.17-wm.18",
        VersionName = "1.17-wm.18+298ba21",
        VersionCode = 25818,
        CommitSha = "298ba2108cb801089bcc3c2af31c7e5962478c99"
      };

      Assert.Equal(
          ModernReleaseInstallState.UpdateAvailable,
          ModernReleaseUpdateHelper.EvaluateInstallState(rel, 25817, "1.17-wm.17+1111111"));
      Assert.True(ModernReleaseUpdateHelper.CanInstallInPlace(ModernReleaseInstallState.UpdateAvailable));

      Assert.Equal(
          ModernReleaseInstallState.Installed,
          ModernReleaseUpdateHelper.EvaluateInstallState(rel, 25818, "1.17-wm.18+298ba21"));
      Assert.False(ModernReleaseUpdateHelper.CanInstallInPlace(ModernReleaseInstallState.Installed));

      Assert.Equal(
          ModernReleaseInstallState.SameBuildDifferentCommit,
          ModernReleaseUpdateHelper.EvaluateInstallState(rel, 25818, "1.17-wm.18+deadbee"));
      Assert.True(ModernReleaseUpdateHelper.CanInstallInPlace(ModernReleaseInstallState.SameBuildDifferentCommit));

      Assert.Equal(
          ModernReleaseInstallState.OlderBuild,
          ModernReleaseUpdateHelper.EvaluateInstallState(rel, 25819, "1.17-wm.19+abcdef1"));
      Assert.False(ModernReleaseUpdateHelper.CanInstallInPlace(ModernReleaseInstallState.OlderBuild));
    }

    [Fact]
    public void VerifySigningCertificatesMatch_RequiresExactNormalizedSetEquality()
    {
      string cert1 = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
      string cert1Compact = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
      string cert2 = "1111111111111111111111111111111111111111111111111111111111111111";

      Assert.True(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(new[] { cert1 }, new[] { cert1Compact }));
      Assert.True(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(new[] { cert1, cert2 }, new[] { cert2, cert1Compact }));

      Assert.False(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(new[] { cert1 }, new[] { cert2 }));
      Assert.False(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(new[] { cert1 }, new[] { cert1, cert2 }));
      Assert.False(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(Array.Empty<string>(), new[] { cert1 }));
      Assert.False(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(new[] { cert1 }, Array.Empty<string>()));
      Assert.False(ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(new[] { "not-a-sha256" }, new[] { "not-a-sha256" }));
    }

    [Fact]
    public void AutoCheckThrottleAndStableBannerLogic_WorkAsExpected()
    {
      long interval = ModernReleaseUpdateHelper.DefaultAutoCheckIntervalMs;
      long t0 = 1_700_000_000_000L;

      Assert.False(ModernReleaseUpdateHelper.ShouldRunAutoCheck(false, 0, t0, interval));
      Assert.True(ModernReleaseUpdateHelper.ShouldRunAutoCheck(true, 0, t0, interval));
      Assert.False(ModernReleaseUpdateHelper.ShouldRunAutoCheck(true, t0, t0 + interval - 1, interval));
      Assert.True(ModernReleaseUpdateHelper.ShouldRunAutoCheck(true, t0, t0 + interval, interval));
      Assert.True(ModernReleaseUpdateHelper.ShouldRunAutoCheck(true, t0 + 1000, t0, interval));

      var stable = new ModernReleaseInfo
      {
        Channel = ModernReleaseChannel.Stable,
        TagName = "v1.17-wm.20",
        VersionName = "1.17-wm.20+abcdef1",
        VersionCode = 25820,
        CommitSha = "abcdef1"
      };

      Assert.True(ModernReleaseUpdateHelper.ShouldShowStableUpdateBanner(stable, 25818, "1.17-wm.18+298ba21", dismissedTag: null));
      Assert.False(ModernReleaseUpdateHelper.ShouldShowStableUpdateBanner(stable, 25818, "1.17-wm.18+298ba21", dismissedTag: "v1.17-wm.20"));
      Assert.True(ModernReleaseUpdateHelper.ShouldShowStableUpdateBanner(stable, 25818, "1.17-wm.18+298ba21", dismissedTag: "v1.17-wm.19"));
      Assert.False(ModernReleaseUpdateHelper.ShouldShowStableUpdateBanner(stable, 25820, "1.17-wm.20+abcdef1", dismissedTag: null));

      var preview = new ModernReleaseInfo
      {
        Channel = ModernReleaseChannel.Preview,
        TagName = "pr-9",
        VersionName = "1.17-wm.21+9999999",
        VersionCode = 25821,
        CommitSha = "9999999"
      };
      Assert.False(ModernReleaseUpdateHelper.ShouldShowStableUpdateBanner(preview, 25818, "1.17-wm.18+298ba21", dismissedTag: null));
    }
  }
}
