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
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace keepass2android.modern.Core
{
  public enum ModernReleaseChannel
  {
    Stable = 0,
    Preview = 1
  }

  public enum ModernReleaseInstallState
  {
    Installed = 0,
    UpdateAvailable = 1,
    SameBuildDifferentCommit = 2,
    OlderBuild = 3
  }

  public sealed class ModernReleaseInfo
  {
    public ModernReleaseChannel Channel { get; init; }
    public string TagName { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string VersionName { get; init; } = string.Empty;
    public long VersionCode { get; init; }
    public string CommitSha { get; init; } = string.Empty;
    public int? PullRequestNumber { get; init; }
    public string? PullRequestTitle { get; init; }
    public string SummaryText { get; init; } = string.Empty;
    public DateTimeOffset PublishedAtUtc { get; init; }
    public string PublisherLogin { get; init; } = string.Empty;
    public string AssetName { get; init; } = string.Empty;
    public string AssetDownloadUrl { get; init; } = string.Empty;
    public long AssetSizeBytes { get; init; }
    public string ExpectedSha256Hex { get; init; } = string.Empty;
    public string ReleaseHtmlUrl { get; init; } = string.Empty;

    public string ShortCommitSha =>
        string.IsNullOrEmpty(CommitSha)
            ? string.Empty
            : (CommitSha.Length > 7 ? CommitSha.Substring(0, 7) : CommitSha);
  }

  public sealed class ModernReleaseCatalog
  {
    public IReadOnlyList<ModernReleaseInfo> StableReleases { get; init; } = Array.Empty<ModernReleaseInfo>();
    public IReadOnlyList<ModernReleaseInfo> PreviewReleases { get; init; } = Array.Empty<ModernReleaseInfo>();
    public int RejectedCount { get; init; }

    public ModernReleaseInfo? LatestStable => StableReleases.Count > 0 ? StableReleases[0] : null;
  }

  /// <summary>
  /// Platform-independent supply-chain verifier and GitHub Releases parser for KeePassWM.
  /// Enforces a strict zero-third-party trust boundary: only HTTPS endpoints belonging to
  /// GitHub and repository <c>wmdanor/keepasswm-android</c> (<c>keepass2android</c> before its rename),
  /// trusted publishers, verified SHA-256
  /// digests, and exact signing-certificate equality with the installed personal APK.
  /// </summary>
  public static class ModernReleaseUpdateHelper
  {
    public const string TrustedRepositoryOwner = "wmdanor";
    /// <summary>The repository's name after and before its rename, in the order they are tried.</summary>
    private static readonly string[] TrustedRepositories =
    {
      TrustedRepositoryOwner + "/keepasswm-android",
      TrustedRepositoryOwner + "/keepass2android"
    };

    public const string TrustedApiHost = "api.github.com";
    public const string TrustedWebHost = "github.com";
    public static readonly IReadOnlyList<string> TrustedReleasesApiUrls =
        TrustedRepositories.Select(repo => $"https://{TrustedApiHost}/repos/{repo}/releases?per_page=25").ToArray();

    public const long MaxApiResponseBytes = 2L * 1024 * 1024;
    public const long MaxApkBytes = 150L * 1024 * 1024;
    public const int MaxRedirectHops = 5;
    public const long DefaultAutoCheckIntervalMs = 12L * 60 * 60 * 1000;

    private static readonly HashSet<string> TrustedPublisherLogins = new(StringComparer.OrdinalIgnoreCase)
    {
      TrustedRepositoryOwner,
      "github-actions[bot]"
    };

    private static readonly HashSet<string> TrustedAssetCdnHosts = new(StringComparer.OrdinalIgnoreCase)
    {
      "release-assets.githubusercontent.com",
      "objects.githubusercontent.com",
      "github-releases.githubusercontent.com"
    };

    private static readonly Regex StableTagRegex =
        new(@"^v(?<ver>\d+\.\d+-wm\.(?<build>\d+))$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex PreviewTagRegex =
        new(@"^pr-(?<pr>\d+)$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex VersionBodyRegex =
        new(@"\*\*Version:\*\*\s*`(?<vname>[^`\r\n]+)`\s*\(Android build `(?<vcode>\d+)`\)", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex CommitBodyRegex =
        new(@"\*\*Commit:\*\*\s*`(?<sha>[0-9a-fA-F]{7,40})`", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex PrTitleBodyRegex =
        new(@"\*\*PR Title:\*\*\s*(?<title>[^\r\n]+)", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex ChecksumLineRegex =
        new(@"^(?<sha>[0-9a-fA-F]{64})\s+\*?(?<file>[^\s\r\n]+)\s*$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Hex64Regex =
        new(@"^[0-9A-F]{64}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex HexShaRegex =
        new(@"^[0-9a-fA-F]{7,40}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static bool IsTrustedPublisherLogin(string? login)
    {
      if (string.IsNullOrWhiteSpace(login))
        return false;
      return TrustedPublisherLogins.Contains(login.Trim());
    }

    public static bool IsTrustedReleasesApiUri(Uri? uri)
    {
      if (uri == null || !uri.IsAbsoluteUri)
        return false;
      if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        return false;
      if (uri.Port != 443)
        return false;
      if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        return false;
      if (!string.Equals(uri.Host, TrustedApiHost, StringComparison.OrdinalIgnoreCase))
        return false;
      return TrustedRepositories.Any(repo => uri.AbsolutePath == $"/repos/{repo}/releases");
    }

    /// <summary>Asks for the releases under each repository name until one of them exists.</summary>
    public static async Task<HttpResponseMessage> GetReleasesAsync(Func<Uri, Task<HttpResponseMessage>> send)
    {
      foreach (string url in TrustedReleasesApiUrls.SkipLast(1))
      {
        HttpResponseMessage resp = await send(new Uri(url)).ConfigureAwait(false);
        if (resp.StatusCode != HttpStatusCode.NotFound)
          return resp;
        resp.Dispose();
      }

      return await send(new Uri(TrustedReleasesApiUrls[^1])).ConfigureAwait(false);
    }

    public static bool IsTrustedInitialDownloadUri(Uri? uri, string expectedTag, string expectedAssetName)
    {
      if (uri == null || !uri.IsAbsoluteUri)
        return false;
      if (string.IsNullOrWhiteSpace(expectedTag) || string.IsNullOrWhiteSpace(expectedAssetName))
        return false;
      if (expectedTag.Contains('/') || expectedTag.Contains('\\') || expectedTag.Contains(".."))
        return false;
      if (expectedAssetName.Contains('/') || expectedAssetName.Contains('\\') || expectedAssetName.Contains(".."))
        return false;
      if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        return false;
      if (uri.Port != 443)
        return false;
      if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        return false;
      if (!string.Equals(uri.Host, TrustedWebHost, StringComparison.OrdinalIgnoreCase))
        return false;

      string actualPath = Uri.UnescapeDataString(uri.AbsolutePath);
      if (actualPath.Contains("..", StringComparison.Ordinal) || actualPath.Contains('\\'))
        return false;

      return TrustedRepositories
          .Select(repo => $"/{repo}/releases/download/{expectedTag}/{expectedAssetName}")
          .Any(expectedPath => uri.AbsolutePath == expectedPath || actualPath == expectedPath);
    }

    public static bool IsTrustedDownloadRedirectUri(Uri? uri)
    {
      if (uri == null || !uri.IsAbsoluteUri)
        return false;
      if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        return false;
      if (uri.Port != 443)
        return false;
      if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
        return false;

      string host = uri.Host;
      if (string.Equals(host, TrustedWebHost, StringComparison.OrdinalIgnoreCase))
      {
        string decodedPath = Uri.UnescapeDataString(uri.AbsolutePath);
        if (decodedPath.Contains("..", StringComparison.Ordinal) || decodedPath.Contains('\\'))
          return false;
        return TrustedRepositories.Any(repo =>
            uri.AbsolutePath.StartsWith($"/{repo}/releases/download/", StringComparison.Ordinal));
      }

      return TrustedAssetCdnHosts.Contains(host);
    }

    public static ModernReleaseCatalog ParseReleasesJson(string json, bool isOfflineFlavor = false)
    {
      if (string.IsNullOrWhiteSpace(json))
        return new ModernReleaseCatalog();

      using var doc = JsonDocument.Parse(json, new JsonDocumentOptions
      {
        MaxDepth = 32,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false
      });

      if (doc.RootElement.ValueKind != JsonValueKind.Array)
        throw new FormatException("GitHub releases response must be a JSON array.");

      var stable = new List<ModernReleaseInfo>();
      var previews = new List<ModernReleaseInfo>();
      int rejected = 0;

      foreach (JsonElement rel in doc.RootElement.EnumerateArray())
      {
        if (rel.ValueKind != JsonValueKind.Object)
        {
          rejected++;
          continue;
        }

        if (TryGetBool(rel, "draft") == true)
          continue;

        string? tagName = TryGetString(rel, "tag_name")?.Trim();
        if (string.IsNullOrEmpty(tagName))
        {
          rejected++;
          continue;
        }

        bool isPrerelease = TryGetBool(rel, "prerelease") == true;
        ModernReleaseChannel channel;
        string expectedAssetName;
        long? fallbackStableVersionCode = null;
        string fallbackVersionName;
        int? prNumber = null;

        Match stableMatch = StableTagRegex.Match(tagName);
        Match previewMatch = PreviewTagRegex.Match(tagName);

        if (!isPrerelease && stableMatch.Success)
        {
          channel = ModernReleaseChannel.Stable;
          string releaseVer = stableMatch.Groups["ver"].Value;
          if (long.TryParse(stableMatch.Groups["build"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long buildNum))
            fallbackStableVersionCode = 25800L + buildNum;
          fallbackVersionName = releaseVer;
          expectedAssetName = isOfflineFlavor
              ? $"keepasswm-offline-{releaseVer}-arm64.apk"
              : $"keepasswm-{releaseVer}-arm64.apk";
        }
        else if (isPrerelease && previewMatch.Success)
        {
          channel = ModernReleaseChannel.Preview;
          if (!int.TryParse(previewMatch.Groups["pr"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPr) || parsedPr <= 0)
          {
            rejected++;
            continue;
          }
          prNumber = parsedPr;
          fallbackVersionName = tagName;
          expectedAssetName = isOfflineFlavor
              ? $"keepasswm-offline-pr-{parsedPr}-arm64.apk"
              : $"keepasswm-pr-{parsedPr}-arm64.apk";
        }
        else
        {
          // Ignore legacy tags (e.g. modern-ui-latest) or unrelated prereleases.
          continue;
        }

        string? authorLogin = TryGetNestedString(rel, "author", "login");
        if (!IsTrustedPublisherLogin(authorLogin))
        {
          rejected++;
          continue;
        }

        string htmlUrl = TryGetString(rel, "html_url") ?? string.Empty;
        if (!string.IsNullOrEmpty(htmlUrl) &&
            !TrustedRepositories.Any(repo =>
                htmlUrl.StartsWith($"https://{TrustedWebHost}/{repo}/releases/", StringComparison.Ordinal)))
        {
          rejected++;
          continue;
        }

        if (!rel.TryGetProperty("assets", out JsonElement assetsEl) || assetsEl.ValueKind != JsonValueKind.Array)
        {
          rejected++;
          continue;
        }

        JsonElement? matchedAsset = null;
        foreach (JsonElement asset in assetsEl.EnumerateArray())
        {
          if (asset.ValueKind != JsonValueKind.Object)
            continue;
          string? assetName = TryGetString(asset, "name");
          if (string.Equals(assetName, expectedAssetName, StringComparison.Ordinal))
          {
            matchedAsset = asset;
            break;
          }
        }

        if (matchedAsset == null)
        {
          rejected++;
          continue;
        }

        JsonElement targetAsset = matchedAsset.Value;
        string? uploaderLogin = TryGetNestedString(targetAsset, "uploader", "login");
        if (!IsTrustedPublisherLogin(uploaderLogin))
        {
          rejected++;
          continue;
        }

        long assetSize = TryGetInt64(targetAsset, "size") ?? 0L;
        if (assetSize <= 0 || assetSize > MaxApkBytes)
        {
          rejected++;
          continue;
        }

        string? downloadUrl = TryGetString(targetAsset, "browser_download_url");
        if (!Uri.TryCreate(downloadUrl, UriKind.Absolute, out Uri? parsedDownloadUri) ||
            !IsTrustedInitialDownloadUri(parsedDownloadUri, tagName, expectedAssetName))
        {
          rejected++;
          continue;
        }

        string body = TryGetString(rel, "body") ?? string.Empty;
        string? apiDigestHex = NormalizeGitHubAssetDigest(TryGetString(targetAsset, "digest"));
        string? bodyDigestHex = ExtractSha256FromReleaseBody(body, expectedAssetName);

        // Fail closed: require at least one valid SHA-256 digest and reject any mismatch between GitHub's digest and release notes.
        if (apiDigestHex == null && bodyDigestHex == null)
        {
          rejected++;
          continue;
        }
        if (apiDigestHex != null && bodyDigestHex != null && !VerifySha256Hex(apiDigestHex, bodyDigestHex))
        {
          rejected++;
          continue;
        }
        string expectedSha256 = apiDigestHex ?? bodyDigestHex!;

        string versionName = fallbackVersionName;
        long versionCode = fallbackStableVersionCode ?? 0L;
        Match versionMatch = VersionBodyRegex.Match(body);
        if (versionMatch.Success)
        {
          string parsedName = versionMatch.Groups["vname"].Value.Trim();
          if (!string.IsNullOrEmpty(parsedName))
            versionName = SanitizeSingleLine(parsedName, 80);
          if (long.TryParse(versionMatch.Groups["vcode"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long parsedCode) && parsedCode > 0)
            versionCode = parsedCode;
        }

        if (versionCode <= 0)
        {
          rejected++;
          continue;
        }

        string commitSha = string.Empty;
        Match commitMatch = CommitBodyRegex.Match(body);
        if (commitMatch.Success)
        {
          commitSha = commitMatch.Groups["sha"].Value.ToLowerInvariant();
        }
        else
        {
          string? targetCommitish = TryGetString(rel, "target_commitish")?.Trim();
          if (!string.IsNullOrEmpty(targetCommitish) && HexShaRegex.IsMatch(targetCommitish))
            commitSha = targetCommitish.ToLowerInvariant();
        }

        string? prTitle = null;
        Match prTitleMatch = PrTitleBodyRegex.Match(body);
        if (prTitleMatch.Success)
        {
          string cleaned = SanitizeSingleLine(prTitleMatch.Groups["title"].Value, 140);
          if (!string.IsNullOrEmpty(cleaned))
            prTitle = cleaned;
        }

        DateTimeOffset publishedAt = DateTimeOffset.MinValue;
        string? publishedRaw = TryGetString(rel, "published_at") ?? TryGetString(rel, "created_at");
        if (!string.IsNullOrEmpty(publishedRaw))
          DateTimeOffset.TryParse(publishedRaw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out publishedAt);

        string title = SanitizeSingleLine(TryGetString(rel, "name") ?? tagName, 120);
        if (string.IsNullOrEmpty(title))
          title = tagName;

        string summary = ExtractPlainTextSummary(body, prTitle);

        var info = new ModernReleaseInfo
        {
          Channel = channel,
          TagName = tagName,
          Title = title,
          VersionName = versionName,
          VersionCode = versionCode,
          CommitSha = commitSha,
          PullRequestNumber = prNumber,
          PullRequestTitle = prTitle,
          SummaryText = summary,
          PublishedAtUtc = publishedAt,
          PublisherLogin = authorLogin!,
          AssetName = expectedAssetName,
          AssetDownloadUrl = parsedDownloadUri.AbsoluteUri,
          AssetSizeBytes = assetSize,
          ExpectedSha256Hex = expectedSha256,
          ReleaseHtmlUrl = string.IsNullOrEmpty(htmlUrl)
              ? $"https://{TrustedWebHost}/{TrustedRepositories[^1]}/releases" // GitHub redirects the old name
              : htmlUrl
        };

        if (channel == ModernReleaseChannel.Stable)
          stable.Add(info);
        else
          previews.Add(info);
      }

      stable.Sort((a, b) =>
      {
        int cmp = b.VersionCode.CompareTo(a.VersionCode);
        return cmp != 0 ? cmp : b.PublishedAtUtc.CompareTo(a.PublishedAtUtc);
      });

      previews.Sort((a, b) =>
      {
        int cmp = b.PublishedAtUtc.CompareTo(a.PublishedAtUtc);
        if (cmp != 0) return cmp;
        cmp = b.VersionCode.CompareTo(a.VersionCode);
        if (cmp != 0) return cmp;
        return (b.PullRequestNumber ?? 0).CompareTo(a.PullRequestNumber ?? 0);
      });

      return new ModernReleaseCatalog
      {
        StableReleases = stable,
        PreviewReleases = previews,
        RejectedCount = rejected
      };
    }

    public static ModernReleaseInstallState EvaluateInstallState(
        ModernReleaseInfo candidate,
        long installedVersionCode,
        string? installedVersionName)
    {
      if (candidate == null)
        throw new ArgumentNullException(nameof(candidate));

      if (candidate.VersionCode > installedVersionCode)
        return ModernReleaseInstallState.UpdateAvailable;

      if (candidate.VersionCode < installedVersionCode)
        return ModernReleaseInstallState.OlderBuild;

      // Equal VersionCode: compare commit SHA if available on both sides, else versionName.
      string? installedSha = ExtractShortShaFromVersionName(installedVersionName);
      string candidateSha = candidate.ShortCommitSha;

      if (!string.IsNullOrEmpty(installedSha) && !string.IsNullOrEmpty(candidateSha))
      {
        int cmpLen = Math.Min(installedSha.Length, candidateSha.Length);
        if (cmpLen >= 7 &&
            string.Equals(installedSha.Substring(0, cmpLen), candidateSha.Substring(0, cmpLen), StringComparison.OrdinalIgnoreCase))
        {
          return ModernReleaseInstallState.Installed;
        }
        return ModernReleaseInstallState.SameBuildDifferentCommit;
      }

      if (!string.IsNullOrWhiteSpace(installedVersionName) &&
          string.Equals(installedVersionName.Trim(), candidate.VersionName.Trim(), StringComparison.OrdinalIgnoreCase))
      {
        return ModernReleaseInstallState.Installed;
      }

      return ModernReleaseInstallState.SameBuildDifferentCommit;
    }

    public static bool CanInstallInPlace(ModernReleaseInstallState state) =>
        state == ModernReleaseInstallState.UpdateAvailable ||
        state == ModernReleaseInstallState.SameBuildDifferentCommit;

    public static bool ShouldRunAutoCheck(
        bool autoCheckEnabled,
        long lastCheckUtcMs,
        long nowUtcMs,
        long intervalMs = DefaultAutoCheckIntervalMs)
    {
      if (!autoCheckEnabled)
        return false;
      if (intervalMs <= 0)
        return true;
      if (lastCheckUtcMs <= 0 || nowUtcMs < lastCheckUtcMs)
        return true;
      return (nowUtcMs - lastCheckUtcMs) >= intervalMs;
    }

    public static bool ShouldShowStableUpdateBanner(
        ModernReleaseInfo? latestStable,
        long installedVersionCode,
        string? installedVersionName,
        string? dismissedTag)
    {
      if (latestStable == null || latestStable.Channel != ModernReleaseChannel.Stable)
        return false;
      if (!string.IsNullOrEmpty(dismissedTag) &&
          string.Equals(dismissedTag, latestStable.TagName, StringComparison.Ordinal))
        return false;
      return EvaluateInstallState(latestStable, installedVersionCode, installedVersionName) == ModernReleaseInstallState.UpdateAvailable;
    }

    public static string? NormalizeSha256Hex(string? raw)
    {
      if (string.IsNullOrWhiteSpace(raw))
        return null;

      var sb = new StringBuilder(64);
      foreach (char c in raw)
      {
        if (c == ':' || char.IsWhiteSpace(c))
          continue;
        sb.Append(char.ToUpperInvariant(c));
      }

      string normalized = sb.ToString();
      return Hex64Regex.IsMatch(normalized) ? normalized : null;
    }

    public static string? NormalizeGitHubAssetDigest(string? digestField)
    {
      if (string.IsNullOrWhiteSpace(digestField))
        return null;
      string trimmed = digestField.Trim();
      const string prefix = "sha256:";
      if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        return null;
      return NormalizeSha256Hex(trimmed.Substring(prefix.Length));
    }

    public static string? ExtractSha256FromReleaseBody(string? body, string expectedAssetName)
    {
      if (string.IsNullOrWhiteSpace(body) || string.IsNullOrWhiteSpace(expectedAssetName))
        return null;

      foreach (string rawLine in body.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
      {
        string line = rawLine.Trim();
        Match m = ChecksumLineRegex.Match(line);
        if (!m.Success)
          continue;
        string file = m.Groups["file"].Value.Trim();
        if (string.Equals(file, expectedAssetName, StringComparison.Ordinal))
          return NormalizeSha256Hex(m.Groups["sha"].Value);
      }

      return null;
    }

    public static bool VerifySha256Hex(string? actualHex, string? expectedHex)
    {
      string? normActual = NormalizeSha256Hex(actualHex);
      string? normExpected = NormalizeSha256Hex(expectedHex);
      if (normActual == null || normExpected == null)
        return false;

      byte[] a = Encoding.ASCII.GetBytes(normActual);
      byte[] b = Encoding.ASCII.GetBytes(normExpected);
      return CryptographicOperations.FixedTimeEquals(a, b);
    }

    public static bool VerifySigningCertificatesMatch(
        IReadOnlyCollection<string>? installedCertSha256Hex,
        IReadOnlyCollection<string>? candidateCertSha256Hex)
    {
      if (installedCertSha256Hex == null || candidateCertSha256Hex == null ||
          installedCertSha256Hex.Count == 0 || candidateCertSha256Hex.Count == 0)
      {
        return false;
      }

      var installedSet = new HashSet<string>(StringComparer.Ordinal);
      foreach (string cert in installedCertSha256Hex)
      {
        string? norm = NormalizeSha256Hex(cert);
        if (norm == null)
          return false;
        installedSet.Add(norm);
      }

      var candidateSet = new HashSet<string>(StringComparer.Ordinal);
      foreach (string cert in candidateCertSha256Hex)
      {
        string? norm = NormalizeSha256Hex(cert);
        if (norm == null)
          return false;
        candidateSet.Add(norm);
      }

      if (installedSet.Count == 0 || installedSet.Count != candidateSet.Count)
        return false;

      string[] sortedInstalled = installedSet.OrderBy(s => s, StringComparer.Ordinal).ToArray();
      string[] sortedCandidate = candidateSet.OrderBy(s => s, StringComparer.Ordinal).ToArray();
      for (int i = 0; i < sortedInstalled.Length; i++)
      {
        if (!VerifySha256Hex(sortedInstalled[i], sortedCandidate[i]))
          return false;
      }

      return true;
    }

    public static string FormatShortFingerprint(string? sha256Hex)
    {
      string? norm = NormalizeSha256Hex(sha256Hex);
      if (norm == null)
        return "unknown";
      return $"{norm.Substring(0, 4)}:{norm.Substring(4, 4)}:…:{norm.Substring(56, 4)}:{norm.Substring(60, 4)}";
    }

    public static string FormatFileSize(long bytes)
    {
      if (bytes <= 0)
        return "0 B";
      double mb = bytes / (1024.0 * 1024.0);
      if (mb >= 1.0)
        return string.Format(CultureInfo.InvariantCulture, "{0:0.0} MB", mb);
      double kb = bytes / 1024.0;
      return string.Format(CultureInfo.InvariantCulture, "{0:0} KB", kb);
    }

    public static string? ExtractShortShaFromVersionName(string? versionName)
    {
      if (string.IsNullOrWhiteSpace(versionName))
        return null;
      int plusIdx = versionName.LastIndexOf('+');
      if (plusIdx < 0 || plusIdx == versionName.Length - 1)
        return null;
      string candidate = versionName.Substring(plusIdx + 1).Trim();
      if (HexShaRegex.IsMatch(candidate))
        return candidate.ToLowerInvariant();
      return null;
    }

    private static string ExtractPlainTextSummary(string body, string? prTitle)
    {
      if (!string.IsNullOrWhiteSpace(prTitle))
        return prTitle!;

      if (string.IsNullOrWhiteSpace(body))
        return string.Empty;

      var lines = body.Split(new[] { '\r', '\n' }, StringSplitOptions.None);
      var collected = new List<string>();
      bool inChangesSection = false;

      foreach (string rawLine in lines)
      {
        string trimmed = rawLine.Trim();
        if (trimmed.StartsWith("### ", StringComparison.Ordinal))
        {
          if (inChangesSection)
            break;
          if (trimmed.Equals("### Changes in this build", StringComparison.OrdinalIgnoreCase))
            inChangesSection = true;
          continue;
        }

        if (inChangesSection && trimmed.StartsWith("- ", StringComparison.Ordinal))
        {
          string cleaned = SanitizeSingleLine(trimmed.Substring(2).Replace("`", string.Empty), 110);
          if (!string.IsNullOrEmpty(cleaned))
          {
            collected.Add("• " + cleaned);
            if (collected.Count >= 4)
              break;
          }
        }
      }

      return string.Join("\n", collected);
    }

    private static string SanitizeSingleLine(string? input, int maxLen)
    {
      if (string.IsNullOrWhiteSpace(input))
        return string.Empty;

      var sb = new StringBuilder(Math.Min(input.Length, maxLen));
      bool lastWasSpace = false;
      foreach (char c in input)
      {
        if (char.IsControl(c))
        {
          if (!lastWasSpace && sb.Length > 0)
          {
            sb.Append(' ');
            lastWasSpace = true;
          }
          continue;
        }

        if (char.IsWhiteSpace(c))
        {
          if (!lastWasSpace && sb.Length > 0)
          {
            sb.Append(' ');
            lastWasSpace = true;
          }
        }
        else
        {
          sb.Append(c);
          lastWasSpace = false;
        }

        if (sb.Length >= maxLen)
          break;
      }

      return sb.ToString().Trim();
    }

    private static string? TryGetString(JsonElement obj, string propertyName)
    {
      if (obj.TryGetProperty(propertyName, out JsonElement el) && el.ValueKind == JsonValueKind.String)
        return el.GetString();
      return null;
    }

    private static string? TryGetNestedString(JsonElement obj, string outerProp, string innerProp)
    {
      if (obj.TryGetProperty(outerProp, out JsonElement outer) && outer.ValueKind == JsonValueKind.Object)
        return TryGetString(outer, innerProp);
      return null;
    }

    private static bool? TryGetBool(JsonElement obj, string propertyName)
    {
      if (obj.TryGetProperty(propertyName, out JsonElement el) &&
          (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False))
        return el.GetBoolean();
      return null;
    }

    private static long? TryGetInt64(JsonElement obj, string propertyName)
    {
      if (obj.TryGetProperty(propertyName, out JsonElement el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out long val))
        return val;
      return null;
    }
  }
}
