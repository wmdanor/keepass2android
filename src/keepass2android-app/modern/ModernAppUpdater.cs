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
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Preferences;
using Android.Provider;
using AndroidX.Core.Content;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  public sealed class ModernInstalledAppIdentity
  {
    public string PackageName { get; init; } = string.Empty;
    public string VersionName { get; init; } = string.Empty;
    public long VersionCode { get; init; }
    public IReadOnlyList<string> SigningCertSha256Hex { get; init; } = Array.Empty<string>();
    public string PrimaryShortFingerprint =>
        SigningCertSha256Hex.Count > 0
            ? ModernReleaseUpdateHelper.FormatShortFingerprint(SigningCertSha256Hex[0])
            : "unknown";
  }

  public enum ModernUpdatePhase
  {
    Downloading,
    Verifying,
    ReadyToInstall
  }

  public sealed class ModernUpdateProgress
  {
    public ModernUpdatePhase Phase { get; init; }
    public long BytesReceived { get; init; }
    public long TotalBytes { get; init; }
    public int Percent =>
        TotalBytes > 0
            ? (int)Math.Clamp((BytesReceived * 100L) / TotalBytes, 0L, 100L)
            : 0;
  }

  public sealed class ModernVerifiedApkResult
  {
    public string VerifiedApkPath { get; init; } = string.Empty;
    public string ComputedSha256Hex { get; init; } = string.Empty;
    public string PackageName { get; init; } = string.Empty;
    public string VersionName { get; init; } = string.Empty;
    public long VersionCode { get; init; }
  }

  public enum ModernInstallLaunchResult
  {
    InstallerLaunched,
    NeedsUnknownSourcesPermission,
    Failed
  }

  public sealed class ModernUpdateSecurityException : Exception
  {
    public ModernUpdateSecurityException(string message) : base(message) { }
  }

  public sealed class ModernUpdateRateLimitException : Exception
  {
    public ModernUpdateRateLimitException(string message) : base(message) { }
  }

  /// <summary>
  /// Zero-third-party GitHub Releases updater for KP2A Modern (Net flavor only).
  /// Strictly pins repository <c>wmdanor/keepass2android</c>, validates HTTPS redirects against
  /// official GitHub release hosts, enforces SHA-256 digest equality, and verifies that the
  /// downloaded APK's package ID and signing certificate exactly match the currently installed
  /// personal build before invoking Android's native package installer.
  /// </summary>
  public static class ModernAppUpdater
  {
    private const string PrefAutoCheckStable = "modern_updater_auto_check_stable";
    private const string PrefLastAutoCheckUtcMs = "modern_updater_last_auto_check_utc_ms";
    private const string PrefDismissedStableTag = "modern_updater_dismissed_stable_tag";
    private const string UpdatesCacheSubdir = "modern_updates";
    private const string PendingApkFileName = "pending-update.apk.tmp";
    private const string VerifiedApkFileName = "verified-update.apk";

#if NoNet
    public static bool IsSupportedInThisBuild => false;
#else
    public static bool IsSupportedInThisBuild => true;
#endif

    public static bool IsAutoCheckStableEnabled(Context context)
    {
      if (!IsSupportedInThisBuild)
        return false;
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      return prefs?.GetBoolean(PrefAutoCheckStable, false) == true;
    }

    public static void SetAutoCheckStableEnabled(Context context, bool enabled)
    {
      if (!IsSupportedInThisBuild)
        return;
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      prefs?.Edit()?.PutBoolean(PrefAutoCheckStable, enabled)?.Apply();
    }

    public static long GetLastAutoCheckUtcMs(Context context)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      return prefs?.GetLong(PrefLastAutoCheckUtcMs, 0L) ?? 0L;
    }

    public static void RecordAutoCheckTimestamp(Context context, long utcMs)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      prefs?.Edit()?.PutLong(PrefLastAutoCheckUtcMs, utcMs)?.Apply();
    }

    public static string? GetDismissedStableTag(Context context)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      return prefs?.GetString(PrefDismissedStableTag, null);
    }

    public static void SetDismissedStableTag(Context context, string? tagName)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      var editor = prefs?.Edit();
      if (editor == null)
        return;
      if (string.IsNullOrEmpty(tagName))
        editor.Remove(PrefDismissedStableTag);
      else
        editor.PutString(PrefDismissedStableTag, tagName);
      editor.Apply();
    }

    public static ModernInstalledAppIdentity GetInstalledAppIdentity(Context context)
    {
      string pkgName = context.PackageName ?? string.Empty;
      var pm = context.PackageManager;
      if (pm == null || string.IsNullOrEmpty(pkgName))
      {
        return new ModernInstalledAppIdentity { PackageName = pkgName };
      }

      PackageInfo? pkgInfo = GetPackageInfoWithSigners(pm, pkgName);
      long versionCode = 0;
      string versionName = string.Empty;
      if (pkgInfo != null)
      {
        versionCode = Build.VERSION.SdkInt >= BuildVersionCodes.P
            ? pkgInfo.LongVersionCode
#pragma warning disable CS0618
            : pkgInfo.VersionCode;
#pragma warning restore CS0618
        versionName = pkgInfo.VersionName ?? string.Empty;
      }

      var certs = ExtractSigningCertificateSha256Hex(pkgInfo);
      return new ModernInstalledAppIdentity
      {
        PackageName = pkgName,
        VersionName = versionName,
        VersionCode = versionCode,
        SigningCertSha256Hex = certs
      };
    }

    public static void CleanupCachedUpdates(Context context)
    {
      try
      {
        string dir = GetUpdatesCacheDir(context);
        if (!Directory.Exists(dir))
          return;
        foreach (string file in Directory.GetFiles(dir))
        {
          try { File.Delete(file); } catch { /* best-effort cleanup */ }
        }
      }
      catch
      {
        // Best-effort cache cleanup
      }
    }

#if NoNet
    public static Task<ModernReleaseCatalog> FetchCatalogAsync(Context context, CancellationToken ct) =>
        Task.FromException<ModernReleaseCatalog>(new NotSupportedException("In-app updates are disabled in the offline edition."));

    public static Task<ModernVerifiedApkResult> DownloadAndVerifyApkAsync(
        Context context,
        ModernReleaseInfo release,
        IProgress<ModernUpdateProgress>? progress,
        CancellationToken ct) =>
        Task.FromException<ModernVerifiedApkResult>(new NotSupportedException("In-app updates are disabled in the offline edition."));

    public static ModernInstallLaunchResult LaunchVerifiedApkInstaller(Activity activity, string verifiedApkPath) =>
        ModernInstallLaunchResult.Failed;

    public static void OpenUnknownAppSourcesSettings(Activity activity) { }
#else
    private static readonly Lazy<HttpClient> SharedHttpClient = new(() =>
    {
      var handler = new HttpClientHandler
      {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
      };
      return new HttpClient(handler, disposeHandler: true)
      {
        Timeout = TimeSpan.FromMinutes(3)
      };
    });

    public static async Task<ModernReleaseCatalog> FetchCatalogAsync(Context context, CancellationToken ct)
    {
      var apiUri = new Uri(ModernReleaseUpdateHelper.TrustedReleasesApiUrl);
      if (!ModernReleaseUpdateHelper.IsTrustedReleasesApiUri(apiUri))
        throw new ModernUpdateSecurityException("Untrusted GitHub API endpoint.");

      var installed = GetInstalledAppIdentity(context);
      using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
      cts.CancelAfter(TimeSpan.FromSeconds(20));

      using var req = new HttpRequestMessage(HttpMethod.Get, apiUri);
      req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
      req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
      req.Headers.TryAddWithoutValidation("User-Agent", BuildUserAgent(installed.VersionName));

      using HttpResponseMessage resp = await SharedHttpClient.Value
          .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token)
          .ConfigureAwait(false);

      if (resp.StatusCode == HttpStatusCode.Forbidden || (int)resp.StatusCode == 429)
      {
        if (resp.Headers.TryGetValues("X-RateLimit-Remaining", out var rem) && rem.Contains("0"))
          throw new ModernUpdateRateLimitException("GitHub API rate limit exceeded.");
        if ((int)resp.StatusCode == 429)
          throw new ModernUpdateRateLimitException("GitHub API rate limit exceeded.");
      }

      if (!resp.IsSuccessStatusCode)
      {
        throw new HttpRequestException($"GitHub Releases API returned HTTP {(int)resp.StatusCode}.");
      }

      if (resp.Content.Headers.ContentLength is long contentLen && contentLen > ModernReleaseUpdateHelper.MaxApiResponseBytes)
        throw new ModernUpdateSecurityException("GitHub API response exceeded safety size limit.");

      await using Stream stream = await resp.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
      using var ms = new MemoryStream();
      byte[] buffer = new byte[16 * 1024];
      long totalRead = 0;
      int read;
      while ((read = await stream.ReadAsync(buffer, 0, buffer.Length, cts.Token).ConfigureAwait(false)) > 0)
      {
        totalRead += read;
        if (totalRead > ModernReleaseUpdateHelper.MaxApiResponseBytes)
          throw new ModernUpdateSecurityException("GitHub API response exceeded safety size limit.");
        ms.Write(buffer, 0, read);
      }

      string json = Encoding.UTF8.GetString(ms.ToArray());
      return ModernReleaseUpdateHelper.ParseReleasesJson(json, isOfflineFlavor: false);
    }

    public static async Task<ModernVerifiedApkResult> DownloadAndVerifyApkAsync(
        Context context,
        ModernReleaseInfo release,
        IProgress<ModernUpdateProgress>? progress,
        CancellationToken ct)
    {
      if (release == null)
        throw new ArgumentNullException(nameof(release));

      if (!ModernReleaseUpdateHelper.IsTrustedPublisherLogin(release.PublisherLogin))
        throw new ModernUpdateSecurityException("Release publisher is not authorized.");

      if (!Uri.TryCreate(release.AssetDownloadUrl, UriKind.Absolute, out Uri? initialUri) ||
          !ModernReleaseUpdateHelper.IsTrustedInitialDownloadUri(initialUri, release.TagName, release.AssetName))
      {
        throw new ModernUpdateSecurityException("Release download URL failed GitHub repository validation.");
      }

      if (ModernReleaseUpdateHelper.NormalizeSha256Hex(release.ExpectedSha256Hex) == null)
        throw new ModernUpdateSecurityException("Release is missing a valid SHA-256 digest.");

      ModernInstalledAppIdentity installed = GetInstalledAppIdentity(context);
      if (installed.SigningCertSha256Hex.Count == 0)
        throw new ModernUpdateSecurityException("Could not read installed app signing certificate for verification.");

      if (release.VersionCode < installed.VersionCode)
        throw new ModernUpdateSecurityException("In-place downgrade to an older build is not permitted.");

      string cacheDir = GetUpdatesCacheDir(context);
      Directory.CreateDirectory(cacheDir);
      CleanupCachedUpdates(context);

      string pendingPath = Path.Combine(cacheDir, PendingApkFileName);
      string verifiedPath = Path.Combine(cacheDir, VerifiedApkFileName);

      try
      {
        using HttpResponseMessage resp = await SendValidatedDownloadRequestAsync(initialUri, installed.VersionName, ct)
            .ConfigureAwait(false);

        long expectedTotal = resp.Content.Headers.ContentLength ?? release.AssetSizeBytes;
        if (expectedTotal > ModernReleaseUpdateHelper.MaxApkBytes)
          throw new ModernUpdateSecurityException("APK size exceeds safety limit.");

        string computedSha256Hex;
        using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        await using (Stream remoteStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
        await using (var fileStream = new FileStream(pendingPath, FileMode.Create, FileAccess.Write, FileShare.None, 32 * 1024, useAsync: true))
        {
          byte[] buffer = new byte[32 * 1024];
          long totalRead = 0;
          long lastReportedBytes = -1;
          int read;
          while ((read = await remoteStream.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) > 0)
          {
            totalRead += read;
            if (totalRead > ModernReleaseUpdateHelper.MaxApkBytes)
              throw new ModernUpdateSecurityException("Downloaded APK exceeded safety size limit.");

            hasher.AppendData(buffer, 0, read);
            await fileStream.WriteAsync(buffer, 0, read, ct).ConfigureAwait(false);

            if (totalRead - lastReportedBytes >= 128 * 1024 || totalRead == expectedTotal)
            {
              lastReportedBytes = totalRead;
              progress?.Report(new ModernUpdateProgress
              {
                Phase = ModernUpdatePhase.Downloading,
                BytesReceived = totalRead,
                TotalBytes = Math.Max(expectedTotal, totalRead)
              });
            }
          }

          await fileStream.FlushAsync(ct).ConfigureAwait(false);
          if (totalRead <= 0)
            throw new ModernUpdateSecurityException("Downloaded APK was empty.");

          byte[] digestBytes = hasher.GetHashAndReset();
          computedSha256Hex = Convert.ToHexString(digestBytes);
        }

        progress?.Report(new ModernUpdateProgress
        {
          Phase = ModernUpdatePhase.Verifying,
          BytesReceived = expectedTotal,
          TotalBytes = expectedTotal
        });

        // 1. Verify cryptographic SHA-256 digest against GitHub release metadata.
        if (!ModernReleaseUpdateHelper.VerifySha256Hex(computedSha256Hex, release.ExpectedSha256Hex))
          throw new ModernUpdateSecurityException("SHA-256 checksum mismatch. Downloaded APK was discarded.");

        // 2. Verify APK package ID, versionCode, and exact personal signing certificate match.
        var pm = context.PackageManager ?? throw new ModernUpdateSecurityException("Android PackageManager unavailable.");
        PackageInfo? archiveInfo = GetArchivePackageInfoWithSigners(pm, pendingPath);
        if (archiveInfo == null)
          throw new ModernUpdateSecurityException("Downloaded file is not a valid Android APK.");

        if (!string.Equals(archiveInfo.PackageName, installed.PackageName, StringComparison.Ordinal))
        {
          throw new ModernUpdateSecurityException(
              $"Package ID mismatch (expected '{installed.PackageName}', got '{archiveInfo.PackageName}').");
        }

        long archiveVersionCode = Build.VERSION.SdkInt >= BuildVersionCodes.P
            ? archiveInfo.LongVersionCode
#pragma warning disable CS0618
            : archiveInfo.VersionCode;
#pragma warning restore CS0618

        if (archiveVersionCode < installed.VersionCode)
          throw new ModernUpdateSecurityException($"APK build {archiveVersionCode} is older than installed build {installed.VersionCode}.");

        IReadOnlyList<string> archiveCerts = ExtractSigningCertificateSha256Hex(archiveInfo);
        if (!ModernReleaseUpdateHelper.VerifySigningCertificatesMatch(installed.SigningCertSha256Hex, archiveCerts))
        {
          throw new ModernUpdateSecurityException(
              "APK signing certificate does not match your personal signing key. Update blocked.");
        }

        if (File.Exists(verifiedPath))
          File.Delete(verifiedPath);
        File.Move(pendingPath, verifiedPath);

        progress?.Report(new ModernUpdateProgress
        {
          Phase = ModernUpdatePhase.ReadyToInstall,
          BytesReceived = expectedTotal,
          TotalBytes = expectedTotal
        });

        return new ModernVerifiedApkResult
        {
          VerifiedApkPath = verifiedPath,
          ComputedSha256Hex = computedSha256Hex,
          PackageName = archiveInfo.PackageName ?? string.Empty,
          VersionName = archiveInfo.VersionName ?? release.VersionName,
          VersionCode = archiveVersionCode
        };
      }
      catch
      {
        TryDeleteFile(pendingPath);
        TryDeleteFile(verifiedPath);
        throw;
      }
    }

    public static ModernInstallLaunchResult LaunchVerifiedApkInstaller(Activity activity, string verifiedApkPath)
    {
      if (activity == null || string.IsNullOrWhiteSpace(verifiedApkPath))
        return ModernInstallLaunchResult.Failed;

      string expectedDir = Path.GetFullPath(GetUpdatesCacheDir(activity));
      string fullApkPath = Path.GetFullPath(verifiedApkPath);
      if (!fullApkPath.StartsWith(expectedDir + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
          !File.Exists(fullApkPath))
      {
        return ModernInstallLaunchResult.Failed;
      }

      if (Build.VERSION.SdkInt >= BuildVersionCodes.O)
      {
        if (activity.PackageManager?.CanRequestPackageInstalls() != true)
          return ModernInstallLaunchResult.NeedsUnknownSourcesPermission;
      }

      string authority = $"{activity.PackageName}.updatefileprovider";
      var apkFile = new Java.IO.File(fullApkPath);
      Android.Net.Uri? contentUri = FileProvider.GetUriForFile(activity, authority, apkFile);
      if (contentUri == null)
        return ModernInstallLaunchResult.Failed;

      var installIntent = new Intent(Intent.ActionView);
      installIntent.SetDataAndType(contentUri, "application/vnd.android.package-archive");
      installIntent.AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.NewTask);
      activity.StartActivity(installIntent);
      return ModernInstallLaunchResult.InstallerLaunched;
    }

    public static void OpenUnknownAppSourcesSettings(Activity activity)
    {
      if (Build.VERSION.SdkInt < BuildVersionCodes.O)
        return;

      var settingsIntent = new Intent(
          Settings.ActionManageUnknownAppSources,
          Android.Net.Uri.Parse($"package:{activity.PackageName}"));
      activity.StartActivity(settingsIntent);
    }

    private static async Task<HttpResponseMessage> SendValidatedDownloadRequestAsync(
        Uri initialUri,
        string installedVersionName,
        CancellationToken ct)
    {
      Uri currentUri = initialUri;
      for (int hop = 0; hop <= ModernReleaseUpdateHelper.MaxRedirectHops; hop++)
      {
        using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
        req.Headers.TryAddWithoutValidation("User-Agent", BuildUserAgent(installedVersionName));

        HttpResponseMessage resp = await SharedHttpClient.Value
            .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);

        int code = (int)resp.StatusCode;
        if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
        {
          Uri? location = resp.Headers.Location;
          resp.Dispose();
          if (location == null)
            throw new ModernUpdateSecurityException("GitHub redirect response was missing Location header.");

          Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
          if (!ModernReleaseUpdateHelper.IsTrustedDownloadRedirectUri(nextUri))
            throw new ModernUpdateSecurityException($"Blocked untrusted download redirect host: {nextUri.Host}");

          currentUri = nextUri;
          continue;
        }

        if (!resp.IsSuccessStatusCode)
        {
          resp.Dispose();
          throw new HttpRequestException($"APK download failed with HTTP {code}.");
        }

        return resp;
      }

      throw new ModernUpdateSecurityException("Too many HTTP redirects while downloading APK.");
    }

    private static string BuildUserAgent(string versionName)
    {
      string clean = string.IsNullOrWhiteSpace(versionName) ? "dev" : versionName.Replace(' ', '_');
      return $"KP2A-Modern/{clean}";
    }
#endif

    private static string GetUpdatesCacheDir(Context context)
    {
      string baseCache = context.CacheDir?.AbsolutePath ?? Path.GetTempPath();
      return Path.Combine(baseCache, UpdatesCacheSubdir);
    }

    private static void TryDeleteFile(string path)
    {
      try
      {
        if (File.Exists(path))
          File.Delete(path);
      }
      catch
      {
        // Best-effort cleanup
      }
    }

    private static PackageInfo? GetPackageInfoWithSigners(PackageManager pm, string packageName)
    {
      if (Build.VERSION.SdkInt >= BuildVersionCodes.P)
      {
        PackageInfo? info = pm.GetPackageInfo(packageName, PackageInfoFlags.SigningCertificates);
        if (info?.SigningInfo != null)
          return info;
      }
#pragma warning disable CS0618
      return pm.GetPackageInfo(packageName, PackageInfoFlags.Signatures);
#pragma warning restore CS0618
    }

    private static PackageInfo? GetArchivePackageInfoWithSigners(PackageManager pm, string apkPath)
    {
      if (Build.VERSION.SdkInt >= BuildVersionCodes.P)
      {
        PackageInfo? info = pm.GetPackageArchiveInfo(apkPath, PackageInfoFlags.SigningCertificates);
        if (info?.SigningInfo != null && ExtractSigningCertificateSha256Hex(info).Count > 0)
          return info;
      }
#pragma warning disable CS0618
      return pm.GetPackageArchiveInfo(apkPath, PackageInfoFlags.Signatures);
#pragma warning restore CS0618
    }

    private static IReadOnlyList<string> ExtractSigningCertificateSha256Hex(PackageInfo? pkgInfo)
    {
      if (pkgInfo == null)
        return Array.Empty<string>();

      Signature[]? signatures = null;
      if (Build.VERSION.SdkInt >= BuildVersionCodes.P && pkgInfo.SigningInfo != null)
      {
        signatures = pkgInfo.SigningInfo.GetApkContentsSigners();
      }
      if (signatures == null || signatures.Length == 0)
      {
#pragma warning disable CS0618
        signatures = pkgInfo.Signatures?.ToArray();
#pragma warning restore CS0618
      }

      if (signatures == null || signatures.Length == 0)
        return Array.Empty<string>();

      var hashes = new List<string>(signatures.Length);
      foreach (Signature sig in signatures)
      {
        byte[]? rawCert = sig.ToByteArray();
        if (rawCert == null || rawCert.Length == 0)
          continue;
        byte[] digest = SHA256.HashData(rawCert);
        hashes.Add(Convert.ToHexString(digest));
      }
      return hashes;
    }
  }
}
