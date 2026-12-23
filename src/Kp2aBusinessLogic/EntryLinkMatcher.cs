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
using System.Net;
using System.Text.RegularExpressions;

namespace keepass2android
{
  /// <summary>
  /// Decides whether an entry belongs to a website or Android app that asks for credentials.
  /// Only link fields are considered, and hosts and package names are compared as a whole: a substring match would offer
  /// the google.com login on le.com.
  /// </summary>
  public static class EntryLinkMatcher
  {
    public const string AndroidAppScheme = "androidapp://";
    public const string UrlField = "URL";
    public const string AdditionalUrlPrefix = "KP2A_URL";

    /// <summary>Score of an exact host or app match. Matches of a parent domain score lower.</summary>
    public const int ExactMatch = int.MaxValue;

    // "AndroidApp1" is written by Keepass2Android, "AndroidApp" and "AndroidApp_1" by KeePassDX and for passkeys
    private static readonly Regex AppFieldRegex = new Regex(@"^AndroidApp(_?[0-9]+)?$", RegexOptions.CultureInvariant);

    public static bool IsAppField(string? key) => key != null && AppFieldRegex.IsMatch(key);

    public static bool IsLinkField(string? key) =>
      key != null && (key == UrlField || key.StartsWith(AdditionalUrlPrefix, StringComparison.Ordinal) || IsAppField(key));

    /// <summary>
    /// Returns 0 if none of the entry's link fields matches the query, otherwise a score which is higher for closer matches.
    /// </summary>
    /// <param name="query">A URL, a domain without scheme or "androidapp://" followed by a package name.</param>
    /// <param name="fields">Entry fields with resolved references. Fields which are no link fields are ignored.</param>
    /// <param name="publicSuffixes">Domains like github.io, whose subdomains belong to different owners.</param>
    public static int GetMatchScore(string? query, IEnumerable<KeyValuePair<string, string>> fields, PublicSuffixList publicSuffixes)
    {
      string trimmedQuery = (query ?? string.Empty).Trim();
      string? queryPackage = GetPackageName(trimmedQuery);
      string? queryHost = queryPackage == null ? GetHost(trimmedQuery) : null;
      if (queryPackage == null && queryHost == null)
        return 0;

      int best = 0;
      foreach (var field in fields)
      {
        if (!IsLinkField(field.Key))
          continue;

        string value = (field.Value ?? string.Empty).Trim();
        string? package = GetPackageName(value) ?? (IsAppField(field.Key) && value.Length > 0 ? value : null);

        if (queryPackage != null)
        {
          if (string.Equals(package, queryPackage, StringComparison.Ordinal))
            return ExactMatch;
        }
        else if (package == null)
        {
          best = Math.Max(best, GetHostScore(queryHost!, GetHost(value), publicSuffixes));
        }
      }
      return best;
    }

    /// <summary>
    /// Tells whether the entry belongs to the same app or to any subdomain of the same website, as mail.proton.me and
    /// account.proton.me do. Use this only to recognize a login which is already saved. Which logins are suggested is
    /// decided by <see cref="GetMatchScore"/>, which is stricter.
    /// </summary>
    public static bool IsSameSiteOrApp(string? query, IEnumerable<KeyValuePair<string, string>> fields, PublicSuffixList publicSuffixes)
    {
      var links = new List<KeyValuePair<string, string>>(fields);
      if (GetMatchScore(query, links, publicSuffixes) > 0)
        return true;

      string trimmedQuery = (query ?? string.Empty).Trim();
      string? queryHost = GetPackageName(trimmedQuery) == null ? GetHost(trimmedQuery) : null;
      string? queryDomain = queryHost == null ? null : publicSuffixes.GetRegistrableDomain(queryHost);
      if (queryDomain == null)
        return false;

      foreach (var field in links)
      {
        if (!IsLinkField(field.Key) || IsAppField(field.Key) || GetPackageName((field.Value ?? string.Empty).Trim()) != null)
          continue;
        string? host = GetHost(field.Value);
        if (host != null && publicSuffixes.GetRegistrableDomain(host) == queryDomain)
          return true;
      }
      return false;
    }

    private static int GetHostScore(string queryHost, string? entryHost, PublicSuffixList publicSuffixes)
    {
      if (entryHost == null)
        return 0;
      if (queryHost == entryHost)
        return ExactMatch;

      if (entryHost.StartsWith("www.", StringComparison.Ordinal) && entryHost.IndexOf('.', 4) > 0)
      {
        entryHost = entryHost.Substring(4);
        if (queryHost == entryHost)
          return ExactMatch;
      }

      // Never treat a top-level domain, an intranet name or an IP address as the parent of another host
      if (entryHost.IndexOf('.') < 0 || IPAddress.TryParse(entryHost, out _))
        return 0;

      return queryHost.EndsWith("." + entryHost, StringComparison.Ordinal) && !publicSuffixes.IsPublicSuffix(entryHost)
        ? entryHost.Length
        : 0;
    }

    /// <summary>
    /// Returns the package name of an "androidapp://" link, or null if it is no such link.
    /// </summary>
    // This is an identifier and no URL: Uri would change it to lower case, but package names are case-sensitive
    public static string? GetPackageName(string value)
    {
      if (!value.StartsWith(AndroidAppScheme, StringComparison.OrdinalIgnoreCase))
        return null;
      return value.Substring(AndroidAppScheme.Length).TrimEnd('/');
    }

    /// <summary>
    /// Returns the lower-case ASCII host of a URL or of a domain without scheme, or null if <see cref="Uri"/> rejects it.
    /// </summary>
    public static string? GetHost(string? url)
    {
      string text = (url ?? string.Empty).Trim();
      if (!Uri.TryCreate(text, UriKind.RelativeOrAbsolute, out Uri? uri))
        return null;

      // Without a scheme, "google.com" is a relative URI and "google.com:8080" is one with the scheme "google.com"
      if ((!uri.IsAbsoluteUri || (uri.Host.Length == 0 && !uri.IsFile))
          && !Uri.TryCreate(Uri.UriSchemeHttps + Uri.SchemeDelimiter + text, UriKind.Absolute, out uri))
        return null;

      // Mail addresses and network shares have a host, but they are no websites
      if (uri.IsFile || uri.Scheme == Uri.UriSchemeMailto)
        return null;

      string host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
      return host.Length > 0 ? host : null;
    }
  }
}
