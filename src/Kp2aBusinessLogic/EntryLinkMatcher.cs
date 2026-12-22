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
    private static readonly Regex SchemeRegex = new Regex(@"^[a-zA-Z][a-zA-Z0-9+.\-]*://", RegexOptions.CultureInvariant);

    public static bool IsAppField(string? key) => key != null && AppFieldRegex.IsMatch(key);

    public static bool IsLinkField(string? key) =>
      key != null && (key == UrlField || key.StartsWith(AdditionalUrlPrefix, StringComparison.Ordinal) || IsAppField(key));

    /// <summary>
    /// Returns 0 if none of the entry's link fields matches the query, otherwise a score which is higher for closer matches.
    /// </summary>
    /// <param name="query">A URL, a domain without scheme or "androidapp://" followed by a package name.</param>
    /// <param name="fields">Entry fields with resolved references. Fields which are no link fields are ignored.</param>
    public static int GetMatchScore(string? query, IEnumerable<KeyValuePair<string, string>> fields)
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
          best = Math.Max(best, GetHostScore(queryHost!, GetHost(value)));
        }
      }
      return best;
    }

    private static int GetHostScore(string queryHost, string? entryHost)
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

      return queryHost.EndsWith("." + entryHost, StringComparison.Ordinal) ? entryHost.Length : 0;
    }

    private static string? GetPackageName(string value)
    {
      if (!value.StartsWith(AndroidAppScheme, StringComparison.OrdinalIgnoreCase))
        return null;
      return value.Substring(AndroidAppScheme.Length).TrimEnd('/');
    }

    /// <summary>
    /// Returns the lower-case ASCII host of a URL or of a domain without scheme, or null if there is none.
    /// </summary>
    public static string? GetHost(string? url)
    {
      string rest = (url ?? string.Empty).Trim();
      Match scheme = SchemeRegex.Match(rest);
      if (scheme.Success)
        rest = rest.Substring(scheme.Length);

      int end = rest.IndexOfAny(new[] { '/', '\\', '?', '#' });
      if (end >= 0)
        rest = rest.Substring(0, end);

      rest = rest.Substring(rest.LastIndexOf('@') + 1);

      if (rest.StartsWith("[", StringComparison.Ordinal))
      {
        int close = rest.IndexOf(']');
        return close > 1 && IPAddress.TryParse(rest.Substring(1, close - 1), out var ipv6) ? ipv6.ToString() : null;
      }

      int colon = rest.IndexOf(':');
      if (colon >= 0)
      {
        // Anything but a port means that this is no host, e.g. "tel:123 456"
        for (int i = colon + 1; i < rest.Length; i++)
        {
          if (rest[i] < '0' || rest[i] > '9')
            return null;
        }
        rest = rest.Substring(0, colon);
      }

      rest = rest.TrimEnd('.');
      if (rest.Length == 0)
        return null;
      foreach (char c in rest)
      {
        if (char.IsWhiteSpace(c) || char.IsControl(c))
          return null;
      }

      try
      {
        rest = new IdnMapping().GetAscii(rest);
      }
      catch (ArgumentException)
      {
        // Not a valid international name. Compare it as it is, for example if it contains "_".
      }
      return rest.ToLowerInvariant();
    }
  }
}
