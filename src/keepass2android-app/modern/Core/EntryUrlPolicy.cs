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

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Normalizes and checks URLs stored in (possibly shared or imported) entries before they are handed to other apps.
  /// Custom app schemes such as ssh:// or androidapp:// stay usable, only schemes which are never a link target are blocked.
  /// </summary>
  public static class EntryUrlPolicy
  {
    private static readonly string[] BlockedSchemes =
    {
      // scripts and inline documents
      "javascript", "vbscript", "data", "blob", "about", "view-source",
      // files and app-internal data
      "file", "content", "jar", "android.resource",
      // intent redirection
      "intent", "android-app",
      // contains the TOTP secret itself
      "otpauth", "otpauth-migration",
      // KeePass desktop command lines
      "cmd"
    };

    public static bool TryGetLaunchableUrl(string? rawUrl, out string url)
    {
      url = (rawUrl ?? string.Empty).Trim();
      if (url.Length == 0)
        return false;

      foreach (char c in url)
      {
        if (char.IsControl(c))
          return false;
      }

      string? scheme = GetScheme(url);
      if (scheme == null)
      {
        url = "https://" + url;
        return true;
      }

      return Array.IndexOf(BlockedSchemes, scheme.ToLowerInvariant()) < 0;
    }

    /// <summary>
    /// Returns the scheme, or null if the text has none (including "host:port" and "www.").
    /// </summary>
    private static string? GetScheme(string url)
    {
      int colon = url.IndexOf(':');
      if (colon <= 0 || !IsAsciiLetter(url[0]))
        return null;

      for (int i = 1; i < colon; i++)
      {
        char c = url[i];
        if (!IsAsciiLetter(c) && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.')
          return null;
      }

      string scheme = url.Substring(0, colon);
      if (Array.IndexOf(BlockedSchemes, scheme.ToLowerInvariant()) >= 0)
        return scheme;

      return IsPortSuffix(url, colon + 1) && !IsPhoneScheme(scheme) ? null : scheme;
    }

    // "example.com:8443/login" is a host with a port, not the scheme "example.com"
    private static bool IsPortSuffix(string url, int start)
    {
      int i = start;
      while (i < url.Length && url[i] >= '0' && url[i] <= '9')
        i++;

      return i > start && i - start <= 5 && (i == url.Length || url[i] == '/' || url[i] == '?' || url[i] == '#');
    }

    private static bool IsPhoneScheme(string scheme) =>
        string.Equals(scheme, "tel", StringComparison.OrdinalIgnoreCase)
        || string.Equals(scheme, "sms", StringComparison.OrdinalIgnoreCase)
        || string.Equals(scheme, "smsto", StringComparison.OrdinalIgnoreCase);

    private static bool IsAsciiLetter(char c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  }
}
