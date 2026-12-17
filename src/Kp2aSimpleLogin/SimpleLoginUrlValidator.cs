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
using System.Text;

namespace Kp2aSimpleLogin
{
  /// <summary>
  /// Validates SimpleLogin instance URLs (enforcing HTTPS explicitly), extracts clean hostnames
  /// from entry URLs for alias recommendations, and sanitizes custom alias prefixes.
  /// </summary>
  public static class SimpleLoginUrlValidator
  {
    public const string DefaultInstanceUrl = "https://app.simplelogin.io";
    public const int MaxPrefixLength = 64;

    public static bool TryValidateInstanceUrl(string? rawUrl, out Uri? normalizedUri, out string? error)
    {
      normalizedUri = null;
      error = null;

      string candidate = string.IsNullOrWhiteSpace(rawUrl) ? DefaultInstanceUrl : rawUrl.Trim();
      foreach (char c in candidate)
      {
        if (char.IsControl(c))
        {
          error = "Instance URL contains invalid control characters.";
          return false;
        }
      }

      if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? parsed))
      {
        error = "Instance URL must be a valid absolute HTTPS URL (e.g. https://app.simplelogin.io).";
        return false;
      }

      if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
      {
        error = "SimpleLogin instance URL must use https://.";
        return false;
      }

      if (string.IsNullOrWhiteSpace(parsed.Host))
      {
        error = "Instance URL must include a valid host.";
        return false;
      }

      if (!string.IsNullOrEmpty(parsed.UserInfo))
      {
        error = "Instance URL must not embed credentials.";
        return false;
      }

      if (!string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
      {
        error = "Instance URL must not include a query string or fragment.";
        return false;
      }

      var builder = new UriBuilder(parsed)
      {
        Scheme = Uri.UriSchemeHttps,
        Path = parsed.AbsolutePath.TrimEnd('/')
      };
      if (parsed.IsDefaultPort)
        builder.Port = -1;

      normalizedUri = builder.Uri;
      return true;
    }

    public static Uri ValidateInstanceUrlOrThrow(string? rawUrl)
    {
      if (!TryValidateInstanceUrl(rawUrl, out Uri? uri, out string? error) || uri == null)
        throw new ArgumentException(error ?? "Invalid SimpleLogin instance URL.", nameof(rawUrl));
      return uri;
    }

    /// <summary>
    /// Extracts a clean lowercase hostname from an entry URL (e.g. "https://sub.example.com/login" -> "sub.example.com").
    /// Returns null for non-web schemes such as androidapp:// or invalid/empty inputs.
    /// </summary>
    public static string? ExtractHostname(string? rawEntryUrl)
    {
      if (string.IsNullOrWhiteSpace(rawEntryUrl))
        return null;

      string trimmed = rawEntryUrl.Trim();
      if (trimmed.StartsWith("androidapp://", StringComparison.OrdinalIgnoreCase)
          || trimmed.StartsWith("cmd://", StringComparison.OrdinalIgnoreCase)
          || trimmed.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
      {
        return null;
      }

      if (!trimmed.Contains("://", StringComparison.Ordinal))
        trimmed = "https://" + trimmed;

      if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri))
        return null;

      if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
          && !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
      {
        return null;
      }

      string host = uri.Host.Trim().TrimEnd('.').ToLowerInvariant();
      if (string.IsNullOrEmpty(host) || !host.Contains('.', StringComparison.Ordinal))
        return null;

      return host;
    }

    /// <summary>
    /// Generates a safe SimpleLogin custom alias prefix from a hostname or entry title.
    /// </summary>
    public static string SanitizePrefix(string? rawInput)
    {
      if (string.IsNullOrWhiteSpace(rawInput))
        return string.Empty;

      string s = rawInput.Trim().ToLowerInvariant();
      if (s.StartsWith("www.", StringComparison.Ordinal))
        s = s.Substring(4);

      var sb = new StringBuilder(s.Length);
      bool lastWasSep = false;
      foreach (char c in s)
      {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        {
          sb.Append(c);
          lastWasSep = false;
        }
        else if (c == '.' || c == '-' || c == '_')
        {
          if (sb.Length > 0 && !lastWasSep)
          {
            sb.Append(c);
            lastWasSep = true;
          }
        }
        else if (char.IsWhiteSpace(c))
        {
          if (sb.Length > 0 && !lastWasSep)
          {
            sb.Append('-');
            lastWasSep = true;
          }
        }

        if (sb.Length >= MaxPrefixLength)
          break;
      }

      return sb.ToString().Trim('.', '-', '_');
    }

    public static string SuggestPrefixFromHostname(string? hostname)
    {
      if (string.IsNullOrWhiteSpace(hostname))
        return string.Empty;

      string clean = hostname.Trim().ToLowerInvariant();
      if (clean.StartsWith("www.", StringComparison.Ordinal))
        clean = clean.Substring(4);

      // Use primary domain label when possible (e.g. "accounts.github.com" -> "github")
      string[] parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
      if (parts.Length >= 2)
      {
        string label = parts.Length >= 3 && parts[^1].Length == 2 && parts[^2].Length <= 3
            ? parts[^3]
            : parts[^2];
        return SanitizePrefix(label);
      }

      return SanitizePrefix(clean);
    }
  }
}
