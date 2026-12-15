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
using System.Text;

namespace keepass2android.modern.Core
{
  public enum OtpAlgorithm
  {
    Sha1 = 0,
    Sha256 = 1,
    Sha512 = 2
  }

  public sealed class ParsedOtpConfig
  {
    public string Secret { get; set; } = string.Empty;
    public int Digits { get; set; } = 6;
    public int Period { get; set; } = 30;
    public OtpAlgorithm Algorithm { get; set; } = OtpAlgorithm.Sha1;
    public bool IsSteam { get; set; }
    public string Issuer { get; set; } = string.Empty;
    public string AccountName { get; set; } = string.Empty;
  }

  /// <summary>
  /// Pure C# otpauth:// URI parser, Base32 validator/normalizer, and canonical URI formatter
  /// compatible with KeePassXC and Keepass2Android's KeeWebOtpPluginAdapter ("otp" attribute).
  /// </summary>
  public static class OtpUriHelper
  {
    public static string NormalizeBase32Secret(string? rawSecret, bool fixAmbiguousChars = true)
    {
      if (string.IsNullOrWhiteSpace(rawSecret))
        return string.Empty;

      var sb = new StringBuilder(rawSecret.Length);
      foreach (char rawCh in rawSecret)
      {
        char ch = char.ToUpperInvariant(rawCh);
        if (fixAmbiguousChars)
        {
          ch = ch switch
          {
            '0' => 'O',
            '1' => 'L',
            '8' => 'B',
            _ => ch
          };
        }

        if ((ch >= 'A' && ch <= 'Z') || (ch >= '2' && ch <= '7'))
        {
          sb.Append(ch);
        }
      }

      string clean = sb.ToString();
      if (clean.Length == 0)
        return string.Empty;

      int rem = clean.Length % 8;
      if (rem != 0)
        clean = clean + new string('=', 8 - rem);

      return clean;
    }

    public static bool IsValidBase32(string? input)
    {
      if (string.IsNullOrWhiteSpace(input))
        return false;

      string trimmed = input.Trim().Replace(" ", string.Empty).Replace("-", string.Empty);
      if (trimmed.Length == 0)
        return false;

      int paddingStart = trimmed.IndexOf('=');
      int dataLen = paddingStart >= 0 ? paddingStart : trimmed.Length;
      if (dataLen < 2)
        return false;

      for (int i = 0; i < trimmed.Length; i++)
      {
        char ch = char.ToUpperInvariant(trimmed[i]);
        if (i >= dataLen)
        {
          if (ch != '=')
            return false;
        }
        else if (!((ch >= 'A' && ch <= 'Z') || (ch >= '2' && ch <= '7')))
        {
          return false;
        }
      }

      return true;
    }

    public static bool TryParseInput(string? input, out ParsedOtpConfig config, out string? error)
    {
      config = new ParsedOtpConfig();
      error = null;

      if (string.IsNullOrWhiteSpace(input))
      {
        error = "TOTP secret or otpauth:// URI cannot be empty.";
        return false;
      }

      string trimmed = input.Trim();
      if (trimmed.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
      {
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
          error = "Invalid otpauth:// URI.";
          return false;
        }

        if (!string.Equals(uri.Host, "totp", StringComparison.OrdinalIgnoreCase))
        {
          error = "Only otpauth://totp/ URIs are supported.";
          return false;
        }

        var query = ParseQuery(uri.Query);
        if (!query.TryGetValue("secret", out string? rawSecret) || string.IsNullOrWhiteSpace(rawSecret))
        {
          error = "The otpauth:// URI does not contain a secret parameter.";
          return false;
        }

        string cleanSecret = rawSecret.Trim().Replace(" ", string.Empty).ToUpperInvariant();
        if (!IsValidBase32(cleanSecret))
        {
          error = "The TOTP secret in the URI is not valid Base32.";
          return false;
        }

        config.Secret = NormalizeBase32Secret(cleanSecret, fixAmbiguousChars: false);

        if (query.TryGetValue("encoder", out string? encoder)
            && string.Equals(encoder, "steam", StringComparison.OrdinalIgnoreCase))
        {
          config.IsSteam = true;
          config.Digits = 5;
          config.Period = 30;
          config.Algorithm = OtpAlgorithm.Sha1;
        }

        if (query.TryGetValue("digits", out string? digitsStr)
            && int.TryParse(digitsStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int digits))
        {
          if (digits < 5 || digits > 10)
          {
            error = "TOTP digits must be between 5 and 10.";
            return false;
          }
          config.Digits = digits;
        }

        if (query.TryGetValue("period", out string? periodStr)
            && int.TryParse(periodStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int period))
        {
          if (period <= 0 || period > 86400)
          {
            error = "TOTP period must be positive.";
            return false;
          }
          config.Period = period;
        }

        if (query.TryGetValue("algorithm", out string? algStr))
        {
          if (string.Equals(algStr, "SHA256", StringComparison.OrdinalIgnoreCase))
            config.Algorithm = OtpAlgorithm.Sha256;
          else if (string.Equals(algStr, "SHA512", StringComparison.OrdinalIgnoreCase))
            config.Algorithm = OtpAlgorithm.Sha512;
          else if (string.Equals(algStr, "SHA1", StringComparison.OrdinalIgnoreCase))
            config.Algorithm = OtpAlgorithm.Sha1;
          else
          {
            error = $"Unsupported TOTP algorithm '{algStr}'.";
            return false;
          }
        }

        string path = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/'));
        int colon = path.IndexOf(':');
        if (colon >= 0)
        {
          config.Issuer = path.Substring(0, colon).Trim();
          config.AccountName = path.Substring(colon + 1).Trim();
        }
        else if (!string.IsNullOrEmpty(path))
        {
          config.AccountName = path;
        }

        if (query.TryGetValue("issuer", out string? qIssuer) && !string.IsNullOrWhiteSpace(qIssuer))
          config.Issuer = qIssuer.Trim();

        return true;
      }

      // Raw Base32 secret
      string normalized = NormalizeBase32Secret(trimmed, fixAmbiguousChars: true);
      if (string.IsNullOrEmpty(normalized) || !IsValidBase32(normalized))
      {
        error = "Enter a valid Base32 secret or an otpauth://totp/ URI.";
        return false;
      }

      config.Secret = normalized;
      return true;
    }

    public static string BuildOtpAuthUri(
        string? entryTitle,
        string? userName,
        ParsedOtpConfig config)
    {
      string issuer = !string.IsNullOrWhiteSpace(config.Issuer)
          ? config.Issuer.Trim()
          : (string.IsNullOrWhiteSpace(entryTitle) ? "Keepass2Android" : entryTitle.Trim());
      string account = !string.IsNullOrWhiteSpace(config.AccountName)
          ? config.AccountName.Trim()
          : (userName ?? string.Empty).Trim();

      string label = string.IsNullOrEmpty(account)
          ? Uri.EscapeDataString(issuer)
          : $"{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}";

      string secret = NormalizeBase32Secret(config.Secret, fixAmbiguousChars: false).TrimEnd('=');
      var sb = new StringBuilder();
      sb.Append("otpauth://totp/");
      sb.Append(label);
      sb.Append("?secret=").Append(secret);
      sb.Append("&issuer=").Append(Uri.EscapeDataString(issuer));

      if (config.IsSteam)
      {
        sb.Append("&encoder=steam");
      }
      else
      {
        int period = config.Period > 0 ? config.Period : 30;
        int digits = config.Digits > 0 ? config.Digits : 6;
        string alg = config.Algorithm switch
        {
          OtpAlgorithm.Sha256 => "SHA256",
          OtpAlgorithm.Sha512 => "SHA512",
          _ => "SHA1"
        };
        if (period != 30 || digits != 6 || config.Algorithm != OtpAlgorithm.Sha1)
        {
          sb.Append("&period=").Append(period.ToString(CultureInfo.InvariantCulture));
          sb.Append("&digits=").Append(digits.ToString(CultureInfo.InvariantCulture));
          sb.Append("&algorithm=").Append(alg);
        }
      }

      return sb.ToString();
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
      var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
      if (string.IsNullOrEmpty(query))
        return result;

      string trimmed = query.StartsWith('?') ? query.Substring(1) : query;
      foreach (string part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
      {
        int eq = part.IndexOf('=');
        if (eq <= 0)
          continue;

        string k = Uri.UnescapeDataString(part.Substring(0, eq).Replace('+', ' '));
        string v = Uri.UnescapeDataString(part.Substring(eq + 1).Replace('+', ' '));
        result[k] = v;
      }

      return result;
    }
  }
}
