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
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Decides when to warn before a sync server login is sent without encryption. Home servers often have no
  /// certificate, so names and addresses which only exist in a local network or VPN are not reported.
  /// </summary>
  public static class CleartextTransportPolicy
  {
    private static readonly string[] LocalSuffixes =
    {
      ".localhost", ".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".fritz.box",
      ".ts.net" // Tailscale, encrypted by the VPN
    };

    /// <summary>True for an http:// URL whose host is reachable over the internet.</summary>
    public static bool ShouldWarnForUrl(string? url)
    {
      string trimmed = (url ?? string.Empty).Trim();
      if (!trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        return false;

      // If the host cannot be determined, warn: the login would still be sent in clear
      return !Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri) || !IsLocalHost(uri.Host);
    }

    /// <summary>The URL which is used for the typed text: the selected scheme applies unless one was typed.</summary>
    public static string ResolveUrl(string? typedText, string selectedScheme)
    {
      string typed = (typedText ?? string.Empty).Trim();
      return typed.Contains("://", StringComparison.Ordinal) ? typed : selectedScheme + "://" + typed;
    }

    public static bool IsEncrypted(string url) => url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    public static bool IsLocalHost(string? host)
    {
      string name = (host ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
      if (name.Length == 0)
        return false;

      if (IPAddress.TryParse(name.Trim('[', ']'), out IPAddress? address))
        return IsLocalAddress(address);

      return !name.Contains('.') || LocalSuffixes.Any(suffix => name.EndsWith(suffix, StringComparison.Ordinal));
    }

    private static bool IsLocalAddress(IPAddress address)
    {
      if (address.IsIPv4MappedToIPv6)
        address = address.MapToIPv4();

      if (IPAddress.IsLoopback(address))
        return true;

      byte[] b = address.GetAddressBytes();
      if (address.AddressFamily == AddressFamily.InterNetworkV6)
        return address.IsIPv6LinkLocal || (b[0] & 0xFE) == 0xFC;

      return b[0] == 10
             || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
             || (b[0] == 192 && b[1] == 168)
             || (b[0] == 169 && b[1] == 254)
             || (b[0] == 100 && b[1] >= 64 && b[1] <= 127); // shared range, used by VPNs such as Tailscale
    }
  }
}
