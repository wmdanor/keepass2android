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
using System.IO;
using System.Net;

namespace keepass2android
{
  /// <summary>
  /// Tells whether anybody can register names below a domain, like co.uk or github.io, using the list from
  /// publicsuffix.org which is bundled with the app. Neither .NET nor Android offers this to apps.
  /// </summary>
  public sealed class PublicSuffixList
  {
    private static readonly IdnMapping Idn = new IdnMapping();
    private readonly HashSet<string> _rules = new HashSet<string>(StringComparer.Ordinal);

    public PublicSuffixList(TextReader list)
    {
      while (list.ReadLine() is { } line)
      {
        string rule = line.Trim();
        if (rule.Length > 0 && !rule.StartsWith("//", StringComparison.Ordinal))
          _rules.Add(rule);
      }
    }

    /// <param name="host">A lower-case ASCII host, as returned by <see cref="EntryLinkMatcher.GetHost"/>.</param>
    public bool IsPublicSuffix(string host)
    {
      string name;
      try
      {
        // The list has international names in Unicode
        name = Idn.GetUnicode(host);
      }
      catch (ArgumentException)
      {
        name = host;
      }

      if (_rules.Contains("!" + name))
        return false;

      int dot = name.IndexOf('.');
      return _rules.Contains(name) || (dot > 0 && _rules.Contains("*" + name.Substring(dot)));
    }

    /// <summary>
    /// Returns the part of a host which belongs to one owner, like proton.me for mail.proton.me. Returns null if there is
    /// none: for public suffixes, intranet names and IP addresses.
    /// </summary>
    /// <param name="host">A lower-case ASCII host, as returned by <see cref="EntryLinkMatcher.GetHost"/>.</param>
    public string? GetRegistrableDomain(string host)
    {
      if (IPAddress.TryParse(host, out _) || IsPublicSuffix(host))
        return null;

      for (string domain = host; ;)
      {
        int dot = domain.IndexOf('.');
        if (dot < 0)
          return null;
        string parent = domain.Substring(dot + 1);
        // Top-level domains which are not in the list are public suffixes too
        if (parent.IndexOf('.') < 0 || IsPublicSuffix(parent))
          return domain;
        domain = parent;
      }
    }
  }
}
