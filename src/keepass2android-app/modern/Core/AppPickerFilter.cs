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
using System.Text.RegularExpressions;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// An app which can be linked to an entry. The name is chosen by the app's developer and can imitate another app, so
  /// it is only shown together with the package name.
  /// </summary>
  public sealed record AppChoice(string Name, string PackageName);

  /// <summary>
  /// Search in the list of installed apps.
  /// </summary>
  public static class AppPickerFilter
  {
    // See https://developer.android.com/build/configure-app-module#set-application-id. Android has no public check for it.
    private static readonly Regex PackageNameRegex =
      new Regex(@"\A[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// Returns the apps whose name or package name contains the search text, sorted by name. A complete package name
    /// which isn't installed comes last, so that an app on another device can be linked.
    /// </summary>
    public static List<AppChoice> Filter(IEnumerable<AppChoice> apps, string? search)
    {
      string text = EntryLinkFields.Parse(search).Value;
      var installed = apps.ToList();
      var result = installed
        .Where(a => Contains(a.Name, text) || Contains(a.PackageName, text))
        .OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
        .ThenBy(a => a.PackageName, StringComparer.Ordinal)
        .ToList();

      if (PackageNameRegex.IsMatch(text) && !installed.Any(a => a.PackageName == text))
        result.Add(new AppChoice(text, text));
      return result;
    }

    private static bool Contains(string value, string text) =>
      CultureInfo.CurrentCulture.CompareInfo.IndexOf(value, text, CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace) >= 0;
  }
}
