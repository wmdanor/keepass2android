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
  /// Decides which preference screens may be shown for the current lock state.
  /// QuickUnlock keeps the decrypted database and its master key in memory, so "a database is open" is not
  /// the same as "the user is authenticated": every settings screen must be checked against the lock state.
  /// </summary>
  public static class SettingsAccessPolicy
  {
    private static readonly string[] DatabaseScreens =
    {
      "SettingsFragmentDatabase",
      "KeyDerivFuncPreferenceFragment"
    };

    /// <param name="screenTypeName">Simple or namespace-qualified type name of the preference fragment.</param>
    /// <param name="databaseIsUnlocked">True if a database is open and not QuickLocked.</param>
    /// <param name="quickLocked">True if a database is open but waits for QuickUnlock.</param>
    public static bool IsScreenAllowed(string? screenTypeName, bool databaseIsUnlocked, bool quickLocked)
    {
      // Security settings (QuickUnlock, secure window, certificate checks...) must not be weakened from the lock screen
      if (quickLocked)
        return false;

      return databaseIsUnlocked || !IsDatabaseScreen(screenTypeName);
    }

    public static bool IsDatabaseScreen(string? screenTypeName)
    {
      if (string.IsNullOrWhiteSpace(screenTypeName))
        return false;

      string trimmed = screenTypeName.Trim();
      string simpleName = trimmed.Substring(trimmed.LastIndexOfAny(new[] { '.', '+' }) + 1);
      return Array.IndexOf(DatabaseScreens, simpleName) >= 0;
    }
  }
}
