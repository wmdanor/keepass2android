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

namespace keepass2android
{
  /// <summary>
  /// Single source of truth for the "synchronize offline cache in background" preference default.
  /// Unset preferences default to enabled (<c>true</c>), while any value explicitly saved by the
  /// user (<c>true</c> or <c>false</c>) is preserved unchanged.
  /// </summary>
  public static class SyncPreferencesPolicy
  {
    public const bool DefaultSyncInBackground = true;

    public static bool ResolveSyncInBackground(bool? storedValue)
    {
      return storedValue ?? DefaultSyncInBackground;
    }

    public static bool ReadSyncInBackground(Func<string, bool, bool> getBooleanPreference, string key)
    {
      if (getBooleanPreference == null)
        throw new ArgumentNullException(nameof(getBooleanPreference));
      if (string.IsNullOrEmpty(key))
        throw new ArgumentException("Preference key must not be empty.", nameof(key));

      return getBooleanPreference(key, DefaultSyncInBackground);
    }
  }
}
