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
using Android.Content;
using Android.Preferences;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  public static class UiInterfacePreference
  {
    public const string ModernValue = "modern";
    public const string ClassicValue = "classic";
    private const string KeySortOrder = "modern_sort_order";

    public static bool IsModern(Context context)
    {
      if (context == null)
        return true;

      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      string key = context.GetString(Resource.String.ui_interface_key);
      string? value = prefs?.GetString(key, ModernValue);
      return !string.Equals(value, ClassicValue, StringComparison.OrdinalIgnoreCase);
    }

    public static void SetModern(Context context, bool modern)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      if (prefs == null)
        return;

      string key = context.GetString(Resource.String.ui_interface_key);
      var editor = prefs.Edit();
      if (editor == null)
        return;

      editor.PutString(key, modern ? ModernValue : ClassicValue);
      editor.Commit();
    }

    public static bool IsCompactMode(Context context)
    {
      if (context == null)
        return false;

      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      string key = context.GetString(Resource.String.modern_compact_mode_key);
      return prefs?.GetBoolean(key, false) ?? false;
    }

    public static void SetCompactMode(Context context, bool compact)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      if (prefs == null)
        return;

      string key = context.GetString(Resource.String.modern_compact_mode_key);
      var editor = prefs.Edit();
      if (editor == null)
        return;

      editor.PutBoolean(key, compact);
      editor.Commit();
    }

    public static ModernSortOrder GetSortOrder(Context context)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(context);
      return ModernSortOrderSetting.FromStoredValue(prefs?.GetString(KeySortOrder, null));
    }

    public static void SetSortOrder(Context context, ModernSortOrder order)
    {
      var editor = PreferenceManager.GetDefaultSharedPreferences(context)?.Edit();
      if (editor == null)
        return;

      editor.PutString(KeySortOrder, ModernSortOrderSetting.ToStoredValue(order));
      editor.Commit();
    }
  }
}
