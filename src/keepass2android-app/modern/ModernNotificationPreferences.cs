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

using Android.Content;
using Android.Preferences;

namespace keepass2android.modern
{
  /// <summary>
  /// Centralized opt-in notification preferences for Modern UI (1Password-style: silent by default).
  /// Preserves Classic KP2A behavior whenever Modern UI is inactive.
  /// </summary>
  public static class ModernNotificationPreferences
  {
    public const string KeyVaultStatus = "modern_notify_vault_status";
    public const string KeyEntryAccess = "modern_notify_entry_access";
    public const string KeyAutofillTotp = "modern_notify_autofill_totp";
    public const string KeyAutoDismissMs = "modern_notification_timeout_ms";
    public const long DefaultAutoDismissMs = 60_000L;

    public static bool IsVaultStatusNotificationEnabled(Context ctx)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
      if (prefs == null)
        return false;

      if (UiInterfacePreference.IsModern(ctx))
        return prefs.GetBoolean(KeyVaultStatus, false);

      return prefs.GetBoolean(
          ctx.GetString(Resource.String.ShowUnlockedNotification_key),
          ctx.Resources!.GetBoolean(Resource.Boolean.ShowUnlockedNotification_default));
    }

    public static bool IsEntryAccessNotificationEnabled(Context ctx)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
      if (prefs == null)
        return false;

      if (UiInterfacePreference.IsModern(ctx))
        return prefs.GetBoolean(KeyEntryAccess, false);

      return prefs.GetBoolean(
          ctx.GetString(Resource.String.CopyToClipboardNotification_key),
          ctx.Resources!.GetBoolean(Resource.Boolean.CopyToClipboardNotification_default));
    }

    public static bool IsAutofillTotpNotificationEnabled(Context ctx)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
      if (prefs == null)
        return false;

      if (UiInterfacePreference.IsModern(ctx))
        return prefs.GetBoolean(KeyAutofillTotp, false);

      return prefs.GetBoolean("AutoFillTotp_prefs_ShowNotification_key", true);
    }

    public static bool IsKeyboardNotificationEnabled(Context ctx)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
      if (prefs == null)
        return false;

      if (UiInterfacePreference.IsModern(ctx))
        return false;

      return prefs.GetBoolean(
          ctx.GetString(Resource.String.UseKp2aKeyboard_key),
          ctx.Resources!.GetBoolean(Resource.Boolean.UseKp2aKeyboard_default));
    }

    public static long GetAutoDismissDelayMs(Context ctx)
    {
      if (!UiInterfacePreference.IsModern(ctx))
        return -1L;

      var prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
      string? raw = prefs?.GetString(KeyAutoDismissMs, DefaultAutoDismissMs.ToString());
      if (long.TryParse(raw, out long parsed))
        return parsed;
      return DefaultAutoDismissMs;
    }
  }
}
