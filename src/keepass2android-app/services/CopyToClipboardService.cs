/*
This file is part of Keepass2Android, Copyright 2013 Philipp Crocoll. 

  Keepass2Android is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  Keepass2Android is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
  */

using System;
using System.Collections.Generic;
using System.Linq;
using Android.AccessibilityServices;

using Java.Util;

using Android.App;
using Android.Content;
using Android.Graphics;
using Android.Graphics.Drawables;
using Android.OS;
using Android.Runtime;
using Android.Widget;
using Android.Preferences;
using Android.Views.Accessibility;
using KeePassLib;
using KeePassLib.Utility;
using Android.Views.InputMethods;
using AndroidX.Core.App;
using KeePass.Util.Spr;
using keepass2android;
using KeePassLib.Serialization;
using PluginTOTP;
using AndroidX.Core.Content;

namespace keepass2android
{
  /// <summary>
  /// Service to show the notifications to make the current entry accessible through clipboard or the KP2A keyboard.
  /// </summary>
  /// The name reflects only the possibility through clipboard because keyboard was introduced later.
  /// The notifications require to be displayed by a service in order to be kept when the activity is closed
  /// after searching for a URL.
  [Service]
  public class CopyToClipboardService : Service
  {

    protected override void AttachBaseContext(Context baseContext)
    {
      base.AttachBaseContext(LocaleManager.setLocale(baseContext));
    }
    class PasswordAccessNotificationBuilder
    {
      private readonly Context _ctx;
      private readonly NotificationManager _notificationManager;

      public PasswordAccessNotificationBuilder(Context ctx, NotificationManager notificationManager)
      {
        _ctx = ctx;
        _notificationManager = notificationManager;
      }

      private bool _hasPassword;
      private bool _hasUsername;
      private bool _hasTotp;
      private bool _hasKeyboard;

      public void AddPasswordAccess()
      {
        _hasPassword = true;
      }

      public void AddUsernameAccess()
      {
        _hasUsername = true;
      }
      public void AddTotpAccess()
      {
        _hasTotp = true;
      }

      public void AddKeyboardAccess()
      {
        _hasKeyboard = true;
      }

      public int CreateNotifications(string entryName, Bitmap entryIcon)
      {
        if (!keepass2android.modern.UiInterfacePreference.IsModern(_ctx)
            && (((int)Build.VERSION.SdkInt < 16) ||
                (PreferenceManager.GetDefaultSharedPreferences(_ctx)
                                  .GetBoolean(_ctx.GetString(Resource.String.ShowSeparateNotifications_key),
                                              _ctx.Resources.GetBoolean(Resource.Boolean.ShowSeparateNotifications_default)))))
        {
          return CreateSeparateNotifications(entryName, entryIcon);
        }
        else
        {
          return CreateCombinedNotification(entryName, entryIcon);
        }

      }

      private int CreateCombinedNotification(string entryName, Bitmap entryIcon)
      {
        Kp2aLog.Log("Create Combined Notifications: " + _hasKeyboard + " " + _hasPassword + " " + _hasUsername +
                    " " + _hasTotp);

        if ((!_hasUsername) && (!_hasPassword) && (!_hasKeyboard) && (!_hasTotp))
          return 0;

        bool isModern = keepass2android.modern.UiInterfacePreference.IsModern(_ctx);
        NotificationCompat.Builder notificationBuilder;
        if (_hasKeyboard)
        {
          notificationBuilder = GetNotificationBuilder(Intents.CheckKeyboard, Resource.String.available_through_keyboard,
                                                  Resource.Drawable.ic_notify_keyboard, entryName, entryIcon);
        }
        else if (isModern)
        {
          bool totpOnly = _hasTotp && !_hasUsername && !_hasPassword;
          int descRes = totpOnly ? Resource.String.modern_totp_ready_text : Resource.String.modern_entry_ready_text;
          int iconRes = totpOnly ? Resource.Drawable.baseline_vpn_key_24 : Resource.Drawable.baseline_lock_24;
          notificationBuilder = GetNotificationBuilder(null, descRes, iconRes, entryName, null);
        }
        else
        {
          notificationBuilder = GetNotificationBuilder(null, Resource.String.entry_is_available, Resource.Drawable.ic_launcher_gray,
                                             entryName, entryIcon);
        }

        //add action buttons to base notification:

        if (_hasUsername)
          notificationBuilder.AddAction(new NotificationCompat.Action(Resource.Drawable.baseline_account_circle_24,
              _ctx.GetString(isModern ? Resource.String.modern_copy_user_short : Resource.String.menu_copy_user),
              GetPendingIntent(Intents.CopyUsername, Resource.String.menu_copy_user)));
        if (_hasPassword)
          notificationBuilder.AddAction(new NotificationCompat.Action(Resource.Drawable.baseline_vpn_key_24,
              _ctx.GetString(isModern ? Resource.String.modern_copy_pass_short : Resource.String.menu_copy_pass),
              GetPendingIntent(Intents.CopyPassword, Resource.String.menu_copy_pass)));
        if (_hasTotp)
          notificationBuilder.AddAction(new NotificationCompat.Action(Resource.Drawable.baseline_vpn_key_24,
              _ctx.GetString(isModern ? Resource.String.modern_copy_totp_short : Resource.String.menu_copy_totp),
              GetPendingIntent(Intents.CopyTotp, Resource.String.menu_copy_totp)));

        // Don't show on wearable devices if possible
        if ((int)Build.VERSION.SdkInt >= 20)
          notificationBuilder.SetLocalOnly(true);

        if (isModern)
        {
          notificationBuilder.SetPriority(NotificationCompat.PriorityLow);
          notificationBuilder.SetSilent(true);
          notificationBuilder.SetColor(ContextCompat.GetColor(_ctx, Resource.Color.modern_accent_primary));
          long autoDismissMs = keepass2android.modern.ModernNotificationPreferences.GetAutoDismissDelayMs(_ctx);
          if (autoDismissMs > 0)
            notificationBuilder.SetTimeoutAfter(autoDismissMs);
        }
        else
        {
          notificationBuilder.SetPriority((int)Android.App.NotificationPriority.Max);
        }
        var notification = notificationBuilder.Build();
        notification.DeleteIntent = CreateDeleteIntent(NotifyCombined);
        _notificationManager.Notify(NotifyCombined, notification);

        return 1;
      }

      private int CreateSeparateNotifications(string entryName, Bitmap entryIcon)
      {
        Kp2aLog.Log("Create Separate Notifications: " + _hasKeyboard + " " + _hasPassword + " " + _hasUsername +
                    " " + _hasTotp);
        int numNotifications = 0;
        if (_hasPassword)
        {
          // only show notification if password is available
          Notification password = GetNotification(Intents.CopyPassword, Resource.String.copy_password,
                                                  Resource.Drawable.baseline_vpn_key_24, entryName, entryIcon);
          numNotifications++;
          password.DeleteIntent = CreateDeleteIntent(NotifyPassword);
          _notificationManager.Notify(NotifyPassword, password);
        }
        if (_hasUsername)
        {
          // only show notification if username is available
          Notification username = GetNotification(Intents.CopyUsername, Resource.String.copy_username,
                                                  Resource.Drawable.baseline_account_circle_24, entryName, entryIcon);
          username.DeleteIntent = CreateDeleteIntent(NotifyUsername);
          _notificationManager.Notify(NotifyUsername, username);
          numNotifications++;
        }
        if (_hasTotp)
        {
          // only show notification if totp is available
          Notification totp = GetNotification(Intents.CopyTotp, Resource.String.copy_totp,
              Resource.Drawable.baseline_vpn_key_24, entryName, entryIcon);
          totp.DeleteIntent = CreateDeleteIntent(NotifyTotp);
          _notificationManager.Notify(NotifyTotp, totp);
          numNotifications++;
        }
        if (_hasKeyboard)
        {
          // only show notification if username is available
          Notification keyboard = GetNotification(Intents.CheckKeyboard, Resource.String.available_through_keyboard,
                                                  Resource.Drawable.ic_notify_keyboard, entryName, entryIcon);
          keyboard.DeleteIntent = CreateDeleteIntent(NotifyKeyboard);
          _notificationManager.Notify(NotifyKeyboard, keyboard);
          numNotifications++;
        }
        return numNotifications;
      }

      //creates a delete intent (started when notification is cancelled by user or something else)
      //requires different request codes for every item (otherwise the intents are identical)
      PendingIntent CreateDeleteIntent(int requestCode)
      {
        Intent intent = new Intent(ActionNotificationCancelled);
        intent.SetPackage(_ctx.PackageName);
        Bundle extra = new Bundle();
        extra.PutInt("requestCode", requestCode);
        intent.PutExtras(extra);

        return PendingIntent.GetBroadcast(_ctx, requestCode, intent, Util.AddMutabilityFlag(PendingIntentFlags.CancelCurrent, PendingIntentFlags.Immutable));
      }


      private Notification GetNotification(string intentText, int descResId, int drawableResId, string entryName, Bitmap entryIcon)
      {
        var builder = GetNotificationBuilder(intentText, descResId, drawableResId, entryName, entryIcon);

        return builder.Build();
      }

      private NotificationCompat.Builder GetNotificationBuilder(string intentText, int descResId, int drawableResId, string entryName, Bitmap entryIcon)
      {
        String desc = _ctx.GetString(descResId);
        bool isModern = keepass2android.modern.UiInterfacePreference.IsModern(_ctx);

        PendingIntent pending;
        if (intentText == null)
        {
          pending = PendingIntent.GetActivity(_ctx.ApplicationContext, 0, new Intent(), Util.AddMutabilityFlag(0, PendingIntentFlags.Immutable));
        }
        else
        {
          pending = GetPendingIntent(intentText, descResId);
        }

        string channelId = isModern ? App.NotificationChannelIdEntryModern : App.NotificationChannelIdEntry;
        string displayTitle = !string.IsNullOrEmpty(entryName)
            ? entryName
            : _ctx.GetString(isModern ? AppNames.AppNameResource : Resource.String.app_name);

        var builder = new NotificationCompat.Builder(_ctx, channelId);
        builder.SetSmallIcon(drawableResId)
               .SetContentText(desc)
               .SetContentTitle(displayTitle)
               .SetVisibility((int)Android.App.NotificationVisibility.Secret)
               .SetAutoCancel(true)
               .SetContentIntent(pending);
        if (isModern)
        {
          builder.SetShowWhen(true)
                 .SetSilent(true)
                 .SetColor(ContextCompat.GetColor(_ctx, Resource.Color.modern_accent_primary));
        }
        else
        {
          builder.SetWhen(Java.Lang.JavaSystem.CurrentTimeMillis())
                 .SetTicker(entryName + ": " + desc);
          if (entryIcon != null)
            builder.SetLargeIcon(entryIcon);
        }
        return builder;
      }

      private PendingIntent GetPendingIntent(string intentText, int descResId)
      {
        PendingIntent pending;
        Intent intent = new Intent(_ctx, typeof(CopyToClipboardBroadcastReceiver));
        intent.SetPackage(_ctx.PackageName);
        intent.SetAction(intentText);
        pending = PendingIntent.GetBroadcast(_ctx, descResId, intent, Util.AddMutabilityFlag(PendingIntentFlags.CancelCurrent, PendingIntentFlags.Immutable));

        return pending;
      }


    }

    public const string ExtraAllowModernAutofillTotp = "modern_allow_autofill_totp";
    public const int NotifyUsername = 1;
    public const int NotifyPassword = 2;
    public const int NotifyKeyboard = 3;
    public const int ClearClipboard = 4;
    public const int NotifyCombined = 5;
    public const int NotifyTotp = 6;

    static public void CopyValueToClipboardWithTimeout(Context ctx, string text, bool isProtected)
    {
      Intent i = new Intent(ctx, typeof(CopyToClipboardService));
      i.SetAction(Intents.CopyStringToClipboard);
      i.PutExtra(_stringtocopy, text);
      i.PutExtra(_stringisprotected, isProtected);
      ctx.StartService(i);
    }

    static public void ActivateKeyboard(Context ctx)
    {
      Intent i = new Intent(ctx, typeof(CopyToClipboardService));
      i.SetAction(Intents.ActivateKeyboard);
      ctx.StartService(i);
    }

    public static void CancelNotifications(Context ctx)
    {

      Intent i = new Intent(ctx, typeof(CopyToClipboardService));
      i.SetAction(Intents.ClearNotificationsAndData);
      ctx.StartService(i);
    }

    public CopyToClipboardService(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }

    NotificationDeletedBroadcastReceiver _notificationDeletedBroadcastReceiver;
    StopOnLockBroadcastReceiver _stopOnLockBroadcastReceiver;

    public CopyToClipboardService()
    {


    }

    public override IBinder OnBind(Intent intent)
    {
      return null;
    }

    public override StartCommandResult OnStartCommand(Intent intent, StartCommandFlags flags, int startId)
    {
      Kp2aLog.Log("Received intent to provide access to entry");

      if (_stopOnLockBroadcastReceiver == null)
      {
        _stopOnLockBroadcastReceiver = new StopOnLockBroadcastReceiver(this);
        IntentFilter filter = new IntentFilter();
        filter.AddAction(Intents.DatabaseLocked);

        ContextCompat.RegisterReceiver(this, _stopOnLockBroadcastReceiver, filter, (int)ReceiverFlags.NotExported);
      }

      if ((intent.Action == Intents.ShowNotification) || (intent.Action == Intents.UpdateKeyboard))
      {
        String entryId = intent.GetStringExtra(EntryActivity.KeyEntry);
        String searchUrl = intent.GetStringExtra(SearchUrlTask.UrlToSearchKey);

        if (entryId == null)
        {
          Kp2aLog.Log("received intent " + intent.Action + " without KeyEntry!");
#if DEBUG
          throw new Exception("invalid intent received!");
#endif
          return StartCommandResult.NotSticky;
        }


        PwEntryOutput entry;
        try
        {
          ElementAndDatabaseId fullId = new ElementAndDatabaseId(entryId);


          if (((App.Kp2a.LastOpenedEntry != null)
                                 && (fullId.ElementId.Equals(App.Kp2a.LastOpenedEntry.Uuid))))
          {
            entry = App.Kp2a.LastOpenedEntry;
          }
          else
          {
            Database entryDb = App.Kp2a.GetDatabase(fullId.DatabaseId);
            entry = new PwEntryOutput(entryDb.EntriesById[fullId.ElementId], entryDb);
          }

        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
          //seems like restarting the service happened after closing the DB
          StopSelf();
          return StartCommandResult.NotSticky;
        }

        if (intent.Action == Intents.ShowNotification)
        {
          //first time opening the entry -> bring up the notifications
          bool activateKeyboard = intent.GetBooleanExtra(EntryActivity.KeyActivateKeyboard, false);
          bool allowModernAutofillTotp = intent.GetBooleanExtra(ExtraAllowModernAutofillTotp, false);
          DisplayAccessNotifications(entry, activateKeyboard, searchUrl, allowModernAutofillTotp);
        }
        else //UpdateKeyboard
        {
#if !EXCLUDE_KEYBOARD
          //this action is received when the data in the entry has changed (e.g. by plugins)
          //update the keyboard data.
          //Check if keyboard is (still) available
          if (Keepass2android.Kbbridge.KeyboardData.EntryId == entry.Uuid.ToHexString())
            MakeAccessibleForKeyboard(entry, searchUrl);
#endif
        }
      }
      if (intent.Action == Intents.CopyStringToClipboard)
      {

        TimeoutCopyToClipboard(intent.GetStringExtra(_stringtocopy), intent.GetBooleanExtra(_stringisprotected, false));
      }
      if (intent.Action == Intents.ActivateKeyboard)
      {
        ActivateKp2aKeyboard();
      }
      if (intent.Action == Intents.ClearNotificationsAndData)
      {
        ClearNotifications();
      }


      // Redelivery would put the secret back on the clipboard after the app was closed
      return intent.Action == Intents.CopyStringToClipboard
          ? StartCommandResult.NotSticky
          : StartCommandResult.RedeliverIntent;
    }

    public override void OnTaskRemoved(Intent rootIntent)
    {
      base.OnTaskRemoved(rootIntent);
      // The process may be ended right after this, and the timer with it
      RunClearTaskNow();
    }

    private static PendingIntent GetClearAlarmIntent(Context ctx)
    {
      Intent intent = new Intent(ctx, typeof(ApplicationBroadcastReceiver))
          .SetPackage(ctx.PackageName)
          .SetAction(Intents.ClearClipboardByTimeout);
      return PendingIntent.GetBroadcast(ctx, 0, intent, Util.AddMutabilityFlag(PendingIntentFlags.UpdateCurrent, PendingIntentFlags.Immutable));
    }

    /// <summary>
    /// The timer stops with the process and pauses in the background or while the device sleeps. The alarm covers
    /// these cases. Without the exact alarm permission (Classic builds) Android may deliver it a few minutes late.
    /// </summary>
    private static void ScheduleClearAlarm(Context ctx, long delayMs)
    {
      AlarmManager am = (AlarmManager)ctx.GetSystemService(AlarmService);
      long triggerAt = SystemClock.ElapsedRealtime() + delayMs;
      int sdk = (int)Build.VERSION.SdkInt;
      if (sdk >= 23 && (sdk < 31 || am.CanScheduleExactAlarms()))
        am.SetExactAndAllowWhileIdle(AlarmType.ElapsedRealtimeWakeup, triggerAt, GetClearAlarmIntent(ctx));
      else if (sdk >= 23)
        am.SetAndAllowWhileIdle(AlarmType.ElapsedRealtimeWakeup, triggerAt, GetClearAlarmIntent(ctx));
      else
        am.Set(AlarmType.ElapsedRealtimeWakeup, triggerAt, GetClearAlarmIntent(ctx));
    }

    private static void CancelClearAlarm(Context ctx)
    {
      ((AlarmManager)ctx.GetSystemService(AlarmService)).Cancel(GetClearAlarmIntent(ctx));
    }

    private static CopyToClipboardService _runningInstance;

    /// <summary>Called when the clear alarm fires. The timer cancels the alarm, so the clipboard was not cleared yet.</summary>
    public static void OnClearAlarm(Context ctx)
    {
      Kp2aLog.Log("Clipboard timeout alarm");
      if (_runningInstance == null || !_runningInstance.RunClearTaskNow())
        Util.CopyToClipboard(ctx, "", false);
    }

    private bool RunClearTaskNow()
    {
      ClearClipboardTask task = _clearClipboardTask;
      if (task == null)
        return false;
      task.Cancel();
      task.Run();
      return true;
    }

    private void OnLockDatabase()
    {
      Kp2aLog.Log("Stopping clipboard service due to database lock");

      StopSelf();
    }

    private NotificationManager _notificationManager;
    private int _numElementsToWaitFor;
    private int _clipboardClearCount;
    private DismissNotificationTask _dismissNotificationTask;

    public override void OnDestroy()
    {
      Kp2aLog.Log("CopyToClipboardService.OnDestroy");

      if (_dismissNotificationTask != null)
      {
        _dismissNotificationTask.Cancel();
        _dismissNotificationTask = null;
      }

      // These members might never get initialized if the app timed out
      if (_stopOnLockBroadcastReceiver != null)
      {
        UnregisterReceiver(_stopOnLockBroadcastReceiver);
        _stopOnLockBroadcastReceiver = null;
      }
      if (_notificationDeletedBroadcastReceiver != null)
      {
        UnregisterReceiver(_notificationDeletedBroadcastReceiver);
        _notificationDeletedBroadcastReceiver = null;
      }
      if (_notificationManager != null)
      {
        _notificationManager.Cancel(NotifyPassword);
        _notificationManager.Cancel(NotifyUsername);
        _notificationManager.Cancel(NotifyKeyboard);
        _notificationManager.Cancel(NotifyCombined);
        _notificationManager.Cancel(NotifyTotp);

        _numElementsToWaitFor = 0;
        ClearKeyboard(true);
      }
      if (_clearClipboardTask != null)
      {
        Kp2aLog.Log("Clearing clipboard due to stop CopyToClipboardService");
        RunClearTaskNow();
      }
      if (_runningInstance == this)
        _runningInstance = null;

      Kp2aLog.Log("Destroyed Show-Notification-Receiver.");

      base.OnDestroy();
    }

    private const string ActionNotificationCancelled = "notification_cancelled";





    public void DisplayAccessNotifications(PwEntryOutput entry, bool activateKeyboard, string searchUrl, bool allowModernAutofillTotp = false)
    {
      var hadKeyboardData = ClearNotifications();

      String entryName = entry.OutputStrings.ReadSafe(PwDefs.TitleField);
      bool isModern = keepass2android.modern.UiInterfacePreference.IsModern(this);
      Bitmap entryIcon = null;
      if (!isModern)
      {
        Database db = App.Kp2a.FindDatabaseForElement(entry.Entry);

        var bmp = Util.DrawableToBitmap(db.DrawableFactory.GetIconDrawable(this,
            db.KpDatabase, entry.Entry.IconId, entry.Entry.CustomIconUuid, false));


        if (!(((entry.Entry.CustomIconUuid != null) && (!entry.Entry.CustomIconUuid.Equals(PwUuid.Zero))))
            && PreferenceManager.GetDefaultSharedPreferences(this).GetString("IconSetKey", PackageName) == PackageName)
        {
          Color drawingColor = new Color(189, 189, 189);
          bmp = Util.ChangeImageColor(bmp, drawingColor);
        }

        entryIcon = Util.MakeLargeIcon(bmp, this);
      }

      var notBuilder = new PasswordAccessNotificationBuilder(this, _notificationManager);
      bool allowEntryAccess = keepass2android.modern.ModernNotificationPreferences.IsEntryAccessNotificationEnabled(this);
      bool allowTotpOnly = isModern && !allowEntryAccess && allowModernAutofillTotp
          && keepass2android.modern.ModernNotificationPreferences.IsAutofillTotpNotificationEnabled(this);

      if (allowEntryAccess)
      {

        if (entry.OutputStrings.ReadSafe(PwDefs.PasswordField).Length > 0)
        {
          notBuilder.AddPasswordAccess();

        }

        if (entry.OutputStrings.ReadSafe(PwDefs.UserNameField).Length > 0)
        {
          notBuilder.AddUsernameAccess();
        }
        if (entry.OutputStrings.ReadSafe(UpdateTotpTimerTask.TotpKey).Length > 0)
        {
          notBuilder.AddTotpAccess();
        }
      }
      else if (allowTotpOnly)
      {
        if (entry.OutputStrings.ReadSafe(UpdateTotpTimerTask.TotpKey).Length > 0)
        {
          notBuilder.AddTotpAccess();
        }
      }

      bool hasKeyboardDataNow = false;
      if (keepass2android.modern.ModernNotificationPreferences.IsKeyboardNotificationEnabled(this))
      {

        //keyboard
        hasKeyboardDataNow = MakeAccessibleForKeyboard(entry, searchUrl);
        if (hasKeyboardDataNow)
        {
          notBuilder.AddKeyboardAccess();
          if (activateKeyboard)
            ActivateKp2aKeyboard();

        }

      }

      if ((!hasKeyboardDataNow) && (hadKeyboardData))
      {
        ClearKeyboard(true); //this clears again and then (this is the point) broadcasts that we no longer have keyboard data
      }
      _numElementsToWaitFor = notBuilder.CreateNotifications(entryName, entryIcon);

      if (_numElementsToWaitFor == 0)
      {
        Kp2aLog.Log("Stopping CopyToClipboardService, created empty notification");
        if (_clipboardClearCount <= 0)
          StopSelf();
        return;
      }

      long autoDismissMs = keepass2android.modern.ModernNotificationPreferences.GetAutoDismissDelayMs(this);
      if (autoDismissMs > 0)
      {
        _dismissNotificationTask = new DismissNotificationTask(this, _uiThreadCallback);
        _timer.Schedule(_dismissNotificationTask, autoDismissMs);
      }

      //register receiver to get notified when notifications are discarded in which case we can shutdown the service
      if (_notificationDeletedBroadcastReceiver == null)
      {
        _notificationDeletedBroadcastReceiver = new NotificationDeletedBroadcastReceiver(this);
        IntentFilter deletefilter = new IntentFilter();
        deletefilter.AddAction(ActionNotificationCancelled);
        ContextCompat.RegisterReceiver(this, _notificationDeletedBroadcastReceiver, deletefilter, (int)ReceiverFlags.NotExported);
      }

    }

    private bool ClearNotifications()
    {
      if (_dismissNotificationTask != null)
      {
        _dismissNotificationTask.Cancel();
        _dismissNotificationTask = null;
      }

      // Notification Manager
      _notificationManager = (NotificationManager)GetSystemService(NotificationService);

      _notificationManager.Cancel(NotifyPassword);
      _notificationManager.Cancel(NotifyUsername);
      _notificationManager.Cancel(NotifyKeyboard);
      _notificationManager.Cancel(NotifyCombined);
      _notificationManager.Cancel(NotifyTotp);
      _numElementsToWaitFor = 0;
      bool hadKeyboardData = ClearKeyboard(false); //do not broadcast if the keyboard was changed
      return hadKeyboardData;
    }


    bool MakeAccessibleForKeyboard(PwEntryOutput entry, string searchUrl)
    {
#if EXCLUDE_KEYBOARD
			return false;
#else
      bool hasData = false;
      Keepass2android.Kbbridge.KeyboardDataBuilder kbdataBuilder = new Keepass2android.Kbbridge.KeyboardDataBuilder();

      String[] standardKeys = {PwDefs.UserNameField,
                PwDefs.PasswordField,
                Kp2aTotp.TotpKey,
                PwDefs.UrlField,
                PwDefs.NotesField,
                PwDefs.TitleField
            };
      int[] resIds = {Resource.String.entry_user_name,
                Resource.String.entry_password,
                0,
                Resource.String.entry_url,
                Resource.String.entry_comment,
                Resource.String.entry_title };

      //add standard fields:
      int i = 0;
      foreach (string key in standardKeys)
      {
        String value = entry.OutputStrings.ReadSafe(key);

        if (value.Length > 0)
        {
          kbdataBuilder.AddString(key, resIds[i] > 0 ? GetString(resIds[i]) : key, value);
          hasData = true;
        }
        i++;
      }
      //add additional fields:
      var totpData = new Kp2aTotp().TryGetTotpData(entry);
      foreach (var pair in entry.OutputStrings)
      {
        var key = pair.Key;
        var value = pair.Value.ReadString();

        if (!standardKeys.Contains(key) && totpData?.InternalFields.Contains(key) != true)
        {
          kbdataBuilder.AddString(pair.Key, pair.Key, value);
          hasData = true;
        }
      }


      kbdataBuilder.Commit();
      Keepass2android.Kbbridge.KeyboardData.EntryName = entry.OutputStrings.ReadSafe(PwDefs.TitleField);
      Keepass2android.Kbbridge.KeyboardData.EntryId = entry.Uuid.ToHexString();
      if (hasData)
        Keepass2android.Autofill.AutoFillService.NotifyNewData(searchUrl);

      return hasData;
#endif
    }


    public void OnWaitElementDeleted(int itemId)
    {
      Kp2aLog.Log("Wait element deleted: " + itemId);
      if (itemId == ClearClipboard)
      {
        _clipboardClearCount = Math.Max(0, _clipboardClearCount - 1);
      }
      else
      {
        _numElementsToWaitFor = Math.Max(0, _numElementsToWaitFor - 1);
        if ((itemId == NotifyKeyboard) || (itemId == NotifyCombined))
        {
          //keyboard notification was deleted -> clear entries in keyboard
          ClearKeyboard(true);
        }
      }
      if (_numElementsToWaitFor <= 0 && _clipboardClearCount <= 0)
      {
        Kp2aLog.Log("Stopping CopyToClipboardService, no more elements");
        StopSelf();
      }
    }

    private void OnDismissNotificationsTimeout()
    {
      _dismissNotificationTask = null;
      _notificationManager ??= (NotificationManager)GetSystemService(NotificationService);
      _notificationManager.Cancel(NotifyPassword);
      _notificationManager.Cancel(NotifyUsername);
      _notificationManager.Cancel(NotifyKeyboard);
      _notificationManager.Cancel(NotifyCombined);
      _notificationManager.Cancel(NotifyTotp);
      _numElementsToWaitFor = 0;
      ClearKeyboard(true);
      if (_clipboardClearCount <= 0)
      {
        Kp2aLog.Log("Stopping CopyToClipboardService after notification auto-dismiss");
        StopSelf();
      }
    }

    private class DismissNotificationTask : TimerTask
    {
      private readonly CopyToClipboardService _service;
      private readonly Handler _handler;

      public DismissNotificationTask(CopyToClipboardService service, Handler handler)
      {
        _service = service;
        _handler = handler;
      }

      public override void Run()
      {
        _handler.Post(_service.OnDismissNotificationsTimeout);
      }
    }

    bool ClearKeyboard(bool broadcastClear)
    {
#if !EXCLUDE_KEYBOARD
      Keepass2android.Kbbridge.KeyboardData.AvailableFields.Clear();
      Keepass2android.Kbbridge.KeyboardData.EntryName = null;
      bool hadData = Keepass2android.Kbbridge.KeyboardData.EntryId != null;
      Keepass2android.Kbbridge.KeyboardData.EntryId = null;

      if ((hadData) && broadcastClear)
        SendBroadcast(new Intent(Intents.KeyboardCleared).SetPackage(PackageName));

      return hadData;
#else
			return false;
#endif
    }

    private readonly Java.Util.Timer _timer = new Java.Util.Timer();

    internal void TimeoutCopyToClipboard(String text, bool isProtected)
    {
      Util.CopyToClipboard(this, text, isProtected);

      ISharedPreferences prefs = PreferenceManager.GetDefaultSharedPreferences(this);
      String sClipClear = prefs.GetString(GetString(Resource.String.clipboard_timeout_key), GetString(Resource.String.clipboard_timeout_default));

      long clipClearTime = long.Parse(sClipClear);

      _runningInstance = this;
      _clearClipboardTask = new ClearClipboardTask(this, text, _uiThreadCallback);
      CancelClearAlarm(this);
      if (clipClearTime > 0)
      {
        ScheduleClearAlarm(this, clipClearTime);
        _clipboardClearCount++;
        _timer.Schedule(_clearClipboardTask, clipClearTime);
      }
    }

    // Task which clears the clipboard, and sends a toast to the foreground.
    private class ClearClipboardTask : TimerTask
    {

      private readonly String _clearText;
      private readonly CopyToClipboardService _service;
      private readonly Handler _handler;

      public ClearClipboardTask(CopyToClipboardService service, String clearText, Handler handler)
      {
        _clearText = clearText;
        _service = service;
        _handler = handler;
      }

      public override void Run()
      {
        bool supersededByNewerCopy = _service._clearClipboardTask != this;
        String currentClip = Util.GetClipboard(_service);
        DoPostClear();
        if (keepass2android.modern.Core.ClipboardClearPolicy.ShouldClear(currentClip, _clearText, supersededByNewerCopy))
        {
          Util.CopyToClipboard(_service, "", false);
          DoPostWarn();
        }
        if (!supersededByNewerCopy)
        {
          // Also if the user copied something else in the meantime and the clipboard is left alone
          keepass2android.modern.SecretClipProvider.Clear();
          CancelClearAlarm(_service);
        }
      }

      private void DoPostWarn()
      {
        _handler.Post(ShowClipboardWarning);
      }

      private void DoPostClear()
      {
        _handler.Post(DoClearClipboard);
      }

      private void DoClearClipboard()
      {
        if (_service._clearClipboardTask == this)
          _service._clearClipboardTask = null;
        _service.OnWaitElementDeleted(CopyToClipboardService.ClearClipboard);
      }

      private void ShowClipboardWarning()
      {
        string message = _service.GetString(Resource.String.ClearClipboard) + " "
                         + _service.GetString(Resource.String.ClearClipboardWarning);
        Android.Util.Log.Debug("KP2A", message);
        App.Kp2a.ShowMessage(_service,
            message,
             MessageSeverity.Error);
      }
    }


    // Setup to allow the toast to happen in the foreground
    readonly Handler _uiThreadCallback = new Handler();
    private ClearClipboardTask _clearClipboardTask;
    private const string _stringtocopy = "StringToCopy";
    private const string _stringisprotected = "StringIsProtected";



    private class StopOnLockBroadcastReceiver : BroadcastReceiver
    {
      readonly CopyToClipboardService _service;
      public StopOnLockBroadcastReceiver(CopyToClipboardService service)
      {
        _service = service;
      }

      public override void OnReceive(Context context, Intent intent)
      {
        switch (intent.Action)
        {
          case Intents.DatabaseLocked:
            _service.OnLockDatabase();
            break;
        }
      }
    }



    class NotificationDeletedBroadcastReceiver : BroadcastReceiver
    {
      readonly CopyToClipboardService _service;
      public NotificationDeletedBroadcastReceiver(CopyToClipboardService service)
      {
        _service = service;
      }

      #region implemented abstract members of BroadcastReceiver
      public override void OnReceive(Context context, Intent intent)
      {
        if (intent.Action == ActionNotificationCancelled)
        {
          _service.OnWaitElementDeleted(intent.Extras.GetInt("requestCode"));
        }
      }
      #endregion
    }

    internal void ActivateKp2aKeyboard()
    {
      string currentIme = Android.Provider.Settings.Secure.GetString(
                          ContentResolver,
                          Android.Provider.Settings.Secure.DefaultInputMethod);

      string kp2aIme = Kp2aInputMethodName;



      if (currentIme == kp2aIme)
      {
        //keyboard already activated. bring it up.
        InputMethodManager imeManager = (InputMethodManager)ApplicationContext.GetSystemService(InputMethodService);
        if (imeManager == null)
        {
          App.Kp2a.ShowMessage(this, Resource.String.not_possible_im_picker, MessageSeverity.Error);
          return;
        }
        try
        {
          imeManager.ToggleSoftInput(ShowFlags.Forced, HideSoftInputFlags.None);
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);

          try
          {
            imeManager.ToggleSoftInput(ShowFlags.Implicit, HideSoftInputFlags.ImplicitOnly);
            return;
          }
          catch (Exception)
          {
            App.Kp2a.ShowMessage(this, Resource.String.not_possible_im_picker, MessageSeverity.Error);
          }
          return;
        }

      }
      else
      {



        if (!IsKp2aInputMethodEnabled)
        {
          //must be enabled in settings first
          App.Kp2a.ShowMessage(this, Resource.String.please_activate_keyboard, MessageSeverity.Info);
          Intent settingsIntent = new Intent(Android.Provider.Settings.ActionInputMethodSettings);
          try
          {
            settingsIntent.SetFlags(ActivityFlags.NewTask | ActivityFlags.ExcludeFromRecents);
            StartActivity(settingsIntent);
          }
          catch (Exception e)
          {
            //seems like on Huawei devices this call can fail. 
            Kp2aLog.LogUnexpectedError(e);
            App.Kp2a.ShowMessage(this, "Failed to switch keyboard.", MessageSeverity.Error);

          }
        }
        else
        {
          //let's bring up the keyboard switching dialog.
          //Unfortunately this no longer works starting with Android 9 if our app is not in foreground.
          //first it seemed to be required for Samsung mostly, but there are use cases where it is required for other devices as well.
          //Let's be sure and use the helper activity.
          bool mustUseHelperActivity = (int)Build.VERSION.SdkInt >= 28;
          if (mustUseHelperActivity)
          {
            try
            {
              Intent switchImeIntent = new Intent(this, typeof(SwitchImeActivity));
              switchImeIntent.SetFlags(ActivityFlags.NewTask | ActivityFlags.ExcludeFromRecents);
              StartActivity(switchImeIntent);
            }
            catch (Exception e)
            {
              //seems like on Huawei devices this call can fail. 
              Kp2aLog.LogUnexpectedError(e);
              App.Kp2a.ShowMessage(this, "Failed to switch keyboard.", MessageSeverity.Error);

            }

          }
          else
          {
#if !EXCLUDE_KEYBOARD
            Keepass2android.Kbbridge.ImeSwitcher.SwitchToKeyboard(this, kp2aIme, false);
#endif
          }
        }
      }
    }

    public bool IsKp2aInputMethodEnabled
    {
      get
      {
        InputMethodManager imeManager = (InputMethodManager)ApplicationContext.GetSystemService(InputMethodService);
        if (imeManager == null)
          return false;
        IList<InputMethodInfo> inputMethodProperties = imeManager.EnabledInputMethodList;
        return inputMethodProperties.Any(imi => imi.Id.Equals(Kp2aInputMethodName));
      }
    }

    private string Kp2aInputMethodName
    {
      get { return PackageName + "/keepass2android.softkeyboard.KP2AKeyboard"; }
    }
  }

  [BroadcastReceiver(Permission = "keepass2android." + AppNames.PackagePart + ".permission.CopyToClipboard")]
  class CopyToClipboardBroadcastReceiver : BroadcastReceiver
  {
    public CopyToClipboardBroadcastReceiver(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }


    public CopyToClipboardBroadcastReceiver()
    {
    }

    public override void OnReceive(Context context, Intent intent)
    {
      String action = intent.Action;

      //check if we have a last opened entry
      //this should always be non-null, but if the OS has killed the app, it might occur.
      if (App.Kp2a.LastOpenedEntry == null)
      {
        Intent i = new Intent(context, typeof(AppKilledInfo));
        i.SetFlags(ActivityFlags.ClearTask | ActivityFlags.NewTask | ActivityFlags.ExcludeFromRecents);
        context.StartActivity(i);
        return;
      }

      if (action.Equals(Intents.CopyUsername))
      {
        String username = App.Kp2a.LastOpenedEntry.OutputStrings.ReadSafe(PwDefs.UserNameField);
        if (username.Length > 0)
        {
          CopyToClipboardService.CopyValueToClipboardWithTimeout(context, username, false);
        }

        CloseNotificationDrawer(context);

      }
      else if (action.Equals(Intents.CopyPassword))
      {
        String password = App.Kp2a.LastOpenedEntry.OutputStrings.ReadSafe(PwDefs.PasswordField);
        if (password.Length > 0)
        {
          CopyToClipboardService.CopyValueToClipboardWithTimeout(context, password, true);
        }
        CloseNotificationDrawer(context);
      }
      else if (action.Equals(Intents.CopyTotp))
      {
        String totp = App.Kp2a.LastOpenedEntry.OutputStrings.ReadSafe(UpdateTotpTimerTask.TotpKey);
        if (totp.Length > 0)
        {
          CopyToClipboardService.CopyValueToClipboardWithTimeout(context, totp, true);
        }
        CloseNotificationDrawer(context);
      }
      else if (action.Equals(Intents.CheckKeyboard))
      {
        CopyToClipboardService.ActivateKeyboard(context);
      }
    }

    private static void CloseNotificationDrawer(Context context)
    {
      if ((int)Build.VERSION.SdkInt < 31) //sending this intent is no longer allowed since Android 31
        context.SendBroadcast(new Intent(Intent.ActionCloseSystemDialogs)); //close notification drawer
    }
  };
}

