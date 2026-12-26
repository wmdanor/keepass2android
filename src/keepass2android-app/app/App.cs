/*
This file is part of Keepass2Android, Copyright 2013 Philipp Crocoll. This file is based on Keepassdroid, Copyright Brian Pellin.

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
using System.ComponentModel.Design;
using System.IO;
using System.Linq;
using System.Net.Security;
using Android.App;
using Android.Content;
using Android.Graphics;
using Android.Graphics.Drawables;
using Android.OS;
using Android.Runtime;
using Android.Views;
using Android.Widget;
using KeePassLib;
using KeePassLib.Cryptography.Cipher;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using Android.Preferences;
using AndroidX.Core.Content;
using Google.Android.Material.Dialog;
#if !EXCLUDE_TWOFISH
using TwofishCipher;
#endif
using Keepass2android.Pluginsdk;
using keepass2android.Io;
using keepass2android.addons.OtpKeyProv;
using keepass2android.database.edit;
using keepass2android;
using keepass2android.Utils;
using KeePassLib.Interfaces;
using KeePassLib.Utility;
using AlertDialog = AndroidX.AppCompat.App.AlertDialog;
using Message = keepass2android.Utils.Message;
#if !NoNet
#if !EXCLUDE_JAVAFILESTORAGE

using Android.Gms.Common;
using Keepass2android.Javafilestorage;
using Kp2aBusinessLogic.Io;
using GoogleDriveFileStorage = keepass2android.Io.GoogleDriveFileStorage;
using GoogleDriveAppDataFileStorage = keepass2android.Io.GoogleDriveAppDataFileStorage;
using PCloudFileStorage = keepass2android.Io.PCloudFileStorage;
using static keepass2android.Util;
#endif
#endif

using Java.Interop;
using AndroidX.Lifecycle;
using keepass2android.services;
using Java.Util.Concurrent.Atomic;


namespace keepass2android
{
#if NoNet
	/// <summary>
	/// Static strings containing App names for the Offline ("nonet") release
	/// </summary>
	public static class AppNames
	{
#if MODERN_SIDE_BY_SIDE
		public const string AppName = "@string/app_name_modern_nonet";
		public const int AppNameResource = Resource.String.app_name_modern_nonet;
		public const string AppNameShort = "@string/short_app_name_modern_nonet";
		public const string AppLauncherTitle = "@string/short_app_name_modern_nonet";
		public const string PackagePart = "keepasswm_nonet";
		public const string Searchable = "@xml/searchable_modern_offline";
#else
		public const string AppName = "@string/app_name_nonet";
		public const int AppNameResource = Resource.String.app_name_nonet;
		public const string AppNameShort = "@string/short_app_name_nonet";
		public const string AppLauncherTitle = "@string/short_app_name_nonet";
		public const string PackagePart = "keepass2android_nonet";
		public const string Searchable = "@xml/searchable_offline";
#endif
		public const int LauncherIcon = Resource.Drawable.ic_launcher_offline;
		public const int NotificationLockedIcon = Resource.Drawable.ic_notify_offline;
		public const int NotificationUnlockedIcon = Resource.Drawable.ic_notify_locked;
	}
#else
  /// <summary>
  /// Static strings containing App names for the Online release
  /// </summary>
  public static class AppNames
  {
#if MODERN_SIDE_BY_SIDE
    public const string AppName = "@string/app_name_modern";
    public const int AppNameResource = Resource.String.app_name_modern;
    public const string AppNameShort = "@string/short_app_name_modern";
    public const string AppLauncherTitle = "@string/short_app_name_modern";
    public const string PackagePart = "keepasswm";
    public const string Searchable = "@xml/searchable_modern";
    public const int LauncherIcon = Resource.Mipmap.ic_launcher_online;
#elif DEBUG
    public const string AppName = "@string/app_name_debug";
    public const int AppNameResource = Resource.String.app_name_debug;
    public const string PackagePart = "keepass2android_debug";
    public const string Searchable = "@xml/searchable_debug";
    public const int LauncherIcon = Resource.Mipmap.ic_launcher_debug;
#else
		public const string AppName = "@string/app_name";
        public const int AppNameResource = Resource.String.app_name;
		public const string PackagePart = "keepass2android";
		public const string Searchable = "@xml/searchable";
		public const int LauncherIcon = Resource.Mipmap.ic_launcher_online;
#endif

    public const int NotificationLockedIcon = Resource.Drawable.ic_notify_loaded;
    public const int NotificationUnlockedIcon = Resource.Drawable.ic_notify_locked;

  }
#endif


  /// <summary>
  /// Main implementation of the IKp2aApp interface for usage in the real app.
  /// </summary>
  public class Kp2aApp : IKp2aApp, ICacheSupervisor
  {
    /// <summary>
    /// Time (SystemClock.ElapsedRealtime, ms) of the last successful user verification, or null: a biometric
    /// database unlock or a passkey user verification prompt (strong biometric or device credential).
    /// Cleared when the database is locked.
    /// </summary>
    private long? _lastUserVerificationElapsedMs;

    /// <summary>
    /// Records a successful user verification (biometric unlock on the password or QuickUnlock screen, or the
    /// user verification prompt).
    /// </summary>
    public void OnUserVerificationSucceeded()
    {
      _lastUserVerificationElapsedMs = SystemClock.ElapsedRealtime();
    }

    /// <summary>
    /// True if the user was verified within <paramref name="maxAge"/> and the database has not been locked since.
    /// </summary>
    public bool WasUserVerifiedWithin(TimeSpan maxAge)
    {
      if (_lastUserVerificationElapsedMs == null)
        return false;
      var age = SystemClock.ElapsedRealtime() - _lastUserVerificationElapsedMs.Value;
      return age >= 0 && age <= (long)maxAge.TotalMilliseconds;
    }

    public void Lock(bool allowQuickUnlock = true, bool lockWasTriggeredByTimeout = false)
    {
      Lock(allowQuickUnlock, lockWasTriggeredByTimeout, lockWasTriggeredByScreenOff: false);
    }

    private void Lock(bool allowQuickUnlock, bool lockWasTriggeredByTimeout, bool lockWasTriggeredByScreenOff)
    {
      _lastUserVerificationElapsedMs = null;
      keepass2android.modern.Core.PasswordHealthEvaluator.ClearCache();
      keepass2android.modern.OtherPasswordDialog.Dismiss();
      UiThreadHandler.Post(() => MessagePresenter.ClearPendingMessages());
      if (OpenDatabases.Any())
      {
        if (QuickUnlockEnabled && allowQuickUnlock &&
            GetDbForQuickUnlock().KpDatabase.MasterKey.ContainsType(typeof(KcpPassword)) &&
            !((KcpPassword)App.Kp2a.GetDbForQuickUnlock().KpDatabase.MasterKey.GetUserKey(typeof(KcpPassword))).Password.IsEmpty)
        {
          if (!QuickLocked)
          {
            Kp2aLog.Log("QuickLocking database");
            QuickLocked = true;
            LastOpenedEntry = null;
            if (!lockWasTriggeredByTimeout)
              LastViewedElementFullIdForRestore = null;
            // Dismiss any visible prompt dialog so it cannot appear over QuickUnlock,
            // keeping the pending question to re-show once unlocked.
            YesNoCancelQuestion? quickLockQuestion;
            lock (_openDatabasesLock)
            {
              quickLockQuestion = _currentlyPendingYesNoCancelQuestion;
            }
            if (quickLockQuestion != null)
            {
              UiThreadHandler.Post(() =>
              {
                quickLockQuestion.DismissDialogOnly();
                _isShowingUserInputDialog = false;
              });
            }
            BroadcastDatabaseAction(LocaleManager.LocalizedAppContext, Strings.ActionLockDatabase);
          }
          else
          {
            Kp2aLog.Log("Database already QuickLocked");
          }
        }
        else
        {
          Kp2aLog.Log("Locking database");

          BroadcastDatabaseAction(LocaleManager.LocalizedAppContext, Strings.ActionCloseDatabase);

          Database[] closingDatabases;
          List<YesNoCancelQuestion> questionsToCancel = new List<YesNoCancelQuestion>();
          lock (_openDatabasesLock)
          {
            closingDatabases = _openDatabases.ToArray();
            // Couldn't quick-lock, so unload database(s) instead
            _openAttempts.Clear();
            _openDatabases.Clear();

            _currentDatabase = null;

            // Atomically drain all pending/queued user prompts together with _openDatabases so
            // AskYesNoCancel can never race past Full Lock and strand a background save or retain
            // a decrypted snapshot across lock.
            if (_currentlyPendingYesNoCancelQuestion != null)
            {
              questionsToCancel.Add(_currentlyPendingYesNoCancelQuestion);
              _currentlyPendingYesNoCancelQuestion = null;
            }
            while (_queuedYesNoCancelQuestions.Count > 0)
            {
              questionsToCancel.Add(_queuedYesNoCancelQuestions.Dequeue());
            }
          }

          // Notify save coordinator after clearing OpenDatabases so any pending/in-flight
          // background save finishes writing cleanly to storage (or KeepUnmergedCopy) without
          // blocking the lock screen or showing conflict prompts.
          foreach (Database closingDb in closingDatabases)
          {
            if (closingDb?.Ioc != null)
              _saveCoordinator?.OnDatabaseClosed(closingDb.Ioc, CreateSaveSnapshotSafe, closingDb);
          }

          LastOpenedEntry = null;
          LastViewedElementFullIdForRestore = null;
          QuickLocked = false;

          if (questionsToCancel.Count > 0)
          {
            UiThreadHandler.Post(() =>
            {
              _isShowingUserInputDialog = false;
              ShowAllActiveProgressDialogs();
              foreach (var question in questionsToCancel)
              {
                question.Cancel();
              }
            });
          }

        }
      }
      else
      {
        Kp2aLog.Log("Database not loaded, couldn't lock");
      }
      _currentlyWaitingXcKey = null;

      UpdateOngoingNotification();
      var intent = new Intent(Intents.DatabaseLocked);
      intent.SetPackage(LocaleManager.LocalizedAppContext.PackageName);
      bool appIsVisible = ProcessLifecycleOwner.Get().Lifecycle.CurrentState.IsAtLeast(Lifecycle.State.Started);
      intent.PutExtra(Intents.ExtraReturnToUnlock,
        keepass2android.modern.Core.LockExitPolicy.ReturnsToUnlock(lockWasTriggeredByTimeout, lockWasTriggeredByScreenOff, appIsVisible));
      LocaleManager.LocalizedAppContext.SendBroadcast(intent);
    }


    public void BroadcastDatabaseAction(Context ctx, string action)
    {
      foreach (Database db in OpenDatabases)
      {
        Intent i = new Intent(action);

        i.PutExtra(Strings.ExtraDatabaseFileDisplayname, GetFileStorage(db.Ioc).GetDisplayName(db.Ioc));
        i.PutExtra(Strings.ExtraDatabaseFilepath, db.Ioc.Path);
        foreach (var plugin in new PluginDatabase(ctx).GetPluginsWithAcceptedScope(Strings.ScopeDatabaseActions))
        {
          i.SetPackage(plugin);
          ctx.SendBroadcast(i);
        }
      }

    }



    public Database LoadDatabase(IOConnectionInfo ioConnectionInfo, MemoryStream memoryStream,
        CompositeKey compositeKey, IKp2aStatusLogger statusLogger, IDatabaseFormat databaseFormat, bool makeCurrent,
        IDatabaseModificationWatcher modificationWatcher, bool replaceOnly = false)
    {



      var prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
      var createBackup =
          prefs.GetBoolean(LocaleManager.LocalizedAppContext.GetString(Resource.String.CreateBackups_key),
              true)
          && !(new LocalFileStorage(this).IsLocalBackup(ioConnectionInfo));

      MemoryStream backupCopy = new MemoryStream();
      if (createBackup)
      {

        memoryStream.CopyTo(backupCopy);
        backupCopy.Seek(0, SeekOrigin.Begin);
        //reset stream if we need to reuse it later:
        memoryStream.Seek(0, SeekOrigin.Begin);
      }

      if (!statusLogger.ContinueWork())
      {
        throw new Java.Lang.InterruptedException();
      }

      lock (_openDatabasesLock)
      {
        _openAttempts.Add(ioConnectionInfo);
      }
      var newDb = new Database(new DrawableFactory(), this);
      newDb.LoadData(this, ioConnectionInfo, memoryStream, compositeKey, statusLogger, databaseFormat);

      modificationWatcher.BeforeModifyDatabases();

      try
      {
        lock (_openDatabasesLock)
        {
          bool replacedOpenDatabase = false;
          for (int i = 0; i < _openDatabases.Count; i++)
          {
            if (_openDatabases[i].Ioc.IsSameFileAs(ioConnectionInfo))
            {
              if (_currentDatabase == _openDatabases[i] || makeCurrent)
              {
                _currentDatabase = newDb;
              }

              replacedOpenDatabase = true;
              _openDatabases[i] = newDb;

              break;
            }
          }

          if (!replacedOpenDatabase)
          {
            if (replaceOnly)
            {
              throw new InvalidOperationException("The database was closed while it was loaded again.");
            }

            if ((_currentDatabase == null) || makeCurrent) _currentDatabase = newDb;
            _openDatabases.Add(newDb);
          }
        }
      }
      finally
      {
        modificationWatcher.AfterModifyDatabases();
      }


      if (createBackup)
      {
        statusLogger.UpdateMessage(LocaleManager.LocalizedAppContext.GetString(Resource.String.UpdatingBackup));
        Java.IO.File internalDirectory = IoUtil.GetInternalDirectory(LocaleManager.LocalizedAppContext);
        string baseDisplayName = App.Kp2a.GetFileStorage(ioConnectionInfo).GetDisplayName(ioConnectionInfo);
        string targetPath = baseDisplayName;
        var charsToRemove = "|\\?*<\":>+[]/'";
        foreach (char c in charsToRemove)
        {
          targetPath = targetPath.Replace(c.ToString(), string.Empty);
        }
        if (targetPath == "")
          targetPath = "local_backup";

        var targetIoc = IOConnectionInfo.FromPath(new Java.IO.File(internalDirectory, targetPath).CanonicalPath);

        using (var transaction = new LocalFileStorage(App.Kp2a).OpenWriteTransaction(targetIoc, false))
        {
          using (var file = transaction.OpenFile())
          {
            backupCopy.CopyTo(file);
            transaction.CommitWrite();
          }

        }
        Java.Lang.Object baseIocDisplayName = baseDisplayName;

        string keyfile = App.Kp2a.FileDbHelper.GetKeyFileForFile(ioConnectionInfo.Path);
        App.Kp2a.StoreOpenedFileAsRecent(targetIoc, keyfile, false, LocaleManager.LocalizedAppContext.
            GetString(Resource.String.LocalBackupOf, new Java.Lang.Object[] { baseIocDisplayName }));

        prefs.Edit()
            .PutBoolean(IoUtil.GetIocPrefKey(ioConnectionInfo, "has_local_backup"), true)
            .PutBoolean(IoUtil.GetIocPrefKey(targetIoc, "is_local_backup"), true)
            .Commit();


      }
      else
      {
        prefs.Edit()
            .PutBoolean(IoUtil.GetIocPrefKey(ioConnectionInfo, "has_local_backup"), false) //there might be an older local backup, but we won't "advertise" this anymore
            .Commit();
      }

      if (!replaceOnly && !(GetFileStorage(ioConnectionInfo) is CachingFileStorage))
      {
        MergeUnmergedCopiesForNonCachedDatabase(newDb, GetFileStorage(ioConnectionInfo));
      }

      TimeoutHelper.ResumingApp();

      UpdateOngoingNotification();

      return newDb;
    }



    public void CloseDatabase(Database db)
    {
      bool shouldLockAll = false;
      lock (_openDatabasesLock)
      {
        if (!_openDatabases.Contains(db))
          throw new Exception("Cannot close database which is not open!");
        if (_openDatabases.Count == 1)
        {
          shouldLockAll = true;
        }
        else
        {
          if (LastOpenedEntry != null && db.EntriesById.ContainsKey(LastOpenedEntry.Uuid))
          {
            LastOpenedEntry = null;
          }

          _openDatabases.Remove(db);
          if (_currentDatabase == db)
            _currentDatabase = _openDatabases.First();
        }
      }

      if (shouldLockAll)
      {
        Lock(false);
        return;
      }

      if (db?.Ioc != null)
        _saveCoordinator?.OnDatabaseClosed(db.Ioc, CreateSaveSnapshotSafe, db);

      UpdateOngoingNotification();
      //TODO broadcast event so affected activities can close/update? 
    }


    internal void UnlockDatabase()
    {
      QuickLocked = false;

      TimeoutHelper.ResumingApp();

      UpdateOngoingNotification();

      BroadcastDatabaseAction(LocaleManager.LocalizedAppContext, Strings.ActionUnlockDatabase);
    }

    public void UpdateOngoingNotification()
    {
      // Start or update the notification icon service to reflect the current state
      var ctx = LocaleManager.LocalizedAppContext;
      TaskRemovedLockService.Update(ctx);
      if ((DatabaseIsUnlocked || QuickLocked)
          && keepass2android.modern.ModernNotificationPreferences.IsVaultStatusNotificationEnabled(ctx))
      {
        try
        {
          ContextCompat.StartForegroundService(ctx, new Intent(ctx, typeof(OngoingNotificationsService)));
        }
        catch (Exception e)
        {
          // ForegroundServiceStartNotAllowedException (Android 12+): startForegroundService() is
          // not allowed when called from a background-restricted context such as onTaskRemoved().
          // In this case the notification simply cannot be updated; this is acceptable.
          Kp2aLog.LogUnexpectedError(e);
        }
      }
      else
      {
        //Android 8 requires that we call StartForeground() shortly after starting the service with StartForegroundService.
        //This is not possible when we're closing the service. In this case we don't use the StopSelf in the OngoingNotificationsService.OnStartCommand() anymore but directly stop the service.

        OngoingNotificationsService.CancelNotifications(ctx); //The docs are not 100% clear if OnDestroy() will be called immediately. So make sure the notifications are up to date.

        ctx.StopService(new Intent(ctx, typeof(OngoingNotificationsService)));
      }
    }

    public bool DatabaseIsUnlocked
    {
      get { return OpenDatabases.Any() && !QuickLocked; }
    }

    #region QuickUnlock
    public void SetQuickUnlockEnabled(bool enabled)
    {
      if (enabled)
      {
        //Set KeyLength of QuickUnlock at time of enabling.
        //This is important to not allow an attacker to set the length to 1 when QuickUnlock is started already.

        var ctx = LocaleManager.LocalizedAppContext;
        var prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
        QuickUnlockKeyLength = Math.Max(1, int.Parse(prefs.GetString(ctx.GetString(Resource.String.QuickUnlockLength_key), ctx.GetString(Resource.String.QuickUnlockLength_default))));
      }
      QuickUnlockEnabled = enabled;
    }

    public bool ScreenLockWasEnabledWhenOpeningDatabase { get; set; }
    public bool QuickUnlockBlockedWhenDeviceNotSecureWhenOpeningDatabase { get; set; }


    public bool QuickUnlockEnabled { get; private set; }

    public int QuickUnlockKeyLength { get; private set; }

    /// <summary>
    /// If true, the database must be regarded as locked and not exposed to the user.
    /// </summary>
    public bool QuickLocked { get; private set; }

    #endregion

    /// <summary>
    /// See comments to EntryEditActivityState.
    /// </summary>
    internal EntryEditActivityState EntryEditActivityState = null;

    public FileDbHelper FileDbHelper;
    private List<IFileStorage> _fileStorages;

    private readonly object _openDatabasesLock = new object();
    private readonly List<IOConnectionInfo> _openAttempts = new List<IOConnectionInfo>(); //stores which files have been attempted to open. Used to avoid that we repeatedly try to load files which failed to load.
    private readonly List<Database> _openDatabases = new List<Database>();

    private readonly List<IOConnectionInfo> _childDatabases = new List<IOConnectionInfo>(); //list of databases which were opened as child databases
    private Database _currentDatabase;

    public IEnumerable<Database> OpenDatabases
    {
      get
      {
        lock (_openDatabasesLock)
        {
          return _openDatabases.ToArray();
        }
      }
    }

    internal ChallengeXCKey _currentlyWaitingXcKey;

    public readonly HashSet<PwGroup> dirty = new HashSet<PwGroup>(new PwGroupEqualityFromIdComparer());

    public HashSet<PwGroup> DirtyGroups { get { return dirty; } }

    public void RegisterOpenAttempt(IOConnectionInfo ioc)
    {
      lock (_openDatabasesLock)
      {
        _openAttempts.Add(ioc);
      }
    }


    public bool AttemptedToOpenBefore(IOConnectionInfo ioc)
    {
      lock (_openDatabasesLock)
      {
        foreach (var attemptedIoc in _openAttempts)
        {
          if (attemptedIoc.IsSameFileAs(ioc))
            return true;
        }
        return false;
      }
    }


    public void MarkAllGroupsAsDirty()
    {
      foreach (var db in OpenDatabases)
        foreach (PwGroup group in db.GroupsById.Values)
        {
          DirtyGroups.Add(group);
        }

      var intent = new Intent(Intents.DataUpdated);
      intent.SetPackage(App.Context.PackageName);
      App.Context.SendBroadcast(intent);
    }


    /// <summary>
    /// Information about the last opened entry. Includes the entry but also transformed fields.
    /// </summary>
    public PwEntryOutput LastOpenedEntry { get; set; }

    /// <summary>
    /// FullId of the last entry (shown in EntryActivity) or group (shown in GroupActivity) that
    /// should be restored after a timeout-triggered QuickLock/unlock cycle. Set when the
    /// EntryActivity is created or a non-root GroupActivity is resumed. Cleared when the user
    /// explicitly navigates away from the entry (back, Home, CloseAfterTaskComplete), when the
    /// root group is shown, or when the database is explicitly locked or closed.
    /// </summary>
    public string? LastViewedElementFullIdForRestore { get; set; }

    public Database CurrentDb
    {
      get
      {
        lock (_openDatabasesLock)
        {
          return _currentDatabase;
        }
      }
      set
      {
        lock (_openDatabasesLock)
        {
          if (!_openDatabases.Contains(value))
            throw new Exception("Cannot set database as current. Not in list of opened databases!");
          _currentDatabase = value;
        }
      }
    }

    public Database GetDbForQuickUnlock()
    {
      return OpenDatabases.FirstOrDefault();
    }



    public bool GetBooleanPreference(PreferenceKey key)
    {
      Context ctx = LocaleManager.LocalizedAppContext;
      ISharedPreferences prefs = PreferenceManager.GetDefaultSharedPreferences(ctx);
      switch (key)
      {
        case PreferenceKey.remember_keyfile:
          return prefs.GetBoolean(ctx.Resources.GetString(Resource.String.keyfile_key), ctx.Resources.GetBoolean(Resource.Boolean.keyfile_default));
        case PreferenceKey.UseFileTransactions:
          return prefs.GetBoolean(ctx.Resources.GetString(Resource.String.UseFileTransactions_key), true);
        case PreferenceKey.CheckForFileChangesOnSave:
          return prefs.GetBoolean(ctx.Resources.GetString(Resource.String.CheckForFileChangesOnSave_key), true);
        default:
          throw new Exception("unexpected key!");
      }

    }


    public void CheckForOpenFileChanged(Activity activity)
    {
      if (CurrentDb?.DidOpenFileChange() == true)
      {
        if (CurrentDb.ReloadRequested)
        {
          activity.SetResult(KeePass.ExitReloadDb);
          activity.Finish();
        }
        else
        {
          AskForReload(activity, null);
        }

      }
    }

    private readonly HashSet<RealProgressDialog> _activeProgressDialogs = new HashSet<RealProgressDialog>();
    // Whether the app is currently showing a dialog that requires user input, like a yesNoCancel dialog
    private bool _isShowingUserInputDialog = false;
    private IMessagePresenter? _messagePresenter;
    private YesNoCancelQuestion? _currentlyPendingYesNoCancelQuestion = null;
    private readonly Queue<YesNoCancelQuestion> _queuedYesNoCancelQuestions = new Queue<YesNoCancelQuestion>();
    private Context? _activeContext;

    private void AskForReload(Activity activity, Action<bool> actionOnResult)
    {
      MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(activity);
      builder.SetTitle(activity.GetString(Resource.String.AskReloadFile_title));

      builder.SetMessage(activity.GetString(Resource.String.AskReloadFile));

      bool buttonPressed = false;

      builder.SetPositiveButton(activity.GetString(Android.Resource.String.Yes),
          (dlgSender, dlgEvt) =>
          {
            buttonPressed = true;
            CurrentDb.ReloadRequested = true;
            activity.SetResult(KeePass.ExitReloadDb);
            activity.Finish();
            if (actionOnResult != null)
            {
              actionOnResult(true);
              actionOnResult = null;
            }

            OnUserInputDialogClose();
          });

      builder.SetNegativeButton(activity.GetString(Android.Resource.String.No), (dlgSender, dlgEvt) =>
      {
        buttonPressed = true;
        if (actionOnResult != null)
        {
          actionOnResult(false);
          actionOnResult = null;
        }

        OnUserInputDialogClose();
      });

      Dialog dialog = builder.Create();

      dialog.SetOnDismissListener(new Util.DismissListener(() =>
      {
        //dismiss can be called when we're calling activity.Finish() during button press.
        //don't do anything then.
        if (buttonPressed)
          return;

        if (actionOnResult != null)
        {
          actionOnResult(false);
          actionOnResult = null;
        }

        OnUserInputDialogClose();
      }));

      OnUserInputDialogShow();
      dialog.Show();
    }

    public void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp, string displayName = "")
    {
      FileDbHelper.CreateFile(ioc, keyfile, updateTimestamp, displayName);
    }

    public string GetResourceString(UiStringKey key)
    {
      return GetResourceString(key.ToString());
    }
    public string GetResourceString(string key)
    {
      var field = typeof(Resource.String).GetField(key);
      if (field == null)
        throw new Exception("Invalid key " + key);
      return LocaleManager.LocalizedAppContext.GetString((int)field.GetValue(null));
    }

    public Drawable GetStorageIcon(string protocolId)
    {
      //storages can provide variants but still use the same icon for all
      if (protocolId.Contains("_"))
        protocolId = protocolId.Split("_").First();
      return GetResourceDrawable("ic_storage_" + protocolId);
    }


    public Drawable GetResourceDrawable(string key)
    {
      if (key == "ic_storage_skydrive")
        key = "ic_storage_onedrive"; //resource was renamed. do this to avoid crashes with legacy file entries.
      var field = typeof(Resource.Drawable).GetField(key);
      if (field == null)
        throw new Exception("Invalid key " + key);
      return LocaleManager.LocalizedAppContext.Resources.GetDrawable((int)field.GetValue(null));
    }

    public void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey, EventHandler<DialogClickEventArgs> yesHandler, EventHandler<DialogClickEventArgs> noHandler, EventHandler<DialogClickEventArgs> cancelHandler, string messageSuffix)
    {
      AskYesNoCancel(titleKey, messageKey, UiStringKey.yes, UiStringKey.no,
          yesHandler, noHandler, cancelHandler, messageSuffix);
    }

    public void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey,
        UiStringKey yesString, UiStringKey noString,
        EventHandler<DialogClickEventArgs> yesHandler,
        EventHandler<DialogClickEventArgs> noHandler,
        EventHandler<DialogClickEventArgs> cancelHandler, string messageSuffix = "")
    {
      AskYesNoCancel(titleKey, messageKey, yesString, noString, yesHandler, noHandler, cancelHandler, null, messageSuffix);
    }

    class YesNoCancelQuestion
    {
      private AlertDialog? _dialog;
      private int _resolved;
      public UiStringKey TitleKey { get; set; }
      public UiStringKey MessageKey { get; set; }
      public UiStringKey YesString { get; set; }
      public UiStringKey NoString { get; set; }
      public EventHandler<DialogClickEventArgs>? YesHandler { get; set; }
      public EventHandler<DialogClickEventArgs>? NoHandler { get; set; }
      public EventHandler<DialogClickEventArgs>? CancelHandler { get; set; }
      public EventHandler DismissHandler { get; set; }
      public string MessageSuffix { get; set; }

      /// <summary>Hides any visible dialog without cancelling the question (e.g. on QuickLock).</summary>
      public void DismissDialogOnly()
      {
        var dialog = _dialog;
        if (dialog == null)
          return;
        _dialog = null;
        try
        {
          dialog.Dismiss();
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
        }
      }

      /// <summary>Closes the question without an answer, so that nothing keeps the database after locking</summary>
      public void Cancel()
      {
        if (System.Threading.Interlocked.Exchange(ref _resolved, 1) != 0)
          return;
        DismissDialogOnly();
        CancelHandler?.Invoke(this, null);
      }

      public bool TryShow(IKp2aApp app, Action onUserInputDialogClose, Action onUserInputDialogShow, Action onShowFailed)
      {
        if (System.Threading.Volatile.Read(ref _resolved) != 0)
          return true;

        // While the app is locked or transitioning away from a finishing/destroyed activity, wait
        // until an unlocked foreground activity is active again so no dialog appears on the lock screen.
        if (app.ActiveContext is Activity { IsFinishing: false, IsDestroyed: false } activity
            && App.Kp2a.DatabaseIsUnlocked
            && !App.Kp2a.QuickLocked
            && activity is not PasswordActivity
            && activity is not QuickUnlock)
        {
          if (_dialog is { IsShowing: true })
          {
            try
            {
              _dialog.Dismiss();
            }
            catch (Exception e)
            {
              Kp2aLog.LogUnexpectedError(e);
            }
            _dialog = null;
          }

          MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(activity);
          builder.SetTitle(app.GetResourceString(TitleKey));

          builder.SetMessage(app.GetResourceString(MessageKey) +
                             (MessageSuffix != "" ? " " + MessageSuffix : ""));

          // _____handlerWithShow are wrappers around given handlers to update _isSHowingYesNoCancelDialog
          // and to show progress dialog after yesNoCancel dialog is closed
          EventHandler<DialogClickEventArgs> yesHandlerWithShow = (sender, args) =>
          {
            if (System.Threading.Interlocked.Exchange(ref _resolved, 1) != 0)
              return;
            _dialog = null;
            onUserInputDialogClose();
            YesHandler?.Invoke(sender, args);
          };
          string yesText = app.GetResourceString(YesString);
          builder.SetPositiveButton(yesText, yesHandlerWithShow);
          string noText = "";
          if (NoHandler != null)
          {
            EventHandler<DialogClickEventArgs> noHandlerWithShow = (sender, args) =>
            {
              if (System.Threading.Interlocked.Exchange(ref _resolved, 1) != 0)
                return;
              _dialog = null;
              onUserInputDialogClose();
              NoHandler.Invoke(sender, args);
            };

            noText = app.GetResourceString(NoString);
            builder.SetNegativeButton(noText, noHandlerWithShow);
          }

          string cancelText = "";
          if (CancelHandler != null)
          {
            EventHandler<DialogClickEventArgs> cancelHandlerWithShow = (sender, args) =>
            {
              if (System.Threading.Interlocked.Exchange(ref _resolved, 1) != 0)
                return;
              _dialog = null;
              onUserInputDialogClose();
              CancelHandler.Invoke(sender, args);
            };

            cancelText = App.Context.GetString(Android.Resource.String.Cancel);
            builder.SetNeutralButton(cancelText,
                cancelHandlerWithShow);
          }

          _dialog = builder.Create();
          if (DismissHandler != null)
          {
            _dialog.SetOnDismissListener(new Util.DismissListener(() =>
            {
              if (_dialog == null)
                return;
              if (System.Threading.Interlocked.Exchange(ref _resolved, 1) != 0)
                return;
              var dismissedDialog = _dialog;
              _dialog = null;
              onUserInputDialogClose();
              DismissHandler(dismissedDialog, EventArgs.Empty);
            }));
          }
          else
          {
            _dialog.SetCancelable(false);
          }


          onUserInputDialogShow();
          try
          {
            _dialog.Show();
          }
          catch (Exception e)
          {
            Kp2aLog.LogUnexpectedError(e);
            _dialog = null;
            onShowFailed();
            return false;
          }


          if (yesText.Length + noText.Length + cancelText.Length >= 20)
          {
            try
            {
              Button button = _dialog.GetButton((int)DialogButtonType.Positive);
              LinearLayout linearLayout = (LinearLayout)button.Parent;
              linearLayout.Orientation = Orientation.Vertical;
            }
            catch (Exception e)
            {
              Kp2aLog.LogUnexpectedError(e);
            }

          }
          return true;
        }
        else
        {
          OperationRunner.Instance.StatusLogger?.UpdateSubMessage(App.Context.GetString(Resource.String.user_interaction_required));
          return false;
        }
      }
    }

    public void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey,
        UiStringKey yesString, UiStringKey noString,
        EventHandler<DialogClickEventArgs> yesHandler,
        EventHandler<DialogClickEventArgs> noHandler,
        EventHandler<DialogClickEventArgs> cancelHandler,
        EventHandler dismissHandler, string messageSuffix = "")
    {
      if (Java.Lang.Thread.Interrupted())
      {
        throw new Java.Lang.InterruptedException();
      }
      var question = new YesNoCancelQuestion()
      {
        TitleKey = titleKey,
        MessageKey = messageKey,
        YesString = yesString,
        NoString = noString,
        YesHandler = yesHandler,
        NoHandler = noHandler,
        CancelHandler = cancelHandler,
        DismissHandler = dismissHandler,
        MessageSuffix = messageSuffix
      };

      bool shouldCancelImmediately;
      bool shouldShowNow = false;
      lock (_openDatabasesLock)
      {
        if (!_openDatabases.Any())
        {
          // Vault is already full-locked: cancel immediately instead of storing a prompt that
          // TryShow will never display while locked (avoiding deadlock & secret retention).
          shouldCancelImmediately = true;
        }
        else
        {
          shouldCancelImmediately = false;
          if (_currentlyPendingYesNoCancelQuestion == null)
          {
            _currentlyPendingYesNoCancelQuestion = question;
            shouldShowNow = true;
          }
          else
          {
            // Queue concurrent prompts instead of overwriting an active prompt (e.g. a background
            // SaveDb conflict prompt waiting on user confirmation).
            _queuedYesNoCancelQuestions.Enqueue(question);
          }
        }
      }

      if (shouldCancelImmediately)
      {
        question.Cancel();
        return;
      }

      if (shouldShowNow)
      {
        UiThreadHandler.Post(TryShowCurrentPendingQuestion);
      }

    }

    private void TryShowCurrentPendingQuestion()
    {
      YesNoCancelQuestion? question;
      lock (_openDatabasesLock)
      {
        question = _currentlyPendingYesNoCancelQuestion;
      }

      if (question == null)
        return;

      question.TryShow(
          this,
          () => OnUserInputDialogClose(question),
          OnUserInputDialogShow,
          OnUserInputDialogShowFailed);
    }

    /// <summary>
    /// Shows all non-dismissed progress dialogs.
    /// If there are multiple progressDialogs active, they all will be showing.
    /// There probably will never be multiple dialogs at the same time because only one BlockingOperationStarter can run at a time.
    /// Even if multiple dialogs show at the same time, it shouldn't be too much of an issue
    /// because they are just progress indicators.
    /// </summary>
    private void ShowAllActiveProgressDialogs()
    {
      foreach (RealProgressDialog progressDialog in _activeProgressDialogs)
      {
        progressDialog.Show();
      }
    }

    private void HideAllActiveProgressDialogs()
    {
      foreach (RealProgressDialog progressDialog in _activeProgressDialogs)
      {
        progressDialog.Hide();
      }
    }

    /// <summary>
    /// Hide progress dialogs whenever a dialog that requires user interaction
    /// appears so that the progress dialogs cannot cover the user-interaction dialog
    /// </summary>
    private void OnUserInputDialogShow()
    {
      _isShowingUserInputDialog = true;
      HideAllActiveProgressDialogs();
    }

    private void OnUserInputDialogShowFailed()
    {
      _isShowingUserInputDialog = false;
      ShowAllActiveProgressDialogs();
    }

    /// <summary>
    /// Show previously hidden progress dialogs after user interaction with dialog finished
    /// </summary>
    private void OnUserInputDialogClose(YesNoCancelQuestion? completedQuestion = null)
    {
      _isShowingUserInputDialog = false;
      bool hasNextQuestion = false;
      lock (_openDatabasesLock)
      {
        if (completedQuestion == null || ReferenceEquals(_currentlyPendingYesNoCancelQuestion, completedQuestion))
        {
          if (_openDatabases.Any() && _queuedYesNoCancelQuestions.Count > 0)
          {
            _currentlyPendingYesNoCancelQuestion = _queuedYesNoCancelQuestions.Dequeue();
            hasNextQuestion = true;
          }
          else
          {
            _currentlyPendingYesNoCancelQuestion = null;
          }
        }
      }

      if (hasNextQuestion)
      {
        UiThreadHandler.Post(TryShowCurrentPendingQuestion);
      }
      else
      {
        ShowAllActiveProgressDialogs();
      }
    }

    public Handler UiThreadHandler
    {
      get { return _uiThreadHandler; }
    }

    /// <summary>
    /// Simple wrapper around ProgressDialog implementing IProgressDialog
    /// </summary>
    private class RealProgressDialog : IProgressDialog
    {
      private readonly ProgressDialog _pd;
      private readonly Kp2aApp _app;

      public RealProgressDialog(Context ctx, Kp2aApp app)
      {
        _app = app;
        _pd = new ProgressDialog(ctx);
        _pd.SetCancelable(false);
      }

      public void SetTitle(string title)
      {
        _pd.SetTitle(title);
      }

      public void SetMessage(string message)
      {
        _pd.SetMessage(message);
      }

      private bool _dismissed;

      public void Dismiss()
      {
        _dismissed = true;
        try
        {
          _pd.Dismiss();
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
        }
        _app._activeProgressDialogs.Remove(this);
      }

      public void Show()
      {
        //Show() is posted to the UI thread. If the operation finished very quickly, Dismiss() may already
        //have run before. Showing the dialog now would leave it open forever.
        if (_dismissed)
          return;
        _app._activeProgressDialogs.Add(this);
        // Only show if asking dialog not also showing
        if (!_app._isShowingUserInputDialog)
        {
          try
          {
            _pd.Show();
          }
          catch (Exception e)
          {
            Kp2aLog.LogUnexpectedError(e);
          }
        }
      }

      public void Hide()
      {
        _pd.Hide();
      }
    }

    public IProgressDialog CreateProgressDialog(Context ctx)
    {
      try
      {


        var pd = new RealProgressDialog(ctx, this);
        pd.SetTitle(GetResourceString(UiStringKey.progress_title));
        return pd;
      }
      catch (Exception e)
      {
        //may happen if the activity is (being) destroyed
        Kp2aLog.Log("CreateProgressDialog failed with " + e.ToString());
        return null;
      }


    }

    public IFileStorage GetFileStorage(IOConnectionInfo iocInfo)
    {
      return GetFileStorage(iocInfo, true);
    }
    public IFileStorage GetFileStorage(IOConnectionInfo iocInfo, bool allowCache)
    {
      IFileStorage fileStorage;
      if (iocInfo.IsLocalFile())
        fileStorage = new LocalFileStorage(this);
      else
      {
        IFileStorage innerFileStorage = GetCloudFileStorage(iocInfo);

        bool forceVaultSftpCache = false;
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
        forceVaultSftpCache = SftpFileStorage.IsVaultKeyPath(iocInfo);
#endif
        if ((DatabaseCacheEnabled || forceVaultSftpCache) && allowCache)
        {
          fileStorage = new CachingFileStorage(innerFileStorage, LocaleManager.LocalizedAppContext, this);
        }
        else
        {
          fileStorage = innerFileStorage;
        }
      }
      if (fileStorage is IOfflineSwitchable switchable)
      {
        switchable.IsOffline = App.Kp2a.OfflineMode;
        if (switchable.IsOffline)
        {
          //users of the file storage can set this to false, but the default is to show a warning:
          switchable.TriggerWarningWhenFallingBackToCache = true;
        }
      }
      return fileStorage;
    }

    private IFileStorage GetCloudFileStorage(IOConnectionInfo iocInfo)
    {
      foreach (IFileStorage fs in FileStorages)
      {
        foreach (string protocolId in fs.SupportedProtocols)
        {
          if (iocInfo.Path.StartsWith(protocolId + "://"))
            return fs;
        }

      }
      //TODO: catch!
      throw new NoFileStorageFoundException("Unknown protocol " + iocInfo.Path);
    }

    public IEnumerable<IFileStorage> FileStorages
    {
      get
      {
        if (_fileStorages == null)
        {
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
          SftpFileStorage.VaultIdentityResolver = keepass2android.modern.ModernSftpVaultBridge.ResolveIdentities;
          SftpFileStorage.IsVaultUnlockedForSftp = () => DatabaseIsUnlocked && !QuickLocked;
#endif
          _fileStorages = new List<IFileStorage>
                        {

                            new AndroidContentStorage(LocaleManager.LocalizedAppContext),
#if !EXCLUDE_JAVAFILESTORAGE
#if !NoNet
							DropboxFileStorage.IsConfigured ? new DropboxFileStorage(LocaleManager.LocalizedAppContext, this) : null,
                            DropboxAppFolderFileStorage.IsConfigured ? new DropboxAppFolderFileStorage(LocaleManager.LocalizedAppContext, this): null,
                            GoogleApiAvailability.Instance.IsGooglePlayServicesAvailable(LocaleManager.LocalizedAppContext)==ConnectionResult.Success ? new GoogleDriveFileStorage(LocaleManager.LocalizedAppContext, this) : null,
                            GoogleApiAvailability.Instance.IsGooglePlayServicesAvailable(LocaleManager.LocalizedAppContext)==ConnectionResult.Success ? new GoogleDriveAppDataFileStorage(LocaleManager.LocalizedAppContext, this) : null,
                            new OneDriveFileStorage(this),
                            new OneDrive2FullFileStorage(),
                            new OneDrive2MyFilesFileStorage(),
                            new OneDrive2AppFolderFileStorage(),
                            new SftpFileStorage(LocaleManager.LocalizedAppContext, this, IsFtpDebugEnabled()),
                            new NetFtpFileStorage(LocaleManager.LocalizedAppContext, this, IsFtpDebugEnabled),
                            new WebDavFileStorage(this, WebDavChunkedUploadSize, App.Context),
                            new SmbFileStorage(),
                            new PCloudFileStorage(LocaleManager.LocalizedAppContext, this),
                            new PCloudFileStorageAll(LocaleManager.LocalizedAppContext, this),
                            new MegaFileStorage(App.Context),
							//new LegacyWebDavStorage(this),
                            //new LegacyFtpStorage(this),
#endif
#endif
							new LocalFileStorage(this)
                        }.Where(fs => fs != null).ToList();
        }
        return _fileStorages;
      }
    }

    private static bool IsFtpDebugEnabled()
    {
      return PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext)
          .GetBoolean(LocaleManager.LocalizedAppContext.GetString(Resource.String.FtpDebug_key), false);
    }

    public void TriggerReload(Context ctx, Action<bool> actionOnResult)
    {
      Handler handler = new Handler(Looper.MainLooper);
      handler.Post(() =>
          {
            var activity = (ctx as Activity) ?? (ActiveContext as Activity);
            if (activity == null)
              return;
            AskForReload(activity, actionOnResult);
          });
    }

    public bool AlwaysFailOnValidationError()
    {
      return true;
    }

    public bool OnValidationError()
    {
      return false;
    }

    public RemoteCertificateValidationCallback CertificateValidationCallback
    {
      get
      {
        switch (GetValidationMode())
        {
          case ValidationMode.Ignore:
            return (sender, certificate, chain, errors) => true;
          case ValidationMode.Warn:
            return (sender, certificate, chain, errors) =>
            {
              if (errors != SslPolicyErrors.None)
                ShowValidationWarning(errors.ToString());
              return true;
            };

          case ValidationMode.Error:
            return (sender, certificate, chain, errors) =>
            {
              if (errors == SslPolicyErrors.None)
                return true;

              return false;
            }; ;
          default:
            throw new ArgumentOutOfRangeException();
        }

      }

    }

    private ValidationMode GetValidationMode()
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);

      ValidationMode validationMode = ValidationMode.Error;

      string strValMode = prefs.GetString(LocaleManager.LocalizedAppContext.Resources.GetString(Resource.String.AcceptAllServerCertificates_key),
                                           LocaleManager.LocalizedAppContext.Resources.GetString(Resource.String.AcceptAllServerCertificates_default));

      if (strValMode == "IGNORE")
        validationMode = ValidationMode.Ignore;
      else if (strValMode == "WARN")
        validationMode = ValidationMode.Warn;
      else if (strValMode == "ERROR")
        validationMode = ValidationMode.Error;
      return validationMode;
    }

    public bool CheckForDuplicateUuids
    {
      get
      {
        var prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
        return prefs.GetBoolean(LocaleManager.LocalizedAppContext.GetString(Resource.String.CheckForDuplicateUuids_key), true);
      }
    }

#if !NoNet && !EXCLUDE_JAVAFILESTORAGE

    public ICertificateErrorHandler CertificateErrorHandler
    {
      get { return new CertificateErrorHandlerImpl(this); }
    }


    public class CertificateErrorHandlerImpl : Java.Lang.Object, Keepass2android.Javafilestorage.ICertificateErrorHandler
    {
      private readonly Kp2aApp _app;

      public CertificateErrorHandlerImpl(Kp2aApp app)
      {
        _app = app;
      }

      public bool AlwaysFailOnValidationError()
      {
        return _app.GetValidationMode() == ValidationMode.Error;
      }


      public bool OnValidationError(string errorMessage)
      {
        switch (_app.GetValidationMode())
        {
          case ValidationMode.Ignore:
            return true;
          case ValidationMode.Warn:
            _app.ShowValidationWarning(errorMessage);
            return true;
          case ValidationMode.Error:
            return false;
          default:
            throw new Exception("Unexpected Validation mode!");
        }

      }
    }
#endif
    private void ShowValidationWarning(string error)
    {
      App.Kp2a.ShowMessage(LocaleManager.LocalizedAppContext, LocaleManager.LocalizedAppContext.GetString(Resource.String.CertificateWarning, error), MessageSeverity.Warning);
    }


    public enum ValidationMode
    {
      Ignore, Warn, Error
    }


    internal void OnTerminate()
    {
      lock (_openDatabasesLock)
      {
        _openDatabases.Clear();
        _currentDatabase = null;
      }

      if (FileDbHelper != null && FileDbHelper.IsOpen())
      {
        FileDbHelper.Close();
      }
      GC.Collect();
    }

    internal void OnCreate(Application app)
    {
      FileDbHelper = new FileDbHelper(app);
      FileDbHelper.Open();
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      MigrateLegacySftpUrisIfNeeded(app);
#endif

      _uiThreadHandler = new Handler(Looper.MainLooper);

#if DEBUG
      foreach (UiStringKey key in Enum.GetValues(typeof(UiStringKey)))
      {
        GetResourceString(key);
      }
#endif
#if !EXCLUDE_TWOFISH
      CipherPool.GlobalPool.AddCipher(new TwofishCipherEngine());
#endif
    }

#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    private const string SftpPrefsName = "sftp_storage";
    private const string SftpUriMigratedKey = "sftp_uri_localpath_migrated_v1";

    private void MigrateLegacySftpUrisIfNeeded(Context ctx)
    {
      try
      {
        ISharedPreferences sftpPrefs = ctx.GetSharedPreferences(SftpPrefsName, FileCreationMode.Private);
        if (sftpPrefs == null || sftpPrefs.GetBoolean(SftpUriMigratedKey, false))
          return;

        string cacheDir = IoUtil.GetInternalDirectory(ctx).Path + Java.IO.File.Separator + "OfflineCache" + Java.IO.File.Separator;
        string legacyCacheDir = ctx.CacheDir != null
            ? ctx.CacheDir.Path + Java.IO.File.Separator + "OfflineCache" + Java.IO.File.Separator
            : null;
        ISharedPreferences defaultPrefs = PreferenceManager.GetDefaultSharedPreferences(ctx);

        FileDbHelper.MigrateStoredPaths(
            SftpUriMigratedKey,
            path => Keepass2android.Javafilestorage.SftpStorage.MigrateLegacyUri(path),
            (oldPath, newPath) =>
            {
              CachingFileStorage.MigrateCacheFilesForPathChange(cacheDir, legacyCacheDir, oldPath, newPath);
              if (defaultPrefs != null)
                MigratePerIocPrefs(defaultPrefs, oldPath, newPath);
            });

        sftpPrefs.Edit().PutBoolean(SftpUriMigratedKey, true).Commit();
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
      }
    }

    private static void MigratePerIocPrefs(ISharedPreferences prefs, string oldPath, string newPath)
    {
      var oldIoc = IOConnectionInfo.FromPath(oldPath);
      var newIoc = IOConnectionInfo.FromPath(newPath);
      ISharedPreferencesEditor edit = null;
      foreach (string suffix in new[] { "has_local_backup", "is_local_backup" })
      {
        string oldKey = IoUtil.GetIocPrefKey(oldIoc, suffix);
        string newKey = IoUtil.GetIocPrefKey(newIoc, suffix);
        if (prefs.Contains(oldKey) && !prefs.Contains(newKey))
        {
          edit ??= prefs.Edit();
          edit.PutBoolean(newKey, prefs.GetBoolean(oldKey, false));
          edit.Remove(oldKey);
        }
      }
      edit?.Commit();
    }
#endif


    public Database CreateNewDatabase(bool makeCurrent)
    {
      Database newDatabase = new Database(new DrawableFactory(), this);
      lock (_openDatabasesLock)
      {
        if ((_currentDatabase == null) || makeCurrent)
          _currentDatabase = newDatabase;
        _openDatabases.Add(newDatabase);
      }
      return newDatabase;
    }

    internal void ShowToast(string message, MessageSeverity severity)
    {
      App.Kp2a.ShowMessage(LocaleManager.LocalizedAppContext, message, severity);
    }

    public void CouldntSaveToRemote(IOConnectionInfo ioc, Exception e)
    {
      var errorMessage = GetErrorMessageForFileStorageException(e);
      string fullMsg = LocaleManager.LocalizedAppContext.GetString(Resource.String.CouldNotSaveToRemote, errorMessage);
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportError(ioc, fullMsg);
        return;
      }
      ShowToast(fullMsg, MessageSeverity.Error);
    }

    private string GetErrorMessageForFileStorageException(Exception e)
    {
      var errorMessage = Util.GetErrorMessage(e);
      if (e is OfflineModeException)
        errorMessage = GetResourceString(UiStringKey.InOfflineMode);
      if (e is DocumentAccessRevokedException)
        errorMessage = GetResourceString(UiStringKey.DocumentAccessRevoked);

      return errorMessage;
    }


    public void CouldntOpenFromRemote(IOConnectionInfo ioc, Exception ex)
    {
      var errorMessage = GetErrorMessageForFileStorageException(ex);
      string fullMsg = LocaleManager.LocalizedAppContext.GetString(Resource.String.CouldNotLoadFromRemote, errorMessage);
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportError(ioc, fullMsg);
        return;
      }
      ShowToast(fullMsg, MessageSeverity.Error);
    }

    public void UpdatedCachedFileOnLoad(IOConnectionInfo ioc)
    {
      string fullMsg = LocaleManager.LocalizedAppContext.GetString(Resource.String.UpdatedCachedFileOnLoad,
          new Java.Lang.Object[] { LocaleManager.LocalizedAppContext.GetString(Resource.String.database_file) });
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportSynced(ioc, fullMsg);
        return;
      }
      ShowToast(fullMsg, MessageSeverity.Info);
    }

    public void UpdatedRemoteFileOnLoad(IOConnectionInfo ioc)
    {
      string fullMsg = LocaleManager.LocalizedAppContext.GetString(Resource.String.UpdatedRemoteFileOnLoad);
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportSynced(ioc, fullMsg);
        return;
      }
      ShowToast(fullMsg, MessageSeverity.Warning);
    }

    public void NotifyOpenFromLocalDueToConflict(IOConnectionInfo ioc)
    {
      string fullMsg = LocaleManager.LocalizedAppContext.GetString(Resource.String.NotifyOpenFromLocalDueToConflict);
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportOutOfSync(ioc, fullMsg);
        return;
      }
      ShowToast(fullMsg, MessageSeverity.Info);
    }

    public void LoadedFromRemoteInSync(IOConnectionInfo ioc)
    {
      string fullMsg = LocaleManager.LocalizedAppContext.GetString(Resource.String.LoadedFromRemoteInSync);
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportSynced(ioc, fullMsg);
        return;
      }
      ShowToast(fullMsg, MessageSeverity.Info);
    }

    public void ClearOfflineCache()
    {
      new CachingFileStorage(new LocalFileStorage(this), LocaleManager.LocalizedAppContext, this).ClearCache();
    }

    public IFileStorage GetFileStorage(string protocolId)
    {
      return GetFileStorage(new IOConnectionInfo() { Path = protocolId + "://" });
    }

    /// <summary>
    /// returns a file storage object to be used when accessing the auxiliary OTP file
    /// </summary>
    /// The reason why this requires a different file storage is the different caching behavior.
    public IFileStorage GetOtpAuxFileStorage(IOConnectionInfo iocInfo)
    {

      if (iocInfo.IsLocalFile())
        return new LocalFileStorage(this);
      else
      {
        IFileStorage innerFileStorage = GetCloudFileStorage(iocInfo);


        if (DatabaseCacheEnabled)
        {
          //This storage is constructed directly and never passes through GetFileStorage, so set the
          //warning behavior explicitly: keep the OTP aux file quiet as it always was. Problems with
          //it are secondary to the database itself, which reports its own errors.
          return new OtpAuxCachingFileStorage(innerFileStorage, LocaleManager.LocalizedAppContext, new OtpAuxCacheSupervisor(this))
          {
            WarnWhenSaveToRemoteFails = false
          };
        }
        else
        {
          return innerFileStorage;
        }
      }
    }

    private static bool DatabaseCacheEnabled
    {
      get
      {
        var prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
        bool cacheEnabled = prefs.GetBoolean(LocaleManager.LocalizedAppContext.Resources.GetString(Resource.String.UseOfflineCache_key),
#if NoNet
					false
#else
            true
#endif
            );
        return cacheEnabled;
      }
    }

    public bool OfflineModePreference
    {
      get
      {
        var prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
        return prefs.GetBoolean(LocaleManager.LocalizedAppContext.GetString(Resource.String.OfflineMode_key), false);
      }
      set
      {
        ISharedPreferences prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
        ISharedPreferencesEditor edit = prefs.Edit();
        edit.PutBoolean(LocaleManager.LocalizedAppContext.GetString(Resource.String.OfflineMode_key), value);
        edit.Commit();

      }
    }


    public bool SyncInBackgroundPreference
    {
      get
      {
        var prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
        return SyncPreferencesPolicy.ReadSyncInBackground(
            prefs.GetBoolean,
            LocaleManager.LocalizedAppContext.GetString(Resource.String.SyncOfflineCacheInBackground_key));
      }
      set
      {
        ISharedPreferences prefs = PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext);
        ISharedPreferencesEditor edit = prefs.Edit();
        edit.PutBoolean(LocaleManager.LocalizedAppContext.GetString(Resource.String.SyncOfflineCacheInBackground_key), value);
        edit.Commit();

      }
    }

    private readonly object _backgroundSyncServiceLock = new object();
    private bool _backgroundSyncStartPending;
    private bool _backgroundSyncStopRequested;
    private BackgroundSyncService? _runningBackgroundSyncService;

    public void StartBackgroundSyncService()
    {
      lock (_backgroundSyncServiceLock)
      {
        _backgroundSyncStopRequested = false;
        if (_backgroundSyncStartPending || _runningBackgroundSyncService != null)
          return;
        _backgroundSyncStartPending = true;
      }

      try
      {
        Intent intent = new Intent(App.Context, typeof(BackgroundSyncService));
        intent.SetAction(BackgroundSyncService.ActionStart);
        ContextCompat.StartForegroundService(App.Context, intent);
      }
      catch (Exception e)
      {
        lock (_backgroundSyncServiceLock)
        {
          _backgroundSyncStartPending = false;
          _backgroundSyncStopRequested = false;
        }
        Kp2aLog.LogUnexpectedError(e);
      }
    }

    public void StopBackgroundSyncServiceIfIdle()
    {
      RequestStopBackgroundSyncService(onlyIfIdle: true);
    }

    internal void RequestStopBackgroundSyncService(bool onlyIfIdle)
    {
      if (onlyIfIdle && (OperationRunner.Instance.HasActiveWork || HasActiveBackgroundSaves))
        return;

      bool shouldCallStopService;
      lock (_backgroundSyncServiceLock)
      {
        if (_backgroundSyncStartPending)
        {
          // Wait until OnStartCommand finishes StartForeground() before stopping, otherwise
          // Android can terminate the app with ForegroundServiceDidNotStartInTimeException.
          _backgroundSyncStopRequested = true;
          return;
        }
        shouldCallStopService = _runningBackgroundSyncService != null || _activeContext is BackgroundSyncService;
      }

      if (shouldCallStopService)
      {
        try
        {
          App.Context.StopService(new Intent(App.Context, typeof(BackgroundSyncService)));
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
        }
      }
    }

    internal bool OnBackgroundSyncServiceForegroundStarted(BackgroundSyncService service)
    {
      bool shouldStop;
      lock (_backgroundSyncServiceLock)
      {
        _backgroundSyncStartPending = false;
        bool stopRequested = _backgroundSyncStopRequested;
        _backgroundSyncStopRequested = false;
        shouldStop = stopRequested || (!OperationRunner.Instance.HasActiveWork && !HasActiveBackgroundSaves);
        _runningBackgroundSyncService = shouldStop ? null : service;
      }
      return shouldStop;
    }

    internal void OnBackgroundSyncServiceStartFailed()
    {
      lock (_backgroundSyncServiceLock)
      {
        _backgroundSyncStartPending = false;
        _backgroundSyncStopRequested = false;
      }
    }

    internal void OnBackgroundSyncServiceStopped(BackgroundSyncService service)
    {
      lock (_backgroundSyncServiceLock)
      {
        if (ReferenceEquals(_runningBackgroundSyncService, service))
          _runningBackgroundSyncService = null;
      }
    }

    private readonly object _saveCoordinatorInitLock = new object();
    private BackgroundSaveCoordinator? _saveCoordinator;

    public BackgroundSaveCoordinator SaveCoordinator
    {
      get
      {
        if (_saveCoordinator != null)
          return _saveCoordinator;

        lock (_saveCoordinatorInitLock)
        {
          if (_saveCoordinator == null)
          {
            var coordinator = new BackgroundSaveCoordinator(
                ExecuteBackgroundSave,
                snapshot => snapshot.CloseSnapshot(),
                (snapshot, hash, fileVersion) => snapshot.ApplyLastWrittenFileState(hash, fileVersion),
                CreateSaveSnapshotSafe,
                PreserveSnapshotOnLockFailure);
            coordinator.StatusChanged += (_, _) =>
                keepass2android.modern.ModernSyncStatusTracker.NotifySaveStateChanged();
            coordinator.SaveFailed += OnBackgroundSaveFailed;
            coordinator.SubsequentSyncRequested += StartSyncAfterBackgroundSave;
            coordinator.ActiveSavesChanged += OnActiveBackgroundSavesChanged;
            _saveCoordinator = coordinator;
          }
          return _saveCoordinator;
        }
      }
    }

    private CachingFileStorage GetUnmergedCopyStorage()
    {
      return new CachingFileStorage(new LocalFileStorage(this), LocaleManager.LocalizedAppContext, this);
    }

    private bool PreserveSnapshotOnLockFailure(Database snapshot)
    {
      if (snapshot?.Ioc == null || snapshot.KpDatabase == null || snapshot.DatabaseFormat == null)
        return false;

      try
      {
        GetUnmergedCopyStorage().KeepUnmergedCopy(
            snapshot.Ioc,
            stream => snapshot.DatabaseFormat.Save(snapshot.KpDatabase, stream));
        Kp2aLog.Log("Saved encrypted unmerged copy after post-lock save failure.");
        return true;
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
        return false;
      }
    }

    private void MergeUnmergedCopiesForNonCachedDatabase(Database db, IFileStorage fileStorage)
    {
      if (db?.Ioc == null)
        return;

      string[] copies;
      try
      {
        copies = GetUnmergedCopyStorage().GetUnmergedCopies(db.Ioc);
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
        return;
      }

      if (copies.Length == 0)
        return;

      var mergedPaths = new List<string>();
      DatabasesBackgroundModificationLock.EnterWriteLock();
      try
      {
        foreach (string path in copies)
        {
          try
          {
            db.MergeOtherVersion(new MemoryStream(File.ReadAllBytes(path)), true);
            mergedPaths.Add(path);
          }
          catch (Exception ex)
          {
            Kp2aLog.Log("Could not open the unmerged copy: " + ex.Message);
            db.OtherVersion.Unreadable = UnreadableVersion.UnmergedCopy;
          }
        }
        if (mergedPaths.Count > 0)
          db.UpdateGlobals();
      }
      finally
      {
        DatabasesBackgroundModificationLock.ExitWriteLock();
      }

      if (mergedPaths.Count == 0)
        return;

      MarkAllGroupsAsDirty();

      if (!db.CanWrite)
      {
        OnBackgroundSaveFailed(db, "Cannot save recovered changes. File is read-only!");
        return;
      }

      try
      {
        // Guard against overwriting an external change made after the file was opened/preloaded.
        byte[] expectedHash = db.KpDatabase.HashOfFileOnDisk;
        if (expectedHash != null)
        {
          byte[] remoteBytes;
          using (Stream remoteStream = fileStorage.OpenFileForRead(db.Ioc))
          using (var ms = new MemoryStream())
          {
            remoteStream.CopyTo(ms);
            remoteBytes = ms.ToArray();
          }
          if (!System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                  System.Security.Cryptography.SHA256.HashData(remoteBytes), expectedHash))
          {
            DatabasesBackgroundModificationLock.EnterWriteLock();
            try
            {
              db.MergeOtherVersion(new MemoryStream(remoteBytes));
              db.UpdateGlobals();
            }
            finally
            {
              DatabasesBackgroundModificationLock.ExitWriteLock();
            }
            MarkAllGroupsAsDirty();
          }
        }

        db.SaveData(fileStorage);
        db.LastFileVersion = fileStorage.GetCurrentFileVersionFast(db.Ioc);
        MarkExternalSaveSucceeded(db);
        foreach (string path in mergedPaths)
        {
          File.Delete(path);
        }
        db.OtherVersion.Answered = null;
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
        OnBackgroundSaveFailed(db, Util.GetErrorMessage(ex));
      }
    }

    public bool HasActiveBackgroundSaves => _saveCoordinator?.HasActiveSaves == true;

    public bool HasPendingOrFailedSave(IOConnectionInfo ioc)
    {
      return _saveCoordinator?.HasPendingOrFailedSave(ioc) == true;
    }

    private Database CreateSaveSnapshotSafe(Database db)
    {
      DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        lock (LiveDatabaseEditLock)
        {
          return db.CreateSaveSnapshot();
        }
      }
      finally
      {
        DatabasesBackgroundModificationLock.ExitReadLock();
      }
    }

    public void ScheduleBackgroundSave(Database db, bool showDatabaseIocInStatus = false)
    {
      if (db == null || !db.CanSaveInBackground)
        return;

      SaveCoordinator.EnqueueSave(db, showDatabaseIocInStatus);
    }

    public void RetryBackgroundSave(Database db)
    {
      if (db == null || !DatabaseIsUnlocked || QuickLocked || !OpenDatabases.Contains(db))
        return;

      var saveStatus = SaveCoordinator.GetStatus(db.Ioc);
      if (saveStatus.ChangesLost && !saveStatus.HasFailedSave)
        return;

      if (!db.CanSaveInBackground)
      {
        var save = new SaveDb(this, db, new ActionOnOperationFinished(this, (ok, msg, ctx) =>
        {
          if (ok)
            MarkExternalSaveSucceeded(db);
          else
            OnOperationFinishedHandler.DisplayMessage(ctx, msg, true);
        }));
        OperationRunner.Instance.Run(this, save, runBlocking: true);
        return;
      }

      SaveCoordinator.RetrySave(db, CreateSaveSnapshotSafe);
    }

    public void WaitForPendingSaves(IOConnectionInfo ioc = null, bool interruptible = false)
    {
      if (_saveCoordinator == null)
        return;

      _saveCoordinator.WaitForPendingSaves(
          ioc,
          timeout: null,
          isInterrupted: interruptible ? () => Java.Lang.Thread.Interrupted() : null,
          onInterrupted: interruptible ? () => throw new Java.Lang.InterruptedException() : null);
    }

    public void MarkExternalSaveSucceeded(Database db)
    {
      if (_saveCoordinator == null || db == null)
        return;

      _saveCoordinator.MarkExternalSaveSucceeded(db, db.KpDatabase?.HashOfFileOnDisk, db.LastFileVersion);
    }

    private BackgroundSaveResult ExecuteBackgroundSave(BackgroundSaveRequest req)
    {
      using var done = new ManualResetEventSlim(false);
      bool success = false;
      string? errorMessage = null;

      var saveDb = new SaveDb(this, req.Snapshot, req.LiveDatabase, new ActionOnOperationFinished(this,
          (ok, message, _) =>
          {
            success = ok;
            errorMessage = message;
            done.Set();
          }))
      {
        DeferSubsequentSync = true,
        ShowDatabaseIocInStatus = req.ShowDatabaseIocInStatus
      };

      try
      {
        saveDb.Run();
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
        if (!done.IsSet)
        {
          success = false;
          errorMessage = ex.Message;
          done.Set();
        }
      }
      done.Wait();

      return new BackgroundSaveResult
      {
        Success = success,
        ErrorMessage = errorMessage,
        RequiresSubsequentSync = saveDb.RequiresSubsequentSync,
        SavedAfterLock = saveDb.SavedAfterLock,
        MergedOtherVersion = saveDb.MergedOtherVersion,
        WrittenHashOfFileOnDisk = req.Snapshot.KpDatabase?.HashOfFileOnDisk,
        WrittenFileVersion = req.Snapshot.LastFileVersion
      };
    }

    private void OnBackgroundSaveFailed(Database db, string error)
    {
      if (!DatabaseIsUnlocked || QuickLocked)
        return;

      // Capture only the non-secret IOC so the snackbar action never pins a closed Database/MasterKey.
      IOConnectionInfo? failedIoc = db?.Ioc?.CloneDeep();
      if (failedIoc == null)
        return;

      var ctx = LocaleManager.LocalizedAppContext;
      string bannerText = ctx.GetString(Resource.String.modern_save_failed_banner, error);
      string retryLabel = ctx.GetString(Resource.String.modern_save_retry);

      UiThreadHandler.Post(() =>
      {
        if (!DatabaseIsUnlocked
            || QuickLocked
            || _activeContext is PasswordActivity
            || _activeContext is QuickUnlock)
          return;

        MessagePresenter.ShowMessage(new Message
        {
          Text = bannerText,
          Severity = MessageSeverity.Error,
          ShowOnSubsequentScreens = false,
          ActionText = retryLabel,
          Action = () =>
          {
            if (!DatabaseIsUnlocked || QuickLocked)
              return;
            Database? openDb = OpenDatabases.FirstOrDefault(d => d.Ioc.IsSameFileAs(failedIoc));
            if (openDb != null)
              RetryBackgroundSave(openDb);
          }
        });
      });
    }

    private void StartSyncAfterBackgroundSave(Database db)
    {
      if (db == null || !OpenDatabases.Contains(db))
        return;

      keepass2android.modern.ModernSyncStatusTracker.ReportSyncStarted(db);

      var syncTask = new SynchronizeCachedDatabase(this, db, new ActionOnOperationFinished(this,
          (success, message, context) =>
          {
            OnSyncAfterSaveFinished(context, db, success, message);
          }), new BackgroundDatabaseModificationLocker(this));
      OperationRunner.Instance.Run(this, syncTask);
    }

    private void OnActiveBackgroundSavesChanged(bool hasActiveSaves)
    {
      if (hasActiveSaves)
      {
        Context? ctx = _activeContext;
        bool isBackgrounded = ctx == null || ctx.ApplicationContext == ctx;
        if (isBackgrounded)
        {
          StartBackgroundSyncService();
        }
      }
      else
      {
        StopBackgroundSyncServiceIfIdle();
      }
    }

    /// <summary>
    /// true if the app is used in offline mode
    /// </summary>
    public bool OfflineMode
    {
      get; set;
    }

    /// <summary>
    /// When opening an activity after this time, we should close the database as it timed out.
    /// </summary>
    public DateTime TimeoutTime { get; set; }

    /// <summary>
    /// Locks the database right away if the app timeout has expired. The timeout alarm may fire late (it is inexact
    /// and does not wake the device), so code that uses the database without a <see cref="LockingActivity"/>
    /// (credential provider, autofill) must call this first. Returns true if the database was locked.
    /// </summary>
    public bool LockIfTimedOut()
    {
      if (!DatabaseIsUnlocked || DateTime.Now <= TimeoutTime)
        return false;
      Kp2aLog.Log("App timeout expired, locking database");
      Lock(true, lockWasTriggeredByTimeout: true);
      return true;
    }

    public void OnScreenOff()
    {
      if (PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext)
                                       .GetBoolean(
                                          LocaleManager.LocalizedAppContext.GetString(Resource.String.LockWhenScreenOff_key),
                                          false))
      {
        Lock(true, lockWasTriggeredByTimeout: false, lockWasTriggeredByScreenOff: true);
      }
    }

    public Database TryGetDatabase(IOConnectionInfo dbIoc)
    {
      foreach (Database db in OpenDatabases)
      {
        if (db.Ioc.IsSameFileAs(dbIoc))
          return db;
      }
      return null;
    }

    public Database GetDatabase(IOConnectionInfo dbIoc)
    {
      Database result = TryGetDatabase(dbIoc);
      if (result == null)
        throw new Exception("Database not found for dbIoc!");
      return result;
    }

    public Database GetDatabase(string databaseId)
    {
      foreach (Database db in OpenDatabases)
      {
        if (IoUtil.IocAsHexString(db.Ioc) == databaseId)
          return db;
      }
      throw new Exception("Database not found for databaseId " + databaseId + "!");
    }

    public PwGroup FindGroup(PwUuid uuid)
    {
      foreach (Database db in OpenDatabases)
      {
        PwGroup result;
        if (db.GroupsById.TryGetValue(uuid, out result))
          return result;
      }
      return null;
    }
    public IStructureItem FindStructureItem(PwUuid uuid)
    {

      foreach (Database db in OpenDatabases)
      {
        PwGroup resultGroup;
        if (db.GroupsById.TryGetValue(uuid, out resultGroup))
          return resultGroup;
        PwEntry resultEntry;
        if (db.EntriesById.TryGetValue(uuid, out resultEntry))
          return resultEntry;
      }
      return null;
    }

    public bool TrySelectCurrentDb(IOConnectionInfo ioConnection)
    {
      var matchingOpenDb = App.Kp2a.OpenDatabases.FirstOrDefault(db => db.Ioc.IsSameFileAs(ioConnection));
      if (matchingOpenDb != null)
      {
        CurrentDb = matchingOpenDb;
        return true;
      }
      return false;

    }

    public Database FindDatabaseForElement(IStructureItem element)
    {
      var db = TryFindDatabaseForElement(element);
      if (db == null)
        throw new Exception($"Database element {element.Uuid} not found in any of {OpenDatabases.Count()} databases!");
      return db;
    }

    public Database TryFindDatabaseForElement(IStructureItem element)
    {
      try
      {
        if (element == null)
          return null;

        Database[] openDatabases = OpenDatabases.ToArray();
        // Prefer exact object identity so edits succeed when two open databases contain copies
        // sharing the same UUID (e.g., vault and backup copy open simultaneously).
        foreach (var db in openDatabases)
        {
          if ((element is PwEntry entry && entry.Uuid != null
                  && db.EntriesById.TryGetValue(entry.Uuid, out PwEntry liveEntry)
                  && ReferenceEquals(liveEntry, entry))
              || (element is PwGroup group && group.Uuid != null
                  && db.GroupsById.TryGetValue(group.Uuid, out PwGroup liveGroup)
                  && ReferenceEquals(liveGroup, group)))
          {
            return db;
          }
        }

        foreach (var db in openDatabases)
        {
          //we compare UUIDs and not by reference. this is more robust and works with history items as well
          if (db.Elements.Any(e => e.Uuid?.Equals(element.Uuid) == true))
          {
            return db;
          }
        }
      }
      catch (Exception e)
      {
        Kp2aLog.LogUnexpectedError(e);
      }
      return null;
    }

    public void RegisterChildDatabase(IOConnectionInfo ioc)
    {
      _childDatabases.Add(ioc);
    }

    public bool IsChildDatabase(Database db)
    {
      return _childDatabases.Any(ioc => ioc.IsSameFileAs(db.Ioc));
    }

    public string GetStorageMainTypeDisplayName(string protocolId)
    {
      var parts = protocolId.Split("_");
      return GetResourceString("filestoragename_" + parts[0]);

    }

    public string GetStorageDisplayName(string protocolId)
    {
      if (protocolId.Contains("_"))
      {
        var parts = protocolId.Split("_");
        return GetResourceString("filestoragename_" + parts[0]) + " (" +
               GetResourceString("filestoragename_" + protocolId) + ")";

      }
      else
        return GetResourceString("filestoragename_" + protocolId);

    }

    public void ShowMessage(Context ctx, int resourceId, MessageSeverity severity)
    {
      ShowMessage(ctx, ctx.Resources.GetString(resourceId), severity);

    }
    public void ShowMessage(Context ctx, string text, MessageSeverity severity)
    {
      if (string.IsNullOrWhiteSpace(text))
      {
        return;
      }
      MessagePresenter.ShowMessage(new Message { Text = text, Severity = severity });
    }

    public void OnSyncAfterSaveFinished(Context ctx, Database db, bool success, string message)
    {
      keepass2android.modern.OtherPasswordDialog.ShowIfNeeded(ctx, db, false);
      if (keepass2android.modern.UiInterfacePreference.IsModern(LocaleManager.LocalizedAppContext))
      {
        keepass2android.modern.ModernSyncStatusTracker.ReportSyncFinished(db, success, message);
        return;
      }
      ShowMessage(ctx, message, success ? MessageSeverity.Info : MessageSeverity.Error);
    }

    public IMessagePresenter MessagePresenter
    {
      get => _messagePresenter ?? new ToastPresenter();
      set
      {
        if (value == null)
        {
          // Presenter is being reset. Use a NonePresenter to remember pending messages
          value = new NonePresenter();
        }
        // transfer pending messages to new presenter
        if (_messagePresenter != null)
        {
          foreach (var message in _messagePresenter.PendingMessages)
          {
            if (message.ShowOnSubsequentScreens)
            {
              value.ShowMessage(message);
            }
          }
        }
        _messagePresenter = value;
      }

    }


    /// <summary>
    /// Returns the chunk size to be used for WebDav chunked uploads. 0 if chunked uploads are disabled.
    /// </summary>
    /// Note that NextCloud implements a non-standard chunked upload mechanism which is not compatible to other WebDav servers.
    /// This is why this setting is disabled by default.
    public int WebDavChunkedUploadSize
    {
      get
      {
        try
        {
          if (!PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext)
              .GetBoolean("WebDavChunkedUploadEnabled", false))
            return 0;
          return int.Parse(PreferenceManager.GetDefaultSharedPreferences(LocaleManager.LocalizedAppContext)
          .GetString("WebDavChunkedUploadSize_str",
              LocaleManager.LocalizedAppContext.Resources
                  .GetInteger(Resource.Integer.WebDavChunkedUploadSize_default).ToString()));
        }
        catch
        {
          return 0;
        }
      }
    }

    public Context ActiveContext
    {
      get => _activeContext ?? Application.Context;
      set
      {
        _activeContext = value;
        OperationRunner.Instance.SetNewActiveContext(App.Kp2a);
        TryShowCurrentPendingQuestion();
      }
    }

    /// <summary>
    /// If the database is updated from a background operation, that operation needs to acquire a writer lock on this.
    /// </summary>
    /// Activities can acquire a reader lock if they want to make sure that no background operation is modifying the database while they are open.
    public ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } = new ReaderWriterLockSlim(LockRecursionPolicy.SupportsRecursion);

    /// <summary>
    /// Short-lived lock protecting in-place UI edits to live database entries/groups so the
    /// background save worker never snapshots a half-applied mutation. Always acquire after
    /// <see cref="DatabasesBackgroundModificationLock"/> read lock.
    /// </summary>
    public object LiveDatabaseEditLock { get; } = new object();

    public bool CancelBackgroundOperations()
    {
      if (!DatabasesBackgroundModificationLock.TryEnterReadLock(TimeSpan.FromSeconds(5)))
      {
        return false;
      }

      try
      {
        OperationRunner.Instance.CancelAll();

      }
      finally
      {
        DatabasesBackgroundModificationLock.ExitReadLock();
      }

      return true;

    }

    private readonly Dictionary<int, List<ActionOnOperationFinished>> _pendingActionsForContextInstances = new();
    private readonly object _pendingActionsForContextInstancesLock = new();
    private Handler _uiThreadHandler;

    public void RegisterPendingActionForContextInstance(int contextInstanceId,
        ActionOnOperationFinished actionToPerformWhenContextIsResumed)
    {
      lock (_pendingActionsForContextInstancesLock)
      {

        if (!_pendingActionsForContextInstances.TryGetValue(contextInstanceId, out var actions))
        {
          actions = new List<ActionOnOperationFinished>();
          _pendingActionsForContextInstances[contextInstanceId] = actions;
        }

        actions.Add(actionToPerformWhenContextIsResumed);
      }
    }

    public void PerformPendingActions(int instanceId)
    {
      lock (_pendingActionsForContextInstancesLock)
      {
        if (_pendingActionsForContextInstances.TryGetValue(instanceId, out var actions))
        {
          //Iterate a copy: an action may re-register itself for the same instance
          foreach (var action in actions.ToList())
          {
            try
            {
              action.Run();
            }
            catch (Exception e)
            {
              Kp2aLog.LogUnexpectedError(e);
            }
          }

          _pendingActionsForContextInstances.Remove(instanceId);
        }
      }
    }

    private readonly AtomicInteger requestCodeForCredentialProvider = new();

    /// <summary>
    /// Returns a new request code for each PendingIntent of the credential provider, so that PendingIntents with
    /// FLAG_UPDATE_CURRENT never replace each other.
    /// </summary>
    public int NextRequestCodeForCredentialProvider() => requestCodeForCredentialProvider.IncrementAndGet();

  }



  ///Application class for Keepass2Android: Contains static Database variable to be used by all components.
#if NoNet
	[Application(Debuggable=false, Label=AppNames.AppName)]
#else
#if RELEASE
	[Application(Debuggable=false, Label=AppNames.AppName)] 
#else
  [Application(Debuggable = true, Label = AppNames.AppName)]
#endif
#endif
  public class App : Application, ILifecycleObserver
  {

    public override void OnConfigurationChanged(Android.Content.Res.Configuration newConfig)
    {
      base.OnConfigurationChanged(newConfig);
      LocaleManager.setLocale(this);
    }

    public const string NotificationChannelIdUnlocked = "channel_db_unlocked_5";
    public const string NotificationChannelIdQuicklocked = "channel_db_quicklocked_5";
    public const string NotificationChannelIdEntry = "channel_db_entry_5";
    public const string NotificationChannelIdUnlockedModern = "channel_db_unlocked_modern_6";
    public const string NotificationChannelIdQuicklockedModern = "channel_db_quicklocked_modern_6";
    public const string NotificationChannelIdEntryModern = "channel_db_entry_modern_6";

    public App(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }

    public static readonly Kp2aApp Kp2a = new Kp2aApp();

    private static void InitThaiCalendarCrashFix()
    {
      var localeIdentifier = Java.Util.Locale.Default.ToString();
      if (localeIdentifier == "th_TH")
      {
        new System.Globalization.ThaiBuddhistCalendar();
      }
    }

    public override void OnCreate()
    {
      InitThaiCalendarCrashFix();

      base.OnCreate();
      ProcessLifecycleOwner.Get().Lifecycle.AddObserver(this);

      Kp2aLog.Log("Creating application " + PackageName + ". Version=" + PackageManager.GetPackageInfo(PackageName, 0).VersionCode);

      CreateNotificationChannels();

      Kp2a.OnCreate(this);
      RegisterActivityLifecycleCallbacks(new TaskRemovalLifecycleCallbacks());
      AndroidEnvironment.UnhandledExceptionRaiser += MyApp_UnhandledExceptionHandler;

      IntentFilter intentFilter = new IntentFilter();
      intentFilter.AddAction(Intents.LockDatabase);
      intentFilter.AddAction(Intents.LockDatabaseByTimeout);
      intentFilter.AddAction(Intents.CloseDatabase);
      ContextCompat.RegisterReceiver(Context, broadcastReceiver, intentFilter, (int)ReceiverFlags.NotExported);

      IntentFilter screenOffFilter = new IntentFilter();
      screenOffFilter.AddAction(Intent.ActionScreenOff);
      ContextCompat.RegisterReceiver(Context, _screenOffReceiver, screenOffFilter, (int)ReceiverFlags.Exported);
    }

    private ApplicationBroadcastReceiver broadcastReceiver = new ApplicationBroadcastReceiver();
    private readonly AppScreenOffBroadcastReceiver _screenOffReceiver = new AppScreenOffBroadcastReceiver();

    private sealed class AppScreenOffBroadcastReceiver : BroadcastReceiver
    {
      public override void OnReceive(Context? context, Intent? intent)
      {
        if (intent?.Action == Intent.ActionScreenOff)
          Kp2a.OnScreenOff();
      }
    }

    [Lifecycle.Event.OnStop]
    [Export]
    public void OnAppBackgrounded()
    {
      Kp2aLog.Log("Going to background");
      Kp2a.ActiveContext = null;

    }

    [Lifecycle.Event.OnStart]
    [Export]
    public void OnAppForegrounded()
    {
      Kp2aLog.Log("Going to foreground");
      StopBackgroundSyncService();
    }

    private void StopBackgroundSyncService()
    {
      Kp2a.RequestStopBackgroundSyncService(onlyIfIdle: false);
    }

    private void CreateNotificationChannels()
    {
      if ((int)Build.VERSION.SdkInt < 26)
        return;
      NotificationManager mNotificationManager =
          (NotificationManager)GetSystemService(Context.NotificationService);

      CreateSilentChannel(mNotificationManager, NotificationChannelIdUnlocked,
          GetString(Resource.String.DbUnlockedChannel_name),
          GetString(Resource.String.DbUnlockedChannel_desc),
          NotificationImportance.Min);

      CreateSilentChannel(mNotificationManager, NotificationChannelIdQuicklocked,
          GetString(Resource.String.DbQuicklockedChannel_name),
          GetString(Resource.String.DbQuicklockedChannel_desc),
          NotificationImportance.Min);

      CreateSilentChannel(mNotificationManager, NotificationChannelIdEntry,
          GetString(Resource.String.EntryChannel_name),
          GetString(Resource.String.EntryChannel_desc),
          NotificationImportance.Default);

      CreateSilentChannel(mNotificationManager, NotificationChannelIdUnlockedModern,
          GetString(Resource.String.DbUnlockedChannel_name),
          GetString(Resource.String.DbUnlockedChannel_desc),
          NotificationImportance.Min);

      CreateSilentChannel(mNotificationManager, NotificationChannelIdQuicklockedModern,
          GetString(Resource.String.DbQuicklockedChannel_name),
          GetString(Resource.String.DbQuicklockedChannel_desc),
          NotificationImportance.Min);

      CreateSilentChannel(mNotificationManager, NotificationChannelIdEntryModern,
          GetString(Resource.String.EntryChannel_name),
          GetString(Resource.String.EntryChannel_desc),
          NotificationImportance.Low);
    }

    private static void CreateSilentChannel(
        NotificationManager manager,
        string id,
        string name,
        string description,
        NotificationImportance importance)
    {
      if ((int)Build.VERSION.SdkInt < 26)
        return;
      NotificationChannel channel = new NotificationChannel(id, name, importance)
      {
        Description = description
      };
      channel.EnableLights(false);
      channel.EnableVibration(false);
      channel.SetSound(null, null);
      channel.SetShowBadge(false);
      manager.CreateNotificationChannel(channel);
    }


    public override void OnTerminate()
    {
      base.OnTerminate();
      Kp2aLog.Log("Terminating application");
      Kp2a.OnTerminate();
      Context.UnregisterReceiver(broadcastReceiver);
      Context.UnregisterReceiver(_screenOffReceiver);
    }

    private void MyApp_UnhandledExceptionHandler(object sender, RaiseThrowableEventArgs e)
    {
      Kp2aLog.LogUnexpectedError(e.Exception);
    }
  }

}

