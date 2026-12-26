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
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Preferences;
using Android.Runtime;
using Android.Views;
using Android.Webkit;
using Android.Widget;
using AndroidX.Core.App;
using AndroidX.Core.Content;
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;
using Keepass2android.Pluginsdk;
using keepass2android.Io;
using keepass2android.Utils;
using keepass2android.views;
using File = Java.IO.File;
using Uri = Android.Net.Uri;

namespace keepass2android.modern
{
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_BlueNoActionBar")]
  public class ModernEntryActivity : LockCloseActivity, IProgressUiProvider, IEntryActivityHost
  {
    private const int RequestCodeExportAttachment = 42380;
    private const string StateExportAttachmentKey = "ModernExportAttachmentKey";

    private static readonly HashSet<string> ImageExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
      ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"
    };

    private ActivityDesign _activityDesign;
    private ModernEntryDetailRenderer? _renderer;
    private DataUpdatedBroadcastReceiver? _dataUpdatedReceiver;
    private Timer? _closeTimer;

    private AppTask _appTask = new NullTask();
    private PwEntry? _historyParentEntry;
    private int _historyIndex = -1;
    private int _pos = -1;
    private string? _pendingExportKey;
    private byte[]? _renderedEntryDigest;
    private bool _recreateRequested;

    public PwEntry Entry { get; private set; } = null!;
    public Activity HostActivity => this;
    public PwEntry DisplayedEntry => Entry;

    protected override View? SnackbarAnchorView => FindViewById(Resource.Id.main_content);
    public IProgressUi? ProgressUi => FindViewById<BackgroundOperationContainer>(Resource.Id.background_ops_container);

    public ModernEntryActivity()
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected ModernEntryActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
      _activityDesign = new ActivityDesign(this);
    }

    private AppTask AppTask
    {
      get => _appTask;
      set
      {
        _appTask = value;
        Kp2aLog.LogTask(value, MyDebugName);
      }
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      if (savedInstanceState != null)
        _pendingExportKey = savedInstanceState.GetString(StateExportAttachmentKey, null);

      var prefs = PreferenceManager.GetDefaultSharedPreferences(this);
      if (prefs != null)
      {
        long usageCount = prefs.GetLong(GetString(Resource.String.UsageCount_key), 0);
        prefs.Edit()?.PutLong(GetString(Resource.String.UsageCount_key), usageCount + 1)?.Commit();
      }

      _activityDesign.ApplyTheme();
      base.OnCreate(savedInstanceState);

      SetContentView(Resource.Layout.modern_entry_detail);
      if (FindViewById(Resource.Id.modern_detail_top_bar) is View detailTopBar)
        Util.InsetListener.ForTopElement(detailTopBar).Apply();
      if (FindViewById(Resource.Id.detail_scroll) is View detailScroll)
        Util.InsetListener.ForBottomElement(detailScroll).Apply();
      PredictiveBack.Register(this, HandleBackNavigation);
      Util.SetNoPersonalizedLearning(FindViewById(Resource.Id.main_content));

      var db = App.Kp2a.CurrentDb;
      if (db == null || App.Kp2a.QuickLocked || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      SetResult(KeePass.ExitNormal);

      string? entryFullId = Intent?.GetStringExtra(EntryActivity.KeyEntry);
      if (string.IsNullOrEmpty(entryFullId))
      {
        Finish();
        return;
      }

      var dbAndElementId = new ElementAndDatabaseId(entryFullId);
      var elementDb = App.Kp2a.GetDatabase(dbAndElementId.DatabaseId) ?? db;
      if (App.Kp2a.CurrentDb != elementDb)
        App.Kp2a.CurrentDb = elementDb;
      db = elementDb;

      var uuid = new PwUuid(MemUtil.HexStringToByteArray(dbAndElementId.ElementIdString));
      if (!db.EntriesById.TryGetValue(uuid, out var foundEntry) || foundEntry == null)
      {
        Finish();
        return;
      }

      _pos = Intent!.GetIntExtra(EntryActivity.KeyRefreshPos, -1);
      _historyIndex = Intent!.GetIntExtra(EntryActivity.KeyEntryHistoryIndex, -1);
      AppTask = AppTask.GetTaskInOnCreate(savedInstanceState, Intent);

      Entry = foundEntry;
      if (_historyIndex >= 0 && _historyIndex < Entry.History.UCount)
      {
        _historyParentEntry = Entry;
        Entry = Entry.History.Skip(_historyIndex).First();
      }
      else
      {
        _historyIndex = -1;
        Entry.Touch(false);
      }

      if (_historyIndex < 0
          && PwDefs.IsTanEntry(Entry)
          && prefs != null
          && prefs.GetBoolean(GetString(Resource.String.TanExpiresOnUse_key), Resources!.GetBoolean(Resource.Boolean.TanExpiresOnUse_default))
          && (!Entry.Expires || Entry.ExpiryTime > DateTime.Now))
      {
        PwEntry backupEntry;
        App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
        try
        {
          lock (App.Kp2a.LiveDatabaseEditLock)
          {
            backupEntry = Entry.CloneDeep();
            Entry.ExpiryTime = DateTime.Now;
            Entry.Expires = true;
            Entry.Touch(true);
          }
        }
        finally
        {
          App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
        }
        RequiresRefresh();
        var update = new UpdateEntry(App.Kp2a, backupEntry, Entry, null);
        new BlockingOperationStarter(App.Kp2a, update).Run();
      }

      BindTopBar(db);
      RenderEntry(db);

      App.Kp2a.LastOpenedEntry = new PwEntryOutput(Entry, db);
      if (_historyIndex < 0)
        App.Kp2a.LastViewedElementFullIdForRestore = new ElementAndDatabaseId(db, Entry).FullId;

      var notifyPluginsThread = new Thread(NotifyPluginsOnOpen);
      notifyPluginsThread.Start();
      AppTask.CompleteOnCreateEntryActivity(this, notifyPluginsThread);

      _dataUpdatedReceiver = new DataUpdatedBroadcastReceiver(this);
      var filter = new IntentFilter();
      filter.AddAction(Intents.DataUpdated);
      ContextCompat.RegisterReceiver(this, _dataUpdatedReceiver, filter, (int)ReceiverFlags.NotExported);
    }

    protected override void OnResume()
    {
      ClearAttachmentCache();
      base.OnResume();
      _activityDesign.ReapplyTheme();

      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked)
      {
        Finish();
        return;
      }

      App.Kp2a.MessagePresenter = new ChainedSnackbarPresenter(SnackbarAnchorView);
      _renderer?.ResumeLiveUpdates();
      OnDataUpdated();
    }

    protected override void OnPause()
    {
      App.Kp2a.MessagePresenter = new NonePresenter();
      _renderer?.ScrubSensitiveState();
      base.OnPause();
    }

    protected override void OnDestroy()
    {
      _renderer?.ScrubSensitiveState();
      _renderedEntryDigest = null;
      ClearAttachmentCache();

      if (_closeTimer != null)
      {
        _closeTimer.Dispose();
        _closeTimer = null;
      }

      if (_dataUpdatedReceiver != null)
      {
        try { UnregisterReceiver(_dataUpdatedReceiver); } catch { }
        _dataUpdatedReceiver = null;
      }

      base.OnDestroy();
    }

    protected override void OnSaveInstanceState(Bundle outState)
    {
      base.OnSaveInstanceState(outState);
      if (!string.IsNullOrEmpty(_pendingExportKey))
        outState.PutString(StateExportAttachmentKey, _pendingExportKey);
      AppTask.ToBundle(outState);
    }

    public override void OnBackPressed()
    {
      HandleBackNavigation();
    }

    private void HandleBackNavigation()
    {
      App.Kp2a.LastViewedElementFullIdForRestore = null;
      Finish();
    }

    private void BindTopBar(Database db)
    {
      var backBtn = FindViewById<ImageButton>(Resource.Id.btn_detail_back)!;
      backBtn.Click += (s, e) => HandleBackNavigation();

      var titleView = FindViewById<TextView>(Resource.Id.detail_toolbar_title)!;
      string compiled = SprEngine.Compile(Entry.Strings.ReadSafe(PwDefs.TitleField), new SprContext(Entry, db.KpDatabase, SprCompileFlags.All));
      titleView.Text = string.IsNullOrWhiteSpace(compiled) ? "(Untitled)" : compiled;

      var editBtn = FindViewById<ImageButton>(Resource.Id.btn_detail_edit)!;
      if (db.CanWrite && _historyIndex < 0)
      {
        editBtn.Visibility = ViewStates.Visible;
        editBtn.Click += (s, e) => EntryEditActivity.Launch(this, Entry, AppTask);
      }
      else
      {
        editBtn.Visibility = ViewStates.Gone;
      }

      var moreBtn = FindViewById<ImageButton>(Resource.Id.btn_detail_more)!;
      moreBtn.Click += (s, e) => ShowOverflowMenu(moreBtn);
    }

    private static byte[] ComputeDisplayedEntryDigest(PwEntry entry)
    {
      App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        return PwEntryMergeUtil.ComputeRenderFingerprint(entry);
      }
      finally
      {
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }
    }

    private void RenderEntry(Database db)
    {
      _renderedEntryDigest = ComputeDisplayedEntryDigest(Entry);
      var host = FindViewById<LinearLayout>(Resource.Id.detail_renderer_host)!;
      _renderer?.ScrubSensitiveState();
      _renderer = new ModernEntryDetailRenderer(
          this,
          db,
          Entry,
          _historyParentEntry,
          _historyIndex,
          isEmbeddedPane: false,
          onEditClicked: (db.CanWrite && _historyIndex < 0) ? () => EntryEditActivity.Launch(this, Entry, AppTask) : null,
          onOpenHistoryVersion: idx => EntryActivity.Launch(this, _historyParentEntry ?? Entry, -1, new NullTask(), null, idx),
          onRestoreHistoryClicked: () =>
          {
            RestoreFromHistory();
            SaveHistoryChangeAndFinish();
          },
          onRemoveHistoryClicked: () =>
          {
            RemoveFromHistory();
            SaveHistoryChangeAndFinish();
          },
          onExportAttachmentClicked: StartExportAttachment,
          onViewAttachmentClicked: ViewAttachment,
          onSaveAsTemplateClicked: HandleSaveAsTemplate);

      _renderer.Render(host);
    }

    private void ShowOverflowMenu(View anchor)
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var popup = new PopupMenu(this, anchor);
      const int IdToggleSecrets = 1;
      const int IdSaveTemplate = 2;
      const int IdMove = 3;
      const int IdDelete = 4;
      const int IdClassic = 5;
      const int IdLock = 6;

      popup.Menu.Add(0, IdToggleSecrets, 0,
          _renderer?.AreAllSecretsRevealed == true ? Resource.String.modern_hide_all : Resource.String.modern_reveal_all);

      if (db.CanWrite)
        popup.Menu.Add(0, IdSaveTemplate, 1, Resource.String.modern_save_as_template);

      if (db.CanWrite && _historyIndex < 0)
      {
        popup.Menu.Add(0, IdMove, 2, Resource.String.menu_move);
        popup.Menu.Add(0, IdDelete, 3, Resource.String.menu_delete);
      }

      popup.Menu.Add(0, IdClassic, 4, Resource.String.switch_to_classic_ui);
      popup.Menu.Add(0, IdLock, 5, Resource.String.modern_lock_vault);

      popup.MenuItemClick += (s, args) =>
      {
        switch (args.Item!.ItemId)
        {
          case IdToggleSecrets:
            _renderer?.ToggleRevealAllSecrets();
            break;
          case IdSaveTemplate:
            HandleSaveAsTemplate();
            break;
          case IdMove:
            if (Entry.ParentGroup != null)
            {
              var navMove = new NavigateToFolderAndLaunchMoveElementTask(db, Entry.ParentGroup, new List<PwUuid> { Entry.Uuid }, false);
              AppTask = navMove;
              navMove.SetActivityResult(this, Result.Ok);
              Finish();
            }
            break;
          case IdDelete:
            new DeleteEntry(App.Kp2a, Entry, new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
            {
              if (success)
              {
                RequiresRefresh();
                Finish();
              }
            })).Start();
            break;
          case IdClassic:
            SwitchToClassicUi();
            break;
          case IdLock:
            _renderer?.ScrubSensitiveState();
            App.Kp2a.Lock();
            break;
        }
      };
      popup.Show();
    }

    private void SwitchToClassicUi()
    {
      UiInterfacePreference.SetModern(this, false);
      EntryActivity.LaunchClassic(this, _historyParentEntry ?? Entry, _pos, AppTask, ActivityFlags.ForwardResult, _historyIndex);
      Finish();
    }

    private void HandleSaveAsTemplate()
    {
      ModernTemplateEditorActivity.LaunchFromEntry(this, _historyParentEntry ?? Entry);
    }

    private void RestoreFromHistory()
    {
      if (_historyParentEntry == null || _historyIndex < 0)
        return;
      var db = App.Kp2a.FindDatabaseForElement(_historyParentEntry);
      if (db == null)
        return;
      _historyParentEntry.RestoreFromBackup((uint)_historyIndex, db.KpDatabase);
      _historyParentEntry.Touch(true, false);
    }

    private void RemoveFromHistory()
    {
      if (_historyParentEntry == null || _historyIndex < 0)
        return;
      _historyParentEntry.History.RemoveAt((uint)_historyIndex);
      _historyParentEntry.Touch(true, false);
    }

    private void SaveHistoryChangeAndFinish()
    {
      if (_historyParentEntry == null)
        return;

      PwGroup? parent = _historyParentEntry.ParentGroup;
      if (parent != null)
        App.Kp2a.DirtyGroups.Add(parent);

      var db = App.Kp2a.FindDatabaseForElement(_historyParentEntry) ?? App.Kp2a.CurrentDb;
      var saveTask = new SaveDb(App.Kp2a, db, new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        if (context is Activity activity)
        {
          activity.SetResult(KeePass.ExitRefresh);
          activity.Finish();
        }
      }));
      new BlockingOperationStarter(App.Kp2a, saveTask).Run();
    }

    private void ViewAttachment(string key)
    {
      var keeAgentSettings = Core.ModernTemplateDbAdapter.ParseKeeAgentSettings(Entry);
      if (Core.ModernSshKeyHelper.IsProtectedSshAttachment(key, keeAgentSettings))
      {
        App.Kp2a.ShowMessage(this, Resource.String.modern_ssh_attachment_blocked, MessageSeverity.Warning);
        return;
      }

      ProtectedBinary? pb = Entry.Binaries.Get(key);
      if (pb == null)
        return;

      string ext = System.IO.Path.GetExtension(key) ?? string.Empty;
      if (ImageExtensions.Contains(ext))
      {
        var imageViewerIntent = new Intent(this, typeof(ImageViewActivity));
        imageViewerIntent.PutExtra("EntryId", new ElementAndDatabaseId(App.Kp2a.CurrentDb, Entry).FullId);
        imageViewerIntent.PutExtra("EntryKey", key);
        StartActivity(imageViewerIntent);
        return;
      }

      string binaryDirectory = CacheDir!.Path + File.Separator + AttachmentContentProvider.AttachmentCacheSubDir;
      string safeName = new Java.Lang.String(key).ReplaceAll("[^a-zA-Z0-9.-]", "_");
      var targetFile = new File(binaryDirectory, safeName);
      var parent = targetFile.ParentFile;
      if (parent == null || (parent.Exists() && !parent.IsDirectory))
      {
        App.Kp2a.ShowMessage(this, Resource.String.error_invalid_path, MessageSeverity.Error);
        return;
      }
      if (!parent.Exists() && !parent.Mkdirs())
      {
        App.Kp2a.ShowMessage(this, Resource.String.error_could_not_create_parent, MessageSeverity.Error);
        return;
      }

      string filename = targetFile.AbsolutePath;
      byte[] pbData = pb.ReadData();
      try
      {
        System.IO.File.WriteAllBytes(filename, pbData);
      }
      catch (Exception ex)
      {
        App.Kp2a.ShowMessage(this, GetString(Resource.String.SaveAttachment_Failed, filename) + Util.GetErrorMessage(ex), MessageSeverity.Error);
        return;
      }
      finally
      {
        MemUtil.ZeroByteArray(pbData);
      }

      var uri = Uri.Parse("content://" + AttachmentContentProvider.Authority + "/" + filename);
      string? mimeType = EntryActivity.GetMimeType(filename) ?? "application/octet-stream";
      var viewIntent = new Intent(Intent.ActionView);
      viewIntent.AddFlags(ActivityFlags.NewTask | ActivityFlags.ExcludeFromRecents | ActivityFlags.GrantReadUriPermission);
      viewIntent.SetDataAndType(uri, mimeType);
      try
      {
        StartActivity(viewIntent);
      }
      catch (ActivityNotFoundException)
      {
        App.Kp2a.ShowMessage(this, "Couldn't open file", MessageSeverity.Error);
      }
    }

    private void StartExportAttachment(string key)
    {
      if (Entry.Binaries.Get(key) == null)
        return;

      _pendingExportKey = key;
      var intent = new Intent(Intent.ActionCreateDocument);
      intent.AddCategory(Intent.CategoryOpenable);
      intent.SetType(EntryActivity.GetMimeType(key) ?? "application/octet-stream");
      intent.PutExtra(Intent.ExtraTitle, key);
      StartActivityForResult(intent, RequestCodeExportAttachment);
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
      base.OnActivityResult(requestCode, resultCode, data);

      if (requestCode == RequestCodeExportAttachment && resultCode == Result.Ok && data?.Data != null && !string.IsNullOrEmpty(_pendingExportKey))
      {
        string exportKey = _pendingExportKey!;
        _pendingExportKey = null;
        // The file picker may return after the database was locked in the meantime
        if (App.Kp2a.LockIfTimedOut() || !App.Kp2a.DatabaseIsUnlocked)
          return;
        ProtectedBinary? pb = Entry.Binaries.Get(exportKey);
        if (pb != null)
        {
          byte[] pbData = pb.ReadData();
          try
          {
            using var outStream = ContentResolver?.OpenOutputStream(data.Data);
            if (outStream != null)
              outStream.Write(pbData, 0, pbData.Length);
            App.Kp2a.ShowMessage(this, GetString(Resource.String.SaveAttachment_doneMessage, exportKey), MessageSeverity.Info);
          }
          catch (Exception ex)
          {
            App.Kp2a.ShowMessage(this, GetString(Resource.String.SaveAttachment_Failed, exportKey) + Util.GetErrorMessage(ex), MessageSeverity.Error);
          }
          finally
          {
            MemUtil.ZeroByteArray(pbData);
          }
        }
        return;
      }

      if (data != null)
      {
        AppTask? appTask = null;
        if (AppTask.TryGetFromActivityResult(data, ref appTask) && appTask != null)
        {
          var retData = new Intent();
          AppTask = appTask;
          appTask.ToIntent(retData);
          SetResult(KeePass.ExitNormal, retData);
        }
      }

      if (resultCode == KeePass.ExitRefresh || resultCode == KeePass.ExitRefreshTitle)
      {
        if (resultCode == KeePass.ExitRefreshTitle)
          RequiresRefresh();
        if (!_recreateRequested)
        {
          _recreateRequested = true;
          Recreate();
        }
      }
    }

    private void ClearAttachmentCache()
    {
      try
      {
        var dir = new File(CacheDir!.Path + File.Separator + AttachmentContentProvider.AttachmentCacheSubDir);
        if (dir.IsDirectory)
          IoUtil.DeleteDir(dir);
      }
      catch { }
    }

    private void RequiresRefresh()
    {
      var ret = new Intent();
      ret.PutExtra(EntryActivity.KeyRefreshPos, _pos);
      AppTask.ToIntent(ret);
      SetResult(KeePass.ExitRefresh, ret);
    }

    private void NotifyPluginsOnOpen()
    {
      var i = new Intent(Strings.ActionOpenEntry);
      i.PutExtra(Strings.ExtraSender, PackageName);
      PluginHost.AddEntryToIntent(i, App.Kp2a.LastOpenedEntry);

      foreach (var plugin in new PluginDatabase(this).GetPluginsWithAcceptedScope(Strings.ScopeCurrentEntry))
      {
        i.SetPackage(plugin);
        SendBroadcast(i);
      }

      new Kp2aTotp().OnOpenEntry();
    }

    public void StartNotificationsService(bool activateKeyboard)
    {
      bool allowEntryAccess = ModernNotificationPreferences.IsEntryAccessNotificationEnabled(this);
      bool allowAutofillTotp = AppTask is SelectEntryTask selectTask
          && selectTask.ShowUserNotifications == ActivationCondition.WhenTotp
          && ModernNotificationPreferences.IsAutofillTotpNotificationEnabled(this);
      bool useKeyboard = ModernNotificationPreferences.IsKeyboardNotificationEnabled(this);
      if (!allowEntryAccess && !allowAutofillTotp && !(activateKeyboard && useKeyboard))
        return;

      if (Build.VERSION.SdkInt >= BuildVersionCodes.Tiramisu
          && ContextCompat.CheckSelfPermission(this, Android.Manifest.Permission.PostNotifications) != Permission.Granted)
      {
        AndroidX.Core.App.ActivityCompat.RequestPermissions(this, new[] { Android.Manifest.Permission.PostNotifications }, activateKeyboard ? 1 : 0);
        return;
      }

      StartNotificationsServiceInternal(activateKeyboard);
    }

    public override void OnRequestPermissionsResult(int requestCode, string[] permissions, [GeneratedEnum] Permission[] grantResults)
    {
      if (permissions.Length == 1
          && permissions[0] == Android.Manifest.Permission.PostNotifications
          && grantResults.Length == 1
          && grantResults[0] == Permission.Granted)
      {
        StartNotificationsServiceInternal(requestCode == 1);
      }

      base.OnRequestPermissionsResult(requestCode, permissions, grantResults);
    }

    private void StartNotificationsServiceInternal(bool activateKeyboard)
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || Entry == null)
        return;

      bool allowAutofillTotp = AppTask is SelectEntryTask selectTask
          && selectTask.ShowUserNotifications == ActivationCondition.WhenTotp
          && ModernNotificationPreferences.IsAutofillTotpNotificationEnabled(this);

      var i = new Intent(this, typeof(CopyToClipboardService));
      i.SetAction(Intents.ShowNotification);
      i.PutExtra(EntryActivity.KeyActivateKeyboard, activateKeyboard);
      i.PutExtra(CopyToClipboardService.ExtraAllowModernAutofillTotp, allowAutofillTotp);
      i.PutExtra(EntryActivity.KeyEntry, new ElementAndDatabaseId(db, Entry).FullId);
      AppTask?.PopulatePasswordAccessServiceIntent(i);
      if (App.Kp2a.LastOpenedEntry?.SearchUrl != null)
        i.PutExtra(SearchUrlTask.UrlToSearchKey, App.Kp2a.LastOpenedEntry.SearchUrl);
      StartService(i);
    }

    public void AddUrlToEntry(string url, Action<IEntryActivityHost> finishAction)
    {
      PwEntry initialEntry;
      PwEntry newEntry;
      App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        lock (App.Kp2a.LiveDatabaseEditLock)
        {
          initialEntry = Entry.CloneDeep();
          newEntry = Entry;
          newEntry.History = newEntry.History.CloneDeep();
          newEntry.CreateBackup(null);
          newEntry.Touch(true, false);

          if (!url.StartsWith(KeePass.AndroidAppScheme, StringComparison.Ordinal) && string.IsNullOrEmpty(newEntry.Strings.ReadSafe(PwDefs.UrlField)))
            newEntry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, url));
          else
            Util.SetNextFreeUrlField(newEntry, url);
        }
      }
      finally
      {
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }

      var closeOrShowError = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        OnOperationFinishedHandler.DisplayMessage(this, message, true);
        if (context is IEntryActivityHost host)
          finishAction(host);
      });

      var runnable = new UpdateEntry(App.Kp2a, initialEntry, newEntry, closeOrShowError);
      new BlockingOperationStarter(App.Kp2a, runnable).Run();
    }

    public void AddBinaryToEntry(string name, Uri uri, Action<IEntryActivityHost> finishAction)
    {
      byte[] data;
      try
      {
        using var stream = ContentResolver?.OpenInputStream(uri);
        if (stream == null)
          throw new InvalidOperationException("Cannot open attachment stream.");
        data = EntryEditActivity.ReadFully(stream);
      }
      catch (Exception e)
      {
        Kp2aLog.Log(e.ToString());
        App.Kp2a.ShowMessage(this, GetString(Resource.String.AttachFailed) + " " + Util.GetErrorMessage(e), MessageSeverity.Error);
        return;
      }

      PwEntry initialEntry;
      PwEntry newEntry;
      App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        lock (App.Kp2a.LiveDatabaseEditLock)
        {
          initialEntry = Entry.CloneDeep();
          newEntry = Entry;
          newEntry.History = newEntry.History.CloneDeep();
          newEntry.CreateBackup(null);
          newEntry.Touch(true, false);
          newEntry.Binaries.Set(name, new ProtectedBinary(false, data));
          MemUtil.ZeroByteArray(data);
        }
      }
      finally
      {
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }

      var closeOrShowError = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        OnOperationFinishedHandler.DisplayMessage(this, message, true);
        if (success && context is IEntryActivityHost host)
          finishAction(host);
      });

      var runnable = new UpdateEntry(App.Kp2a, initialEntry, newEntry, closeOrShowError);
      new BlockingOperationStarter(App.Kp2a, runnable).Run();
    }

    public void CloseAfterTaskComplete()
    {
      App.Kp2a.LastViewedElementFullIdForRestore = null;
      int numPlugins = new PluginDatabase(this).GetPluginsWithAcceptedScope(Strings.ScopeCurrentEntry).Count();
      var timeToWait = TimeSpan.FromMilliseconds(500 * numPlugins);
      _closeTimer = new Timer(_ =>
      {
        RunOnUiThread(() =>
        {
          var resIntent = new Intent();
          new NullTask().ToIntent(resIntent);
          SetResult(KeePass.ExitCloseAfterTaskComplete, resIntent);
          Finish();
        });
      }, null, timeToWait, TimeSpan.FromMilliseconds(-1));
    }

    private void OnDataUpdated()
    {
      if (_recreateRequested || IsFinishing || IsDestroyed)
        return;

      var db = App.Kp2a.CurrentDb;
      if (db == null || Entry == null)
        return;

      if (!db.EntriesById.TryGetValue(Entry.Uuid, out var currentEntry) || currentEntry == null)
      {
        Finish();
        return;
      }

      PwEntry targetEntry = currentEntry;
      bool instanceReplaced;
      if (_historyIndex >= 0)
      {
        if (_historyIndex >= currentEntry.History.UCount)
        {
          Finish();
          return;
        }
        targetEntry = currentEntry.History.GetAt((uint)_historyIndex);
        instanceReplaced = !ReferenceEquals(currentEntry, _historyParentEntry);
      }
      else
      {
        instanceReplaced = !ReferenceEquals(currentEntry, Entry);
      }

      byte[] currentDigest = ComputeDisplayedEntryDigest(targetEntry);
      if (instanceReplaced
          || _renderedEntryDigest == null
          || !CryptographicOperations.FixedTimeEquals(_renderedEntryDigest, currentDigest))
      {
        _recreateRequested = true;
        Recreate();
      }
    }

    private sealed class DataUpdatedBroadcastReceiver : BroadcastReceiver
    {
      private readonly ModernEntryActivity _activity;

      public DataUpdatedBroadcastReceiver(ModernEntryActivity activity)
      {
        _activity = activity;
      }

      public override void OnReceive(Context? context, Intent? intent)
      {
        if (intent?.Action == Intents.DataUpdated)
          _activity.OnDataUpdated();
      }
    }
  }
}
