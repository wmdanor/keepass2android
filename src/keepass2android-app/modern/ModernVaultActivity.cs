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
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics;
using Android.OS;
using Android.Preferences;
using Android.Text;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using AndroidX.RecyclerView.Widget;
using Google.Android.Material.Dialog;
using Google.Android.Material.FloatingActionButton;
using Google.Android.Material.Navigation;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Security;
using KeePassLib.Utility;
using KeeTrayTOTP.Libraries;
using keepass2android.database.edit;
using keepass2android.modern.Core;
using keepass2android.services;
using keepass2android.settings;
using keepass2android.Utils;
using keepass2android.views;
using PopupMenu = AndroidX.AppCompat.Widget.PopupMenu;

namespace keepass2android.modern
{
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_NoActionBar",
      WindowSoftInputMode = SoftInput.AdjustResize | SoftInput.StateHidden,
      Exported = false)]
  public class ModernVaultActivity : LockCloseActivity, IProgressUiProvider
  {
    public const string KeyGroupUuid = GroupBaseActivity.KeyEntry;
    public const string KeyInitialQuery = "modern_initial_query";
    private const string StateTabKey = "modern_tab";
    private const string StateFilterKindKey = "modern_filter_kind";
    private const string StateFilterTemplateKey = "modern_filter_template";
    private const string StateFilterTagKey = "modern_filter_tag";
    private const string StateFolderUuidKey = "modern_folder_uuid";
    private const string StateExtraModeKey = "modern_extra_mode";
    private const string StateQueryKey = "modern_query";

    private enum VaultTab
    {
      Items = 0,
      Categories = 1,
      Folders = 2,
      Tools = 3
    }

    private enum ExtraHealthFilterMode
    {
      None = 0,
      Reused = 1,
      ExpiringSoon = 2
    }

    private AppTask _appTask = new NullTask();
    private AppTask AppTask
    {
      get => _appTask;
      set
      {
        _appTask = value ?? new NullTask();
        Kp2aLog.LogTask(_appTask, nameof(ModernVaultActivity));
      }
    }

    private VaultTab _activeTab = VaultTab.Items;
    private readonly ModernVaultFilter _filter = new ModernVaultFilter();
    private ExtraHealthFilterMode _extraHealthMode = ExtraHealthFilterMode.None;
    private PwGroup? _currentFolder;
    private PwUuid? _selectedDetailUuid;
    private bool _detailSecretRevealed;
    private BroadcastReceiver? _dataReceiver;

    private NavigationBarView? _navBar;
    private RecyclerView _recyclerView = null!;
    private LinearLayout _emptyState = null!;
    private TextView _emptyTitle = null!;
    private TextView _emptySubtitle = null!;
    private View _toolsScroll = null!;
    private View _searchContainer = null!;
    private EditText _searchInput = null!;
    private ImageButton _searchClearBtn = null!;
    private View _filterBar = null!;
    private TextView _filterLabel = null!;
    private ImageButton _filterBackBtn = null!;
    private View _taskBanner = null!;
    private TextView _taskMessage = null!;
    private Button _taskPrimaryBtn = null!;
    private View _selectionBar = null!;
    private TextView _selectionCount = null!;
    private FloatingActionButton _fabAdd = null!;
    private TextView _vaultTitle = null!;
    private TextView _vaultBadge = null!;

    // Tablet 2-pane views
    private View? _detailPaneContainer;
    private View? _detailEmptyView;
    private View? _detailScrollView;
    private LinearLayout? _detailHost;

    // Tools generator views
    private bool _genPassphraseMode;
    private int _genPasswordLen = 20;
    private int _genWordCount = 6;
    private string _generatedSecret = string.Empty;
    private TextView _genPreview = null!;
    private TextView _genStrength = null!;
    private TextView _genLengthLabel = null!;
    private SeekBar _genSlider = null!;
    private CheckBox _chkGenUpper = null!;
    private CheckBox _chkGenDigits = null!;
    private CheckBox _chkGenSymbols = null!;
    private Button _btnGenRandom = null!;
    private Button _btnGenPassphrase = null!;
    private LinearLayout _healthContainer = null!;

    private ModernEntryAdapter _entryAdapter = null!;
    private ModernCategoryAdapter _categoryAdapter = null!;
    private ModernFolderAdapter _folderAdapter = null!;

    private List<ModernEntryRowItem> _allCachedItems = new List<ModernEntryRowItem>();
    private int _reusedCount;
    private int _expiringSoonCount;
    private int _weakCount;
    private int _expiredCount;
    private int _totpCount;
    private int _passkeyCount;
    private HashSet<string> _reusedDigests = new HashSet<string>(StringComparer.Ordinal);
    private bool _suppressNavEvents;

    protected override View? SnackbarAnchorView => FindViewById(Resource.Id.main_content);

    public IProgressUi? ProgressUi => FindViewById<BackgroundOperationContainer>(Resource.Id.background_ops_container);

    public static Intent GetLaunchIntent(Context ctx, PwGroup? group, AppTask appTask)
    {
      var i = new Intent(ctx, typeof(ModernVaultActivity));
      if (group != null)
        i.PutExtra(KeyGroupUuid, group.Uuid.ToHexString());
      (appTask ?? new NullTask()).ToIntent(i);
      return i;
    }

    public static Intent GetSearchLaunchIntent(Context ctx, string query, AppTask appTask)
    {
      var i = GetLaunchIntent(ctx, null, appTask);
      i.PutExtra(KeyInitialQuery, query ?? string.Empty);
      return i;
    }

    public static void Launch(Activity act, PwGroup? group, AppTask appTask, ActivityLaunchMode launchMode)
    {
      Intent i = GetLaunchIntent(act, group, appTask);
      launchMode.Launch(act, i);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      base.OnCreate(savedInstanceState);
      PredictiveBack.Register(this, HandleBackNavigation);

      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      SetContentView(Resource.Layout.modern_vault);
      SetResult(KeePass.ExitNormal);

      if (savedInstanceState != null)
      {
        AppTask = AppTask.GetTaskInOnCreate(savedInstanceState, Intent);
        _activeTab = (VaultTab)savedInstanceState.GetInt(StateTabKey, 0);
        _filter.Kind = (ModernFilterKind)savedInstanceState.GetInt(StateFilterKindKey, 0);
        _filter.TemplateIdOrName = savedInstanceState.GetString(StateFilterTemplateKey);
        _filter.TagName = savedInstanceState.GetString(StateFilterTagKey);
        _filter.Query = savedInstanceState.GetString(StateQueryKey);
        _extraHealthMode = (ExtraHealthFilterMode)savedInstanceState.GetInt(StateExtraModeKey, 0);
        string? folderHex = savedInstanceState.GetString(StateFolderUuidKey);
        _currentFolder = ResolveGroupFromHex(folderHex) ?? App.Kp2a.CurrentDb.Root;
      }
      else
      {
        AppTask = AppTask.GetTaskInOnCreate(savedInstanceState, Intent);
        string? groupHex = Intent.GetStringExtra(KeyGroupUuid);
        _currentFolder = ResolveGroupFromHex(groupHex) ?? App.Kp2a.CurrentDb.Root;
        string? initialQuery = Intent.GetStringExtra(KeyInitialQuery);
        if (!string.IsNullOrEmpty(initialQuery))
          _filter.Query = initialQuery;
        if (!string.IsNullOrEmpty(groupHex) && !_currentFolder.Equals(App.Kp2a.CurrentDb.Root))
        {
          _activeTab = VaultTab.Folders;
        }
      }

      if (AppTask is MoveElementsTask)
      {
        _activeTab = VaultTab.Folders;
      }

      BindViews();
      SetupInsets();
      SetupListeners();
      InitializeGeneratorUi();
      RegisterDataReceiver();

      if (!string.IsNullOrEmpty(_filter.Query))
      {
        _searchInput.Text = _filter.Query;
        _searchInput.SetSelection(_filter.Query!.Length);
      }

      SyncNavSelection();
      RebuildVaultData();
    }

    private PwGroup? ResolveGroupFromHex(string? hex)
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || string.IsNullOrWhiteSpace(hex))
        return null;
      try
      {
        var uuid = new PwUuid(MemUtil.HexStringToByteArray(hex));
        return db.GroupsById.TryGetValue(uuid, out var group) ? group : null;
      }
      catch
      {
        return null;
      }
    }

    private void BindViews()
    {
      _navBar = FindViewById<NavigationBarView>(Resource.Id.modern_bottom_nav)
          ?? FindViewById<NavigationBarView>(Resource.Id.modern_nav_rail);
      _recyclerView = FindViewById<RecyclerView>(Resource.Id.modern_recycler_view)!;
      _recyclerView.SetLayoutManager(new LinearLayoutManager(this));

      _emptyState = FindViewById<LinearLayout>(Resource.Id.modern_empty_state)!;
      _emptyTitle = FindViewById<TextView>(Resource.Id.modern_empty_title)!;
      _emptySubtitle = FindViewById<TextView>(Resource.Id.modern_empty_subtitle)!;
      _toolsScroll = FindViewById(Resource.Id.modern_tools_scroll)!;
      _searchContainer = FindViewById(Resource.Id.modern_search_container)!;
      _searchInput = FindViewById<EditText>(Resource.Id.modern_search_input)!;
      Util.SetNoPersonalizedLearning(_searchInput);
      _searchClearBtn = FindViewById<ImageButton>(Resource.Id.btn_search_clear)!;

      _filterBar = FindViewById(Resource.Id.modern_filter_bar)!;
      _filterLabel = FindViewById<TextView>(Resource.Id.modern_filter_label)!;
      _filterBackBtn = FindViewById<ImageButton>(Resource.Id.btn_filter_back)!;

      _taskBanner = FindViewById(Resource.Id.modern_task_banner)!;
      _taskMessage = FindViewById<TextView>(Resource.Id.modern_task_message)!;
      _taskPrimaryBtn = FindViewById<Button>(Resource.Id.btn_task_primary)!;

      _selectionBar = FindViewById(Resource.Id.modern_selection_bar)!;
      _selectionCount = FindViewById<TextView>(Resource.Id.modern_selection_count)!;
      _fabAdd = FindViewById<FloatingActionButton>(Resource.Id.modern_fab_add)!;

      _vaultTitle = FindViewById<TextView>(Resource.Id.vault_selector_title)!;
      _vaultBadge = FindViewById<TextView>(Resource.Id.vault_status_badge)!;

      _detailPaneContainer = FindViewById(Resource.Id.modern_detail_pane_container);
      _detailEmptyView = FindViewById(Resource.Id.modern_detail_empty);
      _detailScrollView = FindViewById(Resource.Id.modern_detail_scroll);
      _detailHost = FindViewById<LinearLayout>(Resource.Id.modern_detail_host);

      _genPreview = FindViewById<TextView>(Resource.Id.modern_gen_preview)!;
      _genStrength = FindViewById<TextView>(Resource.Id.modern_gen_strength)!;
      _genLengthLabel = FindViewById<TextView>(Resource.Id.modern_gen_length_label)!;
      _genSlider = FindViewById<SeekBar>(Resource.Id.modern_gen_slider)!;
      _chkGenUpper = FindViewById<CheckBox>(Resource.Id.chk_gen_upper)!;
      _chkGenDigits = FindViewById<CheckBox>(Resource.Id.chk_gen_digits)!;
      _chkGenSymbols = FindViewById<CheckBox>(Resource.Id.chk_gen_symbols)!;
      _btnGenRandom = FindViewById<Button>(Resource.Id.btn_gen_mode_random)!;
      _btnGenPassphrase = FindViewById<Button>(Resource.Id.btn_gen_mode_passphrase)!;
      _healthContainer = FindViewById<LinearLayout>(Resource.Id.health_metrics_container)!;

      _entryAdapter = new ModernEntryAdapter(this);
      _categoryAdapter = new ModernCategoryAdapter(this);
      _folderAdapter = new ModernFolderAdapter(this);
    }

    private void SetupInsets()
    {
      if (FindViewById(Resource.Id.modern_top_bar) is View topBar)
        Util.InsetListener.ForTopElement(topBar).Apply();
      if (FindViewById(Resource.Id.modern_bottom_nav) is View bottomNav)
        Util.InsetListener.ForBottomElement(bottomNav).Apply();
      else if (FindViewById(Resource.Id.modern_nav_rail) is View navRail)
        Util.InsetListener.ForTopElement(navRail).Apply();
    }

    private void SetupListeners()
    {
      if (_navBar != null)
      {
        _navBar.ItemSelected += (sender, args) =>
        {
          if (_suppressNavEvents)
            return;

          _entryAdapter.ClearSelection();
          int id = args.Item.ItemId;
          if (id == Resource.Id.nav_modern_items)
            _activeTab = VaultTab.Items;
          else if (id == Resource.Id.nav_modern_categories)
            _activeTab = VaultTab.Categories;
          else if (id == Resource.Id.nav_modern_folders)
          {
            _activeTab = VaultTab.Folders;
            if (_currentFolder == null && App.Kp2a.CurrentDb != null)
              _currentFolder = App.Kp2a.CurrentDb.Root;
          }
          else if (id == Resource.Id.nav_modern_tools)
            _activeTab = VaultTab.Tools;

          RenderActiveTab();
        };
      }

      FindViewById(Resource.Id.vault_selector_btn)!.Click += (s, e) => ShowVaultSwitcherDialog();
      FindViewById(Resource.Id.btn_sync_vault)!.Click += (s, e) => SyncCurrentVault();
      FindViewById(Resource.Id.btn_lock_vault)!.Click += (s, e) => LockVault();
      FindViewById(Resource.Id.btn_more_menu)!.Click += (s, e) => ShowOverflowMenu((View)s!);

      FindViewById(Resource.Id.btn_search_help)!.Click += (s, e) =>
      {
        new MaterialAlertDialogBuilder(this)
            .SetTitle(Resource.String.modern_search_help_title)
            .SetMessage(Resource.String.modern_search_help_body)
            .SetPositiveButton(Android.Resource.String.Ok, (d, a) => { })
            .Show();
      };

      _searchClearBtn.Click += (s, e) =>
      {
        _searchInput.Text = string.Empty;
        _filter.Query = string.Empty;
        RenderActiveTab();
      };

      _searchInput.TextChanged += (s, e) =>
      {
        string text = _searchInput.Text ?? string.Empty;
        _searchClearBtn.Visibility = string.IsNullOrEmpty(text) ? ViewStates.Gone : ViewStates.Visible;
        _filter.Query = text;
        if (_activeTab != VaultTab.Items && !string.IsNullOrEmpty(text))
        {
          _activeTab = VaultTab.Items;
          SyncNavSelection();
        }
        RenderActiveTab();
      };

      _filterBackBtn.Click += (s, e) => HandleFilterBackClick();
      FindViewById(Resource.Id.btn_filter_clear)!.Click += (s, e) => ClearItemFilter();

      FindViewById(Resource.Id.btn_task_cancel)!.Click += (s, e) => CancelAppTask();
      _taskPrimaryBtn.Click += (s, e) => ExecutePrimaryAppTaskAction();

      FindViewById(Resource.Id.btn_selection_clear)!.Click += (s, e) =>
      {
        _entryAdapter.ClearSelection();
        UpdateSelectionBanner();
      };
      FindViewById(Resource.Id.btn_selection_move)!.Click += (s, e) => StartMoveForSelected();
      FindViewById(Resource.Id.btn_selection_delete)!.Click += (s, e) => DeleteSelectedEntries();

      _fabAdd.Click += (s, e) => ShowCreateItemDialog();

      _entryAdapter.ItemClick += (item, pos) => OnEntryTapped(item, pos);
      _entryAdapter.ItemLongClick += (item, pos) =>
      {
        if (App.Kp2a.CurrentDb?.CanWrite == true)
        {
          _entryAdapter.ToggleSelection(item.Entry.Uuid);
          UpdateSelectionBanner();
        }
      };
      _entryAdapter.MoreClick += (item, anchor) => ShowEntryContextMenu(item, anchor);

      _categoryAdapter.CategoryClick += cat => OnCategorySelected(cat);

      _folderAdapter.FolderClick += group =>
      {
        _currentFolder = group;
        RenderActiveTab();
      };
      _folderAdapter.FolderMoreClick += (group, anchor) => ShowFolderContextMenu(group, anchor);
      _folderAdapter.EntryClick += (item, pos) => OnEntryTapped(item, pos);
      _folderAdapter.EntryLongClick += (item, pos) => ShowEntryContextMenu(item, _recyclerView);
      _folderAdapter.EntryMoreClick += (item, anchor) => ShowEntryContextMenu(item, anchor);

      FindViewById(Resource.Id.btn_tools_templates)!.Click += (s, e) => ShowTemplatesOverviewDialog();
      FindViewById(Resource.Id.btn_tools_new_folder)!.Click += (s, e) =>
      {
        var db = App.Kp2a.CurrentDb;
        if (db != null && db.CanWrite)
          GroupEditActivity.Launch(this, _currentFolder ?? db.Root);
        else
          App.Kp2a.ShowMessage(this, GetString(Resource.String.FileReadOnlyMessagePre), MessageSeverity.Warning);
      };
      FindViewById(Resource.Id.btn_tools_db_settings)!.Click += (s, e) => DatabaseSettingsActivity.Launch(this);
      FindViewById(Resource.Id.btn_tools_app_settings)!.Click += (s, e) => AppSettingsActivity.Launch(this);
      FindViewById(Resource.Id.btn_tools_classic)!.Click += (s, e) => SwitchToClassicUi();
    }

    private void InitializeGeneratorUi()
    {
      _btnGenRandom.Click += (s, e) =>
      {
        _genPassphraseMode = false;
        ConfigureGeneratorControls();
        RegenerateSecret();
      };
      _btnGenPassphrase.Click += (s, e) =>
      {
        _genPassphraseMode = true;
        ConfigureGeneratorControls();
        RegenerateSecret();
      };
      FindViewById(Resource.Id.btn_gen_regenerate)!.Click += (s, e) => RegenerateSecret();
      FindViewById(Resource.Id.btn_gen_copy)!.Click += (s, e) =>
      {
        if (!string.IsNullOrEmpty(_generatedSecret))
        {
          CopyToClipboardService.CopyValueToClipboardWithTimeout(this, _generatedSecret, true);
          App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_password_copied), MessageSeverity.Info);
        }
      };

      _genSlider.ProgressChanged += (s, e) =>
      {
        if (_genPassphraseMode)
          _genWordCount = Math.Clamp(3 + e.Progress, 3, 12);
        else
          _genPasswordLen = Math.Clamp(8 + e.Progress, 8, 48);
        UpdateGeneratorLabel();
        if (e.FromUser)
          RegenerateSecret();
      };
      _chkGenUpper.CheckedChange += (s, e) => RegenerateSecret();
      _chkGenDigits.CheckedChange += (s, e) => RegenerateSecret();
      _chkGenSymbols.CheckedChange += (s, e) => RegenerateSecret();

      ConfigureGeneratorControls();
      RegenerateSecret();
    }

    private void ConfigureGeneratorControls()
    {
      if (_genPassphraseMode)
      {
        _genSlider.Max = 9; // 3..12 words
        _genSlider.Progress = Math.Clamp(_genWordCount - 3, 0, 9);
        _chkGenUpper.Text = "Title Case";
        _chkGenDigits.Text = "Add Number";
        _chkGenSymbols.Visibility = ViewStates.Gone;
      }
      else
      {
        _genSlider.Max = 40; // 8..48 chars
        _genSlider.Progress = Math.Clamp(_genPasswordLen - 8, 0, 40);
        _chkGenUpper.Text = "A-Z";
        _chkGenDigits.Text = "0-9";
        _chkGenSymbols.Visibility = ViewStates.Visible;
      }
      UpdateGeneratorLabel();
    }

    private void UpdateGeneratorLabel()
    {
      _genLengthLabel.Text = _genPassphraseMode ? $"{_genWordCount} words" : $"{_genPasswordLen} chars";
    }

    private void RegenerateSecret()
    {
      PasswordStrengthResult strength;
      if (_genPassphraseMode)
      {
        var opts = new PassphraseOptions
        {
          WordCount = _genWordCount,
          WordCase = _chkGenUpper.Checked ? PassphraseWordCase.TitleCase : PassphraseWordCase.Lowercase,
          IncludeNumber = _chkGenDigits.Checked,
          Separator = "-"
        };
        _generatedSecret = PassphraseGeneratorEngine.GeneratePassphrase(opts);
        strength = PassphraseGeneratorEngine.EvaluatePassphrase(opts);
      }
      else
      {
        _generatedSecret = PassphraseGeneratorEngine.GenerateRandomPassword(
            _genPasswordLen,
            includeLower: true,
            includeUpper: _chkGenUpper.Checked,
            includeDigits: _chkGenDigits.Checked,
            includeSymbols: _chkGenSymbols.Checked,
            excludeLookAlike: false);
        strength = PasswordHealthEvaluator.Evaluate(_generatedSecret);
      }
      _genPreview.Text = _generatedSecret;
      _genStrength.Text = $"{PasswordHealthEvaluator.QualityLabel(strength.Quality)} · {strength.Entropy:F0} bits";
    }

    protected override void OnResume()
    {
      base.OnResume();
      if (IsFinishing)
        return;

      if (!UiInterfacePreference.IsModern(this))
      {
        GroupActivity.LaunchClassic(this, _currentFolder ?? App.Kp2a.CurrentDb?.Root, AppTask, new ActivityLaunchModeSimple());
        Finish();
        return;
      }

      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      App.Kp2a.MessagePresenter = new ChainedSnackbarPresenter(FindViewById(Resource.Id.main_content));
      RebuildVaultData();
    }

    protected override void OnPause()
    {
      App.Kp2a.MessagePresenter = new NonePresenter();
      _detailSecretRevealed = false;
      base.OnPause();
    }

    protected override void OnDestroy()
    {
      if (_dataReceiver != null)
      {
        try { UnregisterReceiver(_dataReceiver); } catch { }
        _dataReceiver = null;
      }
      base.OnDestroy();
    }

    protected override void OnSaveInstanceState(Bundle outState)
    {
      base.OnSaveInstanceState(outState);
      AppTask.ToBundle(outState);
      outState.PutInt(StateTabKey, (int)_activeTab);
      outState.PutInt(StateFilterKindKey, (int)_filter.Kind);
      outState.PutString(StateFilterTemplateKey, _filter.TemplateIdOrName);
      outState.PutString(StateFilterTagKey, _filter.TagName);
      outState.PutString(StateQueryKey, _filter.Query);
      outState.PutInt(StateExtraModeKey, (int)_extraHealthMode);
      if (_currentFolder != null)
        outState.PutString(StateFolderUuidKey, _currentFolder.Uuid.ToHexString());
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
      base.OnActivityResult(requestCode, resultCode, data);

      AppTask updatedTask = null!;
      if (AppTask.TryGetFromActivityResult(data, ref updatedTask))
      {
        AppTask = updatedTask;
      }

      if (requestCode == GroupEditActivity.RequestCodeGroupEdit && resultCode == Result.Ok && data?.Extras != null)
      {
        HandleGroupEditResult(data);
        return;
      }

      if (resultCode == KeePass.ExitCloseAfterTaskComplete)
      {
        AppTask.SetActivityResult(this, KeePass.ExitCloseAfterTaskComplete);
        Finish();
        return;
      }
      if (resultCode == KeePass.ExitLock)
      {
        SetResult(KeePass.ExitLock);
        Finish();
        return;
      }
      if (resultCode == KeePass.ExitReloadDb)
      {
        SetResult(KeePass.ExitReloadDb);
        Finish();
        return;
      }
      if (resultCode == KeePass.ExitLoadAnotherDb)
      {
        SetResult(KeePass.ExitLoadAnotherDb);
        Finish();
        return;
      }
      if (resultCode == KeePass.ExitRefresh || resultCode == KeePass.ExitRefreshTitle)
      {
        RebuildVaultData();
      }
    }

    private void HandleGroupEditResult(Intent data)
    {
      string groupName = data.Extras!.GetString(GroupEditActivity.KeyName) ?? string.Empty;
      int groupIconId = data.Extras.GetInt(GroupEditActivity.KeyIconId);
      string? customIconHex = data.Extras.GetString(GroupEditActivity.KeyCustomIconId);
      PwUuid customIconUuid = string.IsNullOrEmpty(customIconHex)
          ? PwUuid.Zero
          : new PwUuid(MemUtil.HexStringToByteArray(customIconHex));
      string? strGroupUuid = data.Extras.GetString(GroupEditActivity.KeyGroupUuid);

      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      OperationWithFinishHandler op;
      if (string.IsNullOrEmpty(strGroupUuid))
      {
        PwGroup parent = _currentFolder ?? db.Root;
        op = AddGroup.GetInstance(App.Kp2a, groupName, groupIconId, customIconUuid, parent,
            new ActionOnOperationFinished(App.Kp2a, (s, m, c) =>
            {
              RunOnUiThread(RebuildVaultData);
              if (!s && !string.IsNullOrEmpty(m))
                App.Kp2a.ShowMessage(this, m, MessageSeverity.Error);
            }), false);
      }
      else
      {
        PwUuid uuid = new PwUuid(MemUtil.HexStringToByteArray(strGroupUuid));
        PwGroup target = App.Kp2a.FindGroup(uuid);
        op = new EditGroup(App.Kp2a, groupName, (PwIcon)groupIconId, customIconUuid, target,
            new ActionOnOperationFinished(App.Kp2a, (s, m, c) =>
            {
              RunOnUiThread(RebuildVaultData);
              if (!s && !string.IsNullOrEmpty(m))
                App.Kp2a.ShowMessage(this, m, MessageSeverity.Error);
            }));
      }

      new BlockingOperationStarter(App.Kp2a, op).Run();
    }

    private void RegisterDataReceiver()
    {
      _dataReceiver = new VaultDataBroadcastReceiver(this);
      var filter = new IntentFilter(Intents.DataUpdated);
      ContextCompat.RegisterReceiver(this, _dataReceiver, filter, (int)ReceiverFlags.Exported);
    }

    private sealed class VaultDataBroadcastReceiver : BroadcastReceiver
    {
      private readonly ModernVaultActivity _activity;
      public VaultDataBroadcastReceiver(ModernVaultActivity activity) => _activity = activity;
      public override void OnReceive(Context? context, Intent? intent)
      {
        if (intent?.Action == Intents.DataUpdated && !_activity.IsFinishing)
        {
          _activity.RebuildVaultData();
        }
      }
    }

    private void RebuildVaultData()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      if (_currentFolder == null || !db.GroupsById.ContainsKey(_currentFolder.Uuid))
        _currentFolder = db.Root;

      UpdateVaultHeader(db);

      var digestCounts = new Dictionary<string, int>(StringComparer.Ordinal);
      var list = new List<ModernEntryRowItem>();
      int weak = 0, expired = 0, expiring = 0, totp = 0, passkey = 0;
      DateTime nowUtc = DateTime.UtcNow;
      DateTime expiringCutoffUtc = nowUtc.AddDays(30);

      foreach (PwEntry entry in db.EntriesById.Values)
      {
        if (entry == null)
          continue;

        var summary = ModernTemplateDbAdapter.BuildEntrySummary(db, entry, evaluatePasswordStrength: true);
        list.Add(new ModernEntryRowItem(entry, summary));

        if (!summary.IsTemplateDefinition && !summary.IsRecycled)
        {
          if (summary.IsWeak) weak++;
          if (summary.IsExpired) expired++;
          else if (entry.Expires && entry.ExpiryTime.ToUniversalTime() <= expiringCutoffUtc) expiring++;
          if (summary.HasTotp) totp++;
          if (summary.HasPasskey) passkey++;

          string rawPwd = entry.Strings.ReadSafe(PwDefs.PasswordField);
          if (!string.IsNullOrEmpty(rawPwd) && !rawPwd.StartsWith("{REF:", StringComparison.OrdinalIgnoreCase))
          {
            string digest = PasswordHealthEvaluator.ComputeDigestKey(rawPwd);
            digestCounts[digest] = digestCounts.TryGetValue(digest, out int existing) ? existing + 1 : 1;
          }
        }
      }

      _reusedDigests = new HashSet<string>(
          digestCounts.Where(kv => kv.Value > 1).Select(kv => kv.Key),
          StringComparer.Ordinal);
      int reusedEntries = 0;
      foreach (var item in list)
      {
        if (item.Summary.IsTemplateDefinition || item.Summary.IsRecycled)
          continue;
        string rawPwd = item.Entry.Strings.ReadSafe(PwDefs.PasswordField);
        if (!string.IsNullOrEmpty(rawPwd) && !rawPwd.StartsWith("{REF:", StringComparison.OrdinalIgnoreCase))
        {
          if (_reusedDigests.Contains(PasswordHealthEvaluator.ComputeDigestKey(rawPwd)))
            reusedEntries++;
        }
      }

      _allCachedItems = list;
      _weakCount = weak;
      _reusedCount = reusedEntries;
      _expiredCount = expired;
      _expiringSoonCount = expiring;
      _totpCount = totp;
      _passkeyCount = passkey;

      UpdateTaskBanner();
      UpdateSelectionBanner();
      RenderHealthMetrics();
      RenderActiveTab();
      RefreshTabletDetailPaneIfSelected();
    }

    private void UpdateVaultHeader(Database db)
    {
      string dbName = string.IsNullOrWhiteSpace(db.KpDatabase.Name)
          ? App.Kp2a.GetFileStorage(db.Ioc).GetDisplayName(db.Ioc)
          : db.KpDatabase.Name;
      _vaultTitle.Text = dbName;

      if (!db.CanWrite)
      {
        _vaultBadge.Text = "READ ONLY";
        _vaultBadge.Visibility = ViewStates.Visible;
      }
      else if (App.Kp2a.OfflineMode)
      {
        _vaultBadge.Text = "OFFLINE";
        _vaultBadge.Visibility = ViewStates.Visible;
      }
      else
      {
        _vaultBadge.Visibility = ViewStates.Gone;
      }

      _fabAdd.Visibility = db.CanWrite ? ViewStates.Visible : ViewStates.Gone;
    }

    private void UpdateTaskBanner()
    {
      if (AppTask is NullTask)
      {
        _taskBanner.Visibility = ViewStates.Gone;
        return;
      }

      _taskBanner.Visibility = ViewStates.Visible;
      if (AppTask is MoveElementsTask moveTask)
      {
        int count = moveTask.Uuids?.Count() ?? 0;
        string targetName = _currentFolder != null && !string.IsNullOrEmpty(_currentFolder.Name)
            ? _currentFolder.Name
            : GetString(Resource.String.root);
        _taskMessage.Text = $"Move {count} item(s) to '{targetName}'";
        _taskPrimaryBtn.Text = GetString(Resource.String.insert_element_here);
        _taskPrimaryBtn.Visibility = ViewStates.Visible;
      }
      else if (AppTask is SearchUrlTask urlTask)
      {
        _taskMessage.Text = $"Select item for {urlTask.UrlToSearchFor}";
        _taskPrimaryBtn.Visibility = ViewStates.Gone;
      }
      else if (AppTask is AttachFileToEntryTask attachTask)
      {
        _taskMessage.Text = $"Select item to attach '{attachTask.FileName}'";
        _taskPrimaryBtn.Visibility = ViewStates.Gone;
      }
      else if (AppTask is CreateEntryThenCloseTask)
      {
        _taskMessage.Text = "Tap + to create entry or select destination";
        _taskPrimaryBtn.Visibility = ViewStates.Gone;
      }
      else
      {
        _taskMessage.Text = "Select an item to continue";
        _taskPrimaryBtn.Visibility = ViewStates.Gone;
      }
    }

    private void UpdateSelectionBanner()
    {
      if (_entryAdapter.IsSelectionMode && _activeTab == VaultTab.Items)
      {
        _selectionBar.Visibility = ViewStates.Visible;
        _selectionCount.Text = $"{_entryAdapter.SelectedCount} selected";
      }
      else
      {
        _selectionBar.Visibility = ViewStates.Gone;
      }
    }

    private void RenderActiveTab()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var prefs = PreferenceManager.GetDefaultSharedPreferences(this);
      bool compact = UiInterfacePreference.IsCompactMode(this);
      bool maskNotes = !(prefs?.GetBoolean(GetString(Resource.String.ShowUsernameInList_key), true) ?? true);

      if (_activeTab == VaultTab.Tools)
      {
        _searchContainer.Visibility = ViewStates.Gone;
        _filterBar.Visibility = ViewStates.Gone;
        _recyclerView.Visibility = ViewStates.Gone;
        _emptyState.Visibility = ViewStates.Gone;
        _toolsScroll.Visibility = ViewStates.Visible;
        _selectionBar.Visibility = ViewStates.Gone;
        _fabAdd.Visibility = ViewStates.Gone;
        return;
      }

      _toolsScroll.Visibility = ViewStates.Gone;
      _searchContainer.Visibility = ViewStates.Visible;
      _fabAdd.Visibility = db.CanWrite ? ViewStates.Visible : ViewStates.Gone;

      if (_activeTab == VaultTab.Categories)
      {
        _filterBar.Visibility = ViewStates.Gone;
        _selectionBar.Visibility = ViewStates.Gone;
        var categories = BuildCategories(db);
        _recyclerView.SetAdapter(_categoryAdapter);
        _categoryAdapter.SubmitList(db, categories);
        _recyclerView.Visibility = categories.Count > 0 ? ViewStates.Visible : ViewStates.Gone;
        _emptyState.Visibility = categories.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
        return;
      }

      if (_activeTab == VaultTab.Folders)
      {
        _selectionBar.Visibility = ViewStates.Gone;
        PwGroup folder = _currentFolder ?? db.Root;
        bool isRoot = folder.ParentGroup == null;
        _filterBar.Visibility = !isRoot ? ViewStates.Visible : ViewStates.Gone;
        _filterLabel.Text = BuildFolderPath(folder);

        var rows = new List<ModernFolderRowItem>();
        foreach (PwGroup sub in folder.Groups.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
          rows.Add(new ModernFolderRowItem { Group = sub });
        }
        var summaryMap = _allCachedItems.ToDictionary(i => i.Entry.Uuid, i => i);
        foreach (PwEntry entry in folder.Entries.OrderBy(e => e.Strings.ReadSafe(PwDefs.TitleField), StringComparer.OrdinalIgnoreCase))
        {
          if (summaryMap.TryGetValue(entry.Uuid, out var rowItem))
            rows.Add(new ModernFolderRowItem { Entry = rowItem });
        }

        _recyclerView.SetAdapter(_folderAdapter);
        _folderAdapter.SubmitList(db, rows, compact, maskNotes, _selectedDetailUuid);
        bool hasAny = rows.Count > 0;
        _recyclerView.Visibility = hasAny ? ViewStates.Visible : ViewStates.Gone;
        _emptyState.Visibility = hasAny ? ViewStates.Gone : ViewStates.Visible;
        if (!hasAny)
        {
          _emptyTitle.Text = GetString(Resource.String.modern_no_items);
          _emptySubtitle.Text = GetString(Resource.String.modern_no_items_hint);
        }
        return;
      }

      // VaultTab.Items
      UpdateFilterBarForItems();
      var summaryLookup = _allCachedItems.ToDictionary(i => i.Summary.UuidHex, i => i, StringComparer.OrdinalIgnoreCase);
      var filteredSummaries = ModernVaultFilterEngine.FilterAndSort(
          _allCachedItems.Select(i => i.Summary),
          _filter);

      var finalRows = new List<ModernEntryRowItem>();
      DateTime nowUtc = DateTime.UtcNow;
      DateTime expiringCutoffUtc = nowUtc.AddDays(30);
      foreach (var summary in filteredSummaries)
      {
        if (!summaryLookup.TryGetValue(summary.UuidHex, out var row))
          continue;

        if (_extraHealthMode == ExtraHealthFilterMode.Reused)
        {
          string pwd = row.Entry.Strings.ReadSafe(PwDefs.PasswordField);
          if (string.IsNullOrEmpty(pwd) || pwd.StartsWith("{REF:", StringComparison.OrdinalIgnoreCase))
            continue;
          if (!_reusedDigests.Contains(PasswordHealthEvaluator.ComputeDigestKey(pwd)))
            continue;
        }
        else if (_extraHealthMode == ExtraHealthFilterMode.ExpiringSoon)
        {
          if (!row.Entry.Expires || row.Entry.ExpiryTime.ToUniversalTime() <= nowUtc || row.Entry.ExpiryTime.ToUniversalTime() > expiringCutoffUtc)
            continue;
        }

        finalRows.Add(row);
      }

      _recyclerView.SetAdapter(_entryAdapter);
      _entryAdapter.SubmitList(db, finalRows, compact, maskNotes, _selectedDetailUuid);
      UpdateSelectionBanner();
      _recyclerView.Visibility = finalRows.Count > 0 ? ViewStates.Visible : ViewStates.Gone;
      _emptyState.Visibility = finalRows.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
      if (finalRows.Count == 0)
      {
        _emptyTitle.Text = GetString(Resource.String.modern_no_items);
        _emptySubtitle.Text = GetString(Resource.String.modern_no_items_hint);
      }
    }

    private void UpdateFilterBarForItems()
    {
      if (_filter.Kind == ModernFilterKind.AllItems && _extraHealthMode == ExtraHealthFilterMode.None)
      {
        _filterBar.Visibility = ViewStates.Gone;
        return;
      }

      _filterBar.Visibility = ViewStates.Visible;
      if (_extraHealthMode == ExtraHealthFilterMode.Reused)
        _filterLabel.Text = "Reused Passwords";
      else if (_extraHealthMode == ExtraHealthFilterMode.ExpiringSoon)
        _filterLabel.Text = "Expiring Within 30 Days";
      else
      {
        _filterLabel.Text = _filter.Kind switch
        {
          ModernFilterKind.Favorites => "Favorites",
          ModernFilterKind.LoginItems => "Logins",
          ModernFilterKind.OneTimePasswords => "Two-Factor (2FA)",
          ModernFilterKind.Passkeys => "Passkeys",
          ModernFilterKind.WeakPasswords => "Weak Passwords",
          ModernFilterKind.Expired => "Expired",
          ModernFilterKind.RecycleBin => "Recycle Bin",
          ModernFilterKind.Template => _filter.TemplateIdOrName ?? "Template",
          ModernFilterKind.Tag => $"Tag: {_filter.TagName}",
          _ => GetString(Resource.String.modern_tab_all_items)
        };
      }
    }

    private List<ModernCategoryRowItem> BuildCategories(Database db)
    {
      var active = _allCachedItems.Where(i => !i.Summary.IsTemplateDefinition && !i.Summary.IsRecycled).Select(i => i.Summary).ToList();
      var recycled = _allCachedItems.Count(i => !i.Summary.IsTemplateDefinition && i.Summary.IsRecycled);

      var result = new List<ModernCategoryRowItem>
      {
        new ModernCategoryRowItem
        {
          SectionHeader = "Vault",
          Title = GetString(Resource.String.modern_tab_all_items),
          Count = active.Count,
          DrawableResId = Resource.Drawable.ic_modern_items_24,
          FilterKind = ModernFilterKind.AllItems
        },
        new ModernCategoryRowItem
        {
          Title = "Favorites",
          Count = active.Count(s => s.IsFavorite),
          DrawableResId = Resource.Drawable.baseline_favorite_24,
          FilterKind = ModernFilterKind.Favorites
        },
        new ModernCategoryRowItem
        {
          Title = "Logins",
          Count = active.Count(s => string.IsNullOrEmpty(s.TemplateName) && string.IsNullOrEmpty(s.TemplateId)),
          DrawableResId = Resource.Drawable.baseline_vpn_key_24,
          FilterKind = ModernFilterKind.LoginItems
        },
        new ModernCategoryRowItem
        {
          Title = "Two-Factor (2FA)",
          Count = active.Count(s => s.HasTotp),
          DrawableResId = Resource.Drawable.baseline_schedule_24,
          FilterKind = ModernFilterKind.OneTimePasswords
        },
        new ModernCategoryRowItem
        {
          Title = "Passkeys",
          Count = active.Count(s => s.HasPasskey),
          DrawableResId = Resource.Drawable.baseline_fingerprint_24,
          FilterKind = ModernFilterKind.Passkeys
        },
        new ModernCategoryRowItem
        {
          Title = "Weak Passwords",
          Count = active.Count(s => s.IsWeak),
          DrawableResId = Resource.Drawable.ic_modern_tools_24,
          FilterKind = ModernFilterKind.WeakPasswords
        },
        new ModernCategoryRowItem
        {
          Title = "Expired",
          Count = active.Count(s => s.IsExpired),
          DrawableResId = Resource.Drawable.baseline_edit_calendar_24,
          FilterKind = ModernFilterKind.Expired
        }
      };

      if (recycled > 0)
      {
        result.Add(new ModernCategoryRowItem
        {
          Title = "Recycle Bin",
          Count = recycled,
          DrawableResId = Resource.Drawable.baseline_delete_24,
          FilterKind = ModernFilterKind.RecycleBin
        });
      }

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      for (int i = 0; i < templates.Count; i++)
      {
        var t = templates[i];
        int matchCount = active.Count(s => ModernVaultFilterEngine.MatchesTemplateFilter(s, t.IsBuiltIn ? t.Name : t.Id));
        result.Add(new ModernCategoryRowItem
        {
          SectionHeader = i == 0 ? "Categories & Templates" : null,
          Title = t.Name,
          Count = matchCount,
          KeePassIconNumber = t.IconNumber,
          CustomIconUuid = t.CustomIconUuidBytes != null ? new PwUuid(t.CustomIconUuidBytes) : PwUuid.Zero,
          FilterKind = ModernFilterKind.Template,
          TemplateIdOrName = t.IsBuiltIn ? t.Name : t.Id
        });
      }

      var tagCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
      foreach (var s in active)
      {
        foreach (string tag in s.Tags)
        {
          if (string.IsNullOrWhiteSpace(tag) || string.Equals(tag, ModernVaultFilterEngine.FavoriteTag, StringComparison.OrdinalIgnoreCase))
            continue;
          tagCounts[tag] = tagCounts.TryGetValue(tag, out int c) ? c + 1 : 1;
        }
      }

      var sortedTags = tagCounts.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
      for (int i = 0; i < sortedTags.Count; i++)
      {
        result.Add(new ModernCategoryRowItem
        {
          SectionHeader = i == 0 ? "Tags" : null,
          Title = sortedTags[i].Key,
          Count = sortedTags[i].Value,
          DrawableResId = Resource.Drawable.baseline_label_24,
          FilterKind = ModernFilterKind.Tag,
          TagName = sortedTags[i].Key
        });
      }

      return result;
    }

    private void OnCategorySelected(ModernCategoryRowItem cat)
    {
      _extraHealthMode = ExtraHealthFilterMode.None;
      _filter.Kind = cat.FilterKind;
      _filter.TemplateIdOrName = cat.TemplateIdOrName;
      _filter.TagName = cat.TagName;
      _activeTab = VaultTab.Items;
      SyncNavSelection();
      RenderActiveTab();
    }

    private void RenderHealthMetrics()
    {
      _healthContainer.RemoveAllViews();
      AddHealthMetricRow("Weak or Poor Passwords", _weakCount, _weakCount > 0, () => ApplyHealthFilter(ModernFilterKind.WeakPasswords, ExtraHealthFilterMode.None));
      AddHealthMetricRow("Reused Passwords", _reusedCount, _reusedCount > 0, () => ApplyHealthFilter(ModernFilterKind.AllItems, ExtraHealthFilterMode.Reused));
      AddHealthMetricRow("Expired Items", _expiredCount, _expiredCount > 0, () => ApplyHealthFilter(ModernFilterKind.Expired, ExtraHealthFilterMode.None));
      AddHealthMetricRow("Expiring Within 30 Days", _expiringSoonCount, _expiringSoonCount > 0, () => ApplyHealthFilter(ModernFilterKind.AllItems, ExtraHealthFilterMode.ExpiringSoon));
      AddHealthMetricRow("Items with 2FA / TOTP", _totpCount, false, () => ApplyHealthFilter(ModernFilterKind.OneTimePasswords, ExtraHealthFilterMode.None));
      AddHealthMetricRow("Passkeys", _passkeyCount, false, () => ApplyHealthFilter(ModernFilterKind.Passkeys, ExtraHealthFilterMode.None));
    }

    private void AddHealthMetricRow(string label, int count, bool highlightDanger, Action onClick)
    {
      var row = new LinearLayout(this)
      {
        Orientation = Orientation.Horizontal,
        Clickable = true,
        Focusable = true
      };
      row.SetGravity(GravityFlags.CenterVertical);
      int padV = (int)Util.convertDpToPixel(10, this);
      row.SetPadding(0, padV, 0, padV);

      var titleView = new TextView(this)
      {
        Text = label,
        TextSize = 14f
      };
      titleView.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_text_primary)));
      row.AddView(titleView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var countPill = new TextView(this)
      {
        Text = count.ToString(),
        TextSize = 12f
      };
      countPill.SetTypeface(null, TypefaceStyle.Bold);
      countPill.SetBackgroundResource(highlightDanger ? Resource.Drawable.modern_danger_banner_bg : Resource.Drawable.modern_pill_bg);
      countPill.SetTextColor(new Color(ContextCompat.GetColor(this, highlightDanger ? Resource.Color.modern_danger : Resource.Color.modern_on_accent_soft)));
      int pillH = (int)Util.convertDpToPixel(10, this);
      int pillV = (int)Util.convertDpToPixel(3, this);
      countPill.SetPadding(pillH, pillV, pillH, pillV);
      row.AddView(countPill);

      row.Click += (s, e) => onClick();
      _healthContainer.AddView(row);
    }

    private void ApplyHealthFilter(ModernFilterKind kind, ExtraHealthFilterMode extraMode)
    {
      _extraHealthMode = extraMode;
      _filter.Kind = kind;
      _filter.TemplateIdOrName = null;
      _filter.TagName = null;
      _activeTab = VaultTab.Items;
      SyncNavSelection();
      RenderActiveTab();
    }

    private void ClearItemFilter()
    {
      _extraHealthMode = ExtraHealthFilterMode.None;
      _filter.Kind = ModernFilterKind.AllItems;
      _filter.TemplateIdOrName = null;
      _filter.TagName = null;
      RenderActiveTab();
    }

    private void HandleFilterBackClick()
    {
      if (_activeTab == VaultTab.Folders && _currentFolder?.ParentGroup != null)
      {
        _currentFolder = _currentFolder.ParentGroup;
        RenderActiveTab();
      }
      else
      {
        ClearItemFilter();
      }
    }

    private void HandleBackNavigation()
    {
      if (_entryAdapter.IsSelectionMode)
      {
        _entryAdapter.ClearSelection();
        UpdateSelectionBanner();
        return;
      }

      if (_activeTab == VaultTab.Folders && _currentFolder?.ParentGroup != null)
      {
        _currentFolder = _currentFolder.ParentGroup;
        RenderActiveTab();
        return;
      }

      if (!string.IsNullOrEmpty(_searchInput.Text))
      {
        _searchInput.Text = string.Empty;
        _filter.Query = string.Empty;
        RenderActiveTab();
        return;
      }

      if (_filter.Kind != ModernFilterKind.AllItems || _extraHealthMode != ExtraHealthFilterMode.None)
      {
        ClearItemFilter();
        return;
      }

      if (_activeTab != VaultTab.Items)
      {
        _activeTab = VaultTab.Items;
        SyncNavSelection();
        RenderActiveTab();
        return;
      }

      AppTask.SetActivityResult(this, KeePass.ExitNormal);
      Finish();
    }

    private void SyncNavSelection()
    {
      if (_navBar == null)
        return;

      int itemId = _activeTab switch
      {
        VaultTab.Categories => Resource.Id.nav_modern_categories,
        VaultTab.Folders => Resource.Id.nav_modern_folders,
        VaultTab.Tools => Resource.Id.nav_modern_tools,
        _ => Resource.Id.nav_modern_items
      };
      _suppressNavEvents = true;
      _navBar.SelectedItemId = itemId;
      _suppressNavEvents = false;
    }

    private void OnEntryTapped(ModernEntryRowItem item, int pos)
    {
      if (_entryAdapter.IsSelectionMode && _activeTab == VaultTab.Items)
      {
        _entryAdapter.ToggleSelection(item.Entry.Uuid);
        UpdateSelectionBanner();
        return;
      }

      bool isTabletTwoPane = _detailPaneContainer != null && AppTask is NullTask;
      if (isTabletTwoPane)
      {
        _selectedDetailUuid = item.Entry.Uuid;
        _detailSecretRevealed = false;
        _entryAdapter.SetActiveEntry(_selectedDetailUuid);
        PopulateTabletSummaryDetailPane(item.Entry);
        return;
      }

      EntryActivity.Launch(this, item.Entry, pos, AppTask);
    }

    private void RefreshTabletDetailPaneIfSelected()
    {
      if (_detailPaneContainer == null || _selectedDetailUuid == null)
        return;

      var db = App.Kp2a.CurrentDb;
      if (db != null && db.EntriesById.TryGetValue(_selectedDetailUuid, out var entry))
      {
        PopulateTabletSummaryDetailPane(entry);
      }
      else
      {
        _selectedDetailUuid = null;
        if (_detailEmptyView != null) _detailEmptyView.Visibility = ViewStates.Visible;
        if (_detailScrollView != null) _detailScrollView.Visibility = ViewStates.Gone;
      }
    }

    private void PopulateTabletSummaryDetailPane(PwEntry entry)
    {
      if (_detailHost == null || _detailScrollView == null || _detailEmptyView == null)
        return;

      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      _detailEmptyView.Visibility = ViewStates.Gone;
      _detailScrollView.Visibility = ViewStates.Visible;
      _detailHost.RemoveAllViews();

      var card = new LinearLayout(this) { Orientation = Orientation.Vertical };
      card.SetBackgroundResource(Resource.Drawable.modern_card_bg);
      int pad = (int)Util.convertDpToPixel(18, this);
      card.SetPadding(pad, pad, pad, pad);

      var title = new TextView(this) { Text = entry.Strings.ReadSafe(PwDefs.TitleField), TextSize = 20f };
      title.SetTypeface(null, TypefaceStyle.Bold);
      title.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_text_primary)));
      card.AddView(title);

      AddDetailFieldRow(card, "Username", entry.Strings.ReadSafe(PwDefs.UserNameField), isSecret: false);
      AddDetailFieldRow(card, "Password", entry.Strings.ReadSafe(PwDefs.PasswordField), isSecret: true);
      AddDetailFieldRow(card, "URL", entry.Strings.ReadSafe(PwDefs.UrlField), isSecret: false);
      AddDetailFieldRow(card, "Notes", entry.Strings.ReadSafe(PwDefs.NotesField), isSecret: false);

      var openFullBtn = new Button(this) { Text = "Open Full Item View" };
      openFullBtn.SetBackgroundColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_accent_primary)));
      openFullBtn.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_on_accent)));
      var btnLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
      {
        TopMargin = (int)Util.convertDpToPixel(14, this)
      };
      openFullBtn.Click += (s, e) => EntryActivity.Launch(this, entry, 0, AppTask);
      card.AddView(openFullBtn, btnLp);

      _detailHost.AddView(card);
    }

    private void AddDetailFieldRow(LinearLayout parent, string label, string value, bool isSecret)
    {
      if (string.IsNullOrWhiteSpace(value))
        return;

      int top = (int)Util.convertDpToPixel(12, this);
      var lbl = new TextView(this) { Text = label, TextSize = 12f };
      lbl.SetTypeface(null, TypefaceStyle.Bold);
      lbl.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_text_secondary)));
      parent.AddView(lbl, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { TopMargin = top });

      var row = new LinearLayout(this) { Orientation = Orientation.Horizontal };
      row.SetGravity(GravityFlags.CenterVertical);

      var valView = new TextView(this)
      {
        Text = (isSecret && !_detailSecretRevealed) ? "••••••••••••" : value,
        TextSize = 14f,
        Typeface = Typeface.Monospace
      };
      valView.SetTextIsSelectable(!isSecret || _detailSecretRevealed);
      valView.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_text_primary)));
      row.AddView(valView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      if (isSecret)
      {
        var revBtn = new Button(this) { Text = _detailSecretRevealed ? GetString(Resource.String.modern_hide) : GetString(Resource.String.modern_reveal) };
        revBtn.Click += (s, e) =>
        {
          _detailSecretRevealed = !_detailSecretRevealed;
          valView.Text = _detailSecretRevealed ? value : "••••••••••••";
          valView.SetTextIsSelectable(_detailSecretRevealed);
          revBtn.Text = _detailSecretRevealed ? GetString(Resource.String.modern_hide) : GetString(Resource.String.modern_reveal);
        };
        row.AddView(revBtn);
      }

      var copyBtn = new Button(this) { Text = GetString(Resource.String.modern_copy) };
      copyBtn.Click += (s, e) =>
      {
        CopyToClipboardService.CopyValueToClipboardWithTimeout(this, value, isSecret);
        App.Kp2a.ShowMessage(this, $"{label} copied", MessageSeverity.Info);
      };
      row.AddView(copyBtn);

      parent.AddView(row, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
    }

    private void ShowEntryContextMenu(ModernEntryRowItem item, View anchor)
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var popup = new PopupMenu(this, anchor);
      const int IdCopyUser = 1;
      const int IdCopyPass = 2;
      const int IdCopyTotp = 3;
      const int IdOpenUrl = 4;
      const int IdEdit = 5;
      const int IdMove = 6;
      const int IdDelete = 7;

      if (!string.IsNullOrEmpty(item.Summary.Username))
        popup.Menu.Add(0, IdCopyUser, 0, Resource.String.copy_username);
      if (!string.IsNullOrEmpty(item.Entry.Strings.ReadSafe(PwDefs.PasswordField)))
        popup.Menu.Add(0, IdCopyPass, 1, Resource.String.copy_password);
      if (item.Summary.HasTotp)
        popup.Menu.Add(0, IdCopyTotp, 2, "Copy 2FA Code");
      if (!string.IsNullOrWhiteSpace(item.Summary.Url))
        popup.Menu.Add(0, IdOpenUrl, 3, Resource.String.menu_url);
      if (db.CanWrite)
      {
        popup.Menu.Add(0, IdEdit, 4, Resource.String.edit_entry);
        popup.Menu.Add(0, IdMove, 5, Resource.String.menu_move);
        popup.Menu.Add(0, IdDelete, 6, Resource.String.menu_delete);
      }

      popup.MenuItemClick += (s, args) =>
      {
        switch (args.Item.ItemId)
        {
          case IdCopyUser:
            CopyToClipboardService.CopyValueToClipboardWithTimeout(this, item.Summary.Username, false);
            break;
          case IdCopyPass:
            CopyToClipboardService.CopyValueToClipboardWithTimeout(this, item.Entry.Strings.ReadSafe(PwDefs.PasswordField), true);
            break;
          case IdCopyTotp:
            var output = new PwEntryOutput(item.Entry, db);
            var totp = new Kp2aTotp().TryGetTotpData(output);
            if (totp != null && totp.IsTotpEntry)
            {
              string code = new TOTPProvider(totp).GenerateByByte(totp.TotpSecret);
              CopyToClipboardService.CopyValueToClipboardWithTimeout(this, code, true);
              App.Kp2a.ShowMessage(this, GetString(Resource.String.TotpCopiedToClipboard), MessageSeverity.Info);
            }
            break;
          case IdOpenUrl:
            Util.GotoUrl(this, item.Summary.Url);
            break;
          case IdEdit:
            EntryEditActivity.Launch(this, item.Entry, new NullTask());
            break;
          case IdMove:
            AppTask = new MoveElementsTask { Uuids = new List<PwUuid> { item.Entry.Uuid } };
            _activeTab = VaultTab.Folders;
            SyncNavSelection();
            UpdateTaskBanner();
            RenderActiveTab();
            break;
          case IdDelete:
            new DeleteMultipleItemsFromOneDatabase(
                this,
                db,
                new List<IStructureItem> { item.Entry },
                new ActionOnOperationFinished(App.Kp2a, (ok, msg, ctx) => RunOnUiThread(RebuildVaultData)),
                App.Kp2a).Start();
            break;
        }
      };
      popup.Show();
    }

    private void ShowFolderContextMenu(PwGroup group, View anchor)
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || !db.CanWrite)
        return;

      var popup = new PopupMenu(this, anchor);
      popup.Menu.Add(0, 1, 0, Resource.String.menu_edit);
      popup.Menu.Add(0, 2, 1, Resource.String.menu_move);
      popup.Menu.Add(0, 3, 2, Resource.String.menu_delete);
      popup.MenuItemClick += (s, args) =>
      {
        if (args.Item.ItemId == 1)
          GroupEditActivity.Launch(this, group.ParentGroup ?? db.Root, group);
        else if (args.Item.ItemId == 2)
        {
          AppTask = new MoveElementsTask { Uuids = new List<PwUuid> { group.Uuid } };
          UpdateTaskBanner();
        }
        else if (args.Item.ItemId == 3)
        {
          new DeleteMultipleItemsFromOneDatabase(
              this,
              db,
              new List<IStructureItem> { group },
              new ActionOnOperationFinished(App.Kp2a, (ok, msg, ctx) => RunOnUiThread(RebuildVaultData)),
              App.Kp2a).Start();
        }
      };
      popup.Show();
    }

    private void ShowCreateItemDialog()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || !db.CanWrite)
      {
        App.Kp2a.ShowMessage(this, GetString(Resource.String.FileReadOnlyMessagePre), MessageSeverity.Warning);
        return;
      }

      PwGroup targetGroup = (_activeTab == VaultTab.Folders && _currentFolder != null)
          ? _currentFolder
          : db.Root;

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      var labels = new List<string> { "Login (Standard)" };
      foreach (var t in templates)
        labels.Add(t.Name + (t.IsBuiltIn ? " (Built-in)" : ""));
      if (_activeTab == VaultTab.Folders)
        labels.Add(GetString(Resource.String.add_group));

      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_choose_template)
          .SetItems(labels.ToArray(), (s, args) =>
          {
            int idx = args.Which;
            if (idx == 0)
            {
              EntryEditActivity.Launch(this, targetGroup, PwUuid.Zero, AppTask);
            }
            else if (idx <= templates.Count)
            {
              var chosen = templates[idx - 1];
              if (chosen.EntryUuidBytes != null)
              {
                EntryEditActivity.Launch(this, targetGroup, new PwUuid(chosen.EntryUuidBytes), AppTask);
              }
              else if (chosen.IsBuiltIn)
              {
                var mat = ModernTemplateDbAdapter.MaterializeBuiltInTemplateInMemory(db, App.Kp2a, chosen.Id, out string? err);
                if (mat != null)
                  EntryEditActivity.Launch(this, targetGroup, mat.Uuid, AppTask);
                else
                  App.Kp2a.ShowMessage(this, err ?? "Failed to create template", MessageSeverity.Error);
              }
            }
            else
            {
              GroupEditActivity.Launch(this, targetGroup);
            }
          })
          .Show();
    }

    private void ShowTemplatesOverviewDialog()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      var labels = templates.Select(t => $"{t.Name} ({t.Fields.Count} fields)").ToArray();
      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_templates_title)
          .SetItems(labels, (s, args) =>
          {
            var chosen = templates[args.Which];
            if (!db.CanWrite)
              return;
            PwGroup targetGroup = _currentFolder ?? db.Root;
            if (chosen.EntryUuidBytes != null)
              EntryEditActivity.Launch(this, targetGroup, new PwUuid(chosen.EntryUuidBytes), new NullTask());
            else if (chosen.IsBuiltIn)
            {
              var mat = ModernTemplateDbAdapter.MaterializeBuiltInTemplateInMemory(db, App.Kp2a, chosen.Id, out _);
              if (mat != null)
                EntryEditActivity.Launch(this, targetGroup, mat.Uuid, new NullTask());
            }
          })
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })
          .Show();
    }

    private void ShowVaultSwitcherDialog()
    {
      var dbs = App.Kp2a.OpenDatabases.ToList();
      var labels = dbs.Select(d =>
      {
        string name = string.IsNullOrWhiteSpace(d.KpDatabase.Name)
            ? App.Kp2a.GetFileStorage(d.Ioc).GetDisplayName(d.Ioc)
            : d.KpDatabase.Name;
        return d == App.Kp2a.CurrentDb ? $"● {name}" : name;
      }).ToList();
      labels.Add(GetString(Resource.String.open_other_db));

      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_databases_title)
          .SetItems(labels.ToArray(), (s, args) =>
          {
            if (args.Which < dbs.Count)
            {
              var chosen = dbs[args.Which];
              App.Kp2a.CurrentDb = chosen;
              _ioc = chosen.Ioc;
              _currentFolder = chosen.Root;
              _selectedDetailUuid = null;
              _entryAdapter.ClearSelection();
              RebuildVaultData();
            }
            else
            {
              AppTask.SetActivityResult(this, KeePass.ExitLoadAnotherDb);
              Finish();
            }
          })
          .Show();
    }

    private void ShowOverflowMenu(View anchor)
    {
      var popup = new PopupMenu(this, anchor);
      const int IdSort = 1;
      const int IdCompact = 2;
      const int IdTemplates = 3;
      const int IdDbSettings = 4;
      const int IdAppSettings = 5;
      const int IdClassic = 6;
      const int IdDonate = 7;

      popup.Menu.Add(0, IdSort, 0, Resource.String.sort_menu);
      var compactItem = popup.Menu.Add(0, IdCompact, 1, Resource.String.modern_compact_mode_title);
      compactItem?.SetCheckable(true);
      compactItem?.SetChecked(UiInterfacePreference.IsCompactMode(this));
      popup.Menu.Add(0, IdTemplates, 2, Resource.String.modern_manage_templates);
      popup.Menu.Add(0, IdDbSettings, 3, Resource.String.modern_database_settings);
      popup.Menu.Add(0, IdAppSettings, 4, Resource.String.menu_app_settings);
      popup.Menu.Add(0, IdClassic, 5, Resource.String.switch_to_classic_ui);
      if (Util.ShowDonateOption(this))
        popup.Menu.Add(0, IdDonate, 6, Resource.String.menu_donate);

      popup.MenuItemClick += (s, args) =>
      {
        switch (args.Item.ItemId)
        {
          case IdSort:
            ShowSortDialog();
            break;
          case IdCompact:
            UiInterfacePreference.SetCompactMode(this, !UiInterfacePreference.IsCompactMode(this));
            RenderActiveTab();
            break;
          case IdTemplates:
            ShowTemplatesOverviewDialog();
            break;
          case IdDbSettings:
            DatabaseSettingsActivity.Launch(this);
            break;
          case IdAppSettings:
            AppSettingsActivity.Launch(this);
            break;
          case IdClassic:
            SwitchToClassicUi();
            break;
          case IdDonate:
            Util.StartDonation(this);
            break;
        }
      };
      popup.Show();
    }

    private void ShowSortDialog()
    {
      string[] names = { "Title (A–Z)", "Title (Z–A)", "Last Modified", "Created", "Folder (A–Z)" };
      ModernSortOrder[] orders =
      {
        ModernSortOrder.TitleAsc,
        ModernSortOrder.TitleDesc,
        ModernSortOrder.ModifiedDesc,
        ModernSortOrder.CreatedDesc,
        ModernSortOrder.FolderAsc
      };
      int checkedIdx = Array.IndexOf(orders, _filter.SortOrder);
      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.sort_menu)
          .SetSingleChoiceItems(names, Math.Max(0, checkedIdx), (s, args) =>
          {
            _filter.SortOrder = orders[args.Which];
            RenderActiveTab();
            ((Dialog?)s)?.Dismiss();
          })
          .Show();
    }

    private void SyncCurrentVault()
    {
      if (App.Kp2a.CurrentDb != null)
        new SyncUtil(this).StartSynchronizeDatabase(App.Kp2a.CurrentDb, true);
    }

    private void LockVault()
    {
      App.Kp2a.Lock();
      Finish();
    }

    private void SwitchToClassicUi()
    {
      UiInterfacePreference.SetModern(this, false);
      GroupActivity.LaunchClassic(this, _currentFolder ?? App.Kp2a.CurrentDb?.Root, AppTask, new ActivityLaunchModeSimple());
      Finish();
    }

    private void CancelAppTask()
    {
      if (AppTask is MoveElementsTask)
      {
        AppTask = new NullTask();
        UpdateTaskBanner();
      }
      else
      {
        SetResult(Result.Canceled);
        Finish();
      }
    }

    private void ExecutePrimaryAppTaskAction()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || _currentFolder == null || !(AppTask is MoveElementsTask moveTask))
        return;

      var elementsToMove = moveTask.Uuids
          .Select(uuid => App.Kp2a.FindStructureItem(uuid))
          .Where(item => item != null)
          .ToList();

      var moveOp = new MoveElements(elementsToMove, _currentFolder, App.Kp2a,
          new ActionOnOperationFinished(App.Kp2a, (success, message, context) =>
          {
            RunOnUiThread(() =>
            {
              AppTask = new NullTask();
              UpdateTaskBanner();
              RebuildVaultData();
              if (!string.IsNullOrEmpty(message))
                App.Kp2a.ShowMessage(this, message, success ? MessageSeverity.Info : MessageSeverity.Error);
            });
          }));
      new BlockingOperationStarter(App.Kp2a, moveOp).Run();
    }

    private void StartMoveForSelected()
    {
      var entries = _entryAdapter.GetSelectedEntries();
      if (entries.Count == 0)
        return;

      _entryAdapter.ClearSelection();
      AppTask = new MoveElementsTask { Uuids = entries.Select(e => e.Uuid).ToList() };
      _activeTab = VaultTab.Folders;
      SyncNavSelection();
      UpdateSelectionBanner();
      UpdateTaskBanner();
      RenderActiveTab();
    }

    private void DeleteSelectedEntries()
    {
      var db = App.Kp2a.CurrentDb;
      var entries = _entryAdapter.GetSelectedEntries().Cast<IStructureItem>().ToList();
      if (db == null || entries.Count == 0)
        return;

      new DeleteMultipleItemsFromOneDatabase(
          this,
          db,
          entries,
          new ActionOnOperationFinished(App.Kp2a, (success, message, context) =>
          {
            RunOnUiThread(() =>
            {
              _entryAdapter.ClearSelection();
              RebuildVaultData();
            });
          }),
          App.Kp2a).Start();
    }

    private static string BuildFolderPath(PwGroup group)
    {
      var parts = new List<string>();
      var curr = group;
      while (curr != null)
      {
        if (!string.IsNullOrEmpty(curr.Name))
          parts.Add(curr.Name);
        curr = curr.ParentGroup;
      }
      parts.Reverse();
      return parts.Count == 0 ? "Root" : string.Join(" / ", parts);
    }
  }
}
