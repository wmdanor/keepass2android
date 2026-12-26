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
using System.Threading;
using System.Threading.Tasks;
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
    private const string StateItemsChipKindKey = "modern_items_chip_kind";
    private const string StateItemsChipTemplateKey = "modern_items_chip_template";
    private const string StateBrowseDrillKindKey = "modern_browse_drill_kind";
    private const string StateBrowseFilterKindKey = "modern_browse_filter_kind";
    private const string StateBrowseTemplateKey = "modern_browse_template";
    private const string StateBrowseTagKey = "modern_browse_tag";
    private const string StateBrowseExtraModeKey = "modern_browse_extra_mode";
    private const string StateFolderUuidKey = "modern_folder_uuid";
    private const string StateQueryKey = "modern_query";
    private const long DoubleTapThresholdMs = 650;

    private enum VaultTab
    {
      Items = 0,
      Browse = 1,
      Tools = 2
    }

    private enum BrowseDrillKind
    {
      Root = 0,
      Filter = 1,
      Folder = 2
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
    private string _searchQuery = string.Empty;
    private ModernSortOrder _sortOrder = ModernSortOrderSetting.Default;

    private ModernFilterKind _itemsChipKind = ModernFilterKind.AllItems;
    private string? _itemsChipTemplateIdOrName;
    private long _lastItemsTabTapMs;
    private long _lastBrowseTabTapMs;

    private BrowseDrillKind _browseDrillKind = BrowseDrillKind.Root;
    private ModernFilterKind _browseFilterKind = ModernFilterKind.AllItems;
    private string? _browseTemplateIdOrName;
    private string? _browseTagName;
    private ExtraHealthFilterMode _browseExtraHealthMode = ExtraHealthFilterMode.None;
    private PwGroup? _currentFolder;
    private PwUuid? _selectedDetailUuid;
    private ModernEntryDetailRenderer? _tabletDetailRenderer;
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
    private View _itemsChipScroll = null!;
    private LinearLayout _itemsChipRow = null!;
    private View _filterBar = null!;
    private TextView _filterLabel = null!;
    private TextView _filterCountBadge = null!;
    private ImageButton _filterBackBtn = null!;
    private Button _browseNewSubfolderBtn = null!;
    private View _taskBanner = null!;
    private TextView _taskMessage = null!;
    private Button _taskPrimaryBtn = null!;
    private View _selectionBar = null!;
    private TextView _selectionCount = null!;
    private FloatingActionButton _fabAdd = null!;
    private TextView _vaultTitle = null!;
    private TextView _vaultBadge = null!;
    private View _syncButton = null!;
    private ImageView _syncIcon = null!;
    private View _syncBadge = null!;
    private Android.Animation.ObjectAnimator? _syncAnimator;
    private ModernSyncState _lastRenderedSyncState = ModernSyncState.Idle;
    private ModernSyncAwareProgressUi? _quietProgressUi;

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

    // In-app GitHub Releases updater views & state (Net edition only)
    private View? _updateBanner;
    private TextView? _updateBannerText;
    private View? _toolsUpdatesCard;
    private TextView? _toolsUpdatesSubtitle;
    private CheckBox? _chkToolsAutoCheckUpdates;
    private ModernReleaseCatalog? _cachedUpdateCatalog;
    private ModernReleaseInfo? _bannerStableRelease;
    private CancellationTokenSource? _autoUpdateCheckCts;
    private bool _suppressAutoCheckToggle;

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

    public IProgressUi? ProgressUi
    {
      get
      {
        var container = FindViewById<BackgroundOperationContainer>(Resource.Id.background_ops_container);
        if (container == null)
          return null;
        return _quietProgressUi ??= new ModernSyncAwareProgressUi(this, container);
      }
    }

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

      _sortOrder = UiInterfacePreference.GetSortOrder(this);

      if (savedInstanceState != null)
      {
        AppTask = AppTask.GetTaskInOnCreate(savedInstanceState, Intent);
        int savedTab = savedInstanceState.GetInt(StateTabKey, 0);
        _activeTab = Enum.IsDefined(typeof(VaultTab), savedTab) ? (VaultTab)savedTab : VaultTab.Items;
        _itemsChipKind = (ModernFilterKind)savedInstanceState.GetInt(StateItemsChipKindKey, 0);
        _itemsChipTemplateIdOrName = savedInstanceState.GetString(StateItemsChipTemplateKey);
        int savedDrill = savedInstanceState.GetInt(StateBrowseDrillKindKey, 0);
        _browseDrillKind = Enum.IsDefined(typeof(BrowseDrillKind), savedDrill) ? (BrowseDrillKind)savedDrill : BrowseDrillKind.Root;
        _browseFilterKind = (ModernFilterKind)savedInstanceState.GetInt(StateBrowseFilterKindKey, 0);
        _browseTemplateIdOrName = savedInstanceState.GetString(StateBrowseTemplateKey);
        _browseTagName = savedInstanceState.GetString(StateBrowseTagKey);
        _browseExtraHealthMode = (ExtraHealthFilterMode)savedInstanceState.GetInt(StateBrowseExtraModeKey, 0);
        _searchQuery = savedInstanceState.GetString(StateQueryKey) ?? string.Empty;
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
          _searchQuery = initialQuery;
        if (!string.IsNullOrEmpty(groupHex) && !_currentFolder.Equals(App.Kp2a.CurrentDb.Root))
        {
          _activeTab = VaultTab.Browse;
          _browseDrillKind = BrowseDrillKind.Folder;
        }
      }

      if (AppTask is MoveElementsTask)
      {
        _activeTab = VaultTab.Browse;
        _browseDrillKind = BrowseDrillKind.Folder;
      }

      BindViews();
      SetupInsets();
      SetupListeners();
      InitializeGeneratorUi();
      InitializeUpdaterUi();
      RegisterDataReceiver();

      if (!string.IsNullOrEmpty(_searchQuery))
      {
        _searchInput.Text = _searchQuery;
        _searchInput.SetSelection(_searchQuery.Length);
      }

      SyncNavSelection();
      RebuildVaultData();
      MaybeRunAutoStableUpdateCheck();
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
      _itemsChipScroll = FindViewById(Resource.Id.modern_items_chip_scroll)!;
      _itemsChipRow = FindViewById<LinearLayout>(Resource.Id.modern_items_chip_row)!;

      _filterBar = FindViewById(Resource.Id.modern_filter_bar)!;
      _filterLabel = FindViewById<TextView>(Resource.Id.modern_filter_label)!;
      _filterCountBadge = FindViewById<TextView>(Resource.Id.modern_filter_count_badge)!;
      _filterBackBtn = FindViewById<ImageButton>(Resource.Id.btn_filter_back)!;
      _browseNewSubfolderBtn = FindViewById<Button>(Resource.Id.btn_browse_new_subfolder)!;

      _taskBanner = FindViewById(Resource.Id.modern_task_banner)!;
      _taskMessage = FindViewById<TextView>(Resource.Id.modern_task_message)!;
      _taskPrimaryBtn = FindViewById<Button>(Resource.Id.btn_task_primary)!;

      _selectionBar = FindViewById(Resource.Id.modern_selection_bar)!;
      _selectionCount = FindViewById<TextView>(Resource.Id.modern_selection_count)!;
      _fabAdd = FindViewById<FloatingActionButton>(Resource.Id.modern_fab_add)!;

      _vaultTitle = FindViewById<TextView>(Resource.Id.vault_selector_title)!;
      _vaultBadge = FindViewById<TextView>(Resource.Id.vault_status_badge)!;
      _syncButton = FindViewById(Resource.Id.btn_sync_vault)!;
      _syncIcon = FindViewById<ImageView>(Resource.Id.btn_sync_vault_icon)!;
      _syncBadge = FindViewById(Resource.Id.btn_sync_vault_badge)!;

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

      _updateBanner = FindViewById(Resource.Id.modern_update_banner);
      _updateBannerText = FindViewById<TextView>(Resource.Id.modern_update_banner_text);
      _toolsUpdatesCard = FindViewById(Resource.Id.modern_tools_updates_card);
      _toolsUpdatesSubtitle = FindViewById<TextView>(Resource.Id.modern_tools_updates_subtitle);
      _chkToolsAutoCheckUpdates = FindViewById<CheckBox>(Resource.Id.chk_tools_auto_check_updates);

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
      {
        new Util.InsetListener(
            navRail,
            AndroidX.Core.View.WindowInsetsCompat.Type.SystemBars()
                | AndroidX.Core.View.WindowInsetsCompat.Type.DisplayCutout())
        {
          EnablePaddingRight = false
        }.Apply();
        Util.InsetListener.ForBottomElement(_recyclerView).Apply();
        Util.InsetListener.ForBottomElement(_toolsScroll).Apply();
        if (_detailScrollView != null)
        {
          new Util.InsetListener(
              _detailScrollView,
              AndroidX.Core.View.WindowInsetsCompat.Type.SystemBars()
                  | AndroidX.Core.View.WindowInsetsCompat.Type.DisplayCutout()
                  | AndroidX.Core.View.WindowInsetsCompat.Type.Ime())
          {
            EnabledPaddingLeft = false
          }.Apply();
        }
      }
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
          {
            _activeTab = VaultTab.Items;
          }
          else if (id == Resource.Id.nav_modern_browse)
          {
            _activeTab = VaultTab.Browse;
            if (_currentFolder == null && App.Kp2a.CurrentDb != null)
              _currentFolder = App.Kp2a.CurrentDb.Root;
          }
          else if (id == Resource.Id.nav_modern_tools)
          {
            _activeTab = VaultTab.Tools;
            HideSearchKeyboard();
          }

          RenderActiveTab();
          if (id == Resource.Id.nav_modern_items)
            _lastItemsTabTapMs = SystemClock.ElapsedRealtime();
          else if (id == Resource.Id.nav_modern_browse)
            _lastBrowseTabTapMs = SystemClock.ElapsedRealtime();
        };

        _navBar.ItemReselected += (sender, args) =>
        {
          if (_suppressNavEvents)
            return;

          int id = args.Item.ItemId;
          if (id == Resource.Id.nav_modern_items)
          {
            if (_entryAdapter.IsSelectionMode)
            {
              _entryAdapter.ClearSelection();
              UpdateSelectionBanner();
              _lastItemsTabTapMs = SystemClock.ElapsedRealtime();
            }
            else
            {
              HandleScrollOrSearchRetap(ref _lastItemsTabTapMs);
            }
          }
          else if (id == Resource.Id.nav_modern_browse)
          {
            if (_entryAdapter.IsSelectionMode)
            {
              _entryAdapter.ClearSelection();
              UpdateSelectionBanner();
              _lastBrowseTabTapMs = SystemClock.ElapsedRealtime();
            }
            else if (AppTask is MoveElementsTask)
            {
              _currentFolder = App.Kp2a.CurrentDb?.Root;
              _browseDrillKind = BrowseDrillKind.Folder;
              UpdateTaskBanner();
              RenderActiveTab();
              _recyclerView.SmoothScrollToPosition(0);
              _lastBrowseTabTapMs = SystemClock.ElapsedRealtime();
            }
            else if (_browseDrillKind != BrowseDrillKind.Root)
            {
              _browseDrillKind = BrowseDrillKind.Root;
              _browseExtraHealthMode = ExtraHealthFilterMode.None;
              _currentFolder = App.Kp2a.CurrentDb?.Root;
              RenderActiveTab();
              _recyclerView.ScrollToPosition(0);
              _lastBrowseTabTapMs = SystemClock.ElapsedRealtime();
            }
            else
            {
              HandleScrollOrSearchRetap(ref _lastBrowseTabTapMs);
            }
          }
          else if (id == Resource.Id.nav_modern_tools)
          {
            (_toolsScroll as AndroidX.Core.Widget.NestedScrollView)?.SmoothScrollTo(0, 0);
          }
        };
      }

      FindViewById(Resource.Id.vault_selector_btn)!.Click += (s, e) => ShowVaultSwitcherDialog();
      _syncButton.Click += (s, e) => OnSyncIconTapped();
      _syncButton.LongClick += (s, e) =>
      {
        ShowSyncStatusDialog();
        e.Handled = true;
      };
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
        _searchQuery = string.Empty;
        RenderActiveTab();
      };

      _searchInput.TextChanged += (s, e) =>
      {
        string text = _searchInput.Text ?? string.Empty;
        _searchClearBtn.Visibility = string.IsNullOrEmpty(text) ? ViewStates.Gone : ViewStates.Visible;
        _searchQuery = text;
        RenderActiveTab();
      };

      _filterBackBtn.Click += (s, e) => HandleFilterBackClick();
      _browseNewSubfolderBtn.Click += (s, e) =>
      {
        var db = App.Kp2a.CurrentDb;
        if (db != null && db.CanWrite)
          GroupEditActivity.Launch(this, _currentFolder ?? db.Root);
        else
          App.Kp2a.ShowMessage(this, GetString(Resource.String.FileReadOnlyMessagePre), MessageSeverity.Warning);
      };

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
        if (App.Kp2a.CurrentDb?.CanWrite == true && IsEntryAdapterActive())
        {
          _entryAdapter.ToggleSelection(item.Entry.Uuid);
          UpdateSelectionBanner();
        }
      };
      _entryAdapter.MoreClick += (item, anchor) => ShowEntryContextMenu(item, anchor);

      _categoryAdapter.CategoryClick += cat => OnBrowseRowSelected(cat);
      _categoryAdapter.FolderMoreClick += (group, anchor) => ShowFolderContextMenu(group, anchor);

      _folderAdapter.FolderClick += group =>
      {
        _currentFolder = group;
        _browseDrillKind = BrowseDrillKind.Folder;
        UpdateTaskBanner();
        RenderActiveTab();
        _recyclerView.ScrollToPosition(0);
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

      if (FindViewById<TextView>(Resource.Id.modern_tools_version_label) is TextView versionFooter)
      {
        try
        {
          var pkgInfo = PackageManager?.GetPackageInfo(PackageName!, 0);
          if (pkgInfo != null)
          {
            long vCode = Android.OS.Build.VERSION.SdkInt >= Android.OS.BuildVersionCodes.P
                ? pkgInfo.LongVersionCode
                : pkgInfo.VersionCode;
            versionFooter.Text = $"{GetString(AppNames.AppNameResource)} · {pkgInfo.VersionName} (build {vCode})";
          }
        }
        catch (Exception ex)
        {
          Kp2aLog.LogUnexpectedError(ex);
        }
        versionFooter.Click += (s, e) =>
        {
          try
          {
            StartActivity(new Intent(this, typeof(AboutActivity)));
          }
          catch (Exception ex)
          {
            Kp2aLog.LogUnexpectedError(ex);
          }
        };
      }
    }

    private void HandleScrollOrSearchRetap(ref long lastTapMs)
    {
      long nowMs = SystemClock.ElapsedRealtime();
      bool isDoubleTap = nowMs - lastTapMs <= DoubleTapThresholdMs;
      bool isScrolledDown = _recyclerView.Visibility == ViewStates.Visible && _recyclerView.CanScrollVertically(-1);
      lastTapMs = nowMs;

      if (isDoubleTap || !isScrolledDown)
      {
        if (isScrolledDown)
          _recyclerView.ScrollToPosition(0);
        FocusSearchAndShowKeyboard();
      }
      else
      {
        _recyclerView.SmoothScrollToPosition(0);
      }
    }

    private void FocusSearchAndShowKeyboard()
    {
      if (_searchContainer.Visibility != ViewStates.Visible)
        _searchContainer.Visibility = ViewStates.Visible;

      _searchInput.Focusable = true;
      _searchInput.FocusableInTouchMode = true;

      // Force a genuine focus transition when _searchInput already held stale focus
      // (e.g. after dismissing the keyboard with Back or returning from another Activity).
      if (_searchInput.IsFocused)
      {
        _searchInput.ClearFocus();
        FindViewById(Resource.Id.modern_master_root)?.RequestFocus();
      }

      _searchInput.RequestFocus();
      int len = _searchInput.Text?.Length ?? 0;
      _searchInput.SetSelection(len);

      _searchInput.Post(() => ShowImeForSearchInput(allowRestart: true));
      _searchInput.PostDelayed(() =>
      {
        if (!IsImeVisible())
          ShowImeForSearchInput(allowRestart: true);
      }, 120);
    }

    private void ShowImeForSearchInput(bool allowRestart)
    {
      if (IsFinishing || IsDestroyed || !_searchInput.IsAttachedToWindow || !_searchInput.HasWindowFocus)
        return;

      if (!_searchInput.IsFocused)
        _searchInput.RequestFocus();

      var imm = GetSystemService(InputMethodService) as Android.Views.InputMethods.InputMethodManager;
      if (imm != null)
      {
        if (allowRestart)
          imm.RestartInput(_searchInput);
        imm.ShowSoftInput(_searchInput, 0);
      }

      if (Window != null)
      {
        AndroidX.Core.View.WindowCompat.GetInsetsController(Window, _searchInput)
            ?.Show(AndroidX.Core.View.WindowInsetsCompat.Type.Ime());
      }
    }

    private bool IsImeVisible()
    {
      var insets = AndroidX.Core.View.ViewCompat.GetRootWindowInsets(_searchInput);
      return insets != null && insets.IsVisible(AndroidX.Core.View.WindowInsetsCompat.Type.Ime());
    }

    private void HideSearchKeyboard()
    {
      if (_searchInput.IsFocused)
      {
        _searchInput.ClearFocus();
        FindViewById(Resource.Id.modern_master_root)?.RequestFocus();
      }

      if (Window != null)
      {
        AndroidX.Core.View.WindowCompat.GetInsetsController(Window, _searchInput)
            ?.Hide(AndroidX.Core.View.WindowInsetsCompat.Type.Ime());
      }

      var imm = GetSystemService(InputMethodService) as Android.Views.InputMethods.InputMethodManager;
      if (_searchInput.WindowToken != null)
        imm?.HideSoftInputFromWindow(_searchInput.WindowToken, Android.Views.InputMethods.HideSoftInputFlags.None);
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

    private void InitializeUpdaterUi()
    {
      if (!ModernAppUpdater.IsSupportedInThisBuild)
      {
        if (_toolsUpdatesCard != null)
          _toolsUpdatesCard.Visibility = ViewStates.Gone;
        if (_updateBanner != null)
          _updateBanner.Visibility = ViewStates.Gone;
        return;
      }

      ModernAppUpdater.CleanupCachedUpdates(this);

      ModernInstalledAppIdentity installed = ModernAppUpdater.GetInstalledAppIdentity(this);
      if (_toolsUpdatesSubtitle != null)
      {
        _toolsUpdatesSubtitle.Text = $"{installed.VersionName} (build {installed.VersionCode}) · Key {installed.PrimaryShortFingerprint}";
      }

      if (FindViewById<Button>(Resource.Id.btn_tools_check_updates) is Button checkBtn)
      {
        checkBtn.Click += (s, e) => OpenUpdatesDialog();
      }

      if (FindViewById<Button>(Resource.Id.btn_update_banner_open) is Button bannerOpenBtn)
      {
        bannerOpenBtn.Click += (s, e) => OpenUpdatesDialog();
      }

      if (FindViewById<Button>(Resource.Id.btn_update_banner_dismiss) is Button bannerDismissBtn)
      {
        bannerDismissBtn.Click += (s, e) =>
        {
          if (_bannerStableRelease != null)
            ModernAppUpdater.SetDismissedStableTag(this, _bannerStableRelease.TagName);
          if (_updateBanner != null)
            _updateBanner.Visibility = ViewStates.Gone;
        };
      }

      if (_chkToolsAutoCheckUpdates != null)
      {
        SyncAutoCheckToggleState();
        _chkToolsAutoCheckUpdates.CheckedChange += (s, e) =>
        {
          if (_suppressAutoCheckToggle)
            return;
          ModernAppUpdater.SetAutoCheckStableEnabled(this, e.IsChecked);
          if (e.IsChecked)
            MaybeRunAutoStableUpdateCheck();
        };
      }
    }

    private void SyncAutoCheckToggleState()
    {
      if (_chkToolsAutoCheckUpdates == null || !ModernAppUpdater.IsSupportedInThisBuild)
        return;
      _suppressAutoCheckToggle = true;
      _chkToolsAutoCheckUpdates.Checked = ModernAppUpdater.IsAutoCheckStableEnabled(this);
      _suppressAutoCheckToggle = false;
    }

    private void OpenUpdatesDialog()
    {
      if (!ModernAppUpdater.IsSupportedInThisBuild)
        return;

      ModernUpdateDialog.Show(
          this,
          initialCatalog: _cachedUpdateCatalog,
          initialChannel: ModernReleaseChannel.Stable,
          onCatalogUpdated: catalog =>
          {
            RunOnUiThread(() =>
            {
              if (IsFinishing || IsDestroyed)
                return;
              ApplyCatalogToUpdaterUi(catalog);
              SyncAutoCheckToggleState();
            });
          });
    }

    private void MaybeRunAutoStableUpdateCheck()
    {
      if (!ModernAppUpdater.IsSupportedInThisBuild)
        return;

      long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
      long lastMs = ModernAppUpdater.GetLastAutoCheckUtcMs(this);
      if (!ModernReleaseUpdateHelper.ShouldRunAutoCheck(
              ModernAppUpdater.IsAutoCheckStableEnabled(this),
              lastMs,
              nowMs))
      {
        return;
      }

      ModernAppUpdater.RecordAutoCheckTimestamp(this, nowMs);
      CancelAutoUpdateCheck();
      _autoUpdateCheckCts = new CancellationTokenSource();
      CancellationToken ct = _autoUpdateCheckCts.Token;

      _ = Task.Run(async () =>
      {
        try
        {
          ModernReleaseCatalog catalog = await ModernAppUpdater.FetchCatalogAsync(this, ct).ConfigureAwait(false);
          if (ct.IsCancellationRequested)
            return;

          RunOnUiThread(() =>
          {
            if (IsFinishing || IsDestroyed)
              return;
            ApplyCatalogToUpdaterUi(catalog);
          });
        }
        catch
        {
          // Auto-check is strictly best-effort and silent on network/rate-limit errors.
        }
      }, ct);
    }

    private void ApplyCatalogToUpdaterUi(ModernReleaseCatalog catalog)
    {
      _cachedUpdateCatalog = catalog;
      ModernInstalledAppIdentity installed = ModernAppUpdater.GetInstalledAppIdentity(this);
      ModernReleaseInfo? latestStable = catalog.LatestStable;
      string? dismissedTag = ModernAppUpdater.GetDismissedStableTag(this);

      bool showBanner = ModernReleaseUpdateHelper.ShouldShowStableUpdateBanner(
          latestStable, installed.VersionCode, installed.VersionName, dismissedTag);

      if (showBanner && latestStable != null)
      {
        _bannerStableRelease = latestStable;
        if (_updateBannerText != null)
          _updateBannerText.Text = GetString(Resource.String.modern_updates_banner_title, latestStable.TagName);
        if (_updateBanner != null)
          _updateBanner.Visibility = ViewStates.Visible;
      }
      else
      {
        _bannerStableRelease = null;
        if (_updateBanner != null)
          _updateBanner.Visibility = ViewStates.Gone;
      }

      if (_toolsUpdatesSubtitle != null)
      {
        if (latestStable != null &&
            ModernReleaseUpdateHelper.EvaluateInstallState(latestStable, installed.VersionCode, installed.VersionName) == ModernReleaseInstallState.UpdateAvailable)
        {
          _toolsUpdatesSubtitle.Text = $"{GetString(Resource.String.modern_updates_available_summary, latestStable.TagName)} · Key {installed.PrimaryShortFingerprint}";
        }
        else
        {
          _toolsUpdatesSubtitle.Text = $"{installed.VersionName} (build {installed.VersionCode}) · {GetString(Resource.String.modern_updates_up_to_date)}";
        }
      }
    }

    private void CancelAutoUpdateCheck()
    {
      try
      {
        _autoUpdateCheckCts?.Cancel();
        _autoUpdateCheckCts?.Dispose();
      }
      catch { }
      _autoUpdateCheckCts = null;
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

      OtherPasswordDialog.ShowIfNeeded(this, App.Kp2a.CurrentDb, false);

      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      App.Kp2a.MessagePresenter = new ChainedSnackbarPresenter(FindViewById(Resource.Id.main_content));
      if (_searchInput.IsFocused && !IsImeVisible())
      {
        _searchInput.ClearFocus();
        FindViewById(Resource.Id.modern_master_root)?.RequestFocus();
      }
      ModernSyncStatusTracker.StatusChanged -= OnSyncStatusChanged;
      ModernSyncStatusTracker.StatusChanged += OnSyncStatusChanged;
      RebuildVaultData();
      UpdateSyncIndicator(animateTransitions: false);
      SyncAutoCheckToggleState();
      _tabletDetailRenderer?.ResumeLiveUpdates();
    }

    protected override void OnPause()
    {
      ModernSyncStatusTracker.StatusChanged -= OnSyncStatusChanged;
      StopSyncAnimator();
      App.Kp2a.MessagePresenter = new NonePresenter();
      _tabletDetailRenderer?.ScrubSensitiveState();
      base.OnPause();
    }

    protected override void OnDestroy()
    {
      CancelAutoUpdateCheck();
      ModernSyncStatusTracker.StatusChanged -= OnSyncStatusChanged;
      StopSyncAnimator();
      _tabletDetailRenderer?.ScrubSensitiveState();
      _tabletDetailRenderer = null;
      ClearVaultCache();
      if (_dataReceiver != null)
      {
        try { UnregisterReceiver(_dataReceiver); } catch { }
        _dataReceiver = null;
      }
      base.OnDestroy();
    }

    private void ClearVaultCache()
    {
      _allCachedItems.Clear();
      _reusedDigests.Clear();
      _selectedDetailUuid = null;
      _weakCount = 0;
      _reusedCount = 0;
      _expiredCount = 0;
      _expiringSoonCount = 0;
      _totpCount = 0;
      _passkeyCount = 0;
      _entryAdapter?.ClearSelection();
      _entryAdapter?.SubmitList(null, new List<ModernEntryRowItem>(), compactMode: false, maskNotes: true, activeEntryUuid: null);
      _categoryAdapter?.SubmitList(null, new List<ModernCategoryRowItem>());
      _folderAdapter?.SubmitList(null, new List<ModernFolderRowItem>(), compactMode: false, maskNotes: true, activeEntryUuid: null);
    }

    protected override void OnSaveInstanceState(Bundle outState)
    {
      base.OnSaveInstanceState(outState);
      AppTask.ToBundle(outState);
      outState.PutInt(StateTabKey, (int)_activeTab);
      outState.PutInt(StateItemsChipKindKey, (int)_itemsChipKind);
      outState.PutString(StateItemsChipTemplateKey, _itemsChipTemplateIdOrName);
      outState.PutInt(StateBrowseDrillKindKey, (int)_browseDrillKind);
      outState.PutInt(StateBrowseFilterKindKey, (int)_browseFilterKind);
      outState.PutString(StateBrowseTemplateKey, _browseTemplateIdOrName);
      outState.PutString(StateBrowseTagKey, _browseTagName);
      outState.PutInt(StateBrowseExtraModeKey, (int)_browseExtraHealthMode);
      outState.PutString(StateQueryKey, _searchQuery);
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
      filter.AddAction(Intents.DatabaseLocked);
      ContextCompat.RegisterReceiver(this, _dataReceiver, filter, (int)ReceiverFlags.NotExported);
    }

    private sealed class VaultDataBroadcastReceiver : BroadcastReceiver
    {
      private readonly ModernVaultActivity _activity;
      public VaultDataBroadcastReceiver(ModernVaultActivity activity) => _activity = activity;
      public override void OnReceive(Context? context, Intent? intent)
      {
        if (intent?.Action == Intents.DatabaseLocked)
        {
          _activity._tabletDetailRenderer?.ScrubSensitiveState();
          _activity.ClearVaultCache();
          return;
        }

        if (intent?.Action == Intents.DataUpdated && !_activity.IsFinishing && !_activity.IsDestroyed
            && App.Kp2a.DatabaseIsUnlocked && !App.Kp2a.QuickLocked)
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
      {
        _currentFolder = db.Root;
        if (_activeTab == VaultTab.Browse && _browseDrillKind == BrowseDrillKind.Folder)
          _browseDrillKind = BrowseDrillKind.Root;
      }

      UpdateVaultHeader(db);
      UpdateSyncIndicator(animateTransitions: false);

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

          if (TryComputeNonRefPasswordDigest(entry, out string digest))
          {
            digestCounts[digest] = digestCounts.TryGetValue(digest, out int existing) ? existing + 1 : 1;
          }
        }
      }

      _reusedDigests = new HashSet<string>(
          digestCounts.Where(kv => kv.Value > 1).Select(kv => kv.Key),
          StringComparer.Ordinal);
      int reusedEntries = digestCounts.Values.Where(count => count > 1).Sum();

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

    private bool IsEntryAdapterActive() =>
        _activeTab == VaultTab.Items
        || (_activeTab == VaultTab.Browse && _browseDrillKind == BrowseDrillKind.Filter);

    private void UpdateSelectionBanner()
    {
      if (_entryAdapter.IsSelectionMode && IsEntryAdapterActive())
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
        _itemsChipScroll.Visibility = ViewStates.Gone;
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

      if (_activeTab == VaultTab.Items)
      {
        _filterBar.Visibility = ViewStates.Gone;
        _itemsChipScroll.Visibility = ViewStates.Visible;
        RebuildItemsFilterChips(db);
        RenderFilteredEntryList(
            db,
            _itemsChipKind,
            _itemsChipTemplateIdOrName,
            tagName: null,
            ExtraHealthFilterMode.None,
            compact,
            maskNotes);
        return;
      }

      // VaultTab.Browse
      _itemsChipScroll.Visibility = ViewStates.Gone;

      if (_browseDrillKind == BrowseDrillKind.Root)
      {
        _filterBar.Visibility = ViewStates.Gone;
        _selectionBar.Visibility = ViewStates.Gone;
        var rows = BuildBrowseDirectory(db, _searchQuery);
        _recyclerView.SetAdapter(_categoryAdapter);
        _categoryAdapter.SubmitList(db, rows);
        _recyclerView.Visibility = rows.Count > 0 ? ViewStates.Visible : ViewStates.Gone;
        _emptyState.Visibility = rows.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
        if (rows.Count == 0)
        {
          _emptyTitle.Text = GetString(Resource.String.modern_no_items);
          _emptySubtitle.Text = GetString(Resource.String.modern_no_items_hint);
        }
        return;
      }

      if (_browseDrillKind == BrowseDrillKind.Folder)
      {
        _selectionBar.Visibility = ViewStates.Gone;
        PwGroup folder = _currentFolder ?? db.Root;
        PwGroup? templatesGroup = ModernTemplateDbAdapter.GetEntryTemplatesGroup(db);
        PwGroup? binGroup = ModernTemplateDbAdapter.GetRecycleBinGroup(db);
        string trimmedQuery = (_searchQuery ?? string.Empty).Trim();
        bool hasQuery = !string.IsNullOrEmpty(trimmedQuery);

        _filterBar.Visibility = ViewStates.Visible;
        _browseNewSubfolderBtn.Visibility = db.CanWrite ? ViewStates.Visible : ViewStates.Gone;
        _filterLabel.Text = BuildFolderPath(folder);

        var rows = new List<ModernFolderRowItem>();
        foreach (PwGroup sub in folder.Groups.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
          if (sub == null || sub.Equals(templatesGroup) || sub.Equals(binGroup) || ModernTemplateDbAdapter.IsRecycled(db, sub))
            continue;
          if (hasQuery && !sub.Name.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase))
            continue;
          rows.Add(new ModernFolderRowItem { Group = sub });
        }

        var summaryMap = _allCachedItems.ToDictionary(i => i.Entry.Uuid, i => i);
        foreach (PwEntry entry in folder.Entries.OrderBy(e => e.Strings.ReadSafe(PwDefs.TitleField), StringComparer.OrdinalIgnoreCase))
        {
          if (!summaryMap.TryGetValue(entry.Uuid, out var rowItem))
            continue;
          if (hasQuery && !ModernVaultFilterEngine.MatchesQuery(rowItem.Summary, _searchQuery))
            continue;
          rows.Add(new ModernFolderRowItem { Entry = rowItem });
        }

        _filterCountBadge.Text = rows.Count.ToString();
        _filterCountBadge.Visibility = ViewStates.Visible;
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

      // BrowseDrillKind.Filter
      _filterBar.Visibility = ViewStates.Visible;
      _browseNewSubfolderBtn.Visibility = ViewStates.Gone;
      _filterLabel.Text = BuildBrowseFilterTitle(db);
      int count = RenderFilteredEntryList(
          db,
          _browseFilterKind,
          _browseTemplateIdOrName,
          _browseTagName,
          _browseExtraHealthMode,
          compact,
          maskNotes);
      _filterCountBadge.Text = count.ToString();
      _filterCountBadge.Visibility = ViewStates.Visible;
    }

    private int RenderFilteredEntryList(
        Database db,
        ModernFilterKind kind,
        string? templateIdOrName,
        string? tagName,
        ExtraHealthFilterMode extraHealthMode,
        bool compact,
        bool maskNotes)
    {
      var filter = new ModernVaultFilter
      {
        Kind = kind,
        TemplateIdOrName = templateIdOrName,
        TagName = tagName,
        Query = _searchQuery,
        SortOrder = _sortOrder
      };

      var summaryLookup = _allCachedItems.ToDictionary(i => i.Summary.UuidHex, i => i, StringComparer.OrdinalIgnoreCase);
      var filteredSummaries = ModernVaultFilterEngine.FilterAndSort(
          _allCachedItems.Select(i => i.Summary),
          filter);

      var finalRows = new List<ModernEntryRowItem>();
      DateTime nowUtc = DateTime.UtcNow;
      DateTime expiringCutoffUtc = nowUtc.AddDays(30);
      foreach (var summary in filteredSummaries)
      {
        if (!summaryLookup.TryGetValue(summary.UuidHex, out var row))
          continue;

        if (extraHealthMode == ExtraHealthFilterMode.Reused)
        {
          if (!TryComputeNonRefPasswordDigest(row.Entry, out string pwdDigest)
              || !_reusedDigests.Contains(pwdDigest))
            continue;
        }
        else if (extraHealthMode == ExtraHealthFilterMode.ExpiringSoon)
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
      return finalRows.Count;
    }

    private static bool TryComputeNonRefPasswordDigest(PwEntry entry, out string digest)
    {
      digest = string.Empty;
      var pwdProtected = entry.Strings.Get(PwDefs.PasswordField);
      if (pwdProtected == null || pwdProtected.IsEmpty)
        return false;

      byte[] pwdUtf8 = pwdProtected.ReadUtf8();
      try
      {
        if (pwdUtf8.Length == 0 || PasswordHealthEvaluator.IsFieldReference(pwdUtf8))
          return false;

        digest = PasswordHealthEvaluator.ComputeDigestKey(pwdUtf8);
        return true;
      }
      finally
      {
        Array.Clear(pwdUtf8, 0, pwdUtf8.Length);
      }
    }

    private void RebuildItemsFilterChips(Database db)
    {
      _itemsChipRow.RemoveAllViews();
      var active = _allCachedItems
          .Where(i => !i.Summary.IsTemplateDefinition && !i.Summary.IsRecycled)
          .Select(i => i.Summary)
          .ToList();

      void AddChip(string label, ModernFilterKind kind, string? templateKey)
      {
        bool activeChip = _itemsChipKind == kind
            && (kind != ModernFilterKind.Template
                || string.Equals(_itemsChipTemplateIdOrName, templateKey, StringComparison.OrdinalIgnoreCase));

        var chip = ModernUiWidgets.CreateFilterChip(this, label, activeChip, () =>
        {
          if (activeChip && kind != ModernFilterKind.AllItems)
          {
            _itemsChipKind = ModernFilterKind.AllItems;
            _itemsChipTemplateIdOrName = null;
          }
          else
          {
            _itemsChipKind = kind;
            _itemsChipTemplateIdOrName = kind == ModernFilterKind.Template ? templateKey : null;
          }
          RenderActiveTab();
        });
        _itemsChipRow.AddView(chip);
      }

      AddChip(GetString(Resource.String.modern_chip_all), ModernFilterKind.AllItems, null);
      AddChip(GetString(Resource.String.modern_chip_favorites), ModernFilterKind.Favorites, null);
      AddChip(GetString(Resource.String.modern_chip_logins), ModernFilterKind.LoginItems, null);
      AddChip(GetString(Resource.String.modern_chip_totp), ModernFilterKind.OneTimePasswords, null);
      AddChip(GetString(Resource.String.modern_chip_passkeys), ModernFilterKind.Passkeys, null);

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      foreach (var t in templates)
      {
        string tmplKey = t.IsBuiltIn ? t.Name : t.Id;
        bool isSelected = _itemsChipKind == ModernFilterKind.Template
            && string.Equals(_itemsChipTemplateIdOrName, tmplKey, StringComparison.OrdinalIgnoreCase);
        if (isSelected || active.Any(s => ModernVaultFilterEngine.MatchesTemplateFilter(s, tmplKey)))
          AddChip(t.Name, ModernFilterKind.Template, tmplKey);
      }
    }

    private string BuildBrowseFilterTitle(Database db)
    {
      if (_browseExtraHealthMode == ExtraHealthFilterMode.Reused)
        return "Reused Passwords";
      if (_browseExtraHealthMode == ExtraHealthFilterMode.ExpiringSoon)
        return "Expiring Within 30 Days";

      return _browseFilterKind switch
      {
        ModernFilterKind.Favorites => "Favorites",
        ModernFilterKind.LoginItems => "Logins",
        ModernFilterKind.OneTimePasswords => "Two-Factor (2FA)",
        ModernFilterKind.Passkeys => "Passkeys",
        ModernFilterKind.WeakPasswords => "Weak Passwords",
        ModernFilterKind.Expired => "Expired",
        ModernFilterKind.RecycleBin => "Recycle Bin",
        ModernFilterKind.Template => ModernVaultFilterEngine.ResolveTemplateDisplayName(
            _browseTemplateIdOrName,
            ModernTemplateDbAdapter.GetTemplates(db)),
        ModernFilterKind.Tag => string.IsNullOrWhiteSpace(_browseTagName) ? "Tags" : $"Tag: {_browseTagName}",
        _ => GetString(Resource.String.modern_tab_all_items)
      };
    }

    private List<ModernCategoryRowItem> BuildBrowseDirectory(Database db, string? searchQuery)
    {
      var active = _allCachedItems
          .Where(i => !i.Summary.IsTemplateDefinition && !i.Summary.IsRecycled)
          .Select(i => i.Summary)
          .ToList();
      int recycled = _allCachedItems.Count(i => !i.Summary.IsTemplateDefinition && i.Summary.IsRecycled);
      PwGroup? templatesGroup = ModernTemplateDbAdapter.GetEntryTemplatesGroup(db);
      PwGroup? binGroup = ModernTemplateDbAdapter.GetRecycleBinGroup(db);

      var sections = new List<(string Header, List<ModernCategoryRowItem> Items)>();

      // Section 1: Item Types & Templates
      var typesAndTemplates = new List<ModernCategoryRowItem>
      {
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
        }
      };

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      foreach (var t in templates)
      {
        string tmplKey = t.IsBuiltIn ? t.Name : t.Id;
        int matchCount = active.Count(s => ModernVaultFilterEngine.MatchesTemplateFilter(s, tmplKey));
        typesAndTemplates.Add(new ModernCategoryRowItem
        {
          Title = t.Name,
          Count = matchCount,
          KeePassIconNumber = t.IconNumber,
          CustomIconUuid = t.CustomIconUuidBytes != null ? new PwUuid(t.CustomIconUuidBytes) : PwUuid.Zero,
          FilterKind = ModernFilterKind.Template,
          TemplateIdOrName = tmplKey
        });
      }

      typesAndTemplates.Add(new ModernCategoryRowItem
      {
        RowKind = ModernBrowseRowKind.ManageTemplates,
        Title = GetString(Resource.String.modern_manage_templates_row),
        ShowCount = false,
        DrawableResId = Resource.Drawable.ic_modern_template_24
      });
      sections.Add((GetString(Resource.String.modern_browse_types_section), typesAndTemplates));

      // Section 2: Folders (excluding EntryTemplatesGroup and RecycleBin)
      var folders = new List<ModernCategoryRowItem>();
      foreach (PwGroup g in db.Root.Groups.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
      {
        if (g == null || g.Equals(templatesGroup) || g.Equals(binGroup) || ModernTemplateDbAdapter.IsRecycled(db, g))
          continue;

        int recCount = CountRecursiveEntries(g, templatesGroup, binGroup);
        folders.Add(new ModernCategoryRowItem
        {
          RowKind = ModernBrowseRowKind.Folder,
          Title = string.IsNullOrEmpty(g.Name) ? GetString(Resource.String.root) : g.Name,
          Subtitle = g.Groups.UCount > 0 ? $"{g.Groups.UCount} subfolders · {g.Entries.UCount} direct" : null,
          Count = recCount,
          FolderGroup = g
        });
      }

      if (db.CanWrite)
      {
        folders.Add(new ModernCategoryRowItem
        {
          RowKind = ModernBrowseRowKind.NewFolder,
          Title = GetString(Resource.String.modern_new_folder_row),
          ShowCount = false,
          DrawableResId = Resource.Drawable.baseline_create_new_folder_24
        });
      }
      if (folders.Count > 0)
        sections.Add((GetString(Resource.String.modern_browse_folders_section), folders));

      // Section 3: Tags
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

      var tagRows = tagCounts
          .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
          .Select(kv => new ModernCategoryRowItem
          {
            Title = kv.Key,
            Count = kv.Value,
            DrawableResId = Resource.Drawable.baseline_label_24,
            FilterKind = ModernFilterKind.Tag,
            TagName = kv.Key
          })
          .ToList();
      if (tagRows.Count > 0)
        sections.Add((GetString(Resource.String.modern_browse_tags_section), tagRows));

      // Section 4: Watchtower & Trash
      var watchtower = new List<ModernCategoryRowItem>
      {
        new ModernCategoryRowItem
        {
          Title = "Weak Passwords",
          Count = _weakCount,
          HighlightDangerCount = true,
          DrawableResId = Resource.Drawable.ic_modern_tools_24,
          FilterKind = ModernFilterKind.WeakPasswords
        },
        new ModernCategoryRowItem
        {
          Title = "Reused Passwords",
          Count = _reusedCount,
          HighlightDangerCount = true,
          DrawableResId = Resource.Drawable.baseline_password_24,
          FilterKind = ModernFilterKind.AllItems,
          ExtraHealthModeValue = (int)ExtraHealthFilterMode.Reused
        },
        new ModernCategoryRowItem
        {
          Title = "Expired",
          Count = _expiredCount,
          HighlightDangerCount = true,
          DrawableResId = Resource.Drawable.baseline_edit_calendar_24,
          FilterKind = ModernFilterKind.Expired
        },
        new ModernCategoryRowItem
        {
          Title = "Expiring Within 30 Days",
          Count = _expiringSoonCount,
          HighlightDangerCount = true,
          DrawableResId = Resource.Drawable.baseline_access_time_24,
          FilterKind = ModernFilterKind.AllItems,
          ExtraHealthModeValue = (int)ExtraHealthFilterMode.ExpiringSoon
        }
      };

      if (recycled > 0 || binGroup != null)
      {
        watchtower.Add(new ModernCategoryRowItem
        {
          Title = "Recycle Bin",
          Count = recycled,
          DrawableResId = Resource.Drawable.baseline_delete_24,
          FilterKind = ModernFilterKind.RecycleBin
        });
      }
      sections.Add((GetString(Resource.String.modern_browse_watchtower_section), watchtower));

      string trimmedQuery = (searchQuery ?? string.Empty).Trim();
      bool hasQuery = !string.IsNullOrEmpty(trimmedQuery);
      var result = new List<ModernCategoryRowItem>();
      foreach (var section in sections)
      {
        var matching = hasQuery
            ? section.Items.Where(r => r.Title.Contains(trimmedQuery, StringComparison.OrdinalIgnoreCase)).ToList()
            : section.Items;
        if (matching.Count == 0)
          continue;

        for (int i = 0; i < matching.Count; i++)
          matching[i].SectionHeader = i == 0 ? section.Header : null;
        result.AddRange(matching);
      }

      return result;
    }

    private static int CountRecursiveEntries(PwGroup group, PwGroup? templatesGroup, PwGroup? binGroup)
    {
      int total = (int)group.Entries.UCount;
      foreach (PwGroup sub in group.Groups)
      {
        if (sub == null || sub.Equals(templatesGroup) || sub.Equals(binGroup))
          continue;
        total += CountRecursiveEntries(sub, templatesGroup, binGroup);
      }
      return total;
    }

    private void OnBrowseRowSelected(ModernCategoryRowItem item)
    {
      switch (item.RowKind)
      {
        case ModernBrowseRowKind.ManageTemplates:
          ShowTemplatesOverviewDialog();
          return;
        case ModernBrowseRowKind.NewFolder:
          var db = App.Kp2a.CurrentDb;
          if (db != null && db.CanWrite)
            GroupEditActivity.Launch(this, db.Root);
          else
            App.Kp2a.ShowMessage(this, GetString(Resource.String.FileReadOnlyMessagePre), MessageSeverity.Warning);
          return;
        case ModernBrowseRowKind.Folder:
          _currentFolder = item.FolderGroup ?? App.Kp2a.CurrentDb?.Root;
          _browseDrillKind = BrowseDrillKind.Folder;
          UpdateTaskBanner();
          RenderActiveTab();
          _recyclerView.ScrollToPosition(0);
          return;
        case ModernBrowseRowKind.Filter:
        default:
          _browseDrillKind = BrowseDrillKind.Filter;
          _browseFilterKind = item.FilterKind;
          _browseTemplateIdOrName = item.TemplateIdOrName;
          _browseTagName = item.TagName;
          _browseExtraHealthMode = (ExtraHealthFilterMode)item.ExtraHealthModeValue;
          RenderActiveTab();
          _recyclerView.ScrollToPosition(0);
          return;
      }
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
      if (_healthContainer.ChildCount > 0)
      {
        var divider = new View(this);
        divider.SetBackgroundColor(ModernUiWidgets.ColorToken(this, Resource.Color.modern_divider));
        divider.LayoutParameters = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ModernUiWidgets.Dp(this, 1));
        _healthContainer.AddView(divider);
      }

      var row = new LinearLayout(this)
      {
        Orientation = Orientation.Horizontal,
        Clickable = true,
        Focusable = true
      };
      row.SetGravity(GravityFlags.CenterVertical);
      var outValue = new Android.Util.TypedValue();
      if (Theme?.ResolveAttribute(Android.Resource.Attribute.SelectableItemBackground, outValue, true) == true)
        row.SetBackgroundResource(outValue.ResourceId);
      int padH = ModernUiWidgets.Dp(this, 4);
      int padV = ModernUiWidgets.Dp(this, 10);
      row.SetPadding(padH, padV, padH, padV);

      var titleView = new TextView(this)
      {
        Text = label,
        TextSize = 14f
      };
      titleView.SetTextColor(ModernUiWidgets.ColorToken(this, Resource.Color.modern_text_primary));
      row.AddView(titleView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var countPill = new TextView(this)
      {
        Text = count.ToString(),
        TextSize = 12f
      };
      countPill.SetTypeface(null, TypefaceStyle.Bold);
      countPill.SetBackgroundResource(highlightDanger ? Resource.Drawable.modern_danger_banner_bg : Resource.Drawable.modern_pill_bg);
      countPill.SetTextColor(ModernUiWidgets.ColorToken(this, highlightDanger ? Resource.Color.modern_danger : Resource.Color.modern_on_accent_soft));
      int pillH = ModernUiWidgets.Dp(this, 10);
      int pillV = ModernUiWidgets.Dp(this, 3);
      countPill.SetPadding(pillH, pillV, pillH, pillV);
      row.AddView(countPill);

      var chevron = new ImageView(this);
      chevron.SetImageResource(Resource.Drawable.baseline_keyboard_arrow_right_24);
      chevron.SetColorFilter(ModernUiWidgets.ColorToken(this, Resource.Color.modern_text_hint), Android.Graphics.PorterDuff.Mode.SrcIn);
      var chevLp = new LinearLayout.LayoutParams(ModernUiWidgets.Dp(this, 20), ModernUiWidgets.Dp(this, 20))
      {
        MarginStart = ModernUiWidgets.Dp(this, 6),
        Gravity = GravityFlags.CenterVertical
      };
      row.AddView(chevron, chevLp);

      row.Click += (s, e) => onClick();
      _healthContainer.AddView(row);
    }

    private void ApplyHealthFilter(ModernFilterKind kind, ExtraHealthFilterMode extraMode)
    {
      _activeTab = VaultTab.Browse;
      _browseDrillKind = BrowseDrillKind.Filter;
      _browseExtraHealthMode = extraMode;
      _browseFilterKind = kind;
      _browseTemplateIdOrName = null;
      _browseTagName = null;
      SyncNavSelection();
      RenderActiveTab();
      _recyclerView.ScrollToPosition(0);
    }

    private void HandleFilterBackClick()
    {
      var db = App.Kp2a.CurrentDb;
      if (_activeTab == VaultTab.Browse && _browseDrillKind == BrowseDrillKind.Folder)
      {
        if (_currentFolder?.ParentGroup != null && !_currentFolder.ParentGroup.Equals(db?.Root))
        {
          _currentFolder = _currentFolder.ParentGroup;
        }
        else if (_currentFolder?.ParentGroup != null && _currentFolder.ParentGroup.Equals(db?.Root) && AppTask is MoveElementsTask)
        {
          _currentFolder = db?.Root;
        }
        else
        {
          _browseDrillKind = BrowseDrillKind.Root;
          _currentFolder = db?.Root;
        }
        UpdateTaskBanner();
        RenderActiveTab();
        _recyclerView.ScrollToPosition(0);
      }
      else if (_activeTab == VaultTab.Browse && _browseDrillKind == BrowseDrillKind.Filter)
      {
        _browseDrillKind = BrowseDrillKind.Root;
        _browseExtraHealthMode = ExtraHealthFilterMode.None;
        RenderActiveTab();
        _recyclerView.ScrollToPosition(0);
      }
    }

    private void HandleBackNavigation()
    {
      if (_entryAdapter.IsSelectionMode && IsEntryAdapterActive())
      {
        _entryAdapter.ClearSelection();
        UpdateSelectionBanner();
        return;
      }

      if (_activeTab == VaultTab.Browse && _browseDrillKind != BrowseDrillKind.Root)
      {
        HandleFilterBackClick();
        return;
      }

      if (!string.IsNullOrEmpty(_searchInput.Text))
      {
        _searchInput.Text = string.Empty;
        _searchQuery = string.Empty;
        RenderActiveTab();
        return;
      }

      if (_activeTab == VaultTab.Items && _itemsChipKind != ModernFilterKind.AllItems)
      {
        _itemsChipKind = ModernFilterKind.AllItems;
        _itemsChipTemplateIdOrName = null;
        RenderActiveTab();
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
        VaultTab.Browse => Resource.Id.nav_modern_browse,
        VaultTab.Tools => Resource.Id.nav_modern_tools,
        _ => Resource.Id.nav_modern_items
      };
      _suppressNavEvents = true;
      _navBar.SelectedItemId = itemId;
      _suppressNavEvents = false;
    }

    private void OnEntryTapped(ModernEntryRowItem item, int pos)
    {
      if (_entryAdapter.IsSelectionMode && IsEntryAdapterActive())
      {
        _entryAdapter.ToggleSelection(item.Entry.Uuid);
        UpdateSelectionBanner();
        return;
      }

      bool isTabletTwoPane = _detailPaneContainer != null && AppTask is NullTask;
      if (isTabletTwoPane)
      {
        _selectedDetailUuid = item.Entry.Uuid;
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
        _tabletDetailRenderer?.ScrubSensitiveState();
        _tabletDetailRenderer = null;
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

      _tabletDetailRenderer?.ScrubSensitiveState();
      _tabletDetailRenderer = new ModernEntryDetailRenderer(
          this,
          db,
          entry,
          historyParentEntry: null,
          historyIndex: -1,
          isEmbeddedPane: true,
          onEditClicked: db.CanWrite ? () => EntryEditActivity.Launch(this, entry, AppTask) : null,
          onOpenFullViewClicked: () => EntryActivity.Launch(this, entry, 0, AppTask),
          onOpenHistoryVersion: idx => EntryActivity.Launch(this, entry, -1, new NullTask(), null, idx),
          onExportAttachmentClicked: _ => EntryActivity.Launch(this, entry, 0, AppTask),
          onViewAttachmentClicked: _ => EntryActivity.Launch(this, entry, 0, AppTask),
          onSaveAsTemplateClicked: db.CanWrite ? () => ModernTemplateEditorActivity.LaunchFromEntry(this, entry) : null);
      _tabletDetailRenderer.Render(_detailHost);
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
        popup.Menu.Add(0, IdCopyUser, 0, Resource.String.modern_copy_username);
      if (!string.IsNullOrEmpty(item.Entry.Strings.ReadSafe(PwDefs.PasswordField)))
        popup.Menu.Add(0, IdCopyPass, 1, Resource.String.modern_copy_password);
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
            ModernUiWidgets.LaunchEntryUrl(this, item.Summary.Url);
            break;
          case IdEdit:
            EntryEditActivity.Launch(this, item.Entry, new NullTask());
            break;
          case IdMove:
            AppTask = new MoveElementsTask { Uuids = new List<PwUuid> { item.Entry.Uuid } };
            _activeTab = VaultTab.Browse;
            _browseDrillKind = BrowseDrillKind.Folder;
            _currentFolder ??= db.Root;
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
          _activeTab = VaultTab.Browse;
          _browseDrillKind = BrowseDrillKind.Folder;
          _currentFolder = group.ParentGroup ?? db.Root;
          SyncNavSelection();
          UpdateTaskBanner();
          RenderActiveTab();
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

      bool inBrowseFolder = _activeTab == VaultTab.Browse && _browseDrillKind == BrowseDrillKind.Folder;
      PwGroup targetGroup = (inBrowseFolder && _currentFolder != null)
          ? _currentFolder
          : db.Root;

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      if (_activeTab == VaultTab.Browse
          && _browseDrillKind == BrowseDrillKind.Filter
          && _browseFilterKind == ModernFilterKind.Template
          && !string.IsNullOrEmpty(_browseTemplateIdOrName))
      {
        var activeTemplate = templates.FirstOrDefault(t =>
            string.Equals(t.Id, _browseTemplateIdOrName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(t.Name, _browseTemplateIdOrName, StringComparison.OrdinalIgnoreCase));
        if (activeTemplate != null)
        {
          if (activeTemplate.EntryUuidBytes != null)
          {
            EntryEditActivity.Launch(this, targetGroup, new PwUuid(activeTemplate.EntryUuidBytes), AppTask);
            return;
          }
          if (activeTemplate.IsBuiltIn)
          {
            ModernEntryEditActivity.LaunchForBuiltInTemplate(this, targetGroup, activeTemplate.Id, AppTask);
            return;
          }
        }
      }

      var labels = new List<string> { "Login (Standard)" };
      foreach (var t in templates)
        labels.Add(t.Name + (t.IsBuiltIn ? " (Built-in)" : ""));
      if (inBrowseFolder)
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
                ModernEntryEditActivity.LaunchForBuiltInTemplate(this, targetGroup, chosen.Id, AppTask);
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

      ModernTemplateManagerActivity.Launch(this, _currentFolder);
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
              _browseDrillKind = BrowseDrillKind.Root;
              _browseExtraHealthMode = ExtraHealthFilterMode.None;
              _itemsChipKind = ModernFilterKind.AllItems;
              _itemsChipTemplateIdOrName = null;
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
      const int IdSftpVaultSync = 8;
      const int IdDbSettings = 4;
      const int IdAppSettings = 5;
      const int IdClassic = 6;
      const int IdDonate = 7;

      popup.Menu.Add(0, IdSort, 0, Resource.String.sort_menu);
      var compactItem = popup.Menu.Add(0, IdCompact, 1, Resource.String.modern_compact_mode_title);
      compactItem?.SetCheckable(true);
      compactItem?.SetChecked(UiInterfacePreference.IsCompactMode(this));
      popup.Menu.Add(0, IdTemplates, 2, Resource.String.modern_manage_templates);
      if (ModernSftpVaultBridge.IsSftpSupported)
        popup.Menu.Add(0, IdSftpVaultSync, 3, Resource.String.modern_sftp_bootstrap_menu);
      popup.Menu.Add(0, IdDbSettings, 4, Resource.String.modern_database_settings);
      popup.Menu.Add(0, IdAppSettings, 5, Resource.String.menu_app_settings);
      popup.Menu.Add(0, IdClassic, 6, Resource.String.switch_to_classic_ui);
      if (Util.ShowDonateOption(this))
        popup.Menu.Add(0, IdDonate, 7, Resource.String.menu_donate);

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
          case IdSftpVaultSync:
            ShowSftpVaultBootstrapDialog();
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
      int checkedIdx = Array.IndexOf(orders, _sortOrder);
      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.sort_menu)
          .SetSingleChoiceItems(names, Math.Max(0, checkedIdx), (s, args) =>
          {
            _sortOrder = orders[args.Which];
            UiInterfacePreference.SetSortOrder(this, _sortOrder);
            RenderActiveTab();
            ((Dialog?)s)?.Dismiss();
          })
          .Show();
    }

    private void OnSyncIconTapped()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var snapshot = ModernSyncStatusTracker.GetEffectiveSnapshot(db);
      if (snapshot.SaveFailed || snapshot.SaveChangesLost || snapshot.IsSaving || ModernSyncStatusTracker.IsSyncing(db))
      {
        ShowSyncStatusDialog();
        return;
      }

      SyncCurrentVault();
    }

    private void SyncCurrentVault()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var saveStatus = App.Kp2a.SaveCoordinator.GetStatus(db.Ioc);
      if (saveStatus.HasFailedSave)
      {
        App.Kp2a.RetryBackgroundSave(db);
        UpdateSyncIndicator(animateTransitions: true);
        return;
      }

      new SyncUtil(this).StartSynchronizeDatabase(db, true);
      UpdateSyncIndicator(animateTransitions: true);
    }

    private void OnSyncStatusChanged(object? sender, EventArgs e)
    {
      if (IsFinishing || IsDestroyed)
        return;
      UpdateSyncIndicator(animateTransitions: true);
    }

    private void UpdateSyncIndicator(bool animateTransitions)
    {
      if (_syncIcon == null || _syncBadge == null || _syncButton == null)
        return;

      var snapshot = ModernSyncStatusTracker.GetEffectiveSnapshot(App.Kp2a.CurrentDb);
      var state = snapshot.State;
      var previousState = _lastRenderedSyncState;
      _lastRenderedSyncState = state;

      int iconTintRes;
      int? badgeColorRes = null;
      int descRes;

      switch (state)
      {
        case ModernSyncState.Syncing:
          iconTintRes = Resource.Color.modern_accent_primary;
          descRes = snapshot.IsSaving
              ? Resource.String.modern_sync_state_saving
              : Resource.String.modern_sync_state_syncing;
          break;
        case ModernSyncState.Synced:
          iconTintRes = Resource.Color.modern_success;
          badgeColorRes = Resource.Color.modern_success;
          descRes = Resource.String.modern_sync_state_synced;
          break;
        case ModernSyncState.OutOfSync:
          iconTintRes = Resource.Color.modern_warning;
          badgeColorRes = Resource.Color.modern_warning;
          descRes = Resource.String.modern_sync_state_out_of_sync;
          break;
        case ModernSyncState.Error:
          iconTintRes = Resource.Color.modern_text_secondary;
          badgeColorRes = Resource.Color.modern_danger;
          descRes = snapshot.SaveFailed
              ? Resource.String.modern_sync_state_save_failed
              : (snapshot.SaveChangesLost
                  ? Resource.String.modern_sync_state_save_lost
                  : Resource.String.modern_sync_state_error);
          break;
        case ModernSyncState.Idle:
        default:
          iconTintRes = Resource.Color.modern_text_primary;
          descRes = Resource.String.modern_sync_vault;
          break;
      }

      AndroidX.Core.Widget.ImageViewCompat.SetImageTintList(
          _syncIcon,
          Android.Content.Res.ColorStateList.ValueOf(new Color(ContextCompat.GetColor(this, iconTintRes))));
      _syncButton.ContentDescription = GetString(descRes);

      if (badgeColorRes.HasValue)
      {
        _syncBadge.Visibility = ViewStates.Visible;
        if (_syncBadge.Background?.Mutate() is Android.Graphics.Drawables.GradientDrawable gd)
          gd.SetColor(ContextCompat.GetColor(this, badgeColorRes.Value));
      }
      else
      {
        _syncBadge.Visibility = ViewStates.Gone;
      }

      if (state == ModernSyncState.Syncing)
      {
        bool alreadySpinning = _syncAnimator != null && _syncAnimator.IsRunning && _syncAnimator.PropertyName == "rotation";
        if (!alreadySpinning)
        {
          StopSyncAnimator();
          _syncIcon.Alpha = 1f;
          _syncAnimator = Android.Animation.ObjectAnimator.OfFloat(_syncIcon, "rotation", 0f, -360f);
          if (_syncAnimator != null)
          {
            _syncAnimator.SetDuration(1100);
            _syncAnimator.RepeatCount = Android.Animation.ValueAnimator.Infinite;
            _syncAnimator.SetInterpolator(new Android.Views.Animations.LinearInterpolator());
            _syncAnimator.Start();
          }
        }
      }
      else if (state == ModernSyncState.OutOfSync)
      {
        bool alreadyPulsing = _syncAnimator != null && _syncAnimator.IsRunning && _syncAnimator.PropertyName == "alpha";
        if (!alreadyPulsing)
        {
          StopSyncAnimator();
          _syncIcon.Rotation = 0f;
          _syncAnimator = Android.Animation.ObjectAnimator.OfFloat(_syncIcon, "alpha", 1f, 0.45f);
          if (_syncAnimator != null)
          {
            _syncAnimator.SetDuration(1200);
            _syncAnimator.RepeatCount = Android.Animation.ValueAnimator.Infinite;
            _syncAnimator.RepeatMode = Android.Animation.ValueAnimatorRepeatMode.Reverse;
            _syncAnimator.Start();
          }
        }
      }
      else
      {
        StopSyncAnimator();
        _syncIcon.Rotation = 0f;
        _syncIcon.Alpha = 1f;

        if (animateTransitions && previousState == ModernSyncState.Syncing && state == ModernSyncState.Synced)
        {
          _syncIcon.Animate()
              ?.ScaleX(1.18f)
              ?.ScaleY(1.18f)
              ?.SetDuration(130)
              ?.WithEndAction(new Java.Lang.Runnable(() =>
              {
                if (!IsFinishing && !IsDestroyed)
                  _syncIcon.Animate()?.ScaleX(1f)?.ScaleY(1f)?.SetDuration(130)?.Start();
              }))
              ?.Start();
        }
      }
    }

    private void StopSyncAnimator()
    {
      if (_syncAnimator != null)
      {
        try
        {
          _syncAnimator.Cancel();
        }
        catch { }
        _syncAnimator = null;
      }
      if (_syncIcon != null)
      {
        _syncIcon.Rotation = 0f;
        _syncIcon.Alpha = 1f;
        _syncIcon.ScaleX = 1f;
        _syncIcon.ScaleY = 1f;
      }
    }

    private void ShowSyncStatusDialog()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var snapshot = ModernSyncStatusTracker.GetEffectiveSnapshot(db);
      var lines = new List<string>();
      if (snapshot.SaveFailed && snapshot.SaveChangesLost)
      {
        lines.Add(GetString(Resource.String.modern_sync_state_save_failed));
        if (!string.IsNullOrWhiteSpace(snapshot.LastMessage))
          lines.Add(snapshot.LastMessage!);
        lines.Add(string.Empty);
        lines.Add(GetString(Resource.String.modern_sync_state_save_lost));
        if (!string.IsNullOrWhiteSpace(snapshot.LostChangesMessage))
          lines.Add(snapshot.LostChangesMessage!);
      }
      else
      {
        string stateLine;
        if (snapshot.SaveChangesLost)
        {
          stateLine = GetString(Resource.String.modern_sync_state_save_lost);
        }
        else if (snapshot.SaveFailed)
        {
          stateLine = GetString(Resource.String.modern_sync_state_save_failed);
        }
        else if (snapshot.IsSaving)
        {
          stateLine = GetString(Resource.String.modern_sync_state_saving);
        }
        else
        {
          stateLine = snapshot.State switch
          {
            ModernSyncState.Syncing => GetString(Resource.String.modern_sync_state_syncing),
            ModernSyncState.Synced => GetString(Resource.String.modern_sync_state_synced),
            ModernSyncState.OutOfSync => GetString(Resource.String.modern_sync_state_out_of_sync),
            ModernSyncState.Error => GetString(Resource.String.modern_sync_state_error),
            _ => GetString(Resource.String.modern_sync_state_idle)
          };
        }

        lines.Add(stateLine);
        if (snapshot.LastUpdatedLocal.HasValue)
        {
          string ts = snapshot.LastUpdatedLocal.Value.ToString("g", System.Globalization.CultureInfo.CurrentUICulture);
          lines.Add(GetString(Resource.String.modern_sync_last_updated, ts));
        }
        string? detailMessage = snapshot.SaveChangesLost && !snapshot.SaveFailed
            ? (snapshot.LostChangesMessage ?? snapshot.LastMessage)
            : snapshot.LastMessage;
        if (!string.IsNullOrWhiteSpace(detailMessage))
        {
          lines.Add(string.Empty);
          lines.Add(detailMessage!);
        }
      }

      var builder = new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_sync_status_title)
          .SetMessage(string.Join("\n", lines))
          .SetNegativeButton(Android.Resource.String.Ok, (s, e) => { });

      if (snapshot.SaveFailed && snapshot.SaveChangesLost)
      {
        builder.SetNeutralButton(Resource.String.modern_save_lost_dismiss, (s, e) =>
        {
          App.Kp2a.SaveCoordinator.AcknowledgeLostChanges(db.Ioc);
          UpdateSyncIndicator(animateTransitions: false);
        });
        builder.SetPositiveButton(Resource.String.modern_save_retry, (s, e) =>
        {
          App.Kp2a.RetryBackgroundSave(db);
          UpdateSyncIndicator(animateTransitions: true);
        });
      }
      else
      {
        if (ModernSftpVaultBridge.IsSftpSupported && !snapshot.IsSaving && !snapshot.SaveFailed && !snapshot.SaveChangesLost && snapshot.State != ModernSyncState.Syncing)
        {
          builder.SetNeutralButton(Resource.String.modern_sftp_bootstrap_short, (s, e) => ShowSftpVaultBootstrapDialog());
        }

        if (snapshot.SaveChangesLost)
        {
          builder.SetPositiveButton(Resource.String.modern_save_lost_dismiss, (s, e) =>
          {
            App.Kp2a.SaveCoordinator.AcknowledgeLostChanges(db.Ioc);
            UpdateSyncIndicator(animateTransitions: false);
          });
        }
        else if (snapshot.SaveFailed)
        {
          builder.SetPositiveButton(Resource.String.modern_save_retry, (s, e) =>
          {
            App.Kp2a.RetryBackgroundSave(db);
            UpdateSyncIndicator(animateTransitions: true);
          });
        }
        else if (snapshot.IsSaving)
        {
          // Local saves are non-cancellable to guarantee no edits are lost.
        }
        else if (snapshot.State == ModernSyncState.Syncing)
        {
          builder.SetPositiveButton(Resource.String.modern_sync_cancel, (s, e) =>
          {
            App.Kp2a.CancelBackgroundOperations();
            ModernSyncStatusTracker.ReportSyncCanceled(db);
            UpdateSyncIndicator(animateTransitions: false);
          });
        }
        else
        {
          builder.SetPositiveButton(Resource.String.modern_sync_now, (s, e) => SyncCurrentVault());
        }
      }

      builder.Show();
    }

    private void ShowSftpVaultBootstrapDialog()
    {
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
      var db = App.Kp2a.CurrentDb;
      if (db == null || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked)
        return;

      ModernSftpVaultBridge.TryParseExistingSftpConfig(this, db.Ioc, out var existing);
      var keyOptions = ModernSftpVaultBridge.ListAvailableVaultSshKeys(db, GetString(Resource.String.modern_sftp_key_auto));

      int pad = (int)Util.convertDpToPixel(16, this);
      int gap = (int)Util.convertDpToPixel(8, this);
      var root = new LinearLayout(this) { Orientation = Orientation.Vertical };
      root.SetPadding(pad, gap, pad, gap);

      var noteView = new TextView(this)
      {
        Text = GetString(Resource.String.modern_sftp_bootstrap_note),
        TextSize = 12f
      };
      noteView.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_text_secondary)));
      root.AddView(noteView, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { BottomMargin = gap });

      TextView AddLabel(int resId)
      {
        var lbl = new TextView(this) { Text = GetString(resId), TextSize = 12f };
        lbl.SetTypeface(null, TypefaceStyle.Bold);
        lbl.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_text_secondary)));
        root.AddView(lbl, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = gap, BottomMargin = gap / 2 });
        return lbl;
      }

      AddLabel(Resource.String.modern_sftp_host_label);
      var hostEdit = ModernUiWidgets.CreateInputBox(this, existing.Host, GetString(Resource.String.modern_sftp_host_hint), textSizeSp: 14f);
      hostEdit.InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextVariationUri;
      root.AddView(hostEdit);

      AddLabel(Resource.String.modern_sftp_port_label);
      var portEdit = ModernUiWidgets.CreateInputBox(this, existing.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), "22", textSizeSp: 14f);
      portEdit.InputType = Android.Text.InputTypes.ClassNumber;
      root.AddView(portEdit);

      AddLabel(Resource.String.modern_sftp_user_label);
      var userEdit = ModernUiWidgets.CreateInputBox(this, existing.Username, "user", textSizeSp: 14f);
      userEdit.InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextFlagNoSuggestions;
      root.AddView(userEdit);

      AddLabel(Resource.String.modern_sftp_path_label);
      var pathEdit = ModernUiWidgets.CreateInputBox(this, existing.RemotePath, GetString(Resource.String.modern_sftp_path_hint), textSizeSp: 14f);
      pathEdit.InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextVariationUri;
      root.AddView(pathEdit);

      AddLabel(Resource.String.modern_sftp_key_label);
      var keySpinner = new Spinner(this);
      ModernUiWidgets.StyleSpinner(this, keySpinner, keyOptions.Select(o => o.DisplayLabel).ToArray());
      int selectedKeyIdx = keyOptions.FindIndex(o => string.Equals(o.Selector, existing.KeySelector, StringComparison.OrdinalIgnoreCase));
      if (selectedKeyIdx >= 0)
        keySpinner.SetSelection(selectedKeyIdx);
      root.AddView(keySpinner, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      if (keyOptions.Count <= 1)
      {
        var warn = new TextView(this)
        {
          Text = GetString(Resource.String.modern_sftp_no_keys_warning),
          TextSize = 12f
        };
        warn.SetTextColor(new Color(ContextCompat.GetColor(this, Resource.Color.modern_warning)));
        root.AddView(warn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = gap });
      }

      var scroll = new ScrollView(this);
      scroll.AddView(root, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      var dialog = new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_sftp_bootstrap_title)
          .SetView(scroll)
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })
          .SetPositiveButton(Resource.String.modern_sftp_link_and_sync, (s, e) => { })
          .Create();

      dialog.Show();
      var posBtn = dialog.GetButton((int)DialogButtonType.Positive);
      if (posBtn != null)
      {
        posBtn.Click += (s, e) =>
        {
          int parsedPort = int.TryParse(portEdit.Text?.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int p) && p > 0 && p <= 65535
              ? p
              : 22;
          int idx = keySpinner.SelectedItemPosition;
          string chosenSelector = (idx >= 0 && idx < keyOptions.Count)
              ? keyOptions[idx].Selector
              : ModernSftpVaultKeyHelper.AutoSelector;

          var cfg = new SftpBootstrapConfig
          {
            Host = hostEdit.Text?.Trim() ?? string.Empty,
            Port = parsedPort,
            Username = userEdit.Text?.Trim() ?? string.Empty,
            RemotePath = pathEdit.Text?.Trim() ?? string.Empty,
            ConnectTimeoutSec = existing.ConnectTimeoutSec,
            KeySelector = chosenSelector,
            KexAlgorithms = existing.KexAlgorithms,
            ServerHostKeyAlgorithms = existing.ServerHostKeyAlgorithms
          };

          if (!ModernSftpVaultBridge.TryBootstrapCurrentDatabaseToSftp(this, db, cfg, out string? error))
          {
            App.Kp2a.ShowMessage(this, error ?? "Invalid SFTP configuration.", MessageSeverity.Error);
            return;
          }

          dialog.Dismiss();
          App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_sftp_linked_notice), MessageSeverity.Info);
          UpdateSyncIndicator(animateTransitions: false);
          SyncCurrentVault();
        };
      }
#endif
    }

    private sealed class ModernSyncAwareProgressUi : IProgressUi, IProgressUiWithStartTime
    {
      private readonly ModernVaultActivity _activity;
      private readonly BackgroundOperationContainer _inner;
      private bool _suppressForSync;

      public ModernSyncAwareProgressUi(ModernVaultActivity activity, BackgroundOperationContainer inner)
      {
        _activity = activity;
        _inner = inner;
      }

      public void SetOperationStartTime(DateTime startTimeUtc) => _inner.SetOperationStartTime(startTimeUtc);

      public void Show()
      {
        _suppressForSync = ModernSyncStatusTracker.IsSyncing(App.Kp2a.CurrentDb);
        if (!_suppressForSync)
          _inner.Show();

        App.Kp2a.UiThreadHandler.Post(() =>
        {
          if (!_activity.IsFinishing && !_activity.IsDestroyed)
            _activity.UpdateSyncIndicator(animateTransitions: true);
        });
      }

      public void Hide()
      {
        _suppressForSync = false;
        _inner.Hide();
        App.Kp2a.UiThreadHandler.Post(() =>
        {
          if (!_activity.IsFinishing && !_activity.IsDestroyed)
            _activity.UpdateSyncIndicator(animateTransitions: true);
        });
      }

      public void UpdateMessage(string message)
      {
        if (!_suppressForSync)
          _inner.UpdateMessage(message);
      }

      public void UpdateSubMessage(string submessage)
      {
        if (_suppressForSync && submessage == _activity.GetString(Resource.String.user_interaction_required))
        {
          _suppressForSync = false;
          _inner.Show();
        }

        if (!_suppressForSync)
          _inner.UpdateSubMessage(submessage);
      }
    }

    private void LockVault()
    {
      _tabletDetailRenderer?.ScrubSensitiveState();
      ClearVaultCache();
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
      _activeTab = VaultTab.Browse;
      _browseDrillKind = BrowseDrillKind.Folder;
      _currentFolder ??= App.Kp2a.CurrentDb?.Root;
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
