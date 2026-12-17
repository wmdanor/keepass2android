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
#if !NoNet

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics;
using Android.OS;
using Android.Text;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using Google.Android.Material.Dialog;
using KeePassLib;
using KeePassLib.Utility;
using Kp2aSimpleLogin;
using keepass2android.Utils;

namespace keepass2android.modern.SimpleLogin
{
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_NoActionBar",
      WindowSoftInputMode = SoftInput.AdjustResize | SoftInput.StateHidden,
      Exported = false)]
  public class ModernSimpleLoginActivity : LockCloseActivity
  {
    public const int RequestCodePickOrCreateAlias = 43120;

    public const string ExtraMode = "sl_mode";
    public const string ExtraPickerMode = "sl_picker_mode";
    public const string ExtraAliasId = "sl_alias_id";
    public const string ExtraEntryUuid = "sl_entry_uuid";
    public const string ExtraEntryTitle = "sl_entry_title";
    public const string ExtraEntryUrl = "sl_entry_url";
    public const string ExtraEntryGroup = "sl_entry_group";

    public const string ExtraResultEmail = "sl_result_email";
    public const string ExtraResultAliasId = "sl_result_alias_id";
    public const string ExtraResultInstanceUrl = "sl_result_instance_url";

    public const string ModeCreate = "create";
    public const string ModeBrowse = "browse";
    public const string ModeManage = "manage";

    private string _mode = ModeCreate;
    private bool _pickerMode;
    private int _manageAliasId;
    private string? _entryUuidHex;
    private string? _entryTitle;
    private string? _entryUrl;
    private string? _entryGroup;
    private string? _hostname;

    private LinearLayout _bodyHost = null!;
    private TextView _toolbarTitle = null!;
    private Button _tabCreateBtn = null!;
    private Button _tabBrowseBtn = null!;
    private View _tabRow = null!;

    // Create state
    private SimpleLoginAliasOptions? _aliasOptions;
    private List<SimpleLoginMailbox> _mailboxes = new List<SimpleLoginMailbox>();
    private List<int> _selectedMailboxIds = new List<int>();
    private int _selectedSuffixIndex;
    private bool _createRandomMode;
    private SimpleLoginRandomMode _randomMode = SimpleLoginRandomMode.Word;

    // Browse state
    private string _browseQuery = string.Empty;
    private SimpleLoginAliasListFilter _browseFilter = SimpleLoginAliasListFilter.All;
    private int _browsePage;
    private bool _browseHasMore;
    private readonly List<SimpleLoginAlias> _browseAliases = new List<SimpleLoginAlias>();

    // Manage state
    private SimpleLoginAlias? _managedAlias;
    private List<SimpleLoginContact> _managedContacts = new List<SimpleLoginContact>();
    private List<SimpleLoginActivity> _managedActivities = new List<SimpleLoginActivity>();

    public static void LaunchStandalone(Activity act, string initialMode = ModeCreate)
    {
      var i = new Intent(act, typeof(ModernSimpleLoginActivity));
      i.PutExtra(ExtraMode, initialMode);
      i.PutExtra(ExtraPickerMode, false);
      act.StartActivity(i);
    }

    public static void LaunchForEntryPicker(
        Activity act,
        string? entryUuidHex,
        string? title,
        string? url,
        string? groupPath)
    {
      var i = new Intent(act, typeof(ModernSimpleLoginActivity));
      i.PutExtra(ExtraMode, ModeCreate);
      i.PutExtra(ExtraPickerMode, true);
      if (!string.IsNullOrEmpty(entryUuidHex)) i.PutExtra(ExtraEntryUuid, entryUuidHex);
      if (!string.IsNullOrEmpty(title)) i.PutExtra(ExtraEntryTitle, title);
      if (!string.IsNullOrEmpty(url)) i.PutExtra(ExtraEntryUrl, url);
      if (!string.IsNullOrEmpty(groupPath)) i.PutExtra(ExtraEntryGroup, groupPath);
      act.StartActivityForResult(i, RequestCodePickOrCreateAlias);
    }

    public static void LaunchManageAlias(Activity act, int aliasId, PwEntry? linkedEntry = null)
    {
      var i = new Intent(act, typeof(ModernSimpleLoginActivity));
      i.PutExtra(ExtraMode, ModeManage);
      i.PutExtra(ExtraPickerMode, false);
      i.PutExtra(ExtraAliasId, aliasId);
      if (linkedEntry != null)
      {
        i.PutExtra(ExtraEntryUuid, linkedEntry.Uuid.ToHexString().ToUpperInvariant());
        i.PutExtra(ExtraEntryTitle, linkedEntry.Strings.ReadSafe(PwDefs.TitleField));
        i.PutExtra(ExtraEntryUrl, linkedEntry.Strings.ReadSafe(PwDefs.UrlField));
        i.PutExtra(ExtraEntryGroup, linkedEntry.ParentGroup?.GetFullPath());
      }
      act.StartActivity(i);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      base.OnCreate(savedInstanceState);
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      _mode = Intent?.GetStringExtra(ExtraMode) ?? ModeCreate;
      _pickerMode = Intent?.GetBooleanExtra(ExtraPickerMode, false) ?? false;
      _manageAliasId = Intent?.GetIntExtra(ExtraAliasId, 0) ?? 0;
      _entryUuidHex = Intent?.GetStringExtra(ExtraEntryUuid);
      _entryTitle = Intent?.GetStringExtra(ExtraEntryTitle);
      _entryUrl = Intent?.GetStringExtra(ExtraEntryUrl);
      _entryGroup = Intent?.GetStringExtra(ExtraEntryGroup);
      _hostname = SimpleLoginUrlValidator.ExtractHostname(_entryUrl);

      BuildChrome();
    }

    protected override void OnResume()
    {
      base.OnResume();
      if (IsFinishing)
        return;
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }
      _ = LoadActiveModeAsync();
    }

    private void BuildChrome()
    {
      var root = new LinearLayout(this) { Orientation = Orientation.Vertical };
      root.SetBackgroundColor(ColorToken(Resource.Color.modern_bg_canvas));

      var topBar = new LinearLayout(this) { Orientation = Orientation.Horizontal };
      topBar.SetBackgroundColor(ColorToken(Resource.Color.modern_bg_nav));
      topBar.SetGravity(GravityFlags.CenterVertical);
      topBar.SetMinimumHeight(Dp(56));
      topBar.SetPadding(Dp(6), Dp(6), Dp(8), Dp(6));
      Util.InsetListener.ForTopElement(topBar).Apply();

      var backBtn = CreateIconButton(Resource.Drawable.baseline_arrow_back_24, Resource.String.cancel);
      backBtn.Click += (s, e) => Finish();
      topBar.AddView(backBtn, new LinearLayout.LayoutParams(Dp(44), Dp(44)));

      _toolbarTitle = new TextView(this)
      {
        Text = GetString(_mode == ModeManage ? Resource.String.modern_sl_manage_title : Resource.String.modern_sl_title),
        TextSize = 17f
      };
      _toolbarTitle.SetTypeface(null, TypefaceStyle.Bold);
      _toolbarTitle.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      topBar.AddView(_toolbarTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { MarginStart = Dp(4) });

      var settingsBtn = ModernUiWidgets.CreateButton(this, "Settings", ModernButtonVariant.Outlined, textSizeSp: 12f, minHeightDp: 34, horizPadDp: 10);
      settingsBtn.Click += (s, e) => ModernSimpleLoginSettingsActivity.Launch(this);
      topBar.AddView(settingsBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));

      root.AddView(topBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      var div = new View(this);
      div.SetBackgroundColor(ColorToken(Resource.Color.modern_divider));
      root.AddView(div, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, Dp(1)));

      // Mode switch row (Create | Browse)
      var tabRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
      tabRow.SetBackgroundColor(ColorToken(Resource.Color.modern_bg_nav));
      tabRow.SetPadding(Dp(16), Dp(8), Dp(16), Dp(8));
      _tabRow = tabRow;

      _tabCreateBtn = ModernUiWidgets.CreateButton(this, GetString(Resource.String.modern_sl_create_tab), ModernButtonVariant.Tonal, textSizeSp: 13f, minHeightDp: 36, horizPadDp: 14);
      _tabCreateBtn.Click += (s, e) =>
      {
        _mode = ModeCreate;
        _ = LoadActiveModeAsync();
      };
      tabRow.AddView(_tabCreateBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { MarginEnd = Dp(8) });

      _tabBrowseBtn = ModernUiWidgets.CreateButton(this, GetString(Resource.String.modern_sl_browse_tab), ModernButtonVariant.Outlined, textSizeSp: 13f, minHeightDp: 36, horizPadDp: 14);
      _tabBrowseBtn.Click += (s, e) =>
      {
        _mode = ModeBrowse;
        _browsePage = 0;
        _browseAliases.Clear();
        _ = LoadActiveModeAsync();
      };
      tabRow.AddView(_tabBrowseBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
      root.AddView(tabRow, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      var scroll = new ScrollView(this) { FillViewport = true };
      scroll.SetClipToPadding(false);
      Util.InsetListener.ForBottomElement(scroll).Apply();

      _bodyHost = new LinearLayout(this) { Orientation = Orientation.Vertical };
      _bodyHost.SetPadding(Dp(16), Dp(16), Dp(16), Dp(28));
      scroll.AddView(_bodyHost);

      root.AddView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1f));
      SetContentView(root);
    }

    private void UpdateTabChrome()
    {
      bool showTabs = _mode != ModeManage;
      _tabRow.Visibility = showTabs ? ViewStates.Visible : ViewStates.Gone;
      _toolbarTitle.Text = GetString(_mode == ModeManage ? Resource.String.modern_sl_manage_title : Resource.String.modern_sl_title);

      if (showTabs)
      {
        bool createActive = _mode == ModeCreate;
        _tabCreateBtn.SetBackgroundResource(createActive ? Resource.Drawable.modern_btn_primary_bg : Resource.Drawable.modern_btn_outlined_bg);
        _tabCreateBtn.SetTextColor(ColorToken(createActive ? Resource.Color.modern_on_accent : Resource.Color.modern_text_primary));
        _tabBrowseBtn.SetBackgroundResource(!createActive ? Resource.Drawable.modern_btn_primary_bg : Resource.Drawable.modern_btn_outlined_bg);
        _tabBrowseBtn.SetTextColor(ColorToken(!createActive ? Resource.Color.modern_on_accent : Resource.Color.modern_text_primary));
      }
    }

    private async Task LoadActiveModeAsync()
    {
      UpdateTabChrome();
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      if (!ModernSimpleLoginSession.TryCreateClient(db, out var client, out var config, out string? instanceUrl, out string? err)
          || client == null || config == null || instanceUrl == null)
      {
        RenderNotConfigured(err);
        return;
      }

      using (client)
      {
        if (_mode == ModeManage && _manageAliasId > 0)
        {
          await LoadManageAsync(db, client, config, instanceUrl);
        }
        else if (_mode == ModeBrowse)
        {
          await LoadBrowseAsync(db, client, instanceUrl, append: false);
        }
        else
        {
          await LoadCreateAsync(db, client, config, instanceUrl);
        }
      }
    }

    private void RenderNotConfigured(string? detail)
    {
      _bodyHost.RemoveAllViews();
      var card = CreateCard();
      card.AddView(CreateSectionHeader("Setup Required"));
      var msg = new TextView(this)
      {
        Text = GetString(Resource.String.modern_sl_not_configured) + (string.IsNullOrWhiteSpace(detail) ? string.Empty : $"\n\n({detail})"),
        TextSize = 14f
      };
      msg.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      msg.SetPadding(0, Dp(8), 0, Dp(12));
      card.AddView(msg);

      var btn = ModernUiWidgets.CreateButton(this, GetString(Resource.String.modern_sl_configure_btn), ModernButtonVariant.Primary);
      btn.Click += (s, e) => ModernSimpleLoginSettingsActivity.Launch(this);
      card.AddView(btn, MatchWrapParams());
      _bodyHost.AddView(card, CardMarginParams());
    }

    private void RenderLoading(string text)
    {
      _bodyHost.RemoveAllViews();
      var card = CreateCard();
      var tv = new TextView(this) { Text = text, TextSize = 14f };
      tv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      card.AddView(tv);
      _bodyHost.AddView(card, CardMarginParams());
    }

    private void RenderErrorCard(string message, Action retryAction)
    {
      _bodyHost.RemoveAllViews();
      var card = CreateCard();
      card.AddView(CreateSectionHeader("SimpleLogin Error"));
      var tv = new TextView(this) { Text = message, TextSize = 14f };
      tv.SetTextColor(ColorToken(Resource.Color.modern_danger));
      tv.SetPadding(0, Dp(8), 0, Dp(12));
      card.AddView(tv);

      var row = new ModernFlowLayout(this, Dp(8), Dp(8));
      var retryBtn = ModernUiWidgets.CreateButton(this, "Retry", ModernButtonVariant.Primary);
      retryBtn.Click += (s, e) => retryAction();
      row.AddView(retryBtn, WrapParams());

      var cfgBtn = ModernUiWidgets.CreateButton(this, "Settings", ModernButtonVariant.Outlined);
      cfgBtn.Click += (s, e) => ModernSimpleLoginSettingsActivity.Launch(this);
      row.AddView(cfgBtn, WrapParams());

      card.AddView(row, MatchWrapParams());
      _bodyHost.AddView(card, CardMarginParams());
    }

    // ==================== CREATE MODE ====================

    private async Task LoadCreateAsync(Database db, SimpleLoginClient client, SimpleLoginVaultConfig config, string instanceUrl)
    {
      RenderLoading("Loading SimpleLogin alias options…");
      try
      {
        _createRandomMode = config.DefaultCreationMode == SimpleLoginCreationMode.Random;
        _randomMode = config.DefaultRandomMode;

        var cachedMb = ModernSimpleLoginSession.GetCachedMailboxes(db, instanceUrl);
        _mailboxes = cachedMb ?? await client.GetMailboxesAsync();
        if (cachedMb == null)
          ModernSimpleLoginSession.SetCachedMailboxes(db, instanceUrl, _mailboxes);

        _aliasOptions = await client.GetAliasOptionsAsync(_hostname);

        _selectedMailboxIds = config.DefaultMailboxIds.Count > 0
            ? new List<int>(config.DefaultMailboxIds)
            : _mailboxes.Where(m => m.IsDefault).Select(m => m.Id).Take(1).ToList();
        if (_selectedMailboxIds.Count == 0 && _mailboxes.Count > 0)
          _selectedMailboxIds.Add(_mailboxes[0].Id);

        _selectedSuffixIndex = 0;
        if (!string.IsNullOrWhiteSpace(config.DefaultSuffix) && _aliasOptions.Suffixes.Count > 0)
        {
          int idx = _aliasOptions.Suffixes.FindIndex(s => s.Suffix.Equals(config.DefaultSuffix, StringComparison.OrdinalIgnoreCase));
          if (idx >= 0) _selectedSuffixIndex = idx;
        }

        if (!IsFinishing && !IsDestroyed)
          RenderCreateForm(db, config, instanceUrl);
      }
      catch (Exception ex)
      {
        if (!IsFinishing && !IsDestroyed)
          RenderErrorCard(ex.Message, () => _ = LoadActiveModeAsync());
      }
    }

    private void RenderCreateForm(Database db, SimpleLoginVaultConfig config, string instanceUrl)
    {
      _bodyHost.RemoveAllViews();
      var opts = _aliasOptions;
      if (opts == null)
        return;

      // Deduplication recommendation banner if SimpleLogin sees an existing alias for this hostname
      if (opts.Recommendation != null && !string.IsNullOrWhiteSpace(opts.Recommendation.Alias))
      {
        var recBanner = new LinearLayout(this) { Orientation = Orientation.Vertical };
        recBanner.SetBackgroundResource(Resource.Drawable.modern_accent_banner_bg);
        recBanner.SetPadding(Dp(16), Dp(14), Dp(16), Dp(14));

        var recText = new TextView(this)
        {
          Text = $"Existing alias recommended for {opts.Recommendation.Hostname}:\n{opts.Recommendation.Alias}",
          TextSize = 13f
        };
        recText.SetTypeface(null, TypefaceStyle.Bold);
        recText.SetTextColor(ColorToken(Resource.Color.modern_on_accent_soft));
        recBanner.AddView(recText);

        var reuseBtn = ModernUiWidgets.CreateButton(this, _pickerMode ? "Reuse & Link Alias" : "Copy Recommended Alias", ModernButtonVariant.Primary);
        reuseBtn.Click += (s, e) =>
        {
          if (_pickerMode)
            ReturnAliasResult(opts.Recommendation.Alias, 0, instanceUrl);
          else
          {
            CopyToClipboardService.CopyValueToClipboardWithTimeout(this, opts.Recommendation.Alias, false);
            App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_sl_copied_alias), MessageSeverity.Info);
          }
        };
        recBanner.AddView(reuseBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(8) });
        _bodyHost.AddView(recBanner, CardMarginParams());
      }

      if (!opts.CanCreate)
      {
        var warn = new TextView(this)
        {
          Text = "Your SimpleLogin account has reached its alias creation quota. You can still browse and link existing aliases.",
          TextSize = 13f
        };
        warn.SetBackgroundResource(Resource.Drawable.modern_danger_banner_bg);
        warn.SetTextColor(ColorToken(Resource.Color.modern_danger));
        warn.SetPadding(Dp(14), Dp(12), Dp(14), Dp(12));
        _bodyHost.AddView(warn, CardMarginParams());
      }

      var card = CreateCard();
      card.AddView(CreateSectionHeader(_hostname != null ? $"Create Alias · {_hostname}" : "Create New Alias"));

      // Custom vs Random toggle
      var modeGroup = new RadioGroup(this) { Orientation = Orientation.Horizontal };
      var rbCustom = ModernUiWidgets.CreateRadioButton(this, "Custom", !_createRandomMode);
      var rbRandom = ModernUiWidgets.CreateRadioButton(this, "Random", _createRandomMode);
      modeGroup.AddView(rbCustom);
      modeGroup.AddView(rbRandom, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(16) });
      card.AddView(modeGroup);

      // Custom container
      var customBox = new LinearLayout(this) { Orientation = Orientation.Vertical };
      customBox.AddView(CreateFieldLabel("Alias Prefix"));

      string initialPrefix = config.PrefixSource switch
      {
        SimpleLoginPrefixSource.Title => SimpleLoginUrlValidator.SanitizePrefix(_entryTitle),
        SimpleLoginPrefixSource.Manual => string.Empty,
        _ => !string.IsNullOrWhiteSpace(opts.PrefixSuggestion)
            ? opts.PrefixSuggestion
            : SimpleLoginUrlValidator.SuggestPrefixFromHostname(_hostname)
      };

      var prefixEdit = ModernUiWidgets.CreateInputBox(this, initialPrefix, "e.g. github");
      Util.SetNoPersonalizedLearning(prefixEdit);
      customBox.AddView(prefixEdit, MatchWrapParams());

      customBox.AddView(CreateFieldLabel("Domain / Suffix"));
      var suffixLabels = opts.Suffixes.Select(s => s.IsCustom ? $"{s.Suffix} (custom)" : s.Suffix).ToList();
      var suffixBtn = ModernUiWidgets.CreateButton(
          this,
          suffixLabels.Count > 0 ? suffixLabels[Math.Clamp(_selectedSuffixIndex, 0, suffixLabels.Count - 1)] : "(No suffixes)",
          ModernButtonVariant.Outlined);
      suffixBtn.Click += (s, e) =>
      {
        if (suffixLabels.Count == 0) return;
        new MaterialAlertDialogBuilder(this)
            .SetTitle("Select Suffix")
            .SetSingleChoiceItems(suffixLabels.ToArray(), _selectedSuffixIndex, (d, args) =>
            {
              _selectedSuffixIndex = args.Which;
              suffixBtn.Text = suffixLabels[_selectedSuffixIndex];
              ((Dialog?)d)?.Dismiss();
            })
            .Show();
      };
      customBox.AddView(suffixBtn, MatchWrapParams());
      card.AddView(customBox);

      // Random container
      var randomBox = new LinearLayout(this) { Orientation = Orientation.Vertical };
      randomBox.AddView(CreateFieldLabel("Random Generation Mode"));
      var randGroup = new RadioGroup(this) { Orientation = Orientation.Horizontal };
      var rbWord = ModernUiWidgets.CreateRadioButton(this, "Words", _randomMode == SimpleLoginRandomMode.Word);
      var rbUuid = ModernUiWidgets.CreateRadioButton(this, "UUID", _randomMode == SimpleLoginRandomMode.Uuid);
      rbWord.CheckedChange += (s, e) => { if (e.IsChecked) _randomMode = SimpleLoginRandomMode.Word; };
      rbUuid.CheckedChange += (s, e) => { if (e.IsChecked) _randomMode = SimpleLoginRandomMode.Uuid; };
      randGroup.AddView(rbWord);
      randGroup.AddView(rbUuid, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(16) });
      randomBox.AddView(randGroup);
      card.AddView(randomBox);

      void SyncModeVisibility()
      {
        customBox.Visibility = _createRandomMode ? ViewStates.Gone : ViewStates.Visible;
        randomBox.Visibility = _createRandomMode ? ViewStates.Visible : ViewStates.Gone;
      }
      SyncModeVisibility();
      rbCustom.CheckedChange += (s, e) => { if (e.IsChecked) { _createRandomMode = false; SyncModeVisibility(); } };
      rbRandom.CheckedChange += (s, e) => { if (e.IsChecked) { _createRandomMode = true; SyncModeVisibility(); } };

      // Mailboxes selector
      card.AddView(CreateFieldLabel("Forwarding Mailboxes"));
      string FormatSelectedMailboxes()
      {
        var chosen = _mailboxes.Where(m => _selectedMailboxIds.Contains(m.Id)).Select(m => m.Email).ToList();
        return chosen.Count > 0 ? string.Join(", ", chosen) : "Select mailbox…";
      }
      var mbBtn = ModernUiWidgets.CreateButton(this, FormatSelectedMailboxes(), ModernButtonVariant.Outlined);
      mbBtn.Click += (s, e) => ShowMailboxMultiPicker(() => mbBtn.Text = FormatSelectedMailboxes());
      card.AddView(mbBtn, MatchWrapParams());

      // Display Name
      card.AddView(CreateFieldLabel("Display Name (optional)"));
      var nameEdit = ModernUiWidgets.CreateInputBox(this, string.Empty, "Optional sender display name");
      Util.SetNoPersonalizedLearning(nameEdit);
      card.AddView(nameEdit, MatchWrapParams());

      // Standardized Note
      card.AddView(CreateFieldLabel("Alias Note (standardized & searchable)"));
      string defaultNote = ModernSimpleLoginSession.BuildEntryNote(db, config, _entryTitle, _entryUrl, _entryGroup, _entryUuidHex);
      var noteEdit = ModernUiWidgets.CreateInputBox(this, defaultNote, "Optional note");
      noteEdit.SetSingleLine(false);
      noteEdit.SetMinLines(3);
      Util.SetNoPersonalizedLearning(noteEdit);
      card.AddView(noteEdit, MatchWrapParams());

      var createBtn = ModernUiWidgets.CreateButton(this, _pickerMode ? "Create & Use Alias" : "Create Alias", ModernButtonVariant.Primary);
      createBtn.Enabled = opts.CanCreate;
      createBtn.Click += async (s, e) =>
      {
        createBtn.Enabled = false;
        await ExecuteCreateAliasAsync(
            prefixEdit.Text?.Trim() ?? string.Empty,
            nameEdit.Text?.Trim(),
            noteEdit.Text?.Trim(),
            () => createBtn.Enabled = true);
      };
      card.AddView(createBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(14) });

      _bodyHost.AddView(card, CardMarginParams());
    }

    private async Task ExecuteCreateAliasAsync(string prefix, string? displayName, string? note, Action reenable)
    {
      var db = App.Kp2a.CurrentDb;
      if (!ModernSimpleLoginSession.TryCreateClient(db, out var client, out _, out string? instanceUrl, out string? err)
          || client == null || instanceUrl == null)
      {
        App.Kp2a.ShowMessage(this, err ?? "SimpleLogin not configured.", MessageSeverity.Error);
        reenable();
        return;
      }

      try
      {
        using (client)
        {
          SimpleLoginAlias created;
          if (_createRandomMode)
          {
            created = await client.CreateRandomAliasAsync(_randomMode, _hostname, string.IsNullOrWhiteSpace(note) ? null : note);
            bool needPatch = !string.IsNullOrWhiteSpace(displayName) || _selectedMailboxIds.Count > 0;
            if (needPatch)
            {
              await client.UpdateAliasAsync(created.Id, new UpdateAliasRequest
              {
                Name = string.IsNullOrWhiteSpace(displayName) ? null : displayName,
                MailboxIds = _selectedMailboxIds.Count > 0 ? new List<int>(_selectedMailboxIds) : null
              });
            }
          }
          else
          {
            if (string.IsNullOrWhiteSpace(prefix))
            {
              App.Kp2a.ShowMessage(this, "Enter an alias prefix first.", MessageSeverity.Error);
              reenable();
              return;
            }
            if (_aliasOptions == null || _aliasOptions.Suffixes.Count == 0)
            {
              App.Kp2a.ShowMessage(this, "No alias suffixes available.", MessageSeverity.Error);
              reenable();
              return;
            }
            if (_selectedMailboxIds.Count == 0)
            {
              App.Kp2a.ShowMessage(this, "Select at least one forwarding mailbox.", MessageSeverity.Error);
              reenable();
              return;
            }

            var suffix = _aliasOptions.Suffixes[Math.Clamp(_selectedSuffixIndex, 0, _aliasOptions.Suffixes.Count - 1)];
            created = await client.CreateCustomAliasAsync(new CreateCustomAliasRequest
            {
              AliasPrefix = prefix,
              SignedSuffix = suffix.SignedSuffix,
              MailboxIds = new List<int>(_selectedMailboxIds),
              Name = string.IsNullOrWhiteSpace(displayName) ? null : displayName,
              Note = string.IsNullOrWhiteSpace(note) ? null : note
            }, _hostname);
          }

          if (_pickerMode)
          {
            ReturnAliasResult(created.Email, created.Id, instanceUrl);
          }
          else
          {
            CopyToClipboardService.CopyValueToClipboardWithTimeout(this, created.Email, false);
            App.Kp2a.ShowMessage(this, $"{GetString(Resource.String.modern_sl_copied_alias)}: {created.Email}", MessageSeverity.Info);
            _manageAliasId = created.Id;
            _mode = ModeManage;
            await LoadActiveModeAsync();
          }
        }
      }
      catch (Exception ex)
      {
        App.Kp2a.ShowMessage(this, ex.Message, MessageSeverity.Error);
        reenable();
      }
    }

    // ==================== BROWSE & LINK MODE ====================

    private async Task LoadBrowseAsync(Database db, SimpleLoginClient client, string instanceUrl, bool append)
    {
      if (!append)
        RenderLoading("Loading SimpleLogin aliases…");

      try
      {
        var page = await client.ListAliasesAsync(_browsePage, _browseQuery, _browseFilter);
        if (!append)
          _browseAliases.Clear();
        _browseAliases.AddRange(page);
        _browseHasMore = page.Count >= 20;

        if (!IsFinishing && !IsDestroyed)
          RenderBrowseList(instanceUrl);
      }
      catch (Exception ex)
      {
        if (!IsFinishing && !IsDestroyed)
          RenderErrorCard(ex.Message, () => _ = LoadActiveModeAsync());
      }
    }

    private void RenderBrowseList(string instanceUrl)
    {
      _bodyHost.RemoveAllViews();

      var searchCard = CreateCard();
      var searchRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
      searchRow.SetGravity(GravityFlags.CenterVertical);

      var searchEdit = ModernUiWidgets.CreateInputBox(this, _browseQuery, "Search aliases…");
      Util.SetNoPersonalizedLearning(searchEdit);
      searchRow.AddView(searchEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var goBtn = ModernUiWidgets.CreateButton(this, "Search", ModernButtonVariant.Primary);
      goBtn.Click += (s, e) =>
      {
        _browseQuery = searchEdit.Text?.Trim() ?? string.Empty;
        _browsePage = 0;
        _ = LoadActiveModeAsync();
      };
      searchRow.AddView(goBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(8) });
      searchCard.AddView(searchRow, MatchWrapParams());

      var chips = new ModernFlowLayout(this, Dp(6), Dp(6));
      chips.SetPadding(0, Dp(10), 0, 0);
      foreach (var pair in new[]
      {
        ("All", SimpleLoginAliasListFilter.All),
        ("Enabled", SimpleLoginAliasListFilter.Enabled),
        ("Disabled", SimpleLoginAliasListFilter.Disabled),
        ("Pinned", SimpleLoginAliasListFilter.Pinned)
      })
      {
        var filter = pair.Item2;
        chips.AddView(ModernUiWidgets.CreateFilterChip(this, pair.Item1, _browseFilter == filter, () =>
        {
          _browseFilter = filter;
          _browsePage = 0;
          _ = LoadActiveModeAsync();
        }), WrapParams());
      }
      searchCard.AddView(chips, MatchWrapParams());
      _bodyHost.AddView(searchCard, CardMarginParams());

      if (_browseAliases.Count == 0)
      {
        var emptyCard = CreateCard();
        var tv = new TextView(this) { Text = "No aliases found.", TextSize = 14f };
        tv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        emptyCard.AddView(tv);
        _bodyHost.AddView(emptyCard, CardMarginParams());
        return;
      }

      foreach (var alias in _browseAliases)
      {
        var a = alias;
        var itemCard = CreateCard();
        var titleTv = new TextView(this) { Text = a.Email, TextSize = 15f };
        titleTv.SetTypeface(null, TypefaceStyle.Bold);
        titleTv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        itemCard.AddView(titleTv);

        string status = (a.Enabled ? "Enabled" : "Disabled") + (a.Pinned ? " · Pinned" : "") + $" · {a.NbForward} fwd / {a.NbBlock} blk";
        var subTv = new TextView(this) { Text = status, TextSize = 12f };
        subTv.SetTextColor(ColorToken(a.Enabled ? Resource.Color.modern_text_secondary : Resource.Color.modern_danger));
        subTv.SetPadding(0, Dp(3), 0, 0);
        itemCard.AddView(subTv);

        if (!string.IsNullOrWhiteSpace(a.Note))
        {
          var noteTv = new TextView(this) { Text = a.Note!.Split('\n')[0], TextSize = 12f };
          noteTv.SetTextColor(ColorToken(Resource.Color.modern_text_hint));
          noteTv.SetPadding(0, Dp(3), 0, 0);
          itemCard.AddView(noteTv);
        }

        var actions = new ModernFlowLayout(this, Dp(8), Dp(8));
        actions.SetPadding(0, Dp(8), 0, 0);

        if (_pickerMode)
        {
          var linkBtn = ModernUiWidgets.CreateButton(this, "Link to Entry", ModernButtonVariant.Primary);
          linkBtn.Click += (s, e) => ReturnAliasResult(a.Email, a.Id, instanceUrl);
          actions.AddView(linkBtn, WrapParams());
        }

        var copyBtn = ModernUiWidgets.CreateButton(this, "Copy", ModernButtonVariant.Tonal);
        copyBtn.Click += (s, e) =>
        {
          CopyToClipboardService.CopyValueToClipboardWithTimeout(this, a.Email, false);
          App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_sl_copied_alias), MessageSeverity.Info);
        };
        actions.AddView(copyBtn, WrapParams());

        var manageBtn = ModernUiWidgets.CreateButton(this, "Manage", ModernButtonVariant.Outlined);
        manageBtn.Click += (s, e) =>
        {
          _manageAliasId = a.Id;
          _mode = ModeManage;
          _ = LoadActiveModeAsync();
        };
        actions.AddView(manageBtn, WrapParams());

        itemCard.AddView(actions, MatchWrapParams());
        _bodyHost.AddView(itemCard, CardMarginParams());
      }

      if (_browseHasMore)
      {
        var moreBtn = ModernUiWidgets.CreateButton(this, "Load More", ModernButtonVariant.Outlined);
        moreBtn.Click += async (s, e) =>
        {
          moreBtn.Enabled = false;
          _browsePage++;
          var db = App.Kp2a.CurrentDb;
          if (ModernSimpleLoginSession.TryCreateClient(db, out var c, out _, out string? inst, out _) && c != null && inst != null && db != null)
          {
            using (c)
              await LoadBrowseAsync(db, c, inst, append: true);
          }
        };
        _bodyHost.AddView(moreBtn, CardMarginParams());
      }
    }

    // ==================== MANAGE ALIAS MODE ====================

    private async Task LoadManageAsync(Database db, SimpleLoginClient client, SimpleLoginVaultConfig config, string instanceUrl)
    {
      RenderLoading("Loading alias details…");
      try
      {
        var cachedMb = ModernSimpleLoginSession.GetCachedMailboxes(db, instanceUrl);
        _mailboxes = cachedMb ?? await client.GetMailboxesAsync();
        if (cachedMb == null)
          ModernSimpleLoginSession.SetCachedMailboxes(db, instanceUrl, _mailboxes);

        _managedAlias = await client.GetAliasAsync(_manageAliasId);
        _managedContacts = await client.GetAliasContactsAsync(_manageAliasId);
        _managedActivities = await client.GetAliasActivitiesAsync(_manageAliasId);
        _selectedMailboxIds = _managedAlias.Mailboxes.Select(m => m.Id).ToList();

        if (!IsFinishing && !IsDestroyed)
          RenderManageView(db, config);
      }
      catch (Exception ex)
      {
        if (!IsFinishing && !IsDestroyed)
          RenderErrorCard(ex.Message, () => _ = LoadActiveModeAsync());
      }
    }

    private void RenderManageView(Database db, SimpleLoginVaultConfig config)
    {
      _bodyHost.RemoveAllViews();
      var alias = _managedAlias;
      if (alias == null)
        return;

      // Overview & Toggles Card
      var topCard = CreateCard();
      topCard.AddView(CreateSectionHeader("Alias Overview"));

      var emailTv = new TextView(this) { Text = alias.Email, TextSize = 17f };
      emailTv.SetTypeface(null, TypefaceStyle.Bold);
      emailTv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      emailTv.SetTextIsSelectable(true);
      emailTv.SetPadding(0, Dp(6), 0, Dp(4));
      topCard.AddView(emailTv);

      var statsTv = new TextView(this)
      {
        Text = $"Forwarded: {alias.NbForward} · Blocked: {alias.NbBlock} · Replies: {alias.NbReply}",
        TextSize = 12f
      };
      statsTv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      topCard.AddView(statsTv);

      var quickRow = new ModernFlowLayout(this, Dp(8), Dp(8));
      quickRow.SetPadding(0, Dp(10), 0, Dp(6));

      var copyBtn = ModernUiWidgets.CreateButton(this, "Copy Alias", ModernButtonVariant.Primary);
      copyBtn.Click += (s, e) =>
      {
        CopyToClipboardService.CopyValueToClipboardWithTimeout(this, alias.Email, false);
        App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_sl_copied_alias), MessageSeverity.Info);
      };
      quickRow.AddView(copyBtn, WrapParams());

      var toggleBtn = ModernUiWidgets.CreateButton(
          this,
          alias.Enabled ? "Disable Alias" : "Enable Alias",
          alias.Enabled ? ModernButtonVariant.Outlined : ModernButtonVariant.Tonal);
      toggleBtn.Click += async (s, e) =>
      {
        toggleBtn.Enabled = false;
        await RunWithClientAsync(async c =>
        {
          alias.Enabled = await c.ToggleAliasAsync(alias.Id);
          App.Kp2a.ShowMessage(this, alias.Enabled ? "Alias enabled." : "Alias disabled.", MessageSeverity.Info);
          RenderManageView(db, config);
        });
      };
      quickRow.AddView(toggleBtn, WrapParams());

      var delBtn = ModernUiWidgets.CreateButton(this, "Delete Alias", ModernButtonVariant.Danger);
      delBtn.Click += (s, e) => ConfirmDeleteAlias(alias);
      quickRow.AddView(delBtn, WrapParams());

      topCard.AddView(quickRow, MatchWrapParams());
      _bodyHost.AddView(topCard, CardMarginParams());

      // Properties Card
      var propsCard = CreateCard();
      propsCard.AddView(CreateSectionHeader("Alias Settings & Note"));

      var cbPinned = ModernUiWidgets.CreateCheckBox(this, "Pinned", alias.Pinned);
      var cbDisablePgp = ModernUiWidgets.CreateCheckBox(this, "Disable PGP encryption", alias.DisablePgp);
      propsCard.AddView(cbPinned);
      propsCard.AddView(cbDisablePgp);

      propsCard.AddView(CreateFieldLabel("Display Name"));
      var nameEdit = ModernUiWidgets.CreateInputBox(this, alias.Name ?? string.Empty, "Display name");
      Util.SetNoPersonalizedLearning(nameEdit);
      propsCard.AddView(nameEdit, MatchWrapParams());

      propsCard.AddView(CreateFieldLabel("Forwarding Mailboxes"));
      string FormatMb()
      {
        var names = _mailboxes.Where(m => _selectedMailboxIds.Contains(m.Id)).Select(m => m.Email).ToList();
        return names.Count > 0 ? string.Join(", ", names) : "Select mailbox…";
      }
      var mbBtn = ModernUiWidgets.CreateButton(this, FormatMb(), ModernButtonVariant.Outlined);
      mbBtn.Click += (s, e) => ShowMailboxMultiPicker(() => mbBtn.Text = FormatMb());
      propsCard.AddView(mbBtn, MatchWrapParams());

      propsCard.AddView(CreateFieldLabel("Note"));
      var noteEdit = ModernUiWidgets.CreateInputBox(this, alias.Note ?? string.Empty, "Alias note");
      noteEdit.SetSingleLine(false);
      noteEdit.SetMinLines(3);
      Util.SetNoPersonalizedLearning(noteEdit);
      propsCard.AddView(noteEdit, MatchWrapParams());

      var propsActions = new ModernFlowLayout(this, Dp(8), Dp(8));
      propsActions.SetPadding(0, Dp(10), 0, 0);

      var savePropsBtn = ModernUiWidgets.CreateButton(this, "Save Changes", ModernButtonVariant.Primary);
      savePropsBtn.Click += async (s, e) =>
      {
        savePropsBtn.Enabled = false;
        await RunWithClientAsync(async c =>
        {
          await c.UpdateAliasAsync(alias.Id, new UpdateAliasRequest
          {
            Name = nameEdit.Text?.Trim() ?? string.Empty,
            Note = noteEdit.Text?.Trim() ?? string.Empty,
            Pinned = cbPinned.Checked,
            DisablePgp = cbDisablePgp.Checked,
            MailboxIds = _selectedMailboxIds.Count > 0 ? new List<int>(_selectedMailboxIds) : null
          });
          alias.Name = nameEdit.Text?.Trim();
          alias.Note = noteEdit.Text?.Trim();
          alias.Pinned = cbPinned.Checked;
          alias.DisablePgp = cbDisablePgp.Checked;
          App.Kp2a.ShowMessage(this, "Alias updated.", MessageSeverity.Info);
          savePropsBtn.Enabled = true;
        });
      };
      propsActions.AddView(savePropsBtn, WrapParams());

      if (!string.IsNullOrWhiteSpace(_entryTitle) || !string.IsNullOrWhiteSpace(_entryUuidHex))
      {
        var syncNoteBtn = ModernUiWidgets.CreateButton(this, "Sync Note from Entry", ModernButtonVariant.Tonal);
        syncNoteBtn.Click += (s, e) =>
        {
          string? preservedUserNote = null;
          if (SimpleLoginNoteHelper.TryParseNote(noteEdit.Text, out var parsed) && parsed != null)
            preservedUserNote = parsed.UserNote;
          noteEdit.Text = ModernSimpleLoginSession.BuildEntryNote(db, config, _entryTitle, _entryUrl, _entryGroup, _entryUuidHex, preservedUserNote);
        };
        propsActions.AddView(syncNoteBtn, WrapParams());
      }

      propsCard.AddView(propsActions, MatchWrapParams());
      _bodyHost.AddView(propsCard, CardMarginParams());

      // Contacts & Reverse-Aliases Card
      var contactsCard = CreateCard();
      contactsCard.AddView(CreateSectionHeader($"Contacts & Reverse-Aliases ({_managedContacts.Count})"));

      var addContactRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
      addContactRow.SetPadding(0, Dp(8), 0, Dp(8));
      addContactRow.SetGravity(GravityFlags.CenterVertical);
      var newContactEdit = ModernUiWidgets.CreateInputBox(this, string.Empty, "recipient@example.com");
      newContactEdit.InputType = InputTypes.ClassText | InputTypes.TextVariationEmailAddress;
      Util.SetNoPersonalizedLearning(newContactEdit);
      addContactRow.AddView(newContactEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var addContactBtn = ModernUiWidgets.CreateButton(this, "Add", ModernButtonVariant.Tonal);
      addContactBtn.Click += async (s, e) =>
      {
        string email = newContactEdit.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(email))
          return;
        addContactBtn.Enabled = false;
        await RunWithClientAsync(async c =>
        {
          var created = await c.CreateAliasContactAsync(alias.Id, email);
          _managedContacts.Insert(0, created);
          RenderManageView(db, config);
        });
      };
      addContactRow.AddView(addContactBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(8) });
      contactsCard.AddView(addContactRow, MatchWrapParams());

      foreach (var contact in _managedContacts)
      {
        var ct = contact;
        var row = new LinearLayout(this) { Orientation = Orientation.Vertical };
        row.SetPadding(0, Dp(6), 0, Dp(6));

        var cTitle = new TextView(this) { Text = ct.ContactEmail + (ct.BlockForward ? " (Blocked)" : ""), TextSize = 14f };
        cTitle.SetTypeface(null, TypefaceStyle.Bold);
        cTitle.SetTextColor(ColorToken(ct.BlockForward ? Resource.Color.modern_danger : Resource.Color.modern_text_primary));
        row.AddView(cTitle);

        string revAddr = !string.IsNullOrWhiteSpace(ct.ReverseAliasAddress) ? ct.ReverseAliasAddress : ct.ReverseAlias;
        if (!string.IsNullOrWhiteSpace(revAddr))
        {
          var revTv = new TextView(this) { Text = revAddr, TextSize = 12f };
          revTv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
          row.AddView(revTv);
        }

        var cActions = new ModernFlowLayout(this, Dp(6), Dp(6));
        cActions.SetPadding(0, Dp(4), 0, 0);

        if (!string.IsNullOrWhiteSpace(revAddr))
        {
          var copyRev = ModernUiWidgets.CreateButton(this, "Copy Reverse-Alias", ModernButtonVariant.Tonal, minHeightDp: 32, horizPadDp: 10);
          copyRev.Click += (s, e) =>
          {
            CopyToClipboardService.CopyValueToClipboardWithTimeout(this, revAddr, false);
            App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_sl_copied_reverse), MessageSeverity.Info);
          };
          cActions.AddView(copyRev, WrapParams());
        }

        var blkBtn = ModernUiWidgets.CreateButton(this, ct.BlockForward ? "Unblock" : "Block", ModernButtonVariant.Outlined, minHeightDp: 32, horizPadDp: 10);
        blkBtn.Click += async (s, e) =>
        {
          await RunWithClientAsync(async c =>
          {
            ct.BlockForward = await c.ToggleContactAsync(ct.Id);
            RenderManageView(db, config);
          });
        };
        cActions.AddView(blkBtn, WrapParams());

        var rmBtn = ModernUiWidgets.CreateButton(this, "Remove", ModernButtonVariant.Danger, minHeightDp: 32, horizPadDp: 10);
        rmBtn.Click += async (s, e) =>
        {
          await RunWithClientAsync(async c =>
          {
            await c.DeleteContactAsync(ct.Id);
            _managedContacts.Remove(ct);
            RenderManageView(db, config);
          });
        };
        cActions.AddView(rmBtn, WrapParams());

        row.AddView(cActions, MatchWrapParams());
        contactsCard.AddView(row, MatchWrapParams());
      }
      _bodyHost.AddView(contactsCard, CardMarginParams());

      // Recent Activity Card
      var actCard = CreateCard();
      actCard.AddView(CreateSectionHeader($"Recent Activity ({_managedActivities.Count})"));
      if (_managedActivities.Count == 0)
      {
        var noneTv = new TextView(this) { Text = "No recent activity.", TextSize = 13f };
        noneTv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        noneTv.SetPadding(0, Dp(6), 0, 0);
        actCard.AddView(noneTv);
      }
      else
      {
        foreach (var act in _managedActivities.Take(10))
        {
          string when = act.Timestamp > 0
              ? DateTimeOffset.FromUnixTimeSeconds(act.Timestamp).ToLocalTime().ToString("g", CultureInfo.CurrentUICulture)
              : string.Empty;
          var line = new TextView(this)
          {
            Text = $"{act.Action.ToUpperInvariant()} · {act.From} → {act.To}" + (string.IsNullOrEmpty(when) ? "" : $"\n{when}"),
            TextSize = 12f
          };
          line.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
          line.SetPadding(0, Dp(6), 0, Dp(4));
          actCard.AddView(line);
        }
      }
      _bodyHost.AddView(actCard, CardMarginParams());
    }

    private void ConfirmDeleteAlias(SimpleLoginAlias alias)
    {
      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_sl_delete_confirm_title)
          .SetMessage(GetString(Resource.String.modern_sl_delete_confirm_msg, alias.Email))
          .SetPositiveButton(Resource.String.menu_delete, async (s, e) =>
          {
            await RunWithClientAsync(async c =>
            {
              await c.DeleteAliasAsync(alias.Id);
              App.Kp2a.ShowMessage(this, "Alias deleted.", MessageSeverity.Info);
              Finish();
            });
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private async Task RunWithClientAsync(Func<SimpleLoginClient, Task> action)
    {
      var db = App.Kp2a.CurrentDb;
      if (!ModernSimpleLoginSession.TryCreateClient(db, out var client, out _, out _, out string? err) || client == null)
      {
        App.Kp2a.ShowMessage(this, err ?? "SimpleLogin not configured.", MessageSeverity.Error);
        return;
      }

      try
      {
        using (client)
          await action(client);
      }
      catch (Exception ex)
      {
        App.Kp2a.ShowMessage(this, ex.Message, MessageSeverity.Error);
      }
    }

    private void ShowMailboxMultiPicker(Action onUpdated)
    {
      if (_mailboxes.Count == 0)
        return;

      string[] labels = _mailboxes.Select(m => m.IsDefault ? $"{m.Email} (default)" : m.Email).ToArray();
      bool[] flags = _mailboxes.Select(m => _selectedMailboxIds.Contains(m.Id)).ToArray();

      new MaterialAlertDialogBuilder(this)
          .SetTitle("Forwarding Mailboxes")
          .SetMultiChoiceItems(labels, flags, (s, args) => flags[args.Which] = args.IsChecked)
          .SetPositiveButton(Android.Resource.String.Ok, (s, e) =>
          {
            _selectedMailboxIds = new List<int>();
            for (int i = 0; i < _mailboxes.Count; i++)
            {
              if (flags[i])
                _selectedMailboxIds.Add(_mailboxes[i].Id);
            }
            onUpdated();
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private void ReturnAliasResult(string email, int aliasId, string instanceUrl)
    {
      var result = new Intent();
      result.PutExtra(ExtraResultEmail, email);
      result.PutExtra(ExtraResultAliasId, aliasId);
      result.PutExtra(ExtraResultInstanceUrl, instanceUrl);
      SetResult(Result.Ok, result);
      Finish();
    }

    private ImageButton CreateIconButton(int drawableRes, int descRes)
    {
      var btn = new ImageButton(this);
      btn.SetImageResource(drawableRes);
      btn.SetColorFilter(ColorToken(Resource.Color.modern_text_primary), PorterDuff.Mode.SrcIn!);
      btn.ContentDescription = GetString(descRes);
      var outVal = new Android.Util.TypedValue();
      if (Theme?.ResolveAttribute(Android.Resource.Attribute.SelectableItemBackgroundBorderless, outVal, true) == true)
        btn.SetBackgroundResource(outVal.ResourceId);
      btn.SetPadding(Dp(10), Dp(10), Dp(10), Dp(10));
      return btn;
    }

    private LinearLayout CreateCard()
    {
      var card = new LinearLayout(this) { Orientation = Orientation.Vertical };
      card.SetBackgroundResource(Resource.Drawable.modern_card_bg);
      int p = Dp(16);
      card.SetPadding(p, p, p, p);
      return card;
    }

    private TextView CreateSectionHeader(string text)
    {
      var tv = new TextView(this) { Text = text, TextSize = 12f };
      tv.SetTypeface(null, TypefaceStyle.Bold);
      tv.SetAllCaps(true);
      tv.SetTextColor(ColorToken(Resource.Color.modern_accent_primary));
      return tv;
    }

    private TextView CreateFieldLabel(string text)
    {
      var tv = new TextView(this) { Text = text, TextSize = 12f };
      tv.SetTypeface(null, TypefaceStyle.Bold);
      tv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      tv.SetPadding(0, Dp(10), 0, Dp(2));
      return tv;
    }

    private LinearLayout.LayoutParams CardMarginParams() =>
        new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { BottomMargin = Dp(12) };

    private static ViewGroup.LayoutParams WrapParams() =>
        new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent);

    private static LinearLayout.LayoutParams MatchWrapParams() =>
        new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent);

    private Color ColorToken(int resId) => new Color(ContextCompat.GetColor(this, resId));
    private int Dp(int dp) => (int)Util.convertDpToPixel(dp, this);
  }
}
#endif
