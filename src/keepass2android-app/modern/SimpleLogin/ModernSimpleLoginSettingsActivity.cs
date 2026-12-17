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
using Kp2aSimpleLogin;
using keepass2android.modern.Core;
using keepass2android.Utils;

namespace keepass2android.modern.SimpleLogin
{
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_NoActionBar",
      WindowSoftInputMode = SoftInput.AdjustResize | SoftInput.StateHidden,
      Exported = false)]
  public class ModernSimpleLoginSettingsActivity : LockCloseActivity
  {
    private SimpleLoginVaultConfig _config = new SimpleLoginVaultConfig();
    private List<SimpleLoginMailbox> _mailboxes = new List<SimpleLoginMailbox>();
    private List<string> _availableSuffixes = new List<string>();

    private TextView _credEntryLabel = null!;
    private TextView _apiKeyFieldLabel = null!;
    private EditText _instanceUrlEdit = null!;
    private TextView _connectionStatus = null!;
    private RadioButton _rbModeCustom = null!;
    private RadioButton _rbModeRandom = null!;
    private RadioButton _rbRandWord = null!;
    private RadioButton _rbRandUuid = null!;
    private RadioButton _rbPrefixHost = null!;
    private RadioButton _rbPrefixTitle = null!;
    private RadioButton _rbPrefixManual = null!;
    private TextView _defaultSuffixLabel = null!;
    private TextView _defaultMailboxesLabel = null!;
    private CheckBox _cbNoteTitle = null!;
    private CheckBox _cbNoteUrl = null!;
    private CheckBox _cbNoteVault = null!;
    private CheckBox _cbNoteGroup = null!;
    private CheckBox _cbNoteUuid = null!;

    public static void Launch(Activity act)
    {
      act.StartActivity(new Intent(act, typeof(ModernSimpleLoginSettingsActivity)));
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      base.OnCreate(savedInstanceState);
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      var db = App.Kp2a.CurrentDb;
      _config = ModernSimpleLoginSession.ReadConfig(db);

      BuildUi(db);
      RefreshBoundLabels(db);
    }

    private void BuildUi(Database db)
    {
      var root = new LinearLayout(this) { Orientation = Orientation.Vertical };
      root.SetBackgroundColor(ColorToken(Resource.Color.modern_bg_canvas));

      // Top bar
      var topBar = new LinearLayout(this) { Orientation = Orientation.Horizontal };
      topBar.SetBackgroundColor(ColorToken(Resource.Color.modern_bg_nav));
      topBar.SetGravity(GravityFlags.CenterVertical);
      topBar.SetMinimumHeight(Dp(56));
      topBar.SetPadding(Dp(6), Dp(6), Dp(12), Dp(6));
      Util.InsetListener.ForTopElement(topBar).Apply();

      var backBtn = new ImageButton(this);
      backBtn.SetImageResource(Resource.Drawable.baseline_arrow_back_24);
      backBtn.SetColorFilter(ColorToken(Resource.Color.modern_text_primary), PorterDuff.Mode.SrcIn!);
      var outVal = new Android.Util.TypedValue();
      if (Theme?.ResolveAttribute(Android.Resource.Attribute.SelectableItemBackgroundBorderless, outVal, true) == true)
        backBtn.SetBackgroundResource(outVal.ResourceId);
      backBtn.SetPadding(Dp(10), Dp(10), Dp(10), Dp(10));
      backBtn.Click += (s, e) => Finish();
      topBar.AddView(backBtn, new LinearLayout.LayoutParams(Dp(44), Dp(44)));

      var titleTv = new TextView(this)
      {
        Text = GetString(Resource.String.modern_sl_settings_title),
        TextSize = 17f
      };
      titleTv.SetTypeface(null, TypefaceStyle.Bold);
      titleTv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      topBar.AddView(titleTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { MarginStart = Dp(4) });

      if (db.CanWrite)
      {
        var saveBtn = ModernUiWidgets.CreateButton(this, GetString(Resource.String.entry_save), ModernButtonVariant.Primary, textSizeSp: 13f, minHeightDp: 36, horizPadDp: 14);
        saveBtn.Click += (s, e) => SaveAndClose();
        topBar.AddView(saveBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
      }

      root.AddView(topBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      var div = new View(this);
      div.SetBackgroundColor(ColorToken(Resource.Color.modern_divider));
      root.AddView(div, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, Dp(1)));

      var scroll = new ScrollView(this) { FillViewport = true };
      scroll.SetClipToPadding(false);
      Util.InsetListener.ForBottomElement(scroll).Apply();

      var content = new LinearLayout(this) { Orientation = Orientation.Vertical };
      content.SetPadding(Dp(16), Dp(16), Dp(16), Dp(24));

      // Card 1: Connection & Credential Entry
      var connCard = CreateCard();
      connCard.AddView(CreateSectionHeader("Connection & API Key"));

      var infoTv = CreateHelperText("API keys are read on demand from a linked KDBX entry and are never stored in Android preferences.");
      connCard.AddView(infoTv);

      _credEntryLabel = CreateValueLabel();
      connCard.AddView(_credEntryLabel);

      var credRow = new ModernFlowLayout(this, Dp(8), Dp(8));
      credRow.SetPadding(0, Dp(8), 0, 0);

      var pickEntryBtn = ModernUiWidgets.CreateButton(this, "Pick Vault Entry", ModernButtonVariant.Tonal);
      pickEntryBtn.Click += (s, e) => ShowCredentialEntryPicker();
      credRow.AddView(pickEntryBtn, WrapParams());

      if (db.CanWrite)
      {
        var createEntryBtn = ModernUiWidgets.CreateButton(this, "Create API Key Entry…", ModernButtonVariant.Outlined);
        createEntryBtn.Click += (s, e) => ShowCreateCredentialEntryDialog();
        credRow.AddView(createEntryBtn, WrapParams());
      }

      if (!string.IsNullOrEmpty(_config.CredentialEntryUuid))
      {
        var unlinkBtn = ModernUiWidgets.CreateButton(this, "Unlink", ModernButtonVariant.Danger);
        unlinkBtn.Click += (s, e) =>
        {
          _config.CredentialEntryUuid = null;
          _config.ApiKeyFieldName = null;
          RefreshBoundLabels(db);
        };
        credRow.AddView(unlinkBtn, WrapParams());
      }

      connCard.AddView(credRow, MatchWrapParams());

      _apiKeyFieldLabel = CreateValueLabel();
      _apiKeyFieldLabel.SetPadding(0, Dp(12), 0, 0);
      connCard.AddView(_apiKeyFieldLabel);

      var pickFieldBtn = ModernUiWidgets.CreateButton(this, "Choose API Key Field", ModernButtonVariant.Outlined);
      pickFieldBtn.Click += (s, e) => ShowApiKeyFieldPicker();
      connCard.AddView(pickFieldBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(6) });

      connCard.AddView(CreateFieldLabel("Instance URL Override (optional HTTPS)"));
      _instanceUrlEdit = ModernUiWidgets.CreateInputBox(this, _config.InstanceUrlOverride ?? string.Empty, SimpleLoginUrlValidator.DefaultInstanceUrl);
      _instanceUrlEdit.InputType = InputTypes.ClassText | InputTypes.TextVariationUri;
      Util.SetNoPersonalizedLearning(_instanceUrlEdit);
      connCard.AddView(_instanceUrlEdit, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(4) });

      var testBtn = ModernUiWidgets.CreateButton(this, "Test Connection & Load Options", ModernButtonVariant.Primary);
      testBtn.Click += async (s, e) => await TestConnectionAndLoadAsync();
      connCard.AddView(testBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(12) });

      _connectionStatus = CreateHelperText(string.Empty);
      _connectionStatus.Visibility = ViewStates.Gone;
      connCard.AddView(_connectionStatus);

      content.AddView(connCard, CardMarginParams());

      // Card 2: Default Alias Creation Settings
      var defaultsCard = CreateCard();
      defaultsCard.AddView(CreateSectionHeader("Default Alias Creation"));

      defaultsCard.AddView(CreateFieldLabel("Creation Mode"));
      var modeGroup = new RadioGroup(this) { Orientation = Orientation.Horizontal };
      _rbModeCustom = ModernUiWidgets.CreateRadioButton(this, "Custom", _config.DefaultCreationMode == SimpleLoginCreationMode.Custom);
      _rbModeRandom = ModernUiWidgets.CreateRadioButton(this, "Random", _config.DefaultCreationMode == SimpleLoginCreationMode.Random);
      modeGroup.AddView(_rbModeCustom);
      modeGroup.AddView(_rbModeRandom, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(16) });
      defaultsCard.AddView(modeGroup);

      defaultsCard.AddView(CreateFieldLabel("Random Alias Mode"));
      var randGroup = new RadioGroup(this) { Orientation = Orientation.Horizontal };
      _rbRandWord = ModernUiWidgets.CreateRadioButton(this, "Words", _config.DefaultRandomMode == SimpleLoginRandomMode.Word);
      _rbRandUuid = ModernUiWidgets.CreateRadioButton(this, "UUID", _config.DefaultRandomMode == SimpleLoginRandomMode.Uuid);
      randGroup.AddView(_rbRandWord);
      randGroup.AddView(_rbRandUuid, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(16) });
      defaultsCard.AddView(randGroup);

      defaultsCard.AddView(CreateFieldLabel("Custom Prefix Source"));
      var prefixGroup = new RadioGroup(this) { Orientation = Orientation.Horizontal };
      _rbPrefixHost = ModernUiWidgets.CreateRadioButton(this, "Hostname", _config.PrefixSource == SimpleLoginPrefixSource.Hostname);
      _rbPrefixTitle = ModernUiWidgets.CreateRadioButton(this, "Title", _config.PrefixSource == SimpleLoginPrefixSource.Title);
      _rbPrefixManual = ModernUiWidgets.CreateRadioButton(this, "Manual", _config.PrefixSource == SimpleLoginPrefixSource.Manual);
      prefixGroup.AddView(_rbPrefixHost);
      prefixGroup.AddView(_rbPrefixTitle, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(10) });
      prefixGroup.AddView(_rbPrefixManual, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(10) });
      defaultsCard.AddView(prefixGroup);

      _defaultSuffixLabel = CreateValueLabel();
      _defaultSuffixLabel.SetPadding(0, Dp(10), 0, 0);
      defaultsCard.AddView(_defaultSuffixLabel);

      var pickSuffixBtn = ModernUiWidgets.CreateButton(this, "Choose Default Domain / Suffix", ModernButtonVariant.Outlined);
      pickSuffixBtn.Click += (s, e) => ShowDefaultSuffixPicker();
      defaultsCard.AddView(pickSuffixBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(6) });

      _defaultMailboxesLabel = CreateValueLabel();
      _defaultMailboxesLabel.SetPadding(0, Dp(10), 0, 0);
      defaultsCard.AddView(_defaultMailboxesLabel);

      var pickMbBtn = ModernUiWidgets.CreateButton(this, "Choose Default Mailboxes", ModernButtonVariant.Outlined);
      pickMbBtn.Click += (s, e) => ShowDefaultMailboxesPicker();
      defaultsCard.AddView(pickMbBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { TopMargin = Dp(6) });

      content.AddView(defaultsCard, CardMarginParams());

      // Card 3: Standardized Note Privacy Controls
      var noteCard = CreateCard();
      noteCard.AddView(CreateSectionHeader("Alias Note Metadata (KeePassXC Interoperable)"));
      noteCard.AddView(CreateHelperText("Choose which metadata fields are written to SimpleLogin alias notes. Passwords and secrets are never included."));

      var n = _config.NoteOptions ?? new SimpleLoginNoteOptions();
      _cbNoteTitle = ModernUiWidgets.CreateCheckBox(this, "Include Entry Title", n.IncludeTitle);
      _cbNoteUrl = ModernUiWidgets.CreateCheckBox(this, "Include Entry URL / Hostname", n.IncludeUrl);
      _cbNoteVault = ModernUiWidgets.CreateCheckBox(this, "Include Vault Name", n.IncludeVault);
      _cbNoteGroup = ModernUiWidgets.CreateCheckBox(this, "Include Group Path", n.IncludeGroup);
      _cbNoteUuid = ModernUiWidgets.CreateCheckBox(this, "Include Entry-UUID (recommended for re-linking)", n.IncludeEntryUuid);

      noteCard.AddView(_cbNoteTitle);
      noteCard.AddView(_cbNoteUrl);
      noteCard.AddView(_cbNoteVault);
      noteCard.AddView(_cbNoteGroup);
      noteCard.AddView(_cbNoteUuid);

      content.AddView(noteCard, CardMarginParams());

      scroll.AddView(content);
      root.AddView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1f));
      SetContentView(root);
    }

    private void RefreshBoundLabels(Database db)
    {
      var entry = ModernSimpleLoginSession.FindCredentialEntry(db, _config);
      if (entry != null)
      {
        string title = entry.Strings.ReadSafe(PwDefs.TitleField);
        if (string.IsNullOrWhiteSpace(title))
          title = "(Untitled)";
        _credEntryLabel.Text = $"Linked Entry: {title}";
        string fieldName = string.IsNullOrWhiteSpace(_config.ApiKeyFieldName)
            ? DetectField(entry) + " (auto)"
            : _config.ApiKeyFieldName!;
        _apiKeyFieldLabel.Text = $"API Key Field: {fieldName}";
      }
      else
      {
        _credEntryLabel.Text = "Linked Entry: None";
        _apiKeyFieldLabel.Text = "API Key Field: Not configured";
      }

      _defaultSuffixLabel.Text = string.IsNullOrWhiteSpace(_config.DefaultSuffix)
          ? "Default Suffix: Account default"
          : $"Default Suffix: {_config.DefaultSuffix}";

      if (_config.DefaultMailboxIds.Count == 0)
      {
        _defaultMailboxesLabel.Text = "Default Mailboxes: Account default";
      }
      else if (_mailboxes.Count > 0)
      {
        var names = _mailboxes.Where(m => _config.DefaultMailboxIds.Contains(m.Id)).Select(m => m.Email).ToList();
        _defaultMailboxesLabel.Text = names.Count > 0
            ? "Default Mailboxes: " + string.Join(", ", names)
            : $"Default Mailboxes: {_config.DefaultMailboxIds.Count} selected";
      }
      else
      {
        _defaultMailboxesLabel.Text = $"Default Mailboxes: {string.Join(", ", _config.DefaultMailboxIds)}";
      }
    }

    private static string DetectField(PwEntry entry)
    {
      var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
      foreach (string k in entry.Strings.GetKeys())
        map[k] = entry.Strings.ReadSafe(k);
      return SimpleLoginMetadata.DetectApiKeyFieldName(map);
    }

    private void ShowCredentialEntryPicker()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var entries = db.EntriesById.Values
          .Where(e => e != null && !ModernTemplateDbAdapter.IsRecycled(db, e) && !ModernTemplateDbAdapter.IsTemplateEntry(db, e))
          .OrderByDescending(e => (e.Strings.ReadSafe(PwDefs.TitleField) + " " + e.Strings.ReadSafe(PwDefs.UrlField)).Contains("simplelogin", StringComparison.OrdinalIgnoreCase))
          .ThenBy(e => e.Strings.ReadSafe(PwDefs.TitleField), StringComparer.OrdinalIgnoreCase)
          .ToList();

      if (entries.Count == 0)
      {
        App.Kp2a.ShowMessage(this, "No entries in vault.", MessageSeverity.Info);
        return;
      }

      string[] labels = entries.Select(e =>
      {
        string t = e.Strings.ReadSafe(PwDefs.TitleField);
        if (string.IsNullOrWhiteSpace(t)) t = "(Untitled)";
        string u = e.Strings.ReadSafe(PwDefs.UserNameField);
        return string.IsNullOrWhiteSpace(u) ? t : $"{t} ({u})";
      }).ToArray();

      new MaterialAlertDialogBuilder(this)
          .SetTitle("Select SimpleLogin Entry")
          .SetItems(labels, (s, args) =>
          {
            var chosen = entries[args.Which];
            _config.CredentialEntryUuid = chosen.Uuid.ToHexString().ToUpperInvariant();
            _config.ApiKeyFieldName = DetectField(chosen);
            RefreshBoundLabels(db);
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private void ShowCreateCredentialEntryDialog()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || !db.CanWrite)
        return;

      var box = new LinearLayout(this) { Orientation = Orientation.Vertical };
      box.SetPadding(Dp(20), Dp(12), Dp(20), Dp(4));

      var titleEdit = ModernUiWidgets.CreateInputBox(this, "SimpleLogin API Key", "Entry title");
      var urlEdit = ModernUiWidgets.CreateInputBox(this, SimpleLoginUrlValidator.DefaultInstanceUrl, "https://app.simplelogin.io");
      urlEdit.InputType = InputTypes.ClassText | InputTypes.TextVariationUri;
      var keyEdit = ModernUiWidgets.CreateInputBox(this, string.Empty, "Paste SimpleLogin API key");
      keyEdit.InputType = InputTypes.ClassText | InputTypes.TextVariationPassword;
      Util.SetNoPersonalizedLearning(titleEdit);
      Util.SetNoPersonalizedLearning(urlEdit);
      Util.SetNoPersonalizedLearning(keyEdit);

      box.AddView(CreateFieldLabel("Entry Title"));
      box.AddView(titleEdit);
      box.AddView(CreateFieldLabel("Instance URL (HTTPS)"));
      box.AddView(urlEdit);
      box.AddView(CreateFieldLabel("SimpleLogin API Key (stored protected)"));
      box.AddView(keyEdit);

      new MaterialAlertDialogBuilder(this)
          .SetTitle("Create SimpleLogin API Key Entry")
          .SetView(box)
          .SetPositiveButton(Resource.String.entry_save, (s, e) =>
          {
            string rawUrl = urlEdit.Text?.Trim() ?? string.Empty;
            string apiKey = keyEdit.Text?.Trim() ?? string.Empty;
            if (!SimpleLoginUrlValidator.TryValidateInstanceUrl(rawUrl, out var validUri, out string? urlErr) || validUri == null)
            {
              App.Kp2a.ShowMessage(this, urlErr ?? "Invalid HTTPS URL.", MessageSeverity.Error);
              return;
            }
            if (string.IsNullOrEmpty(apiKey))
            {
              App.Kp2a.ShowMessage(this, "API key is required.", MessageSeverity.Error);
              return;
            }

            ModernSimpleLoginSession.CreateCredentialEntry(this, db, titleEdit.Text ?? "SimpleLogin API Key", validUri.AbsoluteUri.TrimEnd('/'), apiKey, (ok, created, msg) =>
            {
              if (ok && created != null)
              {
                _config.CredentialEntryUuid = created.Uuid.ToHexString().ToUpperInvariant();
                _config.ApiKeyFieldName = "SimpleLogin_API_Key";
                RefreshBoundLabels(db);
                App.Kp2a.ShowMessage(this, "SimpleLogin API Key entry created and linked.", MessageSeverity.Info);
              }
              else if (!string.IsNullOrEmpty(msg))
              {
                App.Kp2a.ShowMessage(this, msg, MessageSeverity.Error);
              }
            });
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private void ShowApiKeyFieldPicker()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var entry = ModernSimpleLoginSession.FindCredentialEntry(db, _config);
      if (entry == null)
      {
        App.Kp2a.ShowMessage(this, "Select a vault entry first.", MessageSeverity.Info);
        return;
      }

      var keys = entry.Strings.GetKeys().OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToList();
      if (keys.Count == 0)
        return;

      int currentIdx = keys.FindIndex(k => k.Equals(_config.ApiKeyFieldName, StringComparison.OrdinalIgnoreCase));
      new MaterialAlertDialogBuilder(this)
          .SetTitle("Select API Key Field")
          .SetSingleChoiceItems(keys.ToArray(), Math.Max(0, currentIdx), (s, args) =>
          {
            _config.ApiKeyFieldName = keys[args.Which];
            RefreshBoundLabels(db);
            ((Dialog?)s)?.Dismiss();
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private async Task TestConnectionAndLoadAsync()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      ReadUiIntoConfig();

      string overrideUrl = _config.InstanceUrlOverride ?? string.Empty;
      if (!string.IsNullOrWhiteSpace(overrideUrl) && !SimpleLoginUrlValidator.TryValidateInstanceUrl(overrideUrl, out _, out string? urlErr))
      {
        ShowConnectionStatus(urlErr ?? "Invalid HTTPS URL.", isError: true);
        return;
      }

      var credEntry = ModernSimpleLoginSession.FindCredentialEntry(db, _config);
      if (credEntry == null)
      {
        ShowConnectionStatus("Link or create a SimpleLogin credential entry first.", isError: true);
        return;
      }

      string fieldName = string.IsNullOrWhiteSpace(_config.ApiKeyFieldName) ? DetectField(credEntry) : _config.ApiKeyFieldName!;
      string apiKey = credEntry.Strings.ReadSafe(fieldName).Trim();
      if (string.IsNullOrEmpty(apiKey))
      {
        ShowConnectionStatus($"Field '{fieldName}' on the linked entry is empty.", isError: true);
        return;
      }

      string instanceUrl = ModernSimpleLoginSession.ResolveInstanceUrl(db, _config);
      ShowConnectionStatus($"Connecting to {instanceUrl}…", isError: false);

      try
      {
        using var client = new SimpleLoginClient(instanceUrl, apiKey);
        var mailboxes = await client.GetMailboxesAsync();
        var options = await client.GetAliasOptionsAsync();

        _mailboxes = mailboxes;
        _availableSuffixes = options.Suffixes.Select(s => s.Suffix).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        ModernSimpleLoginSession.SetCachedMailboxes(db, instanceUrl, mailboxes);

        RefreshBoundLabels(db);
        ShowConnectionStatus($"Connected! Loaded {mailboxes.Count} mailbox(es) and {_availableSuffixes.Count} suffix option(s).", isError: false);
      }
      catch (Exception ex)
      {
        ShowConnectionStatus(ex.Message, isError: true);
      }
    }

    private void ShowConnectionStatus(string text, bool isError)
    {
      _connectionStatus.Visibility = ViewStates.Visible;
      _connectionStatus.Text = text;
      _connectionStatus.SetTextColor(ColorToken(isError ? Resource.Color.modern_danger : Resource.Color.modern_success));
    }

    private void ShowDefaultSuffixPicker()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      if (_availableSuffixes.Count == 0)
      {
        App.Kp2a.ShowMessage(this, "Tap 'Test Connection & Load Options' first to load available domains/suffixes.", MessageSeverity.Info);
        return;
      }

      var items = new List<string> { "Account default" };
      items.AddRange(_availableSuffixes);
      int idx = string.IsNullOrWhiteSpace(_config.DefaultSuffix)
          ? 0
          : Math.Max(0, items.FindIndex(s => s.Equals(_config.DefaultSuffix, StringComparison.OrdinalIgnoreCase)));

      new MaterialAlertDialogBuilder(this)
          .SetTitle("Default Domain / Suffix")
          .SetSingleChoiceItems(items.ToArray(), idx, (s, args) =>
          {
            _config.DefaultSuffix = args.Which == 0 ? null : items[args.Which];
            RefreshBoundLabels(db);
            ((Dialog?)s)?.Dismiss();
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private void ShowDefaultMailboxesPicker()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      if (_mailboxes.Count == 0)
      {
        App.Kp2a.ShowMessage(this, "Tap 'Test Connection & Load Options' first to load mailboxes.", MessageSeverity.Info);
        return;
      }

      string[] labels = _mailboxes.Select(m => m.IsDefault ? $"{m.Email} (default)" : m.Email).ToArray();
      bool[] checkedFlags = _mailboxes.Select(m => _config.DefaultMailboxIds.Contains(m.Id)).ToArray();

      new MaterialAlertDialogBuilder(this)
          .SetTitle("Default Forwarding Mailboxes")
          .SetMultiChoiceItems(labels, checkedFlags, (s, args) =>
          {
            checkedFlags[args.Which] = args.IsChecked;
          })
          .SetPositiveButton(Android.Resource.String.Ok, (s, e) =>
          {
            _config.DefaultMailboxIds = new List<int>();
            for (int i = 0; i < _mailboxes.Count; i++)
            {
              if (checkedFlags[i])
                _config.DefaultMailboxIds.Add(_mailboxes[i].Id);
            }
            RefreshBoundLabels(db);
          })
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private void ReadUiIntoConfig()
    {
      _config.InstanceUrlOverride = string.IsNullOrWhiteSpace(_instanceUrlEdit.Text) ? null : _instanceUrlEdit.Text!.Trim();
      _config.DefaultCreationMode = _rbModeRandom.Checked ? SimpleLoginCreationMode.Random : SimpleLoginCreationMode.Custom;
      _config.DefaultRandomMode = _rbRandUuid.Checked ? SimpleLoginRandomMode.Uuid : SimpleLoginRandomMode.Word;
      _config.PrefixSource = _rbPrefixTitle.Checked
          ? SimpleLoginPrefixSource.Title
          : (_rbPrefixManual.Checked ? SimpleLoginPrefixSource.Manual : SimpleLoginPrefixSource.Hostname);
      _config.NoteOptions = new SimpleLoginNoteOptions
      {
        IncludeTitle = _cbNoteTitle.Checked,
        IncludeUrl = _cbNoteUrl.Checked,
        IncludeVault = _cbNoteVault.Checked,
        IncludeGroup = _cbNoteGroup.Checked,
        IncludeEntryUuid = _cbNoteUuid.Checked
      };
    }

    private void SaveAndClose()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || !db.CanWrite)
      {
        Finish();
        return;
      }

      ReadUiIntoConfig();

      if (!string.IsNullOrWhiteSpace(_config.InstanceUrlOverride)
          && !SimpleLoginUrlValidator.TryValidateInstanceUrl(_config.InstanceUrlOverride, out _, out string? urlErr))
      {
        App.Kp2a.ShowMessage(this, urlErr ?? "Instance URL must use https://.", MessageSeverity.Error);
        return;
      }

      ModernSimpleLoginSession.SaveConfig(this, db, _config, (ok, msg) =>
      {
        if (ok)
        {
          App.Kp2a.ShowMessage(this, "SimpleLogin settings saved to vault.", MessageSeverity.Info);
          SetResult(Result.Ok);
          Finish();
        }
        else if (!string.IsNullOrEmpty(msg))
        {
          App.Kp2a.ShowMessage(this, msg, MessageSeverity.Error);
        }
      });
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

    private TextView CreateValueLabel()
    {
      var tv = new TextView(this) { TextSize = 14f };
      tv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      tv.SetPadding(0, Dp(6), 0, 0);
      return tv;
    }

    private TextView CreateHelperText(string text)
    {
      var tv = new TextView(this) { Text = text, TextSize = 12f };
      tv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      tv.SetPadding(0, Dp(6), 0, Dp(4));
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
