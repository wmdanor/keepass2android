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
using System.Globalization;
using System.Linq;
using Android.App;
using Android.Content;
using Android.Graphics;
using Android.OS;
using Android.Preferences;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using Google.Android.Material.Dialog;
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;
using KeeTrayTOTP.Libraries;
using Kp2aPasskey.Core;
using keepass2android.modern.Core;
using PluginTOTP;
using QRCoder;

namespace keepass2android.modern
{
  /// <summary>
  /// Shared 1Password-style entry detail renderer used by both ModernEntryActivity and the
  /// sw600dp tablet right-hand detail pane in ModernVaultActivity.
  /// Enforces plain-text rendering, KeePassXC palette tokens, timed clipboard copy,
  /// live TOTP countdown + QR modal, and ScrubSensitiveState() on background/lock boundaries.
  /// </summary>
  public sealed class ModernEntryDetailRenderer
  {
    private const string MaskedPlaceholder = "••••••••••••";

    private readonly Activity _activity;
    private readonly Database _db;
    private readonly PwEntry _entry;
    private readonly PwEntry? _historyParentEntry;
    private readonly int _historyIndex;
    private readonly bool _isEmbeddedPane;
    private readonly Action? _onEditClicked;
    private readonly Action? _onOpenFullViewClicked;
    private readonly Action<int>? _onOpenHistoryVersion;
    private readonly Action? _onRestoreHistoryClicked;
    private readonly Action? _onRemoveHistoryClicked;
    private readonly Action<string>? _onExportAttachmentClicked;
    private readonly Action<string>? _onViewAttachmentClicked;
    private readonly Action? _onSaveAsTemplateClicked;

    private readonly PasswordFont _passwordFont = new PasswordFont();
    private readonly List<Action<bool>> _secretVisibilitySetters = new List<Action<bool>>();
    private readonly List<Action> _privateKeyScrubbers = new List<Action>();
    private readonly List<Dialog> _activeDialogs = new List<Dialog>();

    private bool _allSecretsRevealed;
    private bool _maskPasswordByDefault = true;
    private bool _maskNotesByDefault;
    private bool _addedFlagSecureForPrivateKey;

    private Handler? _totpHandler;
    private Java.Lang.IRunnable? _totpRunnable;
    private TotpData? _activeTotpData;
    private TextView? _totpCodeView;
    private TextView? _totpCountdownView;
    private ProgressBar? _totpProgressBar;
    private string _currentTotpRawCode = string.Empty;
    private bool _totpRevealed;

    public ModernEntryDetailRenderer(
        Activity activity,
        Database db,
        PwEntry entry,
        PwEntry? historyParentEntry,
        int historyIndex,
        bool isEmbeddedPane,
        Action? onEditClicked = null,
        Action? onOpenFullViewClicked = null,
        Action<int>? onOpenHistoryVersion = null,
        Action? onRestoreHistoryClicked = null,
        Action? onRemoveHistoryClicked = null,
        Action<string>? onExportAttachmentClicked = null,
        Action<string>? onViewAttachmentClicked = null,
        Action? onSaveAsTemplateClicked = null)
    {
      _activity = activity;
      _db = db;
      _entry = entry;
      _historyParentEntry = historyParentEntry;
      _historyIndex = historyIndex;
      _isEmbeddedPane = isEmbeddedPane;
      _onEditClicked = onEditClicked;
      _onOpenFullViewClicked = onOpenFullViewClicked;
      _onOpenHistoryVersion = onOpenHistoryVersion;
      _onRestoreHistoryClicked = onRestoreHistoryClicked;
      _onRemoveHistoryClicked = onRemoveHistoryClicked;
      _onExportAttachmentClicked = onExportAttachmentClicked;
      _onViewAttachmentClicked = onViewAttachmentClicked;
      _onSaveAsTemplateClicked = onSaveAsTemplateClicked;
    }

    public bool AreAllSecretsRevealed => _allSecretsRevealed;

    public void Render(LinearLayout host)
    {
      StopTotpTimer();
      RestoreFlagSecureIfAdded();
      _secretVisibilitySetters.Clear();
      _privateKeyScrubbers.Clear();
      host.RemoveAllViews();

      var prefs = PreferenceManager.GetDefaultSharedPreferences(_activity);
      _maskPasswordByDefault = prefs?.GetBoolean(
          _activity.GetString(Resource.String.maskpass_key),
          _activity.Resources!.GetBoolean(Resource.Boolean.maskpass_default)) ?? true;
      bool maskTotpByDefault = prefs?.GetBoolean(
          _activity.GetString(Resource.String.masktotp_key),
          _activity.Resources!.GetBoolean(Resource.Boolean.masktotp_default)) ?? false;
      _maskNotesByDefault = prefs?.GetBoolean(
          _activity.GetString(Resource.String.masknotes_key),
          _activity.Resources!.GetBoolean(Resource.Boolean.masknotes_default)) ?? false;

      _allSecretsRevealed = !_maskPasswordByDefault;
      _totpRevealed = !maskTotpByDefault;

      // 1. Historical Snapshot Banner
      if (_historyIndex >= 0)
        AddHistoryBanner(host);

      // 2. Expiry Banner
      if (_entry.Expires)
        AddExpiryBanner(host);

      // 3. Header Card & SSH Key detection
      var attrs = ModernTemplateDbAdapter.ToAttributeDictionary(_entry);
      var binaryKeys = _entry.Binaries.Select(b => b.Key).ToList();
      var templateEntry = ModernTemplateDbAdapter.FindTemplateEntry(_db, _entry);
      var templateSchema = templateEntry != null
          ? ModernTemplateSchema.ParseTemplateSchema(ModernTemplateDbAdapter.ToAttributeDictionary(templateEntry))
          : null;
      string templateName = templateEntry?.Strings.ReadSafe(PwDefs.TitleField) ?? string.Empty;

      bool isSshKey = ModernSshKeyHelper.IsSshKeyEntry(attrs, templateName, binaryKeys);
      var keeAgentSettings = ModernTemplateDbAdapter.ParseKeeAgentSettings(_entry);
      if (isSshKey)
      {
        if (string.IsNullOrWhiteSpace(templateName))
          templateName = ModernSshKeyHelper.SshKeyTemplateTitle;
        if (templateSchema == null)
          templateSchema = ModernTemplateSchema.FindBuiltInById(ModernTemplateSchema.BuiltInSshKeyId)?.Fields;
      }

      AddHeaderCard(host, templateName, isSshKey);

      // 4. Quick Actions Row
      AddQuickActionsRow(host, isSshKey);

      // 5. Live TOTP Card
      var pwOutput = new PwEntryOutput(_entry, _db);
      _activeTotpData = new Kp2aTotp().TryGetTotpData(pwOutput);
      bool hasLiveTotp = _activeTotpData != null && _activeTotpData.IsTotpEntry;
      if (hasLiveTotp)
        AddTotpCard(host);

      // 6. Resolved Template & Standard Fields Card
      string? customOrderJson = _entry.CustomData.Get(ModernTemplateSchema.CustomFieldOrderKey);
      var resolvedFields = ModernTemplateSchema.ResolveEntryFields(attrs, templateSchema, customOrderJson);

      AddPrimaryFieldsCard(host, resolvedFields, pwOutput, hasLiveTotp, isSshKey);

      // 6b. Dedicated SSH Private Key / Desktop Agent Card
      if (isSshKey)
        AddSshPrivateKeyCard(host, keeAgentSettings);

      // 7. Passkey Card
      bool hasPasskey = !string.IsNullOrEmpty(PasskeyStorage.GetCredentialIdField(_entry));
      if (hasPasskey)
        AddPasskeyCard(host);

#if !NoNet
      // 7b. Linked SimpleLogin Alias Card
      bool hasSimpleLogin = keepass2android.modern.SimpleLogin.ModernSimpleLoginSession.TryReadLinkedAlias(
          _entry, out int slAliasId, out string slAliasEmail, out string slInstanceUrl);
      if (hasSimpleLogin)
        AddSimpleLoginCard(host, slAliasId, slAliasEmail, slInstanceUrl);
#endif

      // 8. Custom Fields Card (untemplated custom keys + Override URL)
      AddCustomFieldsCard(host, resolvedFields, hasLiveTotp, hasPasskey);

      // 9. Linked websites and apps, apart from the main URL
      AddLinksCard(host, attrs);

      // 10. Notes Card
      string rawNotes = _entry.Strings.ReadSafe(PwDefs.NotesField);
      if (!string.IsNullOrEmpty(rawNotes))
        AddNotesCard(host, rawNotes);

      // 11. Attachments Card (excludes KeeAgent.settings and managed SSH private key)
      if (_entry.Binaries.UCount > 0)
        AddAttachmentsCard(host, keeAgentSettings);

      // 12. History & Metadata Card
      AddHistoryAndMetadataCard(host);
    }

    public void ToggleRevealAllSecrets()
    {
      _allSecretsRevealed = !_allSecretsRevealed;
      _totpRevealed = _allSecretsRevealed;
      foreach (var setter in _secretVisibilitySetters)
        setter(_allSecretsRevealed);
      if (!_allSecretsRevealed)
      {
        foreach (var scrub in _privateKeyScrubbers)
        {
          try { scrub(); } catch { }
        }
        RestoreFlagSecureIfAdded();
      }
      RefreshTotpUi();
    }

    public void ResumeLiveUpdates()
    {
      if (_activeTotpData != null && _activeTotpData.IsTotpEntry && _totpCodeView != null)
        StartTotpTimer();
    }

    /// <summary>
    /// Called on OnPause / OnDestroy / lock transitions so revealed secrets, SSH private keys,
    /// TOTP timers, and QR/confirmation modals do not linger in memory or view hierarchy.
    /// </summary>
    public void ScrubSensitiveState()
    {
      StopTotpTimer();
      _allSecretsRevealed = false;
      _totpRevealed = !_maskPasswordByDefault;

      foreach (var setter in _secretVisibilitySetters)
      {
        try { setter(false); } catch { }
      }

      foreach (var scrub in _privateKeyScrubbers)
      {
        try { scrub(); } catch { }
      }
      RestoreFlagSecureIfAdded();

      if (_totpCodeView != null && !_totpRevealed)
        _totpCodeView.Text = MaskedPlaceholder;

      foreach (var dlg in _activeDialogs.ToList())
      {
        try
        {
          if (dlg.IsShowing)
            dlg.Dismiss();
        }
        catch { }
      }
      _activeDialogs.Clear();
    }

    private void EnsureFlagSecureForPrivateKey()
    {
      var win = _activity.Window;
      if (win == null)
        return;
      if ((win.Attributes?.Flags & WindowManagerFlags.Secure) == 0)
      {
        win.AddFlags(WindowManagerFlags.Secure);
        _addedFlagSecureForPrivateKey = true;
      }
    }

    private void RestoreFlagSecureIfAdded()
    {
      if (!_addedFlagSecureForPrivateKey)
        return;
      _addedFlagSecureForPrivateKey = false;
      try
      {
        _activity.Window?.ClearFlags(WindowManagerFlags.Secure);
      }
      catch { }
    }

    private void AddHistoryBanner(LinearLayout host)
    {
      var banner = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      banner.SetBackgroundResource(Resource.Drawable.modern_accent_banner_bg);
      int pad = Dp(16);
      banner.SetPadding(pad, Dp(14), pad, Dp(14));

      string when = _entry.LastModificationTime.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture);
      var msg = new TextView(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_history_banner, when),
        TextSize = 13f
      };
      msg.SetTypeface(null, TypefaceStyle.Bold);
      msg.SetTextColor(ColorToken(Resource.Color.modern_on_accent_soft));
      banner.AddView(msg);

      if (_db.CanWrite && (_onRestoreHistoryClicked != null || _onRemoveHistoryClicked != null))
      {
        var row = new ModernFlowLayout(_activity, Dp(8), Dp(8));
        row.SetPadding(0, Dp(10), 0, 0);

        if (_onRestoreHistoryClicked != null)
        {
          var restoreBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_restore_version), isPrimary: true);
          restoreBtn.Click += (s, e) => _onRestoreHistoryClicked.Invoke();
          row.AddView(restoreBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        }

        if (_onRemoveHistoryClicked != null)
        {
          var delBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_delete_version), isPrimary: false);
          delBtn.Click += (s, e) => _onRemoveHistoryClicked.Invoke();
          row.AddView(delBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        }

        banner.AddView(row, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
      }

      host.AddView(banner, CardLayoutParams());
    }

    private void AddExpiryBanner(LinearLayout host)
    {
      bool expired = _entry.ExpiryTime.ToUniversalTime() <= DateTime.UtcNow;
      string formatted = _entry.ExpiryTime.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture);

      var banner = new TextView(_activity)
      {
        Text = expired
            ? _activity.GetString(Resource.String.modern_expired_banner, formatted)
            : _activity.GetString(Resource.String.modern_expires_on, formatted),
        TextSize = 13f
      };
      banner.SetTypeface(null, TypefaceStyle.Bold);
      banner.SetPadding(Dp(16), Dp(12), Dp(16), Dp(12));
      banner.SetBackgroundResource(expired ? Resource.Drawable.modern_danger_banner_bg : Resource.Drawable.modern_accent_banner_bg);
      banner.SetTextColor(ColorToken(expired ? Resource.Color.modern_danger : Resource.Color.modern_on_accent_soft));
      host.AddView(banner, CardLayoutParams());
    }

    private void AddHeaderCard(LinearLayout host, string templateName, bool isSshKey)
    {
      var card = CreateCardContainer();

      var topRow = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      topRow.SetGravity(GravityFlags.CenterVertical);

      var iconTile = new FrameLayout(_activity);
      iconTile.SetBackgroundResource(Resource.Drawable.modern_icon_tile_bg);
      int tileSize = Dp(48);
      int iconSize = Dp(28);
      var iconView = new ImageView(_activity);
      var iconLp = new FrameLayout.LayoutParams(iconSize, iconSize) { Gravity = GravityFlags.Center };
      ModernUiWidgets.AssignVaultIcon(iconView, _activity, _db, _entry.IconId, _entry.CustomIconUuid, false);
      iconTile.AddView(iconView, iconLp);
      topRow.AddView(iconTile, new LinearLayout.LayoutParams(tileSize, tileSize) { MarginEnd = Dp(12) });

      var titleCol = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      string rawTitle = _entry.Strings.ReadSafe(PwDefs.TitleField);
      string compiledTitle = CompileSpr(rawTitle);
      if (string.IsNullOrWhiteSpace(compiledTitle))
        compiledTitle = "(Untitled)";

      var titleView = new TextView(_activity)
      {
        Text = compiledTitle,
        TextSize = 20f
      };
      titleView.SetTypeface(null, TypefaceStyle.Bold);
      titleView.SetTextIsSelectable(true);
      titleView.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      titleCol.AddView(titleView);

      string subtitleUser = CompileSpr(_entry.Strings.ReadSafe(PwDefs.UserNameField));
      string? headerSubtitle = !string.IsNullOrWhiteSpace(subtitleUser)
          ? subtitleUser
          : (isSshKey
              ? ModernSshKeyHelper.FormatSshKeySubtitle(
                  _entry.Strings.ReadSafe(ModernSshKeyHelper.KeyTypeField),
                  _entry.Strings.ReadSafe(ModernSshKeyHelper.FingerprintField))
              : null);
      if (!string.IsNullOrWhiteSpace(headerSubtitle))
      {
        var subView = new TextView(_activity)
        {
          Text = headerSubtitle,
          TextSize = 13f
        };
        subView.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        titleCol.AddView(subView);
      }

      topRow.AddView(titleCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
      card.AddView(topRow);

      // Badges: Template, Folder, Tags
      var pillsWrap = new ModernFlowLayout(_activity, Dp(6), Dp(6));
      pillsWrap.SetPadding(0, Dp(10), 0, 0);
      bool hasPills = false;

      if (!string.IsNullOrWhiteSpace(templateName))
      {
        pillsWrap.AddView(CreatePill(templateName, accent: true));
        hasPills = true;
      }

      string? groupPath = _entry.ParentGroup?.GetFullPath();
      if (!string.IsNullOrWhiteSpace(groupPath))
      {
        pillsWrap.AddView(CreatePill(groupPath!, accent: false));
        hasPills = true;
      }

      if (hasPills)
        card.AddView(pillsWrap, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      if (_entry.Tags != null && _entry.Tags.Count > 0)
      {
        var tagsText = new TextView(_activity)
        {
          Text = "#" + string.Join("   #", _entry.Tags),
          TextSize = 12f
        };
        tagsText.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        tagsText.SetPadding(0, Dp(6), 0, 0);
        card.AddView(tagsText);
      }

      if (_isEmbeddedPane && (_onEditClicked != null || _onOpenFullViewClicked != null || _onSaveAsTemplateClicked != null))
      {
        var embeddedActions = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
        embeddedActions.SetPadding(0, Dp(12), 0, 0);

        if (_onEditClicked != null && _db.CanWrite && _historyIndex < 0)
        {
          var editBtn = CreateSmallButton(_activity.GetString(Resource.String.edit_entry), isPrimary: true);
          editBtn.Click += (s, e) => _onEditClicked.Invoke();
          embeddedActions.AddView(editBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginEnd = Dp(8) });
        }

        if (_onOpenFullViewClicked != null)
        {
          var fullBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_open_full_view), isPrimary: false);
          fullBtn.Click += (s, e) => _onOpenFullViewClicked.Invoke();
          embeddedActions.AddView(fullBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginEnd = Dp(8) });
        }

        if (_onSaveAsTemplateClicked != null && _db.CanWrite)
        {
          var tmplBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_new_template), isPrimary: false);
          tmplBtn.Click += (s, e) => _onSaveAsTemplateClicked.Invoke();
          embeddedActions.AddView(tmplBtn);
        }

        card.AddView(embeddedActions);
      }

      host.AddView(card, CardLayoutParams());
    }

    private void AddQuickActionsRow(LinearLayout host, bool isSshKey)
    {
      string username = CompileSpr(_entry.Strings.ReadSafe(PwDefs.UserNameField));
      string password = CompileSpr(_entry.Strings.ReadSafe(PwDefs.PasswordField));
      string url = CompileSpr(_entry.Strings.ReadSafe(PwDefs.UrlField));

      var flow = new ModernFlowLayout(_activity, Dp(8), Dp(8));
      bool any = false;
      bool hasPrimaryAction = false;

      if (isSshKey)
      {
        string publicKey = _entry.Strings.ReadSafe(ModernSshKeyHelper.PublicKeyField);
        if (!string.IsNullOrWhiteSpace(publicKey))
        {
          var btn = CreateSmallButton(_activity.GetString(Resource.String.modern_ssh_copy_public_key), isPrimary: true);
          btn.Click += (s, e) => CopyWithNotice(ModernSshKeyHelper.PublicKeyField, publicKey, isSecret: false);
          flow.AddView(btn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
          any = true;
          hasPrimaryAction = true;
        }

        string fingerprint = _entry.Strings.ReadSafe(ModernSshKeyHelper.FingerprintField);
        if (!string.IsNullOrWhiteSpace(fingerprint))
        {
          var btn = CreateSmallButton(_activity.GetString(Resource.String.modern_ssh_copy_fingerprint), isPrimary: false);
          btn.Click += (s, e) => CopyWithNotice(ModernSshKeyHelper.FingerprintField, fingerprint, isSecret: false);
          flow.AddView(btn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
          any = true;
        }
      }

      if (!string.IsNullOrEmpty(username))
      {
        var btn = CreateSmallButton(_activity.GetString(Resource.String.modern_copy_username), isPrimary: false);
        btn.Click += (s, e) => CopyWithNotice(_activity.GetString(Resource.String.entry_user_name), username, isSecret: false);
        flow.AddView(btn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        any = true;
      }

      if (!string.IsNullOrEmpty(password))
      {
        string passBtnLabel = isSshKey
            ? _activity.GetString(Resource.String.modern_ssh_copy_passphrase)
            : _activity.GetString(Resource.String.modern_copy_password);
        string passCopyName = isSshKey
            ? "Passphrase"
            : _activity.GetString(Resource.String.entry_password);
        var btn = CreateSmallButton(passBtnLabel, isPrimary: !hasPrimaryAction);
        btn.Click += (s, e) => CopyWithNotice(passCopyName, password, isSecret: true);
        flow.AddView(btn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        any = true;
      }

      var totpCheck = new Kp2aTotp().TryGetTotpData(new PwEntryOutput(_entry, _db));
      if (totpCheck != null && totpCheck.IsTotpEntry)
      {
        var btn = ModernUiWidgets.CreateButton(_activity, _activity.GetString(Resource.String.modern_copy_totp), ModernButtonVariant.Tonal, textSizeSp: 12f, minHeightDp: 34, horizPadDp: 12);
        btn.Click += (s, e) =>
        {
          var current = new Kp2aTotp().TryGetTotpData(new PwEntryOutput(_entry, _db));
          if (current != null && current.IsTotpEntry)
          {
            string code = new TOTPProvider(current).GenerateByByte(current.TotpSecret);
            CopyToClipboardService.CopyValueToClipboardWithTimeout(_activity, code, true);
            App.Kp2a.ShowMessage(_activity, _activity.GetString(Resource.String.TotpCopiedToClipboard), MessageSeverity.Info);
          }
        };
        flow.AddView(btn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        any = true;
      }

      if (!string.IsNullOrWhiteSpace(url))
      {
        var btn = CreateSmallButton(_activity.GetString(Resource.String.modern_open_url), isPrimary: false);
        btn.Click += (s, e) => LaunchUrlSafe(url);
        flow.AddView(btn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        any = true;
      }

      if (!any)
        return;

      host.AddView(flow, CardLayoutParams());
    }

    private void AddTotpCard(LinearLayout host)
    {
      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_totp_code)));

      var codeRow = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      codeRow.SetGravity(GravityFlags.CenterVertical);
      codeRow.SetPadding(0, Dp(6), 0, Dp(4));

      _totpCodeView = new SecretTextView(_activity)
      {
        TextSize = 26f,
        Typeface = Typeface.Monospace
      };
      _totpCodeView.SetTextColor(ColorToken(Resource.Color.modern_totp_accent));
      _passwordFont.ApplyTo(_totpCodeView);
      codeRow.AddView(_totpCodeView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      _totpCountdownView = new TextView(_activity)
      {
        TextSize = 13f
      };
      _totpCountdownView.SetTypeface(null, TypefaceStyle.Bold);
      _totpCountdownView.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      _totpCountdownView.SetPadding(Dp(8), 0, Dp(8), 0);
      codeRow.AddView(_totpCountdownView);

      card.AddView(codeRow);

      _totpProgressBar = new ProgressBar(_activity, null, Android.Resource.Attribute.ProgressBarStyleHorizontal)
      {
        Indeterminate = false,
        Max = 30
      };
      _totpProgressBar.ProgressTintList = Android.Content.Res.ColorStateList.ValueOf(ColorToken(Resource.Color.modern_totp_accent));
      _totpProgressBar.ProgressBackgroundTintList = Android.Content.Res.ColorStateList.ValueOf(ColorToken(Resource.Color.modern_divider));
      card.AddView(_totpProgressBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, Dp(6)) { BottomMargin = Dp(10) });

      var actionsRow = new ModernFlowLayout(_activity, Dp(8), Dp(8));
      var revealBtn = CreateSmallButton(
          _activity.GetString(_totpRevealed ? Resource.String.modern_hide : Resource.String.modern_reveal),
          isPrimary: false);
      revealBtn.Click += (s, e) =>
      {
        _totpRevealed = !_totpRevealed;
        revealBtn.Text = _activity.GetString(_totpRevealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
        RefreshTotpUi();
      };
      actionsRow.AddView(revealBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));

      _secretVisibilitySetters.Add(reveal =>
      {
        _totpRevealed = reveal;
        revealBtn.Text = _activity.GetString(_totpRevealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
        RefreshTotpUi();
      });

      var copyBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_copy), isPrimary: true);
      copyBtn.Click += (s, e) =>
      {
        if (!string.IsNullOrEmpty(_currentTotpRawCode))
        {
          CopyToClipboardService.CopyValueToClipboardWithTimeout(_activity, _currentTotpRawCode, true);
          App.Kp2a.ShowMessage(_activity, _activity.GetString(Resource.String.TotpCopiedToClipboard), MessageSeverity.Info);
        }
      };
      actionsRow.AddView(copyBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));

      var qrBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_show_qr), isPrimary: false);
      qrBtn.Click += (s, e) => ShowTotpQrDialog();
      actionsRow.AddView(qrBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));

      card.AddView(actionsRow, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
      host.AddView(card, CardLayoutParams());

      RefreshTotpUi();
      StartTotpTimer();
    }

    private void StartTotpTimer()
    {
      StopTotpTimer();
      _totpHandler = new Handler(Looper.MainLooper!);
      _totpRunnable = new Java.Lang.Runnable(() =>
      {
        RefreshTotpUi();
        _totpHandler?.PostDelayed(_totpRunnable!, 1000);
      });
      _totpHandler.PostDelayed(_totpRunnable, 1000);
    }

    private void StopTotpTimer()
    {
      if (_totpHandler != null && _totpRunnable != null)
        _totpHandler.RemoveCallbacks(_totpRunnable);
      _totpHandler?.RemoveCallbacksAndMessages(null);
      _totpRunnable = null;
      _totpHandler = null;
    }

    private void RefreshTotpUi()
    {
      if (_activeTotpData == null || !_activeTotpData.IsTotpEntry || _totpCodeView == null)
        return;

      var prov = new TOTPProvider(_activeTotpData);
      _currentTotpRawCode = prov.GenerateByByte(_activeTotpData.TotpSecret);
      int period = int.TryParse(_activeTotpData.Duration, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) && p > 0 ? p : 30;
      int remaining = Math.Clamp(prov.Timer, 1, period);

      if (_totpRevealed)
      {
        string formatted = _currentTotpRawCode.Length == 6
            ? _currentTotpRawCode.Substring(0, 3) + " " + _currentTotpRawCode.Substring(3)
            : _currentTotpRawCode;
        _totpCodeView.Text = formatted;
        _totpCodeView.SetTextIsSelectable(true);
      }
      else
      {
        _totpCodeView.Text = MaskedPlaceholder;
        _totpCodeView.SetTextIsSelectable(false);
      }

      if (_totpCountdownView != null)
        _totpCountdownView.Text = $"{remaining}s";
      if (_totpProgressBar != null)
      {
        _totpProgressBar.Max = period;
        _totpProgressBar.Progress = remaining;
      }
    }

    private void ShowTotpQrDialog()
    {
      if (_activeTotpData == null || !_activeTotpData.IsTotpEntry)
        return;

      string? otpUri = _entry.Strings.Get("otp")?.ReadString();
      if (string.IsNullOrWhiteSpace(otpUri) || !otpUri.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
      {
        int period = int.TryParse(_activeTotpData.Duration, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) && p > 0 ? p : 30;
        int digits = int.TryParse(_activeTotpData.Length, NumberStyles.Integer, CultureInfo.InvariantCulture, out int d) && d >= 5 && d <= 10 ? d : 6;
        var alg = _activeTotpData.HashAlgorithm switch
        {
          TotpData.HashSha256 => OtpAlgorithm.Sha256,
          TotpData.HashSha512 => OtpAlgorithm.Sha512,
          _ => OtpAlgorithm.Sha1
        };

        var cfg = new ParsedOtpConfig
        {
          Secret = _activeTotpData.TotpSeed,
          Period = period,
          Digits = digits,
          IsSteam = string.Equals(_activeTotpData.Encoder, TotpData.EncoderSteam, StringComparison.OrdinalIgnoreCase),
          Algorithm = alg
        };
        otpUri = OtpUriHelper.BuildOtpAuthUri(
            _entry.Strings.ReadSafe(PwDefs.TitleField),
            _entry.Strings.ReadSafe(PwDefs.UserNameField),
            cfg);
      }

      byte[]? pngBytes = null;
      try
      {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(otpUri, QRCodeGenerator.ECCLevel.Q);
        var pngQr = new PngByteQRCode(data);
        pngBytes = pngQr.GetGraphic(10);
        var bitmap = BitmapFactory.DecodeByteArray(pngBytes, 0, pngBytes.Length);
        if (bitmap == null)
          return;

        var container = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
        container.SetPadding(Dp(20), Dp(16), Dp(20), Dp(8));
        container.SetGravity(GravityFlags.CenterHorizontal);

        var img = new ImageView(_activity);
        img.SetImageBitmap(bitmap);
        int size = Dp(240);
        container.AddView(img, new LinearLayout.LayoutParams(size, size));

        var dialog = new MaterialAlertDialogBuilder(_activity)
            .SetTitle(Resource.String.modern_totp_qr_title)
            .SetView(container)
            .SetPositiveButton(Android.Resource.String.Ok, (s, e) => { })
            .Create();

        dialog.DismissEvent += (s, e) => _activeDialogs.Remove(dialog);
        _activeDialogs.Add(dialog);
        Util.MakeSecureDialog(dialog, _activity);
        dialog.Show();
      }
      catch (Exception ex)
      {
        Kp2aLog.Log("ModernEntryDetailRenderer QR error: " + ex.Message);
        App.Kp2a.ShowMessage(_activity, Util.GetErrorMessage(ex), MessageSeverity.Error);
      }
      finally
      {
        if (pngBytes != null)
          MemUtil.ZeroByteArray(pngBytes);
      }
    }

    private void AddPrimaryFieldsCard(
        LinearLayout host,
        List<ModernEntryFieldItem> resolvedFields,
        PwEntryOutput pwOutput,
        bool hasLiveTotp,
        bool isSshKey)
    {
      var items = new List<ModernEntryFieldItem>();
      foreach (var item in resolvedFields)
      {
        if (item.Key == PwDefs.TitleField || item.Key == PwDefs.NotesField)
          continue;
        if (item.IsCustom && !item.FromTemplate)
          continue;
        if (hasLiveTotp && ModernTemplateSchema.IsTotpAttributeKey(item.Key))
          continue;
        if (ModernTemplateSchema.IsPasskeyAttributeKey(item.Key))
          continue;
        if (EntryLinkFields.IsLinkKey(item.Key) || EntryLinkFields.IsAppSignatureKey(item.Key))
          continue;
        if (item.FieldType != ModernFieldType.Divider && string.IsNullOrEmpty(item.Value))
          continue;

        items.Add(item);
      }

      // Prune trailing dividers or consecutive empty dividers
      var filtered = new List<ModernEntryFieldItem>();
      for (int i = 0; i < items.Count; i++)
      {
        if (items[i].FieldType == ModernFieldType.Divider)
        {
          bool hasFollowingField = false;
          for (int j = i + 1; j < items.Count; j++)
          {
            if (items[j].FieldType != ModernFieldType.Divider)
            {
              hasFollowingField = true;
              break;
            }
          }
          if (!hasFollowingField)
            continue;
          if (filtered.Count > 0 && filtered[filtered.Count - 1].FieldType == ModernFieldType.Divider)
            filtered.RemoveAt(filtered.Count - 1);
        }
        filtered.Add(items[i]);
      }

      if (filtered.Count == 0)
        return;

      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_fields_section)));

      bool addedFirst = false;
      foreach (var field in filtered)
      {
        if (field.FieldType == ModernFieldType.Divider)
        {
          var dividerText = new TextView(_activity)
          {
            Text = field.Label,
            TextSize = 12f
          };
          dividerText.SetTypeface(null, TypefaceStyle.Bold);
          dividerText.SetTextColor(ColorToken(Resource.Color.modern_accent_primary));
          dividerText.SetPadding(0, Dp(addedFirst ? 14 : 8), 0, Dp(2));
          card.AddView(dividerText);
          addedFirst = true;
          continue;
        }

        if (addedFirst)
          card.AddView(CreateDividerView());

        string displayValue = !field.FromTemplate && PwDefs.IsStandardField(field.Key)
            ? CompileSpr(field.Value)
            : field.Value;

        bool isUrl = field.FieldType == ModernFieldType.Url || field.Key == PwDefs.UrlField;
        bool isPasswordField = field.Key == PwDefs.PasswordField;
        string displayLabel = (isSshKey && isPasswordField) ? "Passphrase" : field.Label;
        bool isSshFingerprint = isSshKey && string.Equals(field.Key, ModernSshKeyHelper.FingerprintField, StringComparison.Ordinal);
        bool isSshPublicKey = isSshKey && string.Equals(field.Key, ModernSshKeyHelper.PublicKeyField, StringComparison.Ordinal);

        AddFieldRow(
            card,
            displayLabel,
            displayValue,
            field.IsProtected,
            isUrl,
            showStrengthBadge: isPasswordField,
            useMonospace: isSshFingerprint || isSshPublicKey,
            fullWidthMultilineValue: isSshPublicKey,
            copyButtonText: isSshPublicKey ? _activity.GetString(Resource.String.modern_ssh_copy_public_key) : null,
            isCopyPrimary: isSshPublicKey);
        addedFirst = true;
      }

      host.AddView(card, CardLayoutParams());
    }

    private void AddSshPrivateKeyCard(LinearLayout host, KeeAgentSettingsInfo keeAgentSettings)
    {
      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_ssh_private_key_section)));

      // Read-only caption indicating Desktop SSH Agent key (no Android SSH agent controls)
      var caption = new TextView(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_ssh_desktop_agent_caption),
        TextSize = 12f
      };
      caption.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      caption.SetPadding(0, Dp(4), 0, Dp(6));
      card.AddView(caption);

      // Optional read-only KeeAgent policy chips
      var policyChips = ModernSshKeyHelper.GetPolicyChips(keeAgentSettings);
      if (policyChips.Count > 0)
      {
        var policyFlow = new ModernFlowLayout(_activity, Dp(6), Dp(6));
        policyFlow.SetPadding(0, 0, 0, Dp(8));
        foreach (string chipText in policyChips)
          policyFlow.AddView(CreatePill(chipText, accent: false));
        card.AddView(policyFlow, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
      }

      var binaryKeys = _entry.Binaries.Select(b => b.Key).ToList();
      string? managedKeyName = ModernSshKeyHelper.FindManagedPrivateKeyAttachmentKey(binaryKeys, keeAgentSettings);
      ProtectedBinary? managedBinary = managedKeyName != null ? _entry.Binaries.Get(managedKeyName) : null;

      if (managedKeyName != null && managedBinary != null)
      {
        var metaView = new TextView(_activity)
        {
          Text = $"{_activity.GetString(Resource.String.modern_ssh_attachment_meta, managedKeyName)} · {FormatByteSize(managedBinary.Length)}",
          TextSize = 12f
        };
        metaView.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        metaView.SetPadding(0, 0, 0, Dp(8));
        card.AddView(metaView);

        // Strictly masked by default; never opens in external apps or writes cache temp files
        bool isRevealed = false;
        var keyBox = new TextView(_activity)
        {
          Text = ModernSshKeyHelper.PrivateKeyMaskedPlaceholder,
          TextSize = 13f,
          Typeface = Typeface.Monospace
        };
        keyBox.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        keyBox.SetBackgroundResource(Resource.Drawable.modern_search_bar_bg);
        keyBox.SetPadding(Dp(12), Dp(10), Dp(12), Dp(10));
        keyBox.SetTextIsSelectable(false);
        keyBox.SetSingleLine(false);
        card.AddView(keyBox, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
        {
          BottomMargin = Dp(10)
        });

        var actionsRow = new ModernFlowLayout(_activity, Dp(8), Dp(8));
        var revealBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_reveal), isPrimary: false);

        void MaskPrivateKey()
        {
          isRevealed = false;
          keyBox.Text = ModernSshKeyHelper.PrivateKeyMaskedPlaceholder;
          keyBox.TextSize = 13f;
          keyBox.SetTextIsSelectable(false);
          revealBtn.Text = _activity.GetString(Resource.String.modern_reveal);
          RestoreFlagSecureIfAdded();
        }

        revealBtn.Click += (s, e) =>
        {
          if (isRevealed)
          {
            MaskPrivateKey();
            return;
          }

          EnsureFlagSecureForPrivateKey();
          byte[] rawBytes = managedBinary.ReadData();
          try
          {
            if (ModernSshKeyHelper.TryDecodePrivateKeyUtf8(rawBytes, out string? decodedText) && decodedText != null)
            {
              keyBox.Text = decodedText;
              keyBox.TextSize = 11.5f;
            }
            else
            {
              keyBox.Text = _activity.GetString(Resource.String.modern_ssh_binary_private_key, rawBytes.Length);
              keyBox.TextSize = 13f;
            }
            isRevealed = true;
            revealBtn.Text = _activity.GetString(Resource.String.modern_hide);
          }
          finally
          {
            MemUtil.ZeroByteArray(rawBytes);
          }
        };
        actionsRow.AddView(revealBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
        _privateKeyScrubbers.Add(MaskPrivateKey);

        // Secondary overflow menu for guarded Copy Private Key & optional SAF Export
        var moreBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_ssh_actions), isPrimary: false);
        moreBtn.Click += (s, e) => ShowPrivateKeyOverflowMenu(moreBtn, managedKeyName, managedBinary);
        actionsRow.AddView(moreBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));

        card.AddView(actionsRow, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
      }
      else if (keeAgentSettings.HasValidSettings
          && keeAgentSettings.LocationType == KeeAgentLocationType.File
          && !string.IsNullOrWhiteSpace(keeAgentSettings.FileName))
      {
        var extView = new TextView(_activity)
        {
          Text = _activity.GetString(Resource.String.modern_ssh_external_file_meta, keeAgentSettings.FileName),
          TextSize = 13f,
          Typeface = Typeface.Monospace
        };
        extView.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        extView.SetBackgroundResource(Resource.Drawable.modern_search_bar_bg);
        extView.SetPadding(Dp(12), Dp(10), Dp(12), Dp(10));
        card.AddView(extView);
      }
      else
      {
        var emptyView = new TextView(_activity)
        {
          Text = _activity.GetString(Resource.String.modern_ssh_no_private_key),
          TextSize = 13f
        };
        emptyView.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        emptyView.SetPadding(0, Dp(2), 0, Dp(2));
        card.AddView(emptyView);
      }

      host.AddView(card, CardLayoutParams());
    }

    private void ShowPrivateKeyOverflowMenu(View anchor, string attachmentKey, ProtectedBinary binary)
    {
      var popup = new PopupMenu(_activity, anchor);
      const int IdCopyKey = 1;
      const int IdExportKey = 2;

      popup.Menu.Add(0, IdCopyKey, 0, Resource.String.modern_ssh_copy_private_key);
      if (_onExportAttachmentClicked != null && !_isEmbeddedPane)
        popup.Menu.Add(0, IdExportKey, 1, Resource.String.modern_export_attachment);

      popup.MenuItemClick += (s, args) =>
      {
        switch (args.Item!.ItemId)
        {
          case IdCopyKey:
            ConfirmAndCopyPrivateKey(binary);
            break;
          case IdExportKey:
            ConfirmAndExportPrivateKey(attachmentKey);
            break;
        }
      };
      popup.Show();
    }

    private void ConfirmAndCopyPrivateKey(ProtectedBinary binary)
    {
      var dialog = new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.modern_ssh_copy_private_key_confirm_title)
          .SetMessage(Resource.String.modern_ssh_copy_private_key_confirm_msg)
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })
          .SetPositiveButton(Resource.String.modern_ssh_copy_private_key, (s, e) =>
          {
            byte[] rawBytes = binary.ReadData();
            try
            {
              if (ModernSshKeyHelper.TryDecodePrivateKeyUtf8(rawBytes, out string? decodedText) && decodedText != null)
              {
                // CopyToClipboardService sets ClipDescription EXTRA_IS_SENSITIVE=true and enforces auto-clear timeout
                CopyToClipboardService.CopyValueToClipboardWithTimeout(_activity, decodedText, true);
                App.Kp2a.ShowMessage(_activity, _activity.GetString(Resource.String.modern_ssh_private_key_copied), MessageSeverity.Info);
              }
              else
              {
                App.Kp2a.ShowMessage(_activity, _activity.GetString(Resource.String.modern_ssh_binary_private_key, rawBytes.Length), MessageSeverity.Warning);
              }
            }
            finally
            {
              MemUtil.ZeroByteArray(rawBytes);
            }
          })
          .Create();

      dialog.DismissEvent += (s, e) => _activeDialogs.Remove(dialog);
      _activeDialogs.Add(dialog);
      dialog.Show();
    }

    private void ConfirmAndExportPrivateKey(string attachmentKey)
    {
      if (_onExportAttachmentClicked == null)
        return;

      var dialog = new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.modern_ssh_export_private_key_confirm_title)
          .SetMessage(Resource.String.modern_ssh_export_private_key_confirm_msg)
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })
          .SetPositiveButton(Resource.String.modern_export_attachment, (s, e) =>
          {
            // Uses Android Storage Access Framework (ACTION_CREATE_DOCUMENT) in ModernEntryActivity
            _onExportAttachmentClicked.Invoke(attachmentKey);
          })
          .Create();

      dialog.DismissEvent += (s, e) => _activeDialogs.Remove(dialog);
      _activeDialogs.Add(dialog);
      dialog.Show();
    }

    private void AddPasskeyCard(LinearLayout host)
    {
      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_passkeys)));

      string rp = _entry.Strings.ReadSafe(PasskeyStorage.FieldRelyingParty);
      string user = PasskeyStorage.GetUsername(_entry);
      string credId = PasskeyStorage.GetCredentialId(_entry);
      string be = _entry.Strings.ReadSafe(PasskeyStorage.FieldFlagBe);
      string bs = _entry.Strings.ReadSafe(PasskeyStorage.FieldFlagBs);

      bool added = false;
      if (!string.IsNullOrEmpty(rp))
      {
        AddFieldRow(card, _activity.GetString(Resource.String.modern_passkey_rp), rp, isProtected: false, isUrl: false);
        added = true;
      }
      if (!string.IsNullOrEmpty(user))
      {
        if (added) card.AddView(CreateDividerView());
        AddFieldRow(card, _activity.GetString(Resource.String.entry_user_name), user, isProtected: false, isUrl: false);
        added = true;
      }
      if (!string.IsNullOrEmpty(credId))
      {
        if (added) card.AddView(CreateDividerView());
        AddFieldRow(card, _activity.GetString(Resource.String.modern_passkey_cred_id), credId, isProtected: false, isUrl: false);
        added = true;
      }
      if (!string.IsNullOrEmpty(be) || !string.IsNullOrEmpty(bs))
      {
        if (added) card.AddView(CreateDividerView());
        string flagsText = $"BE={(!string.IsNullOrEmpty(be) ? be : "false")}, BS={(!string.IsNullOrEmpty(bs) ? bs : "false")}";
        AddFieldRow(card, _activity.GetString(Resource.String.modern_passkey_backup_flags), flagsText, isProtected: false, isUrl: false);
      }

      host.AddView(card, CardLayoutParams());
    }

#if !NoNet
    private void AddSimpleLoginCard(LinearLayout host, int aliasId, string aliasEmail, string instanceUrl)
    {
      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_sl_title)));

      string displayEmail = !string.IsNullOrWhiteSpace(aliasEmail)
          ? aliasEmail
          : CompileSpr(_entry.Strings.ReadSafe(PwDefs.UserNameField));

      if (!string.IsNullOrWhiteSpace(displayEmail))
      {
        var emailTv = new TextView(_activity) { Text = displayEmail, TextSize = 15f };
        emailTv.SetTypeface(null, TypefaceStyle.Bold);
        emailTv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        emailTv.SetTextIsSelectable(true);
        emailTv.SetPadding(0, Dp(6), 0, Dp(2));
        card.AddView(emailTv);
      }

      if (!string.IsNullOrWhiteSpace(instanceUrl))
      {
        var instTv = new TextView(_activity) { Text = instanceUrl, TextSize = 12f };
        instTv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        card.AddView(instTv);
      }

      var actions = new ModernFlowLayout(_activity, Dp(8), Dp(8));
      actions.SetPadding(0, Dp(10), 0, 0);

      if (!string.IsNullOrWhiteSpace(displayEmail))
      {
        var copyBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_copy), isPrimary: false);
        copyBtn.Click += (s, e) => CopyWithNotice(_activity.GetString(Resource.String.modern_sl_title), displayEmail, isSecret: false);
        actions.AddView(copyBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
      }

      if (aliasId > 0)
      {
        var manageBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_sl_manage_btn), isPrimary: true);
        manageBtn.Click += (s, e) => keepass2android.modern.SimpleLogin.ModernSimpleLoginActivity.LaunchManageAlias(_activity, aliasId, _entry);
        actions.AddView(manageBtn, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent));
      }

      card.AddView(actions, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
      host.AddView(card, CardLayoutParams());
    }
#endif

    private void AddCustomFieldsCard(
        LinearLayout host,
        List<ModernEntryFieldItem> resolvedFields,
        bool hasLiveTotp,
        bool hasPasskey)
    {
      var customItems = resolvedFields
          .Where(f => f.IsCustom && !f.FromTemplate
              && f.FieldType != ModernFieldType.Divider
              && !(hasLiveTotp && ModernTemplateSchema.IsTotpAttributeKey(f.Key))
              && !(hasPasskey && ModernTemplateSchema.IsPasskeyAttributeKey(f.Key))
#if !NoNet
              && !Kp2aSimpleLogin.SimpleLoginMetadata.IsSimpleLoginAttributeKey(f.Key)
#endif
              && !string.IsNullOrEmpty(f.Value))
          .ToList();

      string overrideUrl = _entry.OverrideUrl ?? string.Empty;
      if (customItems.Count == 0 && string.IsNullOrEmpty(overrideUrl))
        return;

      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_custom_fields)));

      bool added = false;
      foreach (var item in customItems)
      {
        if (added) card.AddView(CreateDividerView());
        AddFieldRow(card, item.Label, item.Value, item.IsProtected, item.FieldType == ModernFieldType.Url);
        added = true;
      }

      if (!string.IsNullOrEmpty(overrideUrl))
      {
        if (added) card.AddView(CreateDividerView());
        AddFieldRow(card, _activity.GetString(Resource.String.entry_override_url), overrideUrl, isProtected: false, isUrl: true);
      }

      host.AddView(card, CardLayoutParams());
    }

    private void AddLinksCard(LinearLayout host, IReadOnlyDictionary<string, ModernStringValue> attributes)
    {
      var links = EntryLinkFields.Read(attributes);
      if (links.Count == 0)
        return;

      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_websites_and_apps)));

      for (int i = 0; i < links.Count; i++)
      {
        if (i > 0)
          card.AddView(CreateDividerView());
        var link = links[i];
        string label = link.IsApp
            ? _activity.GetString(link.IsVerifiedApp ? Resource.String.modern_link_app_verified : Resource.String.modern_link_app)
            : EntryLinkFields.GetCustomLabel(link.Key) ?? _activity.GetString(Resource.String.modern_link_website);
        AddFieldRow(card, label, link.Value, link.IsProtected, isUrl: !link.IsApp && !link.IsProtected);
      }

      host.AddView(card, CardLayoutParams());
    }

    private void AddNotesCard(LinearLayout host, string rawNotes)
    {
      var card = CreateCardContainer();

      var headerRow = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      headerRow.SetGravity(GravityFlags.CenterVertical);
      var headerTitle = CreateSectionHeader(_activity.GetString(Resource.String.modern_notes));
      headerRow.AddView(headerTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      bool notesRevealed = !_maskNotesByDefault;
      var notesView = new SecretTextView(_activity)
      {
        Text = notesRevealed ? rawNotes : MaskedPlaceholder,
        TextSize = 14f
      };
      notesView.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      notesView.SetTextIsSelectable(notesRevealed);
      notesView.SetPadding(0, Dp(8), 0, 0);

      if (_maskNotesByDefault)
      {
        var revBtn = CreateSmallButton(
            _activity.GetString(notesRevealed ? Resource.String.modern_hide : Resource.String.modern_reveal),
            isPrimary: false);
        revBtn.Click += (s, e) =>
        {
          notesRevealed = !notesRevealed;
          notesView.Text = notesRevealed ? rawNotes : MaskedPlaceholder;
          notesView.SetTextIsSelectable(notesRevealed);
          revBtn.Text = _activity.GetString(notesRevealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
        };
        headerRow.AddView(revBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginEnd = Dp(8) });

        _secretVisibilitySetters.Add(reveal =>
        {
          notesRevealed = reveal || !_maskNotesByDefault;
          notesView.Text = notesRevealed ? rawNotes : MaskedPlaceholder;
          notesView.SetTextIsSelectable(notesRevealed);
          revBtn.Text = _activity.GetString(notesRevealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
        });
      }

      var copyBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_copy), isPrimary: false);
      copyBtn.Click += (s, e) => CopyWithNotice(_activity.GetString(Resource.String.modern_notes), rawNotes, isSecret: _maskNotesByDefault);
      headerRow.AddView(copyBtn);

      card.AddView(headerRow);
      card.AddView(notesView);
      host.AddView(card, CardLayoutParams());
    }

    private void AddAttachmentsCard(LinearLayout host, KeeAgentSettingsInfo keeAgentSettings)
    {
      var keys = ModernSshKeyHelper.FilterGenericAttachments(
          _entry.Binaries.Select(b => b.Key),
          keeAgentSettings);
      if (keys.Count == 0)
        return;

      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_attachments)));

      for (int i = 0; i < keys.Count; i++)
      {
        if (i > 0)
          card.AddView(CreateDividerView());

        string key = keys[i];
        var pb = _entry.Binaries.Get(key);
        long len = pb?.Length ?? 0;

        var row = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
        row.SetGravity(GravityFlags.CenterVertical);
        row.SetPadding(0, Dp(8), 0, Dp(8));

        var infoCol = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
        var nameView = new TextView(_activity) { Text = key, TextSize = 14f };
        nameView.SetTypeface(null, TypefaceStyle.Bold);
        nameView.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        infoCol.AddView(nameView);

        var sizeView = new TextView(_activity) { Text = FormatByteSize(len), TextSize = 12f };
        sizeView.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        infoCol.AddView(sizeView);

        row.AddView(infoCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

        if (_onViewAttachmentClicked != null)
        {
          var viewBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_view_attachment), isPrimary: false);
          viewBtn.Click += (s, e) => _onViewAttachmentClicked.Invoke(key);
          row.AddView(viewBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginEnd = Dp(6) });
        }

        if (_onExportAttachmentClicked != null)
        {
          var expBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_export_attachment), isPrimary: false);
          expBtn.Click += (s, e) => _onExportAttachmentClicked.Invoke(key);
          row.AddView(expBtn);
        }

        card.AddView(row);
      }

      host.AddView(card, CardLayoutParams());
    }

    private void AddHistoryAndMetadataCard(LinearLayout host)
    {
      var card = CreateCardContainer();
      card.AddView(CreateSectionHeader(_activity.GetString(Resource.String.modern_history)));

      if (_historyIndex < 0 && _entry.History.UCount > 0)
      {
        int count = (int)_entry.History.UCount;
        for (int idx = count - 1; idx >= 0; idx--)
        {
          int historyIdx = idx;
          var snapshot = _entry.History.GetAt((uint)idx);
          var row = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
          row.SetGravity(GravityFlags.CenterVertical);
          row.SetPadding(0, Dp(8), 0, Dp(8));

          var col = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
          var titleView = new TextView(_activity)
          {
            Text = snapshot.LastModificationTime.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture),
            TextSize = 14f
          };
          titleView.SetTypeface(null, TypefaceStyle.Bold);
          titleView.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
          col.AddView(titleView);

          string snapTitle = snapshot.Strings.ReadSafe(PwDefs.TitleField);
          if (!string.IsNullOrEmpty(snapTitle))
          {
            var sub = new TextView(_activity) { Text = snapTitle, TextSize = 12f };
            sub.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
            col.AddView(sub);
          }

          row.AddView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

          if (_onOpenHistoryVersion != null)
          {
            var outValue = new Android.Util.TypedValue();
            if (_activity.Theme?.ResolveAttribute(Android.Resource.Attribute.SelectableItemBackground, outValue, true) == true)
              row.SetBackgroundResource(outValue.ResourceId);
            row.Clickable = true;
            row.Focusable = true;
            row.Click += (s, e) => _onOpenHistoryVersion.Invoke(historyIdx);

            var chevron = new ImageView(_activity);
            chevron.SetImageResource(Resource.Drawable.baseline_keyboard_arrow_right_24);
            chevron.SetColorFilter(ColorToken(Resource.Color.modern_text_hint), Android.Graphics.PorterDuff.Mode.SrcIn);
            var chevLp = new LinearLayout.LayoutParams(Dp(20), Dp(20))
            {
              MarginStart = Dp(8),
              Gravity = GravityFlags.CenterVertical
            };
            row.AddView(chevron, chevLp);
          }

          card.AddView(row);
          if (idx > 0)
            card.AddView(CreateDividerView());
        }
      }
      else
      {
        var emptyHist = new TextView(_activity)
        {
          Text = _activity.GetString(Resource.String.modern_no_history),
          TextSize = 13f
        };
        emptyHist.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        emptyHist.SetPadding(0, Dp(6), 0, Dp(6));
        card.AddView(emptyHist);
      }

      card.AddView(CreateDividerView());
      var metaHeader = CreateSectionHeader(_activity.GetString(Resource.String.modern_metadata));
      metaHeader.SetPadding(0, Dp(10), 0, Dp(4));
      card.AddView(metaHeader);

      AddMetadataLine(card, _activity.GetString(Resource.String.modern_created_label), _entry.CreationTime.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture));
      AddMetadataLine(card, _activity.GetString(Resource.String.modern_modified_label), _entry.LastModificationTime.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture));
      AddMetadataLine(card, _activity.GetString(Resource.String.modern_accessed_label), _entry.LastAccessTime.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture));

      string uuidHex = (_historyParentEntry ?? _entry).Uuid.ToHexString().ToUpperInvariant();
      AddFieldRow(card, _activity.GetString(Resource.String.modern_uuid_label), uuidHex, isProtected: false, isUrl: false);

      host.AddView(card, CardLayoutParams());
    }

    private void AddMetadataLine(LinearLayout parent, string label, string value)
    {
      var row = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      row.SetPadding(0, Dp(4), 0, Dp(4));

      var l = new TextView(_activity) { Text = label, TextSize = 12f };
      l.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      row.AddView(l, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var v = new TextView(_activity) { Text = value, TextSize = 12f };
      v.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
      row.AddView(v);

      parent.AddView(row);
    }

    private void AddFieldRow(
        LinearLayout parent,
        string label,
        string value,
        bool isProtected,
        bool isUrl,
        bool showStrengthBadge = false,
        bool useMonospace = false,
        bool fullWidthMultilineValue = false,
        string? copyButtonText = null,
        bool isCopyPrimary = false)
    {
      var block = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      block.SetPadding(0, Dp(8), 0, Dp(8));

      var topRow = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      topRow.SetGravity(GravityFlags.CenterVertical);

      var lbl = new TextView(_activity) { Text = label, TextSize = 12f };
      lbl.SetTypeface(null, TypefaceStyle.Bold);
      lbl.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
      topRow.AddView(lbl, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      if (showStrengthBadge && !string.IsNullOrEmpty(value))
      {
        var result = PasswordHealthEvaluator.EvaluateCached(value);
        if (result.Quality != PasswordQuality.Empty)
        {
          var badge = new TextView(_activity)
          {
            Text = $"{result.Quality} · {Math.Round(result.Entropy)}b",
            TextSize = 10f
          };
          badge.SetTypeface(null, TypefaceStyle.Bold);
          badge.SetPadding(Dp(7), Dp(2), Dp(7), Dp(2));
          bool isWeak = result.IsWeakOrWorse;
          badge.SetBackgroundResource(isWeak ? Resource.Drawable.modern_danger_banner_bg : Resource.Drawable.modern_pill_bg);
          badge.SetTextColor(ColorToken(isWeak ? Resource.Color.modern_danger : Resource.Color.modern_on_accent_soft));
          topRow.AddView(badge);
        }
      }

      string effectiveCopyLabel = !string.IsNullOrEmpty(copyButtonText)
          ? copyButtonText!
          : _activity.GetString(Resource.String.modern_copy);

      if (fullWidthMultilineValue && !isProtected && !isUrl)
      {
        var topCopyBtn = CreateSmallButton(effectiveCopyLabel, isPrimary: isCopyPrimary);
        topCopyBtn.Click += (s, e) => CopyWithNotice(label, value, isProtected);
        topRow.AddView(topCopyBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(8) });
        block.AddView(topRow);

        var valView = new TextView(_activity)
        {
          Text = value,
          TextSize = useMonospace ? 12.5f : 15f,
          Typeface = useMonospace ? Typeface.Monospace : Typeface.Default
        };
        valView.SetSingleLine(false);
        valView.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        valView.SetTextIsSelectable(true);
        valView.SetPadding(0, Dp(6), 0, 0);
        block.AddView(valView, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));
        parent.AddView(block);
        return;
      }

      block.AddView(topRow);

      var valueRow = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      valueRow.SetGravity(GravityFlags.CenterVertical);
      valueRow.SetPadding(0, Dp(4), 0, 0);

      bool revealed = !isProtected || !_maskPasswordByDefault;
      bool mono = isProtected || useMonospace;
      TextView valViewInline = isProtected ? new SecretTextView(_activity) : new TextView(_activity);
      valViewInline.Text = revealed ? value : MaskedPlaceholder;
      valViewInline.TextSize = useMonospace && !isProtected ? 13f : 15f;
      valViewInline.Typeface = mono ? Typeface.Monospace : Typeface.Default;
      if (isProtected)
        _passwordFont.ApplyTo(valViewInline);
      valViewInline.SetSingleLine(false);
      valViewInline.SetTextColor(ColorToken(isUrl ? Resource.Color.modern_info : Resource.Color.modern_text_primary));
      valViewInline.SetTextIsSelectable(revealed);
      valueRow.AddView(valViewInline, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      if (isUrl && !string.IsNullOrWhiteSpace(value))
      {
        valViewInline.Clickable = true;
        valViewInline.Click += (s, e) => LaunchUrlSafe(value);

        var openBtn = CreateSmallButton(_activity.GetString(Resource.String.modern_open_url), isPrimary: false);
        openBtn.Click += (s, e) => LaunchUrlSafe(value);
        valueRow.AddView(openBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });
      }

      if (isProtected)
      {
        var revBtn = CreateSmallButton(
            _activity.GetString(revealed ? Resource.String.modern_hide : Resource.String.modern_reveal),
            isPrimary: false);
        revBtn.Click += (s, e) =>
        {
          revealed = !revealed;
          valViewInline.Text = revealed ? value : MaskedPlaceholder;
          valViewInline.SetTextIsSelectable(revealed);
          revBtn.Text = _activity.GetString(revealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
        };
        valueRow.AddView(revBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });

        _secretVisibilitySetters.Add(reveal =>
        {
          revealed = reveal;
          valViewInline.Text = revealed ? value : MaskedPlaceholder;
          valViewInline.SetTextIsSelectable(revealed);
          revBtn.Text = _activity.GetString(revealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
        });
      }

      var copyBtn = CreateSmallButton(effectiveCopyLabel, isPrimary: isCopyPrimary);
      copyBtn.Click += (s, e) => CopyWithNotice(label, value, isProtected);
      valueRow.AddView(copyBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });

      block.AddView(valueRow);
      parent.AddView(block);
    }

    private string CompileSpr(string value)
    {
      if (string.IsNullOrEmpty(value))
        return string.Empty;
      return SprEngine.Compile(value, new SprContext(_entry, _db.KpDatabase, SprCompileFlags.All));
    }

    private void CopyWithNotice(string label, string value, bool isSecret)
    {
      CopyToClipboardService.CopyValueToClipboardWithTimeout(_activity, value, isSecret);
      App.Kp2a.ShowMessage(_activity, $"{label} copied", MessageSeverity.Info);
    }

    private void LaunchUrlSafe(string rawUrl) => ModernUiWidgets.LaunchEntryUrl(_activity, rawUrl);

    private LinearLayout CreateCardContainer()
    {
      var card = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      card.SetBackgroundResource(Resource.Drawable.modern_card_bg);
      int pad = Dp(16);
      card.SetPadding(pad, pad, pad, pad);
      return card;
    }

    private TextView CreateSectionHeader(string text)
    {
      var tv = new TextView(_activity)
      {
        Text = text,
        TextSize = 12f
      };
      tv.SetTypeface(null, TypefaceStyle.Bold);
      tv.SetAllCaps(true);
      tv.SetTextColor(ColorToken(Resource.Color.modern_accent_primary));
      return tv;
    }

    private View CreateDividerView()
    {
      var div = new View(_activity);
      div.SetBackgroundColor(ColorToken(Resource.Color.modern_divider));
      div.LayoutParameters = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, Dp(1));
      return div;
    }

    private TextView CreatePill(string text, bool accent)
    {
      var pill = new TextView(_activity)
      {
        Text = text,
        TextSize = 11f,
        Ellipsize = Android.Text.TextUtils.TruncateAt.End
      };
      pill.SetSingleLine(true);
      pill.SetTypeface(null, TypefaceStyle.Bold);
      pill.SetBackgroundResource(Resource.Drawable.modern_pill_bg);
      pill.SetTextColor(ColorToken(accent ? Resource.Color.modern_on_accent_soft : Resource.Color.modern_text_secondary));
      pill.SetPadding(Dp(9), Dp(3), Dp(9), Dp(3));
      pill.LayoutParameters = new ViewGroup.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent);
      return pill;
    }

    private Button CreateSmallButton(string text, bool isPrimary) =>
        ModernUiWidgets.CreateButton(
            _activity,
            text,
            isPrimary ? ModernButtonVariant.Primary : ModernButtonVariant.Outlined,
            textSizeSp: 12f,
            minHeightDp: 34,
            horizPadDp: 12);

    private LinearLayout.LayoutParams CardLayoutParams() =>
        new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
        {
          BottomMargin = Dp(12)
        };

    private Color ColorToken(int colorRes) => new Color(ContextCompat.GetColor(_activity, colorRes));

    private int Dp(int dp) => (int)Util.convertDpToPixel(dp, _activity);

    private static string FormatByteSize(long bytes)
    {
      if (bytes < 1024) return $"{bytes} B";
      if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
      return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }
  }
}
