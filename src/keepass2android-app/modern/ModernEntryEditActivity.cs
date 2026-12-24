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
using System.IO;
using System.Linq;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics;
using Android.OS;
using Android.Preferences;
using Android.Runtime;
using Android.Text;
using Android.Text.Method;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using Google.Android.Material.Dialog;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;
using KeeTrayTOTP.Libraries;
using keepass2android.modern.Core;
using keepass2android.Utils;
using keepass2android.views;
using PluginTOTP;
#if !NO_QR_SCANNER
using Android.Gms.Common;
using Xamarin.Google.MLKit.Vision.Barcode.Common;
using Xamarin.Google.MLKit.Vision.CodeScanner;
#endif
using File = System.IO.File;
using Uri = Android.Net.Uri;

namespace keepass2android.modern
{
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_BlueNoActionBar",
      WindowSoftInputMode = SoftInput.AdjustResize)]
  public class ModernEntryEditActivity : LockCloseActivity, IProgressUiProvider
  {
    private const string ExtraBuiltInTemplateId = "ModernBuiltInTemplateId";
    private const int MinRandomLength = 8;

    private ActivityDesign _activityDesign;
    private bool _holdsReadLock;
    private bool _isNew = true;
    private bool _modified;
    private bool _userPickedIcon;
    private PwEntry? _existingEntry;
    private PwGroup _targetGroup = null!;
    private AppTask _appTask = new NullTask();

    private PwUuid _activeTemplateUuid = PwUuid.Zero;
    private string? _activeBuiltInTemplateId;
    private List<ModernTemplateField>? _activeTemplateSchema;

    private PwIcon _selectedIcon = PwIcon.Key;
    private PwUuid _selectedCustomIconUuid = PwUuid.Zero;

    private readonly Dictionary<string, DraftValue> _draftStrings = new Dictionary<string, DraftValue>(StringComparer.Ordinal);
    private readonly List<CustomFieldRow> _customRows = new List<CustomFieldRow>();
    private readonly List<LinkRow> _links = new List<LinkRow>();
    private bool _linksChanged;
    private readonly Dictionary<string, ProtectedBinary> _binaries = new Dictionary<string, ProtectedBinary>(StringComparer.Ordinal);

    private string _totpUriValue = string.Empty;
    private bool _expires;
    private DateTime _expiryUtc = DateTime.UtcNow.AddYears(1);
    private string _tagsText = string.Empty;
    private string _overrideUrlText = string.Empty;
    private string _notesText = string.Empty;
    private string _titleText = string.Empty;

    private Uri? _pendingAttachUri;

    private readonly PasswordFont _passwordFont = new PasswordFont();
    private readonly List<PrimaryFieldBinding> _primaryBindings = new List<PrimaryFieldBinding>();

    // UI References
    private ImageButton _iconBtn = null!;
    private EditText _titleEdit = null!;
    private Button _folderBtn = null!;
    private Button _templateBtn = null!;
    private LinearLayout _fieldsContainer = null!;
    private LinearLayout _customFieldsContainer = null!;
    private LinearLayout _linksContainer = null!;
    private EditText _notesEdit = null!;
    private View _tagsContainer = null!;
    private EditText _tagsEdit = null!;
    private View _overrideContainer = null!;
    private EditText _overrideEdit = null!;
    private CheckBox _expiresCb = null!;
    private Button _expiryBtn = null!;
    private LinearLayout _binariesContainer = null!;

    // Inline Generator UI
    private View _generatorDrawer = null!;
    private EditText? _generatorTargetEdit;
    private RadioButton _genModeRandom = null!;
    private RadioButton _genModePassphrase = null!;
    private View _genRandomControls = null!;
    private View _genPassphraseControls = null!;
    private TextView _genPreviewText = null!;
    private TextView _genStrengthText = null!;
    private TextView _genLengthLabel = null!;
    private SeekBar _genLengthSeek = null!;
    private CheckBox _genCbLower = null!;
    private CheckBox _genCbUpper = null!;
    private CheckBox _genCbDigits = null!;
    private CheckBox _genCbSymbols = null!;
    private CheckBox _genCbNoAmbiguous = null!;
    private TextView _genWordsLabel = null!;
    private SeekBar _genWordsSeek = null!;
    private CheckBox _genCbCapitalize = null!;
    private CheckBox _genCbIncludeNumber = null!;

    // Inline TOTP UI
    private View _totpCard = null!;
    private TextView _totpStatusText = null!;
    private Button _btnToggleTotpDrawer = null!;
    private Button _btnRemoveTotp = null!;
    private View _totpDrawer = null!;
    private EditText _totpSecretInput = null!;
    private RadioButton _totpEncRfc = null!;
    private RadioButton _totpEncSteam = null!;
    private RadioButton _totpEncCustom = null!;
    private View _totpCustomGroup = null!;
    private EditText _totpDigits = null!;
    private EditText _totpPeriod = null!;
    private Spinner _totpAlgSpinner = null!;

    private sealed class DraftValue
    {
      public string Value { get; set; } = string.Empty;
      public bool IsProtected { get; set; }
    }

    private sealed class PrimaryFieldBinding
    {
      public string Key { get; set; } = string.Empty;
      public ModernFieldType FieldType { get; set; }
      public bool IsProtected { get; set; }
      public EditText Input { get; set; } = null!;
    }

    private sealed class CustomFieldRow
    {
      public string Key { get; set; } = string.Empty;
      public string Value { get; set; } = string.Empty;
      public bool IsProtected { get; set; }
      public EditText? KeyEdit { get; set; }
      public EditText? ValueEdit { get; set; }
      public CheckBox? ProtectCb { get; set; }
    }

    private sealed class LinkRow
    {
      public LinkRow(EntryLink link)
      {
        Link = link;
        OriginalValue = link.Value;
      }

      public EntryLink Link { get; }
      public string OriginalValue { get; }
      public EditText? ValueEdit { get; set; }
    }

    public ModernEntryEditActivity()
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected ModernEntryEditActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected override View? SnackbarAnchorView => FindViewById(Resource.Id.main_content);
    public IProgressUi? ProgressUi => FindViewById<BackgroundOperationContainer>(Resource.Id.background_ops_container);

    private AppTask AppTask
    {
      get => _appTask;
      set
      {
        _appTask = value ?? new NullTask();
        Kp2aLog.LogTask(_appTask, MyDebugName);
      }
    }

    public static void LaunchEdit(Activity act, PwEntry pw, AppTask appTask)
    {
      var i = new Intent(act, typeof(ModernEntryEditActivity));
      i.PutExtra(EntryEditActivity.KeyEntry, pw.Uuid.ToHexString());
      appTask.ToIntent(i);
      act.StartActivityForResult(i, 0);
    }

    public static void LaunchNew(Activity act, PwGroup parentGroup, PwUuid templateUuid, AppTask appTask)
    {
      var i = new Intent(act, typeof(ModernEntryEditActivity));
      i.PutExtra(EntryEditActivity.KeyParent, parentGroup.Uuid.ToHexString());
      i.PutExtra(EntryEditActivity.KeyTemplateUuid, templateUuid.ToHexString());
      appTask.ToIntent(i);
      act.StartActivityForResult(i, 0);
    }

    public static void LaunchForBuiltInTemplate(Activity act, PwGroup parentGroup, string builtInId, AppTask appTask)
    {
      var i = new Intent(act, typeof(ModernEntryEditActivity));
      i.PutExtra(EntryEditActivity.KeyParent, parentGroup.Uuid.ToHexString());
      i.PutExtra(ExtraBuiltInTemplateId, builtInId);
      appTask.ToIntent(i);
      act.StartActivityForResult(i, 0);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      if (App.Kp2a.DatabasesBackgroundModificationLock.TryEnterReadLock(TimeSpan.FromSeconds(5)))
      {
        _holdsReadLock = true;
      }
      else
      {
        App.Kp2a.ShowMessage(this, GetString(Resource.String.failed_to_access_database), MessageSeverity.Error);
        Finish();
        return;
      }

      _activityDesign.ApplyTheme();
      base.OnCreate(savedInstanceState);
      PredictiveBack.Register(this, HandleBackNavigation);
      SetContentView(Resource.Layout.modern_entry_edit);
      if (FindViewById(Resource.Id.modern_edit_top_bar) is View editTopBar)
        Util.InsetListener.ForTopElement(editTopBar).Apply();
      if (FindViewById(Resource.Id.modern_edit_scroll) is View editScroll)
        Util.InsetListener.ForBottomElement(editScroll).Apply();
      Util.SetNoPersonalizedLearning(FindViewById(Resource.Id.main_content));

      var db = App.Kp2a.CurrentDb;
      if (db == null || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked || !db.CanWrite)
      {
        Finish();
        return;
      }

      BindViews();
      InitDraftFromIntent(db, savedInstanceState);
      PopulateAllUi(db);
    }

    protected override void OnResume()
    {
      base.OnResume();
      _activityDesign.ReapplyTheme();
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked)
      {
        Finish();
        return;
      }

      App.Kp2a.MessagePresenter = new ChainedSnackbarPresenter(SnackbarAnchorView);

      if (_pendingAttachUri != null)
      {
        Uri uri = _pendingAttachUri;
        _pendingAttachUri = null;
        AttachBinaryFromUri(uri);
      }
    }

    protected override void OnPause()
    {
      App.Kp2a.MessagePresenter = new NonePresenter();
      base.OnPause();
    }

    protected override void OnDestroy()
    {
      base.OnDestroy();
      if (_holdsReadLock)
      {
        _holdsReadLock = false;
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }
    }

    protected override void OnSaveInstanceState(Bundle outState)
    {
      base.OnSaveInstanceState(outState);
      AppTask.ToBundle(outState);
    }

    public override void OnBackPressed()
    {
      HandleBackNavigation();
    }

    private void HandleBackNavigation()
    {
      if (!_modified)
      {
        Finish();
        return;
      }

      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.AskDiscardChanges_title)
          .SetMessage(Resource.String.AskDiscardChanges)
          .SetPositiveButton(Android.Resource.String.Yes, (s, e) => Finish())
          .SetNegativeButton(Android.Resource.String.No, (s, e) => { })
          .Show();
    }

    private void BindViews()
    {
      FindViewById<ImageButton>(Resource.Id.btn_edit_cancel)!.Click += (s, e) => HandleBackNavigation();
      FindViewById<Button>(Resource.Id.btn_edit_save)!.Click += (s, e) => SaveEntry();

      _iconBtn = FindViewById<ImageButton>(Resource.Id.modern_edit_icon_btn)!;
      _titleEdit = FindViewById<EditText>(Resource.Id.modern_edit_title)!;
      _folderBtn = FindViewById<Button>(Resource.Id.modern_edit_folder_btn)!;
      _templateBtn = FindViewById<Button>(Resource.Id.modern_edit_template_btn)!;
      _fieldsContainer = FindViewById<LinearLayout>(Resource.Id.modern_edit_fields_container)!;
      _customFieldsContainer = FindViewById<LinearLayout>(Resource.Id.modern_edit_custom_fields_container)!;
      _linksContainer = FindViewById<LinearLayout>(Resource.Id.modern_edit_links_container)!;
      _notesEdit = FindViewById<EditText>(Resource.Id.modern_edit_notes)!;
      _tagsContainer = FindViewById(Resource.Id.modern_edit_tags_container)!;
      _tagsEdit = FindViewById<EditText>(Resource.Id.modern_edit_tags)!;
      _overrideContainer = FindViewById(Resource.Id.modern_edit_override_container)!;
      _overrideEdit = FindViewById<EditText>(Resource.Id.modern_edit_override_url)!;
      _expiresCb = FindViewById<CheckBox>(Resource.Id.modern_edit_expires_cb)!;
      _expiryBtn = FindViewById<Button>(Resource.Id.modern_edit_expiry_btn)!;
      _binariesContainer = FindViewById<LinearLayout>(Resource.Id.modern_edit_binaries_container)!;

      _iconBtn.Click += (s, e) => IconPickerActivity.Launch(this);
      _folderBtn.Click += (s, e) => ShowFolderPicker();
      _templateBtn.Click += (s, e) => ShowTemplatePicker();

      _titleEdit.TextChanged += (s, e) => { _modified = true; };
      _notesEdit.TextChanged += (s, e) => { _modified = true; };
      _tagsEdit.TextChanged += (s, e) => { _modified = true; };
      _overrideEdit.TextChanged += (s, e) => { _modified = true; };

      _expiresCb.CheckedChange += (s, e) =>
      {
        _expires = e.IsChecked;
        _modified = true;
        UpdateExpiryButton();
      };
      _expiryBtn.Click += (s, e) => PickExpiryDate();

      FindViewById<Button>(Resource.Id.btn_add_custom_field)!.Click += (s, e) =>
      {
        SyncCustomRowsFromUi();
        _customRows.Add(new CustomFieldRow
        {
          Key = string.Empty,
          Value = string.Empty,
          IsProtected = false
        });
        _modified = true;
        RebuildCustomRows();
      };

      FindViewById<Button>(Resource.Id.btn_add_link)!.Click += (s, e) =>
      {
        SyncLinksFromUi();
        _links.Add(new LinkRow(new EntryLink()));
        _linksChanged = true;
        _modified = true;
        RebuildLinkRows();
        _links[_links.Count - 1].ValueEdit?.RequestFocus();
      };

      FindViewById<Button>(Resource.Id.btn_modern_attach_file)!.Click += (s, e) => LaunchAttachFilePicker();

      BindGeneratorDrawer();
      BindTotpDrawer();
    }

    private void BindGeneratorDrawer()
    {
      _generatorDrawer = FindViewById(Resource.Id.modern_generator_drawer)!;
      _genModeRandom = FindViewById<RadioButton>(Resource.Id.gen_mode_random)!;
      _genModePassphrase = FindViewById<RadioButton>(Resource.Id.gen_mode_passphrase)!;
      _genRandomControls = FindViewById(Resource.Id.gen_random_controls)!;
      _genPassphraseControls = FindViewById(Resource.Id.gen_passphrase_controls)!;
      _genPreviewText = FindViewById<TextView>(Resource.Id.gen_preview_text)!;
      _genStrengthText = FindViewById<TextView>(Resource.Id.gen_strength_text)!;
      _genLengthLabel = FindViewById<TextView>(Resource.Id.gen_length_label)!;
      _genLengthSeek = FindViewById<SeekBar>(Resource.Id.gen_length_seek)!;
      _genCbLower = FindViewById<CheckBox>(Resource.Id.gen_cb_lower)!;
      _genCbUpper = FindViewById<CheckBox>(Resource.Id.gen_cb_upper)!;
      _genCbDigits = FindViewById<CheckBox>(Resource.Id.gen_cb_digits)!;
      _genCbSymbols = FindViewById<CheckBox>(Resource.Id.gen_cb_symbols)!;
      _genCbNoAmbiguous = FindViewById<CheckBox>(Resource.Id.gen_cb_no_ambiguous)!;
      _genWordsLabel = FindViewById<TextView>(Resource.Id.gen_words_label)!;
      _genWordsSeek = FindViewById<SeekBar>(Resource.Id.gen_words_seek)!;
      _genCbCapitalize = FindViewById<CheckBox>(Resource.Id.gen_cb_capitalize)!;
      _genCbIncludeNumber = FindViewById<CheckBox>(Resource.Id.gen_cb_include_number)!;

      _passwordFont.ApplyTo(_genPreviewText);

      _genModeRandom.CheckedChange += (s, e) => UpdateGeneratorMode();
      _genModePassphrase.CheckedChange += (s, e) => UpdateGeneratorMode();
      _genLengthSeek.ProgressChanged += (s, e) => RefreshGeneratedPreview();
      _genWordsSeek.ProgressChanged += (s, e) => RefreshGeneratedPreview();
      _genCbLower.CheckedChange += (s, e) => RefreshGeneratedPreview();
      _genCbUpper.CheckedChange += (s, e) => RefreshGeneratedPreview();
      _genCbDigits.CheckedChange += (s, e) => RefreshGeneratedPreview();
      _genCbSymbols.CheckedChange += (s, e) => RefreshGeneratedPreview();
      _genCbNoAmbiguous.CheckedChange += (s, e) => RefreshGeneratedPreview();
      _genCbCapitalize.CheckedChange += (s, e) => RefreshGeneratedPreview();
      _genCbIncludeNumber.CheckedChange += (s, e) => RefreshGeneratedPreview();

      FindViewById<Button>(Resource.Id.btn_gen_regenerate)!.Click += (s, e) => RefreshGeneratedPreview();
      FindViewById<Button>(Resource.Id.btn_gen_apply)!.Click += (s, e) =>
      {
        string generated = _genPreviewText.Text ?? string.Empty;
        if (_generatorTargetEdit != null && !string.IsNullOrEmpty(generated))
        {
          _generatorTargetEdit.Text = generated;
          _modified = true;
        }
        _generatorDrawer.Visibility = ViewStates.Gone;
      };
    }

    private void UpdateGeneratorMode()
    {
      bool random = _genModeRandom.Checked;
      _genRandomControls.Visibility = random ? ViewStates.Visible : ViewStates.Gone;
      _genPassphraseControls.Visibility = random ? ViewStates.Gone : ViewStates.Visible;
      RefreshGeneratedPreview();
    }

    private void RefreshGeneratedPreview()
    {
      string generated;
      PasswordStrengthResult strength;

      if (_genModeRandom.Checked)
      {
        int len = MinRandomLength + _genLengthSeek.Progress;
        _genLengthLabel.Text = $"{GetString(Resource.String.modern_gen_length)}: {len}";
        generated = PassphraseGeneratorEngine.GenerateRandomPassword(
            len,
            _genCbLower.Checked,
            _genCbUpper.Checked,
            _genCbDigits.Checked,
            _genCbSymbols.Checked,
            _genCbNoAmbiguous.Checked);
        strength = PasswordHealthEvaluator.Evaluate(generated);
      }
      else
      {
        int words = PassphraseGeneratorEngine.MinWordCount + _genWordsSeek.Progress;
        _genWordsLabel.Text = $"{GetString(Resource.String.modern_gen_words)}: {words}";
        var opts = new PassphraseOptions
        {
          WordCount = words,
          Separator = "-",
          WordCase = _genCbCapitalize.Checked ? PassphraseWordCase.TitleCase : PassphraseWordCase.Lowercase,
          IncludeNumber = _genCbIncludeNumber.Checked
        };
        generated = PassphraseGeneratorEngine.GeneratePassphrase(opts);
        strength = PassphraseGeneratorEngine.EvaluatePassphrase(opts);
      }

      _genPreviewText.Text = generated;
      _genStrengthText.Text = $"{strength.Quality} · {Math.Round(strength.Entropy)} bits";
    }

    private void BindTotpDrawer()
    {
      _totpCard = FindViewById(Resource.Id.modern_edit_totp_card)!;
      _totpStatusText = FindViewById<TextView>(Resource.Id.modern_totp_status_text)!;
      _btnToggleTotpDrawer = FindViewById<Button>(Resource.Id.btn_toggle_totp_drawer)!;
      _btnRemoveTotp = FindViewById<Button>(Resource.Id.btn_remove_totp)!;
      _totpDrawer = FindViewById(Resource.Id.modern_totp_drawer)!;
      _totpSecretInput = FindViewById<EditText>(Resource.Id.modern_totp_secret_input)!;
      // The otpauth URI contains the TOTP secret: keep it out of the saved instance state and mask it unless it is edited
      _totpSecretInput.SaveEnabled = false;
      _totpSecretInput.FocusChange += (s, e) =>
      {
        _totpSecretInput.TransformationMethod = MaskSecretInputs && !e.HasFocus ? PasswordTransformationMethod.Instance : null;
      };
      _totpEncRfc = FindViewById<RadioButton>(Resource.Id.modern_totp_enc_rfc)!;
      _totpEncSteam = FindViewById<RadioButton>(Resource.Id.modern_totp_enc_steam)!;
      _totpEncCustom = FindViewById<RadioButton>(Resource.Id.modern_totp_enc_custom)!;
      _totpCustomGroup = FindViewById(Resource.Id.modern_totp_custom_group)!;
      _totpDigits = FindViewById<EditText>(Resource.Id.modern_totp_digits)!;
      _totpPeriod = FindViewById<EditText>(Resource.Id.modern_totp_period)!;
      _totpAlgSpinner = FindViewById<Spinner>(Resource.Id.modern_totp_alg_spinner)!;
      ModernUiWidgets.StyleSpinner(this, _totpAlgSpinner, new[] { "SHA1", "SHA256", "SHA512" });

      _totpEncCustom.CheckedChange += (s, e) =>
      {
        _totpCustomGroup.Visibility = e.IsChecked ? ViewStates.Visible : ViewStates.Gone;
      };

      _btnToggleTotpDrawer.Click += (s, e) =>
      {
        _totpDrawer.Visibility = _totpDrawer.Visibility == ViewStates.Visible ? ViewStates.Gone : ViewStates.Visible;
      };

      _btnRemoveTotp.Click += (s, e) =>
      {
        _totpUriValue = string.Empty;
        _totpSecretInput.Text = string.Empty;
        foreach (string key in _draftStrings.Keys.Where(ModernTemplateSchema.IsTotpAttributeKey).ToList())
          _draftStrings.Remove(key);
        _modified = true;
        _totpDrawer.Visibility = ViewStates.Gone;
        UpdateTotpSummaryUi();
      };

      var scanBtn = FindViewById<Button>(Resource.Id.btn_totp_scan_qr)!;
#if !NO_QR_SCANNER
      scanBtn.Click += (s, e) => StartQrTotpScan();
#else
      scanBtn.Visibility = ViewStates.Gone;
#endif

      FindViewById<Button>(Resource.Id.btn_totp_apply)!.Click += (s, e) => ApplyTotpInput();
    }

#if !NO_QR_SCANNER
    private void StartQrTotpScan()
    {
      if (GoogleApiAvailability.Instance.IsGooglePlayServicesAvailable(this) != ConnectionResult.Success)
      {
        App.Kp2a.ShowMessage(this, Resource.String.qr_scanning_error_no_google_play_services, MessageSeverity.Error);
        return;
      }

      var options = new GmsBarcodeScannerOptions.Builder()
          .SetBarcodeFormats(Barcode.FormatQrCode)
          .Build();
      var scanner = GmsBarcodeScanning.GetClient(this, options);
      scanner.StartScan()
          .AddOnSuccessListener(new SuccessListener(barcode =>
          {
            if (barcode.RawValue?.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) == true)
            {
              _totpSecretInput.Text = barcode.RawValue;
              ApplyTotpInput();
            }
            else
            {
              App.Kp2a.ShowMessage(this, "Scanned QR code does not contain an otpauth:// URI.", MessageSeverity.Warning);
            }
          }))
          .AddOnFailureListener(new FailureListener(ex =>
          {
            Kp2aLog.Log("QR scan failed: " + Util.GetErrorMessage(ex));
          }));
    }
#endif

    private void ApplyTotpInput()
    {
      string raw = _totpSecretInput.Text?.Trim() ?? string.Empty;
      if (!OtpUriHelper.TryParseInput(raw, out var cfg, out string? error))
      {
        App.Kp2a.ShowMessage(this, error ?? "Invalid TOTP configuration", MessageSeverity.Error);
        return;
      }

      if (!raw.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
      {
        if (_totpEncSteam.Checked)
        {
          cfg.IsSteam = true;
          cfg.Digits = 5;
          cfg.Period = 30;
          cfg.Algorithm = OtpAlgorithm.Sha1;
        }
        else if (_totpEncCustom.Checked)
        {
          if (int.TryParse(_totpDigits.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int digits) && digits >= 5 && digits <= 10)
            cfg.Digits = digits;
          if (int.TryParse(_totpPeriod.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int period) && period > 0 && period <= 86400)
            cfg.Period = period;
          cfg.Algorithm = _totpAlgSpinner.SelectedItemPosition switch
          {
            1 => OtpAlgorithm.Sha256,
            2 => OtpAlgorithm.Sha512,
            _ => OtpAlgorithm.Sha1
          };
        }
      }

      string userName = _primaryBindings.FirstOrDefault(b => b.Key == PwDefs.UserNameField)?.Input.Text
          ?? (_draftStrings.TryGetValue(PwDefs.UserNameField, out var u) ? u.Value : string.Empty);

      _totpUriValue = OtpUriHelper.BuildOtpAuthUri(_titleEdit.Text, userName, cfg);
      _modified = true;
      _totpDrawer.Visibility = ViewStates.Gone;
      UpdateTotpSummaryUi();
    }

    private void InitDraftFromIntent(Database db, Bundle? savedInstanceState)
    {
      AppTask = AppTask.GetTaskInOnCreate(savedInstanceState, Intent);

      string? entryUuidHex = Intent?.GetStringExtra(EntryEditActivity.KeyEntry);
      PwUuid entryUuid = PwUuid.Zero;
      if (!string.IsNullOrEmpty(entryUuidHex))
        entryUuid = new PwUuid(MemUtil.HexStringToByteArray(entryUuidHex));

      if (!entryUuid.Equals(PwUuid.Zero) && db.EntriesById.TryGetValue(entryUuid, out var existing) && existing != null)
      {
        _isNew = false;
        _existingEntry = existing;
        _targetGroup = existing.ParentGroup ?? db.Root;
        _selectedIcon = existing.IconId;
        _selectedCustomIconUuid = existing.CustomIconUuid ?? PwUuid.Zero;
        _titleText = existing.Strings.ReadSafe(PwDefs.TitleField);
        _notesText = existing.Strings.ReadSafe(PwDefs.NotesField);
        _tagsText = StrUtil.TagsToString(existing.Tags, true);
        _overrideUrlText = existing.OverrideUrl ?? string.Empty;
        _expires = existing.Expires;
        _expiryUtc = existing.Expires ? existing.ExpiryTime.ToUniversalTime() : DateTime.UtcNow.AddYears(1);

        foreach (var kvp in existing.Binaries)
          _binaries[kvp.Key] = kvp.Value;

        var templateEntry = ModernTemplateDbAdapter.FindTemplateEntry(db, existing);
        if (templateEntry != null)
        {
          _activeTemplateUuid = templateEntry.Uuid;
          _activeTemplateSchema = ModernTemplateSchema.ParseTemplateSchema(ModernTemplateDbAdapter.ToAttributeDictionary(templateEntry));
        }
        else if (ModernSshKeyHelper.IsSshKeyEntry(
            ModernTemplateDbAdapter.ToAttributeDictionary(existing),
            null,
            _binaries.Keys))
        {
          _activeTemplateSchema = ModernTemplateSchema.FindBuiltInById(ModernTemplateSchema.BuiltInSshKeyId)?.Fields;
        }

        LoadEntryStringsIntoDraft(db, existing);
        _modified = false;
      }
      else
      {
        _isNew = true;
        _modified = true;

        string? parentHex = Intent?.GetStringExtra(EntryEditActivity.KeyParent);
        PwGroup? parent = null;
        if (!string.IsNullOrEmpty(parentHex))
          db.GroupsById.TryGetValue(new PwUuid(MemUtil.HexStringToByteArray(parentHex)), out parent);
        _targetGroup = parent ?? db.Root;

        var tempEntry = new PwEntry(true, true);
        tempEntry.Strings.Set(PwDefs.UserNameField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectUserName, db.KpDatabase.DefaultUserName));

        string? builtInId = Intent?.GetStringExtra(ExtraBuiltInTemplateId);
        string? tmplHex = Intent?.GetStringExtra(EntryEditActivity.KeyTemplateUuid);
        PwUuid tmplUuid = PwUuid.Zero;
        if (!string.IsNullOrEmpty(tmplHex))
          tmplUuid = new PwUuid(MemUtil.HexStringToByteArray(tmplHex));

        if (!string.IsNullOrEmpty(builtInId))
        {
          var builtIn = ModernTemplateSchema.FindBuiltInById(builtInId);
          if (builtIn != null)
          {
            if (string.Equals(builtIn.Id, ModernTemplateSchema.BuiltInSshKeyId, StringComparison.OrdinalIgnoreCase))
              tempEntry.Strings.Set(PwDefs.UserNameField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectUserName, string.Empty));

            var liveMatch = ModernTemplateDbAdapter.GetTemplates(db)
                .FirstOrDefault(t => !t.IsBuiltIn && string.Equals(t.Name, builtIn.Name, StringComparison.OrdinalIgnoreCase));
            if (liveMatch?.EntryUuidBytes != null && db.EntriesById.TryGetValue(new PwUuid(liveMatch.EntryUuidBytes), out var matTmpl))
            {
              InitializeTempFromDbTemplate(db, tempEntry, matTmpl);
            }
            else
            {
              _activeBuiltInTemplateId = builtIn.Id;
              _activeTemplateSchema = builtIn.Fields;
              tempEntry.IconId = Enum.IsDefined(typeof(PwIcon), builtIn.IconNumber) ? (PwIcon)builtIn.IconNumber : PwIcon.Key;
            }
          }
        }
        else if (!tmplUuid.Equals(PwUuid.Zero) && db.EntriesById.TryGetValue(tmplUuid, out var dbTmpl) && dbTmpl != null)
        {
          InitializeTempFromDbTemplate(db, tempEntry, dbTmpl);
        }
        else
        {
          if (_targetGroup.IconId != PwIcon.Folder && _targetGroup.IconId != PwIcon.FolderOpen && _targetGroup.IconId != PwIcon.FolderPackage)
            tempEntry.IconId = _targetGroup.IconId;
          else
            tempEntry.IconId = PwIcon.Key;
          tempEntry.CustomIconUuid = _targetGroup.CustomIconUuid ?? PwUuid.Zero;
        }

        AppTask.PrepareNewEntry(tempEntry);

        _selectedIcon = tempEntry.IconId;
        _selectedCustomIconUuid = tempEntry.CustomIconUuid ?? PwUuid.Zero;
        _titleText = tempEntry.Strings.ReadSafe(PwDefs.TitleField);
        _notesText = tempEntry.Strings.ReadSafe(PwDefs.NotesField);
        _tagsText = StrUtil.TagsToString(tempEntry.Tags, true);
        _overrideUrlText = tempEntry.OverrideUrl ?? string.Empty;
        _expires = tempEntry.Expires;
        _expiryUtc = tempEntry.Expires ? tempEntry.ExpiryTime.ToUniversalTime() : DateTime.UtcNow.AddYears(1);

        foreach (var kvp in tempEntry.Binaries)
          _binaries[kvp.Key] = kvp.Value;

        LoadEntryStringsIntoDraft(db, tempEntry);
      }

      FindViewById<TextView>(Resource.Id.modern_edit_toolbar_title)!.SetText(
          _isNew ? Resource.String.add_entry : Resource.String.edit_entry);
    }

    private void InitializeTempFromDbTemplate(Database db, PwEntry tempEntry, PwEntry tmplEntry)
    {
      if (KpEntryTemplatedEdit.IsTemplate(tmplEntry))
      {
        KpEntryTemplatedEdit.InitializeEntry(tempEntry, tmplEntry);
        _activeTemplateUuid = tmplEntry.Uuid;
        _activeTemplateSchema = ModernTemplateSchema.ParseTemplateSchema(ModernTemplateDbAdapter.ToAttributeDictionary(tmplEntry));
      }
      else
      {
        var cloned = tmplEntry.CloneDeep();
        foreach (string k in cloned.Strings.GetKeys())
        {
          if (k != ModernTemplateSchema.TemplateMarkerKey)
            tempEntry.Strings.Set(k, cloned.Strings.Get(k));
        }
        tempEntry.IconId = cloned.IconId;
        tempEntry.CustomIconUuid = cloned.CustomIconUuid;
        tempEntry.Tags = cloned.Tags;
        tempEntry.OverrideUrl = cloned.OverrideUrl;
      }
    }

    private void LoadEntryStringsIntoDraft(Database db, PwEntry entry)
    {
      _draftStrings.Clear();
      _customRows.Clear();

      foreach (string key in entry.Strings.GetKeys())
      {
        if (string.IsNullOrEmpty(key) || key == PwDefs.TitleField || key == PwDefs.NotesField)
          continue;
        if (key == ModernTemplateSchema.TemplateUuidKey || key == ModernTemplateSchema.TemplateMarkerKey
            || key.StartsWith(ModernTemplateSchema.TemplatePrefix, StringComparison.Ordinal))
          continue;

        var ps = entry.Strings.Get(key);
        _draftStrings[key] = new DraftValue
        {
          Value = ps?.ReadString() ?? string.Empty,
          IsProtected = ps?.IsProtected ?? false
        };
      }

      // Extract active TOTP URI if present
      var totpData = new Kp2aTotp().TryGetTotpData(new PwEntryOutput(entry, db));
      string? rawOtp = entry.Strings.Get("otp")?.ReadString();
      if (!string.IsNullOrWhiteSpace(rawOtp))
      {
        _totpUriValue = rawOtp;
      }
      else if (totpData != null && totpData.IsTotpEntry)
      {
        var cfg = new ParsedOtpConfig
        {
          Secret = totpData.TotpSeed,
          Period = int.TryParse(totpData.Duration, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) && p > 0 ? p : 30,
          Digits = int.TryParse(totpData.Length, NumberStyles.Integer, CultureInfo.InvariantCulture, out int d) && d >= 5 ? d : 6,
          IsSteam = string.Equals(totpData.Encoder, TotpData.EncoderSteam, StringComparison.OrdinalIgnoreCase),
          Algorithm = totpData.HashAlgorithm switch
          {
            TotpData.HashSha256 => OtpAlgorithm.Sha256,
            TotpData.HashSha512 => OtpAlgorithm.Sha512,
            _ => OtpAlgorithm.Sha1
          }
        };
        _totpUriValue = OtpUriHelper.BuildOtpAuthUri(
            entry.Strings.ReadSafe(PwDefs.TitleField),
            entry.Strings.ReadSafe(PwDefs.UserNameField),
            cfg);
      }

      var schemaKeys = new HashSet<string>(
          (_activeTemplateSchema ?? Enumerable.Empty<ModernTemplateField>()).Select(f => f.Key),
          StringComparer.Ordinal);

      var rawCustomKeys = _draftStrings.Keys
          .Where(k => !PwDefs.IsStandardField(k)
              && !schemaKeys.Contains(k)
              && !ModernTemplateSchema.IsTotpAttributeKey(k)
              && !ModernTemplateSchema.IsPasskeyAttributeKey(k)
              && k != ModernTemplateSchema.Kp2aTemplateIdKey
              && k != ModernTemplateSchema.RememberCmdExecKey)
          .ToList();

      var orderedCustom = CustomFieldOrderHelper.OrderKeys(
          rawCustomKeys.Where(k => !EntryLinkFields.IsLinkKey(k) && !EntryLinkFields.IsAppSignatureKey(k)),
          entry.CustomData.Get(ModernTemplateSchema.CustomFieldOrderKey));

      foreach (string k in orderedCustom)
      {
        var dv = _draftStrings[k];
        _customRows.Add(new CustomFieldRow
        {
          Key = k,
          Value = dv.Value,
          IsProtected = dv.IsProtected
        });
      }

      LoadLinksFromDraft(schemaKeys);
    }

    private void LoadLinksFromDraft(HashSet<string> schemaKeys)
    {
      _links.Clear();
      _links.AddRange(EntryLinkFields.Read(GetDraftLinkFields(schemaKeys)).Select(l => new LinkRow(l)));
      _linksChanged = false;
    }

    /// <summary>
    /// Returns the saved fields of linked websites and apps, without those which are shown as template fields.
    /// </summary>
    private Dictionary<string, ModernStringValue> GetDraftLinkFields(ICollection<string> primaryKeys) =>
        _draftStrings
            .Where(d => (EntryLinkFields.IsLinkKey(d.Key) || EntryLinkFields.IsAppSignatureKey(d.Key)) && !primaryKeys.Contains(d.Key))
            .ToDictionary(d => d.Key, d => new ModernStringValue { Value = d.Value.Value, IsProtected = d.Value.IsProtected });

    private void PopulateAllUi(Database db)
    {
      UpdateIconPreview(db);
      _titleEdit.Text = _titleText;
      _notesEdit.Text = _notesText;
      UpdateFolderButton();
      UpdateTemplateButton(db);

      _tagsContainer.Visibility = db.DatabaseFormat.SupportsTags ? ViewStates.Visible : ViewStates.Gone;
      _tagsEdit.Text = _tagsText;

      _overrideContainer.Visibility = db.DatabaseFormat.SupportsOverrideUrl ? ViewStates.Visible : ViewStates.Gone;
      _overrideEdit.Text = _overrideUrlText;

      _expiresCb.Checked = _expires;
      UpdateExpiryButton();

      RebuildPrimaryFields();
      RebuildLinkRows();
      RebuildCustomRows();
      UpdateTotpSummaryUi();
      RebuildBinariesUi();
      _modified = _isNew;
    }

    private void UpdateIconPreview(Database db)
    {
      ModernUiWidgets.AssignVaultIcon(_iconBtn, this, db, _selectedIcon, _selectedCustomIconUuid, false);
    }

    private void UpdateFolderButton()
    {
      string folderName = string.IsNullOrEmpty(_targetGroup.Name) ? "Root" : _targetGroup.Name;
      _folderBtn.Text = $"{GetString(Resource.String.modern_entry_folder_label)}: {folderName}";
      _folderBtn.Enabled = _isNew;
    }

    private void UpdateTemplateButton(Database db)
    {
      string label = GetString(Resource.String.modern_login_standard);
      if (!string.IsNullOrEmpty(_activeBuiltInTemplateId))
      {
        label = ModernTemplateSchema.FindBuiltInById(_activeBuiltInTemplateId)?.Name ?? label;
      }
      else if (!_activeTemplateUuid.Equals(PwUuid.Zero) && db.EntriesById.TryGetValue(_activeTemplateUuid, out var tmpl))
      {
        string tmplTitle = tmpl.Strings.ReadSafe(PwDefs.TitleField);
        label = string.IsNullOrWhiteSpace(tmplTitle) ? "Untitled template" : tmplTitle;
      }
      _templateBtn.Text = label;
    }

    private void ShowFolderPicker()
    {
      if (!_isNew || App.Kp2a.CurrentDb == null)
        return;

      var db = App.Kp2a.CurrentDb;
      var groups = new List<PwGroup>();
      CollectGroups(db.Root, groups);

      var labels = groups.Select(g => g == db.Root ? "Vault Root" : g.GetFullPath()).ToArray();
      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_entry_folder_label)
          .SetItems(labels, (s, args) =>
          {
            _targetGroup = groups[args.Which];
            UpdateFolderButton();
          })
          .Show();
    }

    private static void CollectGroups(PwGroup group, List<PwGroup> list)
    {
      list.Add(group);
      foreach (var child in group.Groups)
        CollectGroups(child, list);
    }

    private void ShowTemplatePicker()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      var templates = ModernTemplateDbAdapter.GetTemplates(db);
      var labels = new List<string> { GetString(Resource.String.modern_login_standard) };
      foreach (var t in templates)
        labels.Add(t.Name + (t.IsBuiltIn ? " (Built-in)" : ""));

      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_entry_template_label)
          .SetItems(labels.ToArray(), (s, args) =>
          {
            SyncPrimaryAndCustomToDraft();
            if (args.Which == 0)
            {
              SwitchTemplate(db, null);
            }
            else
            {
              SwitchTemplate(db, templates[args.Which - 1]);
            }
          })
          .Show();
    }

    private void SwitchTemplate(Database db, ModernTemplateInfo? chosen)
    {
      // Move orphaned template fields to custom if they have non-empty values
      if (chosen == null)
      {
        _activeTemplateUuid = PwUuid.Zero;
        _activeBuiltInTemplateId = null;
        _activeTemplateSchema = null;
      }
      else if (chosen.EntryUuidBytes != null)
      {
        _activeTemplateUuid = new PwUuid(chosen.EntryUuidBytes);
        _activeBuiltInTemplateId = null;
        _activeTemplateSchema = chosen.Fields;
        if (_isNew && !_userPickedIcon)
        {
          _selectedIcon = Enum.IsDefined(typeof(PwIcon), chosen.IconNumber) ? (PwIcon)chosen.IconNumber : PwIcon.Key;
          _selectedCustomIconUuid = (chosen.CustomIconUuidBytes != null && chosen.CustomIconUuidBytes.Length == 16)
              ? new PwUuid(chosen.CustomIconUuidBytes)
              : PwUuid.Zero;
          UpdateIconPreview(db);
        }
      }
      else
      {
        _activeTemplateUuid = PwUuid.Zero;
        _activeBuiltInTemplateId = chosen.Id;
        _activeTemplateSchema = chosen.Fields;
        if (_isNew && !_userPickedIcon)
        {
          _selectedIcon = Enum.IsDefined(typeof(PwIcon), chosen.IconNumber) ? (PwIcon)chosen.IconNumber : PwIcon.Key;
          _selectedCustomIconUuid = PwUuid.Zero;
          UpdateIconPreview(db);
        }
      }

      var newSchemaKeys = new HashSet<string>(
          (_activeTemplateSchema ?? DefaultLoginFields()).Select(f => f.Key),
          StringComparer.Ordinal);

      // Re-home any non-empty draft values that fell out of the new template into Custom Fields
      foreach (var kvp in _draftStrings)
      {
        if (!PwDefs.IsStandardField(kvp.Key)
            && !newSchemaKeys.Contains(kvp.Key)
            && !kvp.Key.StartsWith(ModernTemplateSchema.TemplatePrefix, StringComparison.Ordinal)
            && kvp.Key != ModernTemplateSchema.Kp2aTemplateIdKey
            && kvp.Key != ModernTemplateSchema.RememberCmdExecKey
            && !ModernTemplateSchema.IsTotpAttributeKey(kvp.Key)
            && !ModernTemplateSchema.IsPasskeyAttributeKey(kvp.Key)
            && !EntryLinkFields.IsLinkKey(kvp.Key)
            && !EntryLinkFields.IsAppSignatureKey(kvp.Key)
            && !string.IsNullOrEmpty(kvp.Value.Value)
            && !_customRows.Any(r => string.Equals(r.Key, kvp.Key, StringComparison.Ordinal)))
        {
          _customRows.Add(new CustomFieldRow
          {
            Key = kvp.Key,
            Value = kvp.Value.Value,
            IsProtected = kvp.Value.IsProtected
          });
        }
      }

      // Remove custom rows that are now promoted into primary template fields
      _customRows.RemoveAll(r => newSchemaKeys.Contains(r.Key) && !string.IsNullOrEmpty(r.Key));

      SyncLinksFromUi();
      _links.RemoveAll(r => r.Link.Key != null && newSchemaKeys.Contains(r.Link.Key));
      _links.AddRange(EntryLinkFields.Read(GetDraftLinkFields(newSchemaKeys))
          .Where(l => !_links.Any(r => r.Link.Key == l.Key))
          .Select(l => new LinkRow(l))
          .ToList());

      _modified = true;
      UpdateTemplateButton(db);
      RebuildPrimaryFields();
      RebuildLinkRows();
      RebuildCustomRows();
      UpdateTotpSummaryUi();
      RebuildBinariesUi();
    }

    private bool IsSshKeyDraft(Database? db)
    {
      if (string.Equals(_activeBuiltInTemplateId, ModernTemplateSchema.BuiltInSshKeyId, StringComparison.OrdinalIgnoreCase))
        return true;

      if (!_activeTemplateUuid.Equals(PwUuid.Zero)
          && db != null
          && db.EntriesById.TryGetValue(_activeTemplateUuid, out var tmpl)
          && string.Equals(tmpl.Strings.ReadSafe(PwDefs.TitleField).Trim(), ModernSshKeyHelper.SshKeyTemplateTitle, StringComparison.OrdinalIgnoreCase))
      {
        return true;
      }

      if (_draftStrings.TryGetValue(ModernTemplateSchema.Kp2aTemplateIdKey, out var kp2aId)
          && string.Equals(kp2aId.Value?.Trim(), ModernTemplateSchema.BuiltInSshKeyId, StringComparison.OrdinalIgnoreCase))
      {
        return true;
      }

      return _binaries.Keys.Any(ModernSshKeyHelper.IsKeeAgentSettingsName);
    }

    private KeeAgentSettingsInfo ParseDraftKeeAgentSettings()
    {
      foreach (var kvp in _binaries)
      {
        if (!ModernSshKeyHelper.IsKeeAgentSettingsName(kvp.Key) || kvp.Value == null)
          continue;

        byte[] raw = kvp.Value.ReadData();
        try
        {
          return ModernSshKeyHelper.ParseKeeAgentSettings(raw);
        }
        finally
        {
          MemUtil.ZeroByteArray(raw);
        }
      }
      return new KeeAgentSettingsInfo();
    }

    private static List<ModernTemplateField> DefaultLoginFields() => new List<ModernTemplateField>
    {
      new() { Key = PwDefs.UserNameField, Label = "Username", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = false, Position = 0 },
      new() { Key = PwDefs.PasswordField, Label = "Password", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = false, Position = 1 },
      new() { Key = PwDefs.UrlField, Label = "URL", FieldType = ModernFieldType.Url, IsProtected = false, IsCustom = false, Position = 2 }
    };

    private void RebuildPrimaryFields()
    {
      _fieldsContainer.RemoveAllViews();
      _primaryBindings.Clear();

      bool isSshKey = IsSshKeyDraft(App.Kp2a.CurrentDb);
      var baseSchema = (_activeTemplateSchema != null && _activeTemplateSchema.Count > 0)
          ? _activeTemplateSchema
          : DefaultLoginFields();

      var schema = new List<ModernTemplateField>(baseSchema);
      if (isSshKey)
      {
        // Keep populated Username/URL editable on SSH Key entries while tucking them when empty
        if (!schema.Any(f => f.Key == PwDefs.UserNameField)
            && _draftStrings.TryGetValue(PwDefs.UserNameField, out var uDraft)
            && !string.IsNullOrWhiteSpace(uDraft.Value))
        {
          schema.Add(new ModernTemplateField { Key = PwDefs.UserNameField, Label = "Username", FieldType = ModernFieldType.Inline, IsProtected = uDraft.IsProtected, IsCustom = false, Position = schema.Count });
        }
        if (!schema.Any(f => f.Key == PwDefs.UrlField)
            && _draftStrings.TryGetValue(PwDefs.UrlField, out var urlDraft)
            && !string.IsNullOrWhiteSpace(urlDraft.Value))
        {
          schema.Add(new ModernTemplateField { Key = PwDefs.UrlField, Label = "URL", FieldType = ModernFieldType.Url, IsProtected = urlDraft.IsProtected, IsCustom = false, Position = schema.Count });
        }
      }

      var prefs = PreferenceManager.GetDefaultSharedPreferences(this);
      bool maskPassDefault = prefs?.GetBoolean(GetString(Resource.String.maskpass_key), Resources!.GetBoolean(Resource.Boolean.maskpass_default)) ?? true;

      foreach (var f in schema)
      {
        if (f.Key == PwDefs.TitleField || f.Key == PwDefs.NotesField || f.Key.StartsWith("@", StringComparison.Ordinal))
          continue;

        if (f.FieldType == ModernFieldType.Divider)
        {
          var divLbl = new TextView(this) { Text = f.Label, TextSize = 12f };
          divLbl.SetTypeface(null, TypefaceStyle.Bold);
          divLbl.SetAllCaps(true);
          divLbl.SetTextColor(ColorToken(Resource.Color.modern_accent_primary));
          divLbl.SetPadding(0, Dp(12), 0, Dp(4));
          _fieldsContainer.AddView(divLbl);
          continue;
        }

        string initialVal = _draftStrings.TryGetValue(f.Key, out var dv) ? dv.Value : (f.DefaultValue ?? string.Empty);
        bool isProtected = f.IsProtected || (dv?.IsProtected ?? false) || f.Key == PwDefs.PasswordField;
        string displayLabel = (isSshKey && f.Key == PwDefs.PasswordField)
            ? GetString(Resource.String.modern_ssh_passphrase_optional)
            : (string.IsNullOrWhiteSpace(f.Label) ? f.Key : f.Label);

        var lbl = new TextView(this) { Text = displayLabel, TextSize = 12f };
        lbl.SetTypeface(null, TypefaceStyle.Bold);
        lbl.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        _fieldsContainer.AddView(lbl, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent)
        {
          TopMargin = Dp(8),
          BottomMargin = Dp(4)
        });

        var row = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        row.SetGravity(GravityFlags.CenterVertical);

        var edit = ModernUiWidgets.CreateInputBox(this, initialVal, displayLabel, textSizeSp: 14f);
        ModernUiWidgets.SetImeAction(edit, Android.Views.InputMethods.ImeAction.Next);

        if (f.FieldType == ModernFieldType.Multiline || f.FieldType == ModernFieldType.ProtectedMultiline)
        {
          edit.InputType = InputTypes.ClassText | InputTypes.TextFlagMultiLine
              | (isProtected ? InputTypes.TextFlagNoSuggestions : 0);
          edit.SetMinLines(2);
        }
        else if (f.FieldType == ModernFieldType.Url)
        {
          edit.InputType = InputTypes.ClassText | InputTypes.TextVariationUri;
        }
        else if (isProtected)
        {
          edit.InputType = InputTypes.ClassText | InputTypes.TextVariationPassword;
          edit.Typeface = Typeface.Monospace;
          _passwordFont.ApplyTo(edit);
        }
        else
        {
          edit.InputType = InputTypes.ClassText | InputTypes.TextFlagNoSuggestions;
        }

        bool revealed = !isProtected || !maskPassDefault;
        if (isProtected)
          edit.TransformationMethod = revealed ? null : PasswordTransformationMethod.Instance;

        edit.TextChanged += (s, e) => { _modified = true; };

        row.AddView(edit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

#if !NoNet
        if (f.Key == PwDefs.UserNameField)
        {
          var aliasBtn = CreateInlineBtn(GetString(Resource.String.modern_sl_alias_btn), primary: false);
          aliasBtn.Click += (s, e) =>
          {
            string title = _titleEdit.Text?.Trim() ?? string.Empty;
            string url = _primaryBindings.FirstOrDefault(b => b.Key == PwDefs.UrlField)?.Input.Text?.Trim()
                ?? (_draftStrings.TryGetValue(PwDefs.UrlField, out var uVal) ? uVal.Value : string.Empty);
            string groupPath = _targetGroup?.GetFullPath() ?? string.Empty;
            string? entryUuidHex = _existingEntry?.Uuid.ToHexString().ToUpperInvariant();
            keepass2android.modern.SimpleLogin.ModernSimpleLoginActivity.LaunchForEntryPicker(
                this, entryUuidHex, title, url, groupPath);
          };
          row.AddView(aliasBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });
        }
#endif

        if (isProtected)
        {
          var revBtn = CreateInlineBtn(GetString(revealed ? Resource.String.modern_hide : Resource.String.modern_reveal), primary: false);
          revBtn.Click += (s, e) =>
          {
            revealed = !revealed;
            int sel = edit.SelectionStart;
            edit.TransformationMethod = revealed ? null : PasswordTransformationMethod.Instance;
            if (sel >= 0 && sel <= edit.Text!.Length)
              edit.SetSelection(sel);
            revBtn.Text = GetString(revealed ? Resource.String.modern_hide : Resource.String.modern_reveal);
          };
          row.AddView(revBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });

          if (f.FieldType == ModernFieldType.ProtectedInline || f.Key == PwDefs.PasswordField)
          {
            var genBtn = CreateInlineBtn("Generate", primary: true);
            genBtn.Click += (s, e) =>
            {
              _generatorTargetEdit = edit;
              _generatorDrawer.Visibility = ViewStates.Visible;
              RefreshGeneratedPreview();
            };
            row.AddView(genBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });
          }
        }

        _fieldsContainer.AddView(row);
        _primaryBindings.Add(new PrimaryFieldBinding
        {
          Key = f.Key,
          FieldType = f.FieldType,
          IsProtected = isProtected,
          Input = edit
        });
      }
    }

    private void SyncPrimaryAndCustomToDraft()
    {
      foreach (var b in _primaryBindings)
      {
        _draftStrings[b.Key] = new DraftValue
        {
          Value = b.Input.Text ?? string.Empty,
          IsProtected = b.IsProtected
        };
      }
      SyncCustomRowsFromUi();
      foreach (var r in _customRows)
      {
        if (!string.IsNullOrWhiteSpace(r.Key))
        {
          _draftStrings[r.Key] = new DraftValue
          {
            Value = r.Value,
            IsProtected = r.IsProtected
          };
        }
      }
    }

    private void SyncCustomRowsFromUi()
    {
      foreach (var r in _customRows)
      {
        if (r.KeyEdit != null)
          r.Key = r.KeyEdit.Text?.Trim() ?? string.Empty;
        if (r.ValueEdit != null)
          r.Value = r.ValueEdit.Text ?? string.Empty;
        if (r.ProtectCb != null)
          r.IsProtected = r.ProtectCb.Checked;
      }
    }

    private void SyncLinksFromUi()
    {
      foreach (var row in _links)
      {
        if (row.ValueEdit != null)
          row.Link.Value = row.ValueEdit.Text?.Trim() ?? string.Empty;
      }
    }

    private void RebuildLinkRows()
    {
      _linksContainer.RemoveAllViews();
      foreach (var row in _links)
      {
        var link = row.Link;
        var card = new LinearLayout(this) { Orientation = Orientation.Vertical };
        card.SetBackgroundResource(Resource.Drawable.modern_search_bar_bg);
        int pad = Dp(10);
        card.SetPadding(pad, pad, pad, pad);

        if (link.Key != null)
        {
          var label = new TextView(this)
          {
            Text = link.IsApp
                ? GetString(link.IsVerifiedApp ? Resource.String.modern_link_app_verified : Resource.String.modern_link_app)
                : EntryLinkFields.GetCustomLabel(link.Key) ?? GetString(Resource.String.modern_link_website),
            TextSize = 12f
          };
          label.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
          card.AddView(label);
        }

        var valueRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        valueRow.SetGravity(GravityFlags.CenterVertical);

        row.ValueEdit = null;
        if (link.IsApp)
        {
          // A package name is no text to correct by hand. To link another app, this one can be removed.
          var value = new TextView(this) { Text = link.Value, TextSize = 14f };
          value.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
          valueRow.AddView(value, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
        }
        else
        {
          var valueEdit = ModernUiWidgets.CreateInputBox(
              this,
              link.Value,
              GetString(Resource.String.modern_link_hint),
              textSizeSp: 14f,
              onAltSurface: true);
          valueEdit.InputType = InputTypes.ClassText | InputTypes.TextVariationUri;
          ApplyCustomValueProtection(valueEdit, link.IsProtected);
          valueEdit.FocusChange += (s, e) => ApplyCustomValueProtection(valueEdit, link.IsProtected);
          valueEdit.TextChanged += (s, e) =>
          {
            _linksChanged = true;
            _modified = true;
          };
          row.ValueEdit = valueEdit;
          valueRow.AddView(valueEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
        }

        var removeBtn = ModernUiWidgets.CreateButton(
            this,
            "✕",
            ModernButtonVariant.Danger,
            textSizeSp: 12f,
            minHeightDp: 34,
            horizPadDp: 10);
        removeBtn.ContentDescription = GetString(Resource.String.modern_link_remove);
        removeBtn.Click += (s, e) =>
        {
          SyncLinksFromUi();
          _links.Remove(row);
          // Otherwise the link would be back after choosing another template
          if (link.Key != null)
            _draftStrings.Remove(link.Key);
          _linksChanged = true;
          _modified = true;
          RebuildLinkRows();
        };
        valueRow.AddView(removeBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        card.AddView(valueRow);
        _linksContainer.AddView(card, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
        {
          BottomMargin = Dp(8)
        });
      }
    }

    private void RebuildCustomRows()
    {
      _customFieldsContainer.RemoveAllViews();
      for (int idx = 0; idx < _customRows.Count; idx++)
      {
        int rowIdx = idx;
        var rowModel = _customRows[idx];

        var card = new LinearLayout(this) { Orientation = Orientation.Vertical };
        card.SetBackgroundResource(Resource.Drawable.modern_search_bar_bg);
        int pad = Dp(10);
        card.SetPadding(pad, pad, pad, pad);

        var topRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        topRow.SetGravity(GravityFlags.CenterVertical);

        var keyEdit = ModernUiWidgets.CreateInputBox(
            this,
            rowModel.Key,
            GetString(Resource.String.modern_field_label_hint),
            textSizeSp: 13f,
            onAltSurface: true);
        keyEdit.TextChanged += (s, e) => { _modified = true; };
        rowModel.KeyEdit = keyEdit;
        topRow.AddView(keyEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

        var upBtn = CreateInlineBtn(GetString(Resource.String.modern_move_up), primary: false);
        upBtn.Enabled = rowIdx > 0;
        upBtn.Click += (s, e) =>
        {
          if (rowIdx > 0)
          {
            SyncCustomRowsFromUi();
            (_customRows[rowIdx - 1], _customRows[rowIdx]) = (_customRows[rowIdx], _customRows[rowIdx - 1]);
            _modified = true;
            RebuildCustomRows();
          }
        };
        topRow.AddView(upBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        var downBtn = CreateInlineBtn(GetString(Resource.String.modern_move_down), primary: false);
        downBtn.Enabled = rowIdx < _customRows.Count - 1;
        downBtn.Click += (s, e) =>
        {
          if (rowIdx < _customRows.Count - 1)
          {
            SyncCustomRowsFromUi();
            (_customRows[rowIdx + 1], _customRows[rowIdx]) = (_customRows[rowIdx], _customRows[rowIdx + 1]);
            _modified = true;
            RebuildCustomRows();
          }
        };
        topRow.AddView(downBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        var delBtn = ModernUiWidgets.CreateButton(
            this,
            "✕",
            ModernButtonVariant.Danger,
            textSizeSp: 12f,
            minHeightDp: 34,
            horizPadDp: 10);
        delBtn.Click += (s, e) =>
        {
          SyncCustomRowsFromUi();
          _customRows.RemoveAt(rowIdx);
          _modified = true;
          RebuildCustomRows();
        };
        topRow.AddView(delBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        card.AddView(topRow);

        var valRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        valRow.SetGravity(GravityFlags.CenterVertical);
        valRow.SetPadding(0, Dp(6), 0, 0);

        var valEdit = ModernUiWidgets.CreateInputBox(
            this,
            rowModel.Value,
            "Value",
            textSizeSp: 14f,
            onAltSurface: true);
        valEdit.InputType = InputTypes.ClassText | InputTypes.TextFlagMultiLine;
        BindCustomValueMask(rowModel, valEdit);
        valEdit.TextChanged += (s, e) => { _modified = true; };
        rowModel.ValueEdit = valEdit;
        valRow.AddView(valEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

        var protCb = new CheckBox(this) { Text = "Protected", Checked = rowModel.IsProtected, TextSize = 11f };
        ModernUiWidgets.StyleCheckBox(this, protCb);
        protCb.CheckedChange += (s, e) =>
        {
          _modified = true;
          ApplyCustomValueProtection(valEdit, e.IsChecked);
        };
        rowModel.ProtectCb = protCb;
        valRow.AddView(protCb, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(6) });

        card.AddView(valRow);
        _customFieldsContainer.AddView(card, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
        {
          BottomMargin = Dp(8)
        });
      }
    }

    /// <summary>
    /// Masks a protected custom value until the user starts editing it, like the password field.
    /// </summary>
    private void BindCustomValueMask(CustomFieldRow row, EditText valEdit)
    {
      ApplyCustomValueProtection(valEdit, row.IsProtected);
      valEdit.FocusChange += (s, e) =>
      {
        bool isProtected = row.ProtectCb?.Checked ?? row.IsProtected;
        valEdit.TransformationMethod = MaskSecretInputs && isProtected && !e.HasFocus ? PasswordTransformationMethod.Instance : null;
      };
    }

    private void ApplyCustomValueProtection(EditText valEdit, bool isProtected)
    {
      if (isProtected)
        valEdit.InputType |= InputTypes.TextFlagNoSuggestions;
      else
        valEdit.InputType &= ~InputTypes.TextFlagNoSuggestions;
      // set last: changing the input type can reset the transformation
      valEdit.TransformationMethod = MaskSecretInputs && isProtected && !valEdit.HasFocus ? PasswordTransformationMethod.Instance : null;
    }

    private bool MaskSecretInputs =>
        PreferenceManager.GetDefaultSharedPreferences(this)?.GetBoolean(
            GetString(Resource.String.maskpass_key),
            Resources!.GetBoolean(Resource.Boolean.maskpass_default)) ?? true;

    private void UpdateTotpSummaryUi()
    {
      bool isSshKey = IsSshKeyDraft(App.Kp2a.CurrentDb);
      if (string.IsNullOrWhiteSpace(_totpUriValue))
      {
        _totpCard.Visibility = isSshKey ? ViewStates.Gone : ViewStates.Visible;
        _totpStatusText.Text = "No 2FA authenticator configured.";
        _btnRemoveTotp.Visibility = ViewStates.Gone;
      }
      else
      {
        _totpCard.Visibility = ViewStates.Visible;
        _totpStatusText.Text = "2FA TOTP configured (stored securely in 'otp' attribute).";
        _totpSecretInput.Text = _totpUriValue;
        if (MaskSecretInputs && !_totpSecretInput.HasFocus)
          _totpSecretInput.TransformationMethod = PasswordTransformationMethod.Instance;
        _btnRemoveTotp.Visibility = ViewStates.Visible;
      }
    }

    private void UpdateExpiryButton()
    {
      _expiryBtn.Visibility = _expires ? ViewStates.Visible : ViewStates.Gone;
      _expiryBtn.Text = _expiryUtc.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture);
    }

    private void PickExpiryDate()
    {
      var local = _expiryUtc.ToLocalTime();
      new DatePickerDialog(this, (s, args) =>
      {
        new TimePickerDialog(this, (ts, targs) =>
        {
          var picked = new DateTime(args.Year, args.Month + 1, args.DayOfMonth, targs.HourOfDay, targs.Minute, 0, DateTimeKind.Local);
          _expiryUtc = picked.ToUniversalTime();
          _modified = true;
          UpdateExpiryButton();
        }, local.Hour, local.Minute, true).Show();
      }, local.Year, local.Month - 1, local.Day).Show();
    }

    private void RebuildBinariesUi()
    {
      _binariesContainer.RemoveAllViews();

      var keeAgentSettings = ParseDraftKeeAgentSettings();
      var visibleKeys = ModernSshKeyHelper.FilterGenericAttachments(_binaries.Keys, keeAgentSettings);
      bool hasHiddenManagedAttachments = visibleKeys.Count < _binaries.Count;

      if (hasHiddenManagedAttachments)
      {
        var note = new TextView(this)
        {
          Text = GetString(Resource.String.modern_ssh_managed_attachments_preserved),
          TextSize = 12f
        };
        note.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        note.SetPadding(0, 0, 0, Dp(6));
        _binariesContainer.AddView(note);
      }

      foreach (string key in visibleKeys)
      {
        string attachKey = key;
        var row = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        row.SetGravity(GravityFlags.CenterVertical);
        row.SetPadding(0, Dp(4), 0, Dp(4));

        var tv = new TextView(this) { Text = $"{attachKey} ({_binaries[attachKey].Length} B)", TextSize = 13f };
        tv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        row.AddView(tv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

        var rmBtn = ModernUiWidgets.CreateButton(
            this,
            "Remove",
            ModernButtonVariant.Danger,
            textSizeSp: 11f,
            minHeightDp: 34,
            horizPadDp: 10);
        rmBtn.Click += (s, e) =>
        {
          _binaries.Remove(attachKey);
          _modified = true;
          RebuildBinariesUi();
        };
        row.AddView(rmBtn);
        _binariesContainer.AddView(row);
      }
    }

    private void LaunchAttachFilePicker()
    {
      var intent = new Intent(Intent.ActionGetContent);
      intent.SetType("*/*");
      intent.AddCategory(Intent.CategoryOpenable);
      StartActivityForResult(Intent.CreateChooser(intent, GetString(Resource.String.modern_attach_file)), Intents.RequestCodeFileBrowseForBinary);
    }

    private void AttachBinaryFromUri(Uri uri)
    {
      string fileName = EntryEditActivity.GetFileName(ContentResolver, uri);
      if (string.IsNullOrWhiteSpace(fileName))
        fileName = "attachment.bin";

      int attempt = 1;
      string uniqueName = fileName;
      while (_binaries.ContainsKey(uniqueName))
      {
        string baseName = UrlUtil.StripExtension(fileName);
        string ext = UrlUtil.GetExtension(fileName);
        uniqueName = string.IsNullOrEmpty(ext) ? $"{baseName}_{attempt}" : $"{baseName}_{attempt}.{ext}";
        attempt++;
      }

      try
      {
        byte[] bytes;
        using var stream = ContentResolver?.OpenInputStream(uri);
        if (stream != null)
          bytes = EntryEditActivity.ReadFully(stream);
        else if (!string.IsNullOrEmpty(uri.Path) && File.Exists(uri.Path))
          bytes = File.ReadAllBytes(uri.Path);
        else
          throw new IOException("Cannot read selected file.");

        _binaries[uniqueName] = new ProtectedBinary(false, bytes);
        MemUtil.ZeroByteArray(bytes);
        _modified = true;
        RebuildBinariesUi();
      }
      catch (Exception ex)
      {
        App.Kp2a.ShowMessage(this, GetString(Resource.String.AttachFailed) + " " + Util.GetErrorMessage(ex), MessageSeverity.Error);
      }
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
      base.OnActivityResult(requestCode, resultCode, data);

      if (resultCode == (Result)EntryEditActivity.ResultOkIconPicker && data?.Extras != null)
      {
        _selectedIcon = (PwIcon)data.Extras.GetInt(IconPickerActivity.KeyIconId, (int)PwIcon.Key);
        string? customHex = data.Extras.GetString(IconPickerActivity.KeyCustomIconId);
        _selectedCustomIconUuid = !string.IsNullOrEmpty(customHex)
            ? new PwUuid(MemUtil.HexStringToByteArray(customHex))
            : PwUuid.Zero;
        _userPickedIcon = true;
        _modified = true;
        if (App.Kp2a.CurrentDb != null)
          UpdateIconPreview(App.Kp2a.CurrentDb);
        return;
      }

      if (requestCode == Intents.RequestCodeFileBrowseForBinary && resultCode == Result.Ok && data?.Data != null)
      {
        _pendingAttachUri = data.Data;
        return;
      }

#if !NoNet
      if (requestCode == keepass2android.modern.SimpleLogin.ModernSimpleLoginActivity.RequestCodePickOrCreateAlias
          && resultCode == Result.Ok
          && data != null)
      {
        string? email = data.GetStringExtra(keepass2android.modern.SimpleLogin.ModernSimpleLoginActivity.ExtraResultEmail);
        int aliasId = data.GetIntExtra(keepass2android.modern.SimpleLogin.ModernSimpleLoginActivity.ExtraResultAliasId, 0);
        string? instUrl = data.GetStringExtra(keepass2android.modern.SimpleLogin.ModernSimpleLoginActivity.ExtraResultInstanceUrl);

        if (!string.IsNullOrWhiteSpace(email))
        {
          var userBinding = _primaryBindings.FirstOrDefault(b => b.Key == PwDefs.UserNameField);
          if (userBinding != null)
            userBinding.Input.Text = email;
          _draftStrings[PwDefs.UserNameField] = new DraftValue { Value = email!, IsProtected = false };

          UpsertCustomDraftRow(Kp2aSimpleLogin.SimpleLoginMetadata.EntryAttrAliasEmail, email!);
          if (aliasId > 0)
            UpsertCustomDraftRow(Kp2aSimpleLogin.SimpleLoginMetadata.EntryAttrAliasId, aliasId.ToString(System.Globalization.CultureInfo.InvariantCulture));
          if (!string.IsNullOrWhiteSpace(instUrl))
            UpsertCustomDraftRow(Kp2aSimpleLogin.SimpleLoginMetadata.EntryAttrInstance, instUrl!.Trim().TrimEnd('/'));

          RebuildCustomRows();
          _modified = true;
        }
      }
#endif
    }

#if !NoNet
    private void UpsertCustomDraftRow(string key, string value)
    {
      SyncCustomRowsFromUi();
      var existing = _customRows.FirstOrDefault(r => string.Equals(r.Key, key, StringComparison.OrdinalIgnoreCase));
      if (existing != null)
      {
        existing.Value = value;
        existing.IsProtected = false;
      }
      else
      {
        _customRows.Add(new CustomFieldRow
        {
          Key = key,
          Value = value,
          IsProtected = false,
          IsAdditionalUrl = false
        });
      }
      _draftStrings[key] = new DraftValue { Value = value, IsProtected = false };
    }
#endif

    private void SaveEntry()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || !db.CanWrite)
        return;

      SyncPrimaryAndCustomToDraft();
      string title = _titleEdit.Text?.Trim() ?? string.Empty;
      if (title.Length == 0)
      {
        App.Kp2a.ShowMessage(this, Resource.String.error_title_required, MessageSeverity.Error);
        return;
      }

      SyncLinksFromUi();
      foreach (var row in _links)
      {
        if (!EntryLinkFields.IsAcceptedEdit(row.OriginalValue, row.Link))
        {
          App.Kp2a.ShowMessage(this, GetString(Resource.String.modern_link_invalid, row.Link.Value), MessageSeverity.Error);
          return;
        }
      }

      var seenCustomKeys = new HashSet<string>(_links.Where(r => r.Link.Key != null).Select(r => r.Link.Key!), StringComparer.Ordinal);
      foreach (var r in _customRows)
      {
        if (string.IsNullOrWhiteSpace(r.Key))
        {
          App.Kp2a.ShowMessage(this, Resource.String.error_string_key, MessageSeverity.Error);
          return;
        }
        if (!seenCustomKeys.Add(r.Key))
        {
          App.Kp2a.ShowMessage(this, GetString(Resource.String.error_string_duplicate_key, r.Key), MessageSeverity.Error);
          return;
        }
      }

      // Lazy materialization of KeePassXC built-in template happens ONLY when saving
      if (!string.IsNullOrEmpty(_activeBuiltInTemplateId))
      {
        var materialized = ModernTemplateDbAdapter.MaterializeBuiltInTemplateInMemory(
            db, App.Kp2a, _activeBuiltInTemplateId, out string? matErr);
        if (materialized == null)
        {
          App.Kp2a.ShowMessage(this, matErr ?? "Failed to create built-in template", MessageSeverity.Error);
          return;
        }
        _activeTemplateUuid = materialized.Uuid;
        _activeBuiltInTemplateId = null;
      }

      PwEntry? initialEntry = _existingEntry?.CloneDeep();
      PwEntry targetEntry = _existingEntry ?? new PwEntry(true, true);

      if (!_isNew && _existingEntry != null)
      {
        targetEntry.History = targetEntry.History.CloneDeep();
        targetEntry.CreateBackup(null);
      }

      ApplyDraftToEntry(db, targetEntry, title);
      targetEntry.Touch(true, false);
      StrUtil.NormalizeNewLines(targetEntry.Strings, true);

      if (!_isNew && initialEntry != null)
      {
        PwCompareOptions cmpOpt = PwCompareOptions.NullEmptyEquivStd | PwCompareOptions.IgnoreTimes | PwCompareOptions.IgnoreLastBackup;
        if (targetEntry.EqualsEntry(initialEntry, cmpOpt, MemProtCmpMode.CustomOnly))
        {
          targetEntry.LastModificationTime = initialEntry.LastModificationTime;
          targetEntry.History.RemoveAt(targetEntry.History.UCount - 1);
        }
        targetEntry.MaintainBackups(db.KpDatabase);
      }

      SetResult(KeePass.ExitRefreshTitle);

      var closeOrShowError = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        if (success)
          (context as Activity)?.Finish();
        else
          OnOperationFinishedHandler.DisplayMessage(context, message, true);
      });

      var afterAddEntry = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        if (success && context is Activity act)
          AppTask.AfterAddNewEntry(act, targetEntry);
      }, closeOrShowError);

      OperationWithFinishHandler runnable = _isNew
          ? AddEntry.GetInstance(App.Kp2a, targetEntry, _targetGroup, afterAddEntry, db)
          : new UpdateEntry(App.Kp2a, initialEntry!, targetEntry, closeOrShowError);

      new BlockingOperationStarter(App.Kp2a, runnable).Run();
    }

    private void ApplyDraftToEntry(Database db, PwEntry entry, string title)
    {
      entry.IconId = _selectedIcon;
      entry.CustomIconUuid = _selectedCustomIconUuid ?? PwUuid.Zero;

      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectTitle, title));
      entry.Strings.Set(PwDefs.NotesField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectNotes, _notesEdit.Text ?? string.Empty));

      // Clear editable strings before re-applying, keeping passkey / internal _etm_ / hidden metadata intact
      foreach (string key in entry.Strings.GetKeys().ToList())
      {
        if (key == PwDefs.TitleField || key == PwDefs.NotesField)
          continue;
        if (ModernTemplateSchema.IsPasskeyAttributeKey(key)
            || key == ModernTemplateSchema.Kp2aTemplateIdKey
            || key == ModernTemplateSchema.RememberCmdExecKey
            || key.StartsWith("_", StringComparison.Ordinal))
          continue;
        entry.Strings.Remove(key);
      }

      // Template link
      if (!_activeTemplateUuid.Equals(PwUuid.Zero))
      {
        entry.Strings.Set(ModernTemplateSchema.TemplateUuidKey,
            new ProtectedString(false, _activeTemplateUuid.ToHexString().ToUpperInvariant()));
      }
      else
      {
        entry.Strings.Remove(ModernTemplateSchema.TemplateUuidKey);
      }

      // Primary / Template fields
      var primaryKeys = new HashSet<string>(StringComparer.Ordinal);
      foreach (var b in _primaryBindings)
      {
        primaryKeys.Add(b.Key);
        string val = b.Input.Text ?? string.Empty;
        bool prot = b.Key switch
        {
          PwDefs.UserNameField => db.KpDatabase.MemoryProtection.ProtectUserName,
          PwDefs.PasswordField => db.KpDatabase.MemoryProtection.ProtectPassword,
          PwDefs.UrlField => db.KpDatabase.MemoryProtection.ProtectUrl,
          _ => b.IsProtected
        };

        if (PwDefs.IsStandardField(b.Key) || !string.IsNullOrEmpty(val) || _activeTemplateSchema != null)
          entry.Strings.Set(b.Key, new ProtectedString(prot, val));
      }

      // Preserve standard login UserName/Password/URL placeholders when empty if standard login
      if (!primaryKeys.Contains(PwDefs.UserNameField) && !entry.Strings.Exists(PwDefs.UserNameField))
        entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectUserName, string.Empty));
      if (!primaryKeys.Contains(PwDefs.PasswordField) && !entry.Strings.Exists(PwDefs.PasswordField))
        entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectPassword, string.Empty));
      if (!primaryKeys.Contains(PwDefs.UrlField) && !entry.Strings.Exists(PwDefs.UrlField))
        entry.Strings.Set(PwDefs.UrlField, new ProtectedString(db.KpDatabase.MemoryProtection.ProtectUrl, string.Empty));

      // TOTP (clean legacy keys if replaced/removed)
      foreach (string k in entry.Strings.GetKeys().Where(ModernTemplateSchema.IsTotpAttributeKey).ToList())
        entry.Strings.Remove(k);
      if (!string.IsNullOrWhiteSpace(_totpUriValue))
        entry.Strings.Set("otp", new ProtectedString(true, _totpUriValue.Trim()));

      // Custom Fields + KeePassXC.CustomFieldOrder
      var orderedCustomKeys = new List<string>();
      foreach (var r in _customRows)
      {
        if (string.IsNullOrWhiteSpace(r.Key))
          continue;
        entry.Strings.Set(r.Key, new ProtectedString(r.IsProtected, r.Value));
        orderedCustomKeys.Add(r.Key);
      }
      ModernTemplateDbAdapter.SetCustomFieldOrder(entry, orderedCustomKeys);

      // Linked websites and apps
      var linkFields = GetDraftLinkFields(primaryKeys);
      if (_linksChanged)
        linkFields = EntryLinkFields.Write(linkFields, _links.Select(r => r.Link), entry.Strings.GetKeys());
      foreach (var field in linkFields)
        entry.Strings.Set(field.Key, new ProtectedString(field.Value.IsProtected, field.Value.Value));

      // Tags, Override URL, Expiry, Binaries
      if (db.DatabaseFormat.SupportsTags)
      {
        entry.Tags.Clear();
        foreach (string t in StrUtil.StringToTags(_tagsEdit.Text ?? string.Empty))
          entry.AddTag(t);
      }

      if (db.DatabaseFormat.SupportsOverrideUrl)
        entry.OverrideUrl = _overrideEdit.Text ?? string.Empty;

      entry.Expires = _expires;
      if (_expires)
        entry.ExpiryTime = _expiryUtc;

      entry.Binaries.Clear();
      foreach (var kvp in _binaries)
        entry.Binaries.Set(kvp.Key, kvp.Value);
    }

    private Button CreateInlineBtn(string text, bool primary) =>
        ModernUiWidgets.CreateButton(
            this,
            text,
            primary ? ModernButtonVariant.Primary : ModernButtonVariant.Outlined,
            textSizeSp: 11f,
            minHeightDp: 34,
            horizPadDp: 10);

    private Color ColorToken(int res) => new Color(ContextCompat.GetColor(this, res));
    private int Dp(int dp) => (int)Util.convertDpToPixel(dp, this);
  }
}
