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
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Preferences;
using Android.Runtime;
using Android.Text.Method;
using Android.Views;
using Android.Widget;
using Google.Android.Material.Dialog;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using keepass2android.modern.Core;
using keepass2android.Utils;

namespace keepass2android.modern
{
  /// <summary>
  /// Changes the parts of the master key (password, key file, hardware key) one by one. Parts which the user does
  /// not touch are kept, see <see cref="MasterKeyChangePlan"/>.
  /// </summary>
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.SmallestScreenSize
                             | ConfigChanges.ScreenLayout | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_BlueNoActionBar",
      WindowSoftInputMode = SoftInput.AdjustResize)]
  public class ModernChangeMasterKeyActivity : LockCloseActivity
  {
    private const int RequestCodeSelectKeyFile = 1101;
    // Not RequestCodeChallengeYubikey: that one answers the challenge of a running load or save
    private const int RequestCodeCheckHardwareKey = 1102;

    private const string StateRemovePassword = "master_key_remove_password";
    private const string StateKeyFileAction = "master_key_file_action";
    private const string StateKeyFile = "master_key_file";
    private const string StateHardwareKeyAction = "master_key_hardware_action";

    private const int HmacSha1Length = 20;

    private readonly ActivityDesign _activityDesign;

    private bool _isInitialized;
    private bool _removePassword;
    private MasterKeyPartAction _keyFileAction = MasterKeyPartAction.Keep;
    private IOConnectionInfo? _newKeyFileIoc;
    private MasterKeyPartAction _hardwareKeyAction = MasterKeyPartAction.Keep;

    private EditText _currentPassword = null!;
    private EditText _newPassword = null!;
    private EditText _confirmPassword = null!;
    private Button _saveButton = null!;

    public ModernChangeMasterKeyActivity()
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected ModernChangeMasterKeyActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected override View? SnackbarAnchorView => FindViewById(Resource.Id.main_content);

    public static void Launch(Activity activity)
    {
      activity.StartActivity(new Intent(activity, typeof(ModernChangeMasterKeyActivity)));
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      _activityDesign.ApplyTheme();
      base.OnCreate(savedInstanceState);

      // The key of a QuickLocked database is still in memory, so it could be replaced without being authenticated
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked || !App.Kp2a.CurrentDb.CanWrite)
      {
        Finish();
        return;
      }

      SetContentView(Resource.Layout.modern_change_master_key);
      Util.InsetListener.ForTopElement(FindViewById(Resource.Id.master_key_top_bar)).Apply();
      Util.InsetListener.ForBottomElement(FindViewById(Resource.Id.master_key_scroll)).Apply();

      _currentPassword = FindViewById<EditText>(Resource.Id.master_key_current)!;
      _newPassword = FindViewById<EditText>(Resource.Id.master_key_new)!;
      _confirmPassword = FindViewById<EditText>(Resource.Id.master_key_confirm)!;
      _saveButton = FindViewById<Button>(Resource.Id.master_key_save)!;

      if (savedInstanceState != null)
        RestoreState(savedInstanceState);

      FindViewById(Resource.Id.master_key_back)!.Click += (s, e) => Finish();
      _saveButton.Click += (s, e) => OnSaveClicked();

      FindViewById(Resource.Id.master_key_current_toggle)!.Click += (s, e) =>
          SetRevealed(IsMasked(_currentPassword), _currentPassword);
      FindViewById(Resource.Id.master_key_new_toggle)!.Click += (s, e) =>
          SetRevealed(IsMasked(_newPassword), _newPassword, _confirmPassword);
      _newPassword.TextChanged += (s, e) => UpdateSummary();
      _confirmPassword.TextChanged += (s, e) => UpdateSummary();

      FindViewById(Resource.Id.master_key_password_remove)!.Click += (s, e) => SetRemovePassword(true);
      FindViewById(Resource.Id.master_key_password_undo)!.Click += (s, e) => SetRemovePassword(false);

      FindViewById(Resource.Id.master_key_file_choose)!.Click += (s, e) =>
          Util.ShowBrowseDialog(this, RequestCodeSelectKeyFile, false, true);
      FindViewById(Resource.Id.master_key_file_remove)!.Click += (s, e) => SetKeyFileAction(MasterKeyPartAction.Remove, null);
      FindViewById(Resource.Id.master_key_file_undo)!.Click += (s, e) => SetKeyFileAction(MasterKeyPartAction.Keep, null);

      FindViewById(Resource.Id.master_key_hardware_add)!.Click += (s, e) => CheckHardwareKey();
      FindViewById(Resource.Id.master_key_hardware_remove)!.Click += (s, e) => SetHardwareKeyAction(MasterKeyPartAction.Remove);
      FindViewById(Resource.Id.master_key_hardware_undo)!.Click += (s, e) => SetHardwareKeyAction(MasterKeyPartAction.Keep);

      _isInitialized = true;
      UpdateUi();
    }

    protected override void OnSaveInstanceState(Bundle outState)
    {
      base.OnSaveInstanceState(outState);
      // The entered passwords are deliberately not part of the saved state
      outState.PutBoolean(StateRemovePassword, _removePassword);
      outState.PutInt(StateKeyFileAction, (int)_keyFileAction);
      if (_newKeyFileIoc != null)
        outState.PutString(StateKeyFile, IOConnectionInfo.SerializeToString(_newKeyFileIoc));
      outState.PutInt(StateHardwareKeyAction, (int)_hardwareKeyAction);
    }

    private void RestoreState(Bundle state)
    {
      _removePassword = state.GetBoolean(StateRemovePassword, false);
      _keyFileAction = (MasterKeyPartAction)state.GetInt(StateKeyFileAction, (int)MasterKeyPartAction.Keep);
      string? keyFile = state.GetString(StateKeyFile, null);
      _newKeyFileIoc = keyFile == null ? null : IOConnectionInfo.UnserializeFromString(keyFile);
      _hardwareKeyAction = (MasterKeyPartAction)state.GetInt(StateHardwareKeyAction, (int)MasterKeyPartAction.Keep);
    }

    protected override void OnPause()
    {
      if (_isInitialized)
      {
        SetRevealed(false, _currentPassword);
        SetRevealed(false, _newPassword, _confirmPassword);
      }
      base.OnPause();
    }

    protected override void OnDestroy()
    {
      if (_isInitialized)
        ClearPasswords();
      base.OnDestroy();
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
      base.OnActivityResult(requestCode, resultCode, data);
      if (!_isInitialized)
        return;

      if (requestCode == RequestCodeSelectKeyFile && resultCode == Result.Ok && data?.Data != null)
        OnKeyFileSelected(data);

      if (requestCode == RequestCodeCheckHardwareKey && resultCode == Result.Ok)
      {
        byte[]? response = data?.GetByteArrayExtra("response");
        if (response != null && response.Length == HmacSha1Length)
          SetHardwareKeyAction(MasterKeyPartAction.Set);
        else
          App.Kp2a.ShowMessage(this, Resource.String.master_key_hardware_check_failed, MessageSeverity.Error);
      }
    }

    #region key parts

    private MasterKeyChangePlan CreatePlan()
    {
      CompositeKey? key = App.Kp2a.CurrentDb?.KpDatabase?.MasterKey;
      return new MasterKeyChangePlan
      {
        HasPassword = HasPassword(key?.GetUserKey<KcpPassword>()),
        HasKeyFile = key?.GetUserKey<KcpKeyFile>() != null,
        HardwareKey = GetHardwareKeyKind(key),
        FormatSupportsHardwareKey = App.Kp2a.CurrentDb?.DatabaseFormat is KdbxDatabaseFormat,
        NewPassword = _newPassword.Text ?? string.Empty,
        NewPasswordConfirmation = _confirmPassword.Text ?? string.Empty,
        RemovePassword = _removePassword,
        KeyFileAction = _keyFileAction,
        HardwareKeyAction = _hardwareKeyAction
      };
    }

    private static bool HasPassword(KcpPassword? key)
    {
      return key != null && !key.Password.IsEmpty;
    }

    private static HardwareKeyKind GetHardwareKeyKind(CompositeKey? key)
    {
      if (key == null)
        return HardwareKeyKind.None;
      if (key.ContainsType(typeof(ChallengeXCKey)))
        return HardwareKeyKind.ChallengeResponse;
      return key.ContainsType(typeof(KcpCustomKey)) ? HardwareKeyKind.StoredSecret : HardwareKeyKind.None;
    }

    private void SetRemovePassword(bool remove)
    {
      _removePassword = remove;
      _newPassword.Text = string.Empty;
      _confirmPassword.Text = string.Empty;
      UpdateUi();
    }

    private void SetKeyFileAction(MasterKeyPartAction action, IOConnectionInfo? newKeyFile)
    {
      _keyFileAction = action;
      _newKeyFileIoc = newKeyFile;
      UpdateUi();
    }

    private void SetHardwareKeyAction(MasterKeyPartAction action)
    {
      _hardwareKeyAction = action;
      UpdateUi();
    }

    private void OnKeyFileSelected(Intent data)
    {
      IOConnectionInfo ioc;
      if (data.Data!.Scheme == "content")
      {
        try
        {
          // Only reading is requested: asking for write access fails for providers which are read-only
          ContentResolver!.TakePersistableUriPermission(data.Data, ActivityFlags.GrantReadUriPermission);
        }
        catch (Exception e)
        {
          Kp2aLog.Log(e.ToString());
        }
        ioc = IOConnectionInfo.FromPath(data.DataString);
      }
      else
      {
        ioc = IOConnectionInfo.FromPath(FileSelectHelper.ConvertFilenameToIocPath(
            Util.IntentToFilename(data, this) ?? data.DataString));
      }

      if (!App.Kp2a.GetFileStorage(ioc).IsPermanentLocation(ioc))
      {
        App.Kp2a.ShowMessage(this, Resource.String.master_key_file_not_permanent, MessageSeverity.Error);
        return;
      }

      // Read it now to find out about unusable files before anything is changed
      LoadKeyFile(ioc, _ => SetKeyFileAction(MasterKeyPartAction.Set, ioc));
    }

    private void LoadKeyFile(IOConnectionInfo ioc, Action<KcpKeyFile> onLoaded)
    {
      new SimpleLoadingDialog(this, GetString(Resource.String.loading), false, () =>
      {
        try
        {
          using var stream = App.Kp2a.GetFileStorage(ioc).OpenFileForRead(ioc);
          var keyFile = new KcpKeyFile(Util.StreamToMemoryStream(stream).ToArray(), ioc, true);
          return () => onLoaded(keyFile);
        }
        catch (Exception e)
        {
          Kp2aLog.LogUnexpectedError(e);
          string message = GetString(Resource.String.error_adding_keyfile) + " " + Util.GetErrorMessage(e);
          return () => App.Kp2a.ShowMessage(this, message, MessageSeverity.Error);
        }
      }).Execute();
    }

    /// <summary>
    /// Asks the hardware key a random challenge, so that a key which is not set up for challenge-response is
    /// noticed before the database is saved with it.
    /// </summary>
    private void CheckHardwareKey()
    {
      Intent? intent = TryGetYubichallengeIntentOrPrompt(RandomNumberGenerator.GetBytes(64), true);
      if (intent != null)
        StartActivityForResult(intent, RequestCodeCheckHardwareKey);
    }

    #endregion

    #region saving

    private void OnSaveClicked()
    {
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      MasterKeyChangePlan plan = CreatePlan();
      int? problem = GetProblemMessage(plan.Validate());
      if (problem != null)
      {
        App.Kp2a.ShowMessage(this, problem.Value, MessageSeverity.Error);
        return;
      }
      if (plan.Validate() != MasterKeyChangeProblem.None)
        return;

      KcpPassword? currentPassword = App.Kp2a.CurrentDb.KpDatabase.MasterKey.GetUserKey<KcpPassword>();
      if (HasPassword(currentPassword)
          && !MasterPasswordCheck.Matches(currentPassword!.KeyData.ReadData(), _currentPassword.Text))
      {
        _currentPassword.Text = string.Empty;
        _currentPassword.RequestFocus();
        App.Kp2a.ShowMessage(this, Resource.String.error_current_master_password, MessageSeverity.Error);
        return;
      }

      if (!plan.ChangesRequiredParts)
      {
        PrepareAndSave(plan);
        return;
      }

      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.master_key_confirm_title)
          .SetMessage(GetString(Resource.String.master_key_confirm_message, new Java.Lang.Object[] { DescribeParts(plan) }))
          .SetPositiveButton(Resource.String.modern_save_label, (s, e) => PrepareAndSave(plan))
          .SetNegativeButton(Resource.String.cancel, (s, e) => { })
          .Show();
    }

    private static int? GetProblemMessage(MasterKeyChangeProblem problem) => problem switch
    {
      MasterKeyChangeProblem.PasswordsDoNotMatch => Resource.String.error_pass_match,
      MasterKeyChangeProblem.PasswordOrKeyFileRequired => Resource.String.error_nopass,
      MasterKeyChangeProblem.HardwareKeyNotSupportedByFormat => Resource.String.master_key_hardware_unsupported,
      MasterKeyChangeProblem.KeyFileNotSupportedWithStoredSecret => Resource.String.master_key_file_with_stored_secret,
      _ => null
    };

    private void PrepareAndSave(MasterKeyChangePlan plan)
    {
      if (plan.KeyFileAction == MasterKeyPartAction.Set)
        LoadKeyFile(_newKeyFileIoc!, keyFile => Save(plan, keyFile));
      else
        Save(plan, null);
    }

    private void Save(MasterKeyChangePlan plan, KcpKeyFile? newKeyFile)
    {
      // The database may have been locked while the dialog was shown or the key file was loaded
      Database? db = App.Kp2a.CurrentDb;
      if (db == null || !App.Kp2a.DatabaseIsUnlocked || !IocIsCurrent(db))
      {
        Finish();
        return;
      }

      CompositeKey currentKey = db.KpDatabase.MasterKey;
      ChallengeXCKey? newHardwareKey = plan.HardwareKeyAction == MasterKeyPartAction.Set
          ? new ChallengeXCKey(this, RequestCodeChallengeYubikey)
          : null;

      List<IUserKey> parts = plan.ComposeParts<IUserKey>(
          currentKey.GetUserKey<KcpPassword>(),
          currentKey.GetUserKey<KcpKeyFile>(),
          currentKey.UserKeys.Where(key => key is not KcpPassword && key is not KcpKeyFile),
          plan.PasswordAction == MasterKeyPartAction.Set ? new KcpPassword(plan.NewPassword) : null,
          newKeyFile,
          newHardwareKey);

      var newKey = new CompositeKey();
      foreach (IUserKey part in parts)
        newKey.AddUserKey(part);

      // Saving asks the hardware key; LockingActivity passes the response to this key
      ChallengeXCKey? previousWaitingKey = CurrentlyWaitingKey;
      ChallengeXCKey? waitingKey = newKey.GetUserKey<ChallengeXCKey>();
      if (waitingKey != null)
        waitingKey.Activity = this;
      CurrentlyWaitingKey = waitingKey;

      bool biometricUnlockWasReset = plan.PasswordAction != MasterKeyPartAction.Keep && UsesBiometricFullUnlock(db);
      var updateUi = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a,
          (success, message, context) =>
              (context as ModernChangeMasterKeyActivity)?.OnSaved(success, message, plan, biometricUnlockWasReset));

      // Runs even if this activity is gone when saving has finished
      var updateStoredData = new ActionOnOperationFinished(App.Kp2a, (success, message, context) =>
      {
        if (success)
          UpdateStoredUnlockData(db, plan);
        else
          App.Kp2a._currentlyWaitingXcKey = previousWaitingKey;
      }, updateUi);

      new BlockingOperationStarter(App.Kp2a, new SetPassword(App.Kp2a, db, newKey, updateStoredData)).Run();
    }

    private bool IocIsCurrent(Database db)
    {
      return _ioc != null && db.Ioc.IsSameFileAs(_ioc);
    }

    /// <summary>
    /// Keeps what is remembered for the unlock screen in line with the new key.
    /// </summary>
    private static void UpdateStoredUnlockData(Database db, MasterKeyChangePlan plan)
    {
      var prefs = PreferenceManager.GetDefaultSharedPreferences(Application.Context)!;

      if (plan.PasswordAction != MasterKeyPartAction.Keep && UsesBiometricFullUnlock(db))
      {
        // The stored password is the old one
        prefs.Edit()!
            .PutString(db.CurrentFingerprintPrefKey, "")!
            .PutString(db.CurrentFingerprintModePrefKey, FingerprintUnlockMode.Disabled.ToString())!
            .Commit();
      }

      bool partsChanged = plan.KeyFileAction != MasterKeyPartAction.Keep || plan.HardwareKeyAction != MasterKeyPartAction.Keep;
      if (partsChanged && plan.HardwareKeyAfterChange != HardwareKeyKind.StoredSecret)
      {
        bool rememberKeyFile = prefs.GetBoolean(Application.Context.GetString(Resource.String.keyfile_key),
            Application.Context.Resources!.GetBoolean(Resource.Boolean.keyfile_default));
        KcpKeyFile? keyFile = db.KpDatabase.MasterKey.GetUserKey<KcpKeyFile>();
        string? provider = rememberKeyFile
            ? MasterKeyChangePlan.BuildKeyProviderString(
                keyFile == null ? null : IOConnectionInfo.SerializeToString(keyFile.Ioc),
                plan.HardwareKeyAfterChange == HardwareKeyKind.ChallengeResponse)
            : null;
        App.Kp2a.StoreOpenedFileAsRecent(db.Ioc, provider ?? "", false);
      }
    }

    private static bool UsesBiometricFullUnlock(Database db)
    {
      string? mode = PreferenceManager.GetDefaultSharedPreferences(Application.Context)!
          .GetString(db.CurrentFingerprintModePrefKey, "");
      return Enum.TryParse(mode, out FingerprintUnlockMode parsed) && parsed == FingerprintUnlockMode.FullUnlock;
    }

    private void OnSaved(bool success, string message, MasterKeyChangePlan plan, bool biometricUnlockWasReset)
    {
      if (!success)
      {
        App.Kp2a.ShowMessage(this, message, MessageSeverity.Error);
        return;
      }

      ClearPasswords();
      if (biometricUnlockWasReset && plan.WillHavePassword)
      {
        App.Kp2a.ShowMessage(this, Resource.String.fingerprint_reenable, MessageSeverity.Warning);
        StartActivity(new Intent(this, typeof(BiometricSetupActivity)));
      }
      else
      {
        App.Kp2a.ShowMessage(this, Resource.String.master_key_changed, MessageSeverity.Info);
      }
      Finish();
    }

    #endregion

    #region user interface

    private void UpdateUi()
    {
      MasterKeyChangePlan plan = CreatePlan();

      SetVisible(Resource.Id.master_key_current_card, plan.HasPassword);
      SetStatus(Resource.Id.master_key_password_status, GetString(
          _removePassword ? Resource.String.master_key_password_removed
          : plan.HasPassword ? Resource.String.master_key_password_keep
          : Resource.String.master_key_password_none));
      SetVisible(Resource.Id.master_key_password_fields, !_removePassword);
      SetVisible(Resource.Id.master_key_password_remove, plan.HasPassword && !_removePassword);
      SetVisible(Resource.Id.master_key_password_undo, _removePassword);

      SetStatus(Resource.Id.master_key_file_status, _keyFileAction switch
      {
        MasterKeyPartAction.Set => GetString(Resource.String.master_key_file_pending, new Java.Lang.Object[] { GetKeyFileName() }),
        MasterKeyPartAction.Remove => GetString(Resource.String.master_key_file_removed),
        _ => plan.HasKeyFile ? GetKeyFileName() : GetString(Resource.String.master_key_file_none)
      });
      FindViewById<Button>(Resource.Id.master_key_file_choose)!.SetText(
          plan.WillHaveKeyFile ? Resource.String.master_key_replace : Resource.String.master_key_file_choose);
      SetVisible(Resource.Id.master_key_file_remove, plan.HasKeyFile && _keyFileAction == MasterKeyPartAction.Keep);
      SetVisible(Resource.Id.master_key_file_undo, _keyFileAction != MasterKeyPartAction.Keep);

      SetStatus(Resource.Id.master_key_hardware_status, GetString(_hardwareKeyAction switch
      {
        MasterKeyPartAction.Set => Resource.String.master_key_hardware_pending,
        MasterKeyPartAction.Remove => Resource.String.master_key_hardware_removed,
        _ => plan.HardwareKey switch
        {
          HardwareKeyKind.ChallengeResponse => Resource.String.master_key_hardware_active,
          HardwareKeyKind.StoredSecret => Resource.String.master_key_hardware_stored_secret,
          _ => Resource.String.master_key_hardware_none
        }
      }));
      FindViewById<TextView>(Resource.Id.master_key_hardware_text)!.SetText(plan.FormatSupportsHardwareKey
          ? Resource.String.master_key_hardware_explanation
          : Resource.String.master_key_hardware_unsupported);
      FindViewById<Button>(Resource.Id.master_key_hardware_add)!.SetText(
          plan.HardwareKeyAfterChange != HardwareKeyKind.None ? Resource.String.master_key_replace : Resource.String.master_key_hardware_add);
      SetVisible(Resource.Id.master_key_hardware_add, plan.FormatSupportsHardwareKey);
      SetVisible(Resource.Id.master_key_hardware_remove,
          plan.HardwareKey != HardwareKeyKind.None && _hardwareKeyAction == MasterKeyPartAction.Keep);
      SetVisible(Resource.Id.master_key_hardware_undo, _hardwareKeyAction != MasterKeyPartAction.Keep);

      UpdateSummary();
    }

    private void UpdateSummary()
    {
      MasterKeyChangePlan plan = CreatePlan();
      string parts = DescribeParts(plan);
      FindViewById<TextView>(Resource.Id.master_key_summary)!.Text =
          parts.Length > 0 ? parts : GetString(Resource.String.master_key_summary_nothing);

      bool hasChanges = plan.Validate() != MasterKeyChangeProblem.NoChanges;
      _saveButton.Enabled = hasChanges;
      _saveButton.Alpha = hasChanges ? 1f : 0.5f;
    }

    private string DescribeParts(MasterKeyChangePlan plan)
    {
      var parts = new List<string>();
      if (plan.WillHavePassword)
        parts.Add(GetString(plan.PasswordAction == MasterKeyPartAction.Set
            ? Resource.String.master_key_part_password_new
            : Resource.String.master_key_part_password));
      if (plan.WillHaveKeyFile)
        parts.Add(GetString(Resource.String.master_key_part_key_file, new Java.Lang.Object[] { GetKeyFileName() }));
      if (plan.HardwareKeyAfterChange != HardwareKeyKind.None)
        parts.Add(GetString(Resource.String.master_key_part_hardware_key));
      return string.Join("\n", parts.Select(part => "\u2022 " + part));
    }

    /// <summary>Name of the key file which is used after the change.</summary>
    private string GetKeyFileName()
    {
      IOConnectionInfo? ioc = _newKeyFileIoc
          ?? App.Kp2a.CurrentDb?.KpDatabase?.MasterKey?.GetUserKey<KcpKeyFile>()?.Ioc;
      if (ioc == null)
        return string.Empty;

      try
      {
        string name = App.Kp2a.GetFileStorage(ioc).GetDisplayName(ioc);
        return name.Substring(name.TrimEnd('/').LastIndexOf('/') + 1);
      }
      catch (Exception e)
      {
        // e.g. the file was moved or its storage is not available
        Kp2aLog.Log(e.ToString());
        return ioc.Path;
      }
    }

    private void SetVisible(int viewId, bool visible)
    {
      FindViewById(viewId)!.Visibility = visible ? ViewStates.Visible : ViewStates.Gone;
    }

    private void SetStatus(int viewId, string text)
    {
      FindViewById<TextView>(viewId)!.Text = text;
    }

    private static bool IsMasked(EditText edit)
    {
      return edit.TransformationMethod is PasswordTransformationMethod;
    }

    private static void SetRevealed(bool revealed, params EditText[] edits)
    {
      foreach (EditText edit in edits)
      {
        int start = edit.SelectionStart, end = edit.SelectionEnd;
        edit.TransformationMethod = revealed ? null : PasswordTransformationMethod.Instance;
        if (start >= 0 && end >= 0)
          edit.SetSelection(start, end);
      }
    }

    private void ClearPasswords()
    {
      _currentPassword.Text = string.Empty;
      _newPassword.Text = string.Empty;
      _confirmPassword.Text = string.Empty;
    }

    #endregion
  }
}
