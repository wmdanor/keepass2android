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
using Android.OS;
using Android.Runtime;
using Android.Widget;
using Google.Android.Material.Dialog;
using keepass2android.modern.Core;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Serialization;

namespace keepass2android.modern
{
  /// <summary>
  /// Runs a <see cref="SaveLoginTask"/> after the vault was unlocked: tells the user if the login is already saved, offers
  /// to update a changed password, or continues with creating a new entry.
  /// </summary>
  /// Always waits for the user before it returns a result. Other apps can start this with any password, and would
  /// otherwise learn from the result whether it is the right one.
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.SmallestScreenSize
                             | ConfigChanges.ScreenLayout | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_NoActionBar")]
  public class SaveLoginActivity : LockCloseActivity
  {
    private sealed class Candidate
    {
      public Candidate(Database db, PwEntry entry)
      {
        Ioc = db.Ioc;
        Uuid = entry.Uuid;
        var output = new PwEntryOutput(entry, db).OutputStrings;
        Login = new SavedLogin
        {
          UserName = output.ReadSafe(PwDefs.UserNameField),
          Password = output.ReadSafe(PwDefs.PasswordField),
        };
        // Replacing a reference would detach the entry from the one which it refers to
        Login.CanUpdatePassword = db.CanWrite && entry.Strings.ReadSafe(PwDefs.PasswordField) == Login.Password;
        string title = output.ReadSafe(PwDefs.TitleField);
        DisplayName = string.IsNullOrEmpty(Login.UserName) ? title : $"{title} ({Login.UserName})";
      }

      public IOConnectionInfo Ioc { get; }
      public PwUuid Uuid { get; }
      public SavedLogin Login { get; }
      public string DisplayName { get; }
    }

    private SaveLoginTask? _task;
    private AndroidX.AppCompat.App.AlertDialog? _dialog;
    private bool _isSaving;

    public SaveLoginActivity()
    {
    }

    protected SaveLoginActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }

    public static void Launch(Activity act, SaveLoginTask task)
    {
      var intent = new Intent(act, typeof(SaveLoginActivity));
      task.ToIntent(intent);
      act.StartActivityForResult(intent, 0);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      base.OnCreate(savedInstanceState);
      _task = AppTask.GetTaskInOnCreate(savedInstanceState, Intent) as SaveLoginTask;
      if (_task == null)
        Close(KeePass.ExitClose);
    }

    protected override void OnSaveInstanceState(Bundle outState)
    {
      base.OnSaveInstanceState(outState);
      _task?.ToBundle(outState);
    }

    protected override void OnResume()
    {
      base.OnResume(); // finishes the activity if the vault is locked
      if (!IsFinishing && _dialog == null && !_isSaving)
        CheckLogin(_task!);
    }

    protected override void OnDestroy()
    {
      _dialog?.Dismiss();
      _dialog = null;
      base.OnDestroy();
    }

    private void CheckLogin(SaveLoginTask task)
    {
      string target = task.GetField(PwDefs.UrlField);
      if (target.Length == 0)
        target = task.GetField("AndroidApp1");

      List<Candidate> candidates = App.Kp2a.OpenDatabases
        .SelectMany(db => db.FindEntriesOfSameSite(target).Select(entry => new Candidate(db, entry)))
        .ToList();
      foreach (var candidate in candidates)
        candidate.Login.CanUpdatePassword &= !task.DomainIsUnverified;

      var plan = SaveLoginPlan.Create(task.GetField(PwDefs.UserNameField), task.GetField(PwDefs.PasswordField),
        candidates.Select(c => c.Login).ToList());
      var affected = plan.Entries.Select(i => candidates[i]).ToList();

      switch (plan.Action)
      {
        case SaveLoginAction.AlreadySaved:
          ShowDialog(new MaterialAlertDialogBuilder(this)
            .SetTitle(Resource.String.save_login_exists_title)!
            .SetMessage(GetString(Resource.String.save_login_exists_message, affected[0].DisplayName))!
            .SetPositiveButton(Android.Resource.String.Ok, (s, e) => Close(KeePass.ExitCloseAfterTaskComplete))!
            .SetNeutralButton(Resource.String.save_login_as_new, (s, e) => CreateEntry(task))!);
          break;

        case SaveLoginAction.UpdatePassword:
          var builder = new MaterialAlertDialogBuilder(this);
          if (affected.Count == 1)
          {
            builder.SetTitle(Resource.String.save_login_update_title);
            builder.SetMessage(GetString(Resource.String.save_login_update_message, affected[0].DisplayName));
            builder.SetPositiveButton(Resource.String.save_login_update, (s, e) => UpdatePassword(affected[0], task));
          }
          else
          {
            builder.SetTitle(Resource.String.save_login_choose_title);
            builder.SetItems(affected.Select(c => c.DisplayName).ToArray(), (s, e) => UpdatePassword(affected[e.Which], task));
          }
          builder.SetNegativeButton(Android.Resource.String.Cancel, (s, e) => Close(KeePass.ExitClose));
          builder.SetNeutralButton(Resource.String.save_login_as_new, (s, e) => CreateEntry(task));
          ShowDialog(builder);
          break;

        default:
          CreateEntry(task);
          break;
      }
    }

    private void ShowDialog(AndroidX.AppCompat.App.AlertDialog.Builder builder)
    {
      _dialog = builder.Create();
      _dialog.CancelEvent += (s, e) => Close(KeePass.ExitClose);
      Util.MakeSecureDialog(_dialog, this);
      _dialog.Show();
    }

    private void Close(Result result)
    {
      if (IsFinishing)
        return;
      new NullTask().SetActivityResult(this, result);
      Finish();
    }

    private void CreateEntry(SaveLoginTask task)
    {
      if (IsFinishing)
        return;
      GroupActivity.Launch(this, task.ToCreateEntryTask(), new ActivityLaunchModeForward());
      Finish();
    }

    private void UpdatePassword(Candidate candidate, SaveLoginTask task)
    {
      if (IsFinishing)
        return;

      // The vault may have been reloaded or locked while the dialog was open
      Database? db;
      PwEntry? entry;
      PwEntry initialEntry;
      App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
      try
      {
        lock (App.Kp2a.LiveDatabaseEditLock)
        {
          db = App.Kp2a.DatabaseIsUnlocked ? App.Kp2a.TryGetDatabase(candidate.Ioc) : null;
          if (db == null || !db.EntriesById.TryGetValue(candidate.Uuid, out entry))
          {
            db = null;
            entry = null;
            initialEntry = null!;
          }
          else
          {
            // UpdateEntry resolves the owning database by entry reference
            App.Kp2a.CurrentDb = db;
            _ioc = db.Ioc;

            initialEntry = entry.CloneDeep();
            entry.History = entry.History.CloneDeep();
            entry.CreateBackup(null);
            entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, task.GetField(PwDefs.PasswordField)));
            entry.Touch(true, false);
            entry.MaintainBackups(db.KpDatabase);
          }
        }
      }
      finally
      {
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }

      if (db == null || entry == null)
      {
        _dialog = null;
        if (App.Kp2a.DatabaseIsUnlocked)
          CheckLogin(task);
        return;
      }

      _isSaving = true;
      var onFinished = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        if (context is SaveLoginActivity activity)
          activity.OnPasswordUpdated(success, message);
      });
      new BlockingOperationStarter(App.Kp2a, new UpdateEntry(App.Kp2a, initialEntry, entry, onFinished)).Run();
    }

    private void OnPasswordUpdated(bool success, string? message)
    {
      _isSaving = false;
      _dialog = null;
      if (IsFinishing)
        return;

      if (success)
      {
        Toast.MakeText(this, Resource.String.save_login_updated, ToastLength.Short)?.Show();
        Close(KeePass.ExitCloseAfterTaskComplete);
        return;
      }

      // The entry has its old password again
      ShowDialog(new MaterialAlertDialogBuilder(this)
        .SetMessage(string.IsNullOrEmpty(message) ? GetString(Resource.String.save_login_update_failed) : message)!
        .SetPositiveButton(Android.Resource.String.Ok, (s, e) =>
        {
          _dialog = null;
          CheckLogin(_task!);
        })!);
    }
  }
}
