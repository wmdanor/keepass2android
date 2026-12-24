// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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

using Android.Content;
using Android.Text;
using Android.Widget;
using Google.Android.Material.Dialog;
using keepass2android.Io;
using AlertDialog = AndroidX.AppCompat.App.AlertDialog;

namespace keepass2android.modern
{
  /// <summary>
  /// Asks for the master password of another version of the database which a synchronization could not open, and
  /// synchronizes again. The synchronization has finished by then, so nothing waits for the answer.
  /// </summary>
  public static class OtherPasswordDialog
  {
    private static AlertDialog? _current;

    /// <param name="startedByUser">True after a synchronization which was started by hand. It asks again after an answer.</param>
    public static void ShowIfNeeded(Context? context, Database? database, bool startedByUser)
    {
      App.Kp2a.UiThreadHandler.Post(() =>
      {
        // The synchronization may have reloaded the database
        Database? current = FindUnlocked(database);
        if (current != null && current.OtherVersion.Unreadable != UnreadableVersion.None
            && context is LockCloseActivity { IsFinishing: false, IsDestroyed: false } activity
            && (startedByUser || current.OtherVersion.Answered == null))
          Show(activity, current);
      });
    }

    /// <summary>Call this when the app is locked</summary>
    public static void Dismiss()
    {
      App.Kp2a.UiThreadHandler.Post(Close);
    }

    private static void Close()
    {
      try
      {
        _current?.Dismiss();
      }
      catch (Exception e)
      {
        // Its activity is gone
        Kp2aLog.LogUnexpectedError(e);
      }
      _current = null;
    }

    private static Database? FindUnlocked(Database? database)
    {
      if (database == null || App.Kp2a.QuickLocked)
        return null;
      return App.Kp2a.OpenDatabases.FirstOrDefault(db => db.Ioc.IsSameFileAs(database.Ioc));
    }

    private static void Show(LockCloseActivity activity, Database database)
    {
      if (_current is { IsShowing: true } && _current.OwnerActivity == activity)
        return;
      Close();

      OtherVersionState state = database.OtherVersion;
      UnreadableVersion version = state.Unreadable;
      bool isCopy = version == UnreadableVersion.UnmergedCopy;
      bool wasWrong = state.Answered == version;
      int message = (isCopy, wasWrong) switch
      {
        (false, false) => Resource.String.master_password_changed_message,
        (false, true) => Resource.String.master_password_changed_wrong,
        (true, false) => Resource.String.old_master_password_message,
        (true, true) => Resource.String.old_master_password_wrong
      };

      var field = new EditText(activity)
      {
        InputType = InputTypes.ClassText | InputTypes.TextVariationPassword,
        Hint = activity.GetString(Resource.String.entry_password)
      };
      Util.SetNoPersonalizedLearning(field);
      var frame = new FrameLayout(activity);
      int margin = (int)(24 * activity.Resources!.DisplayMetrics!.Density);
      frame.SetPadding(margin, 0, margin, 0);
      frame.AddView(field);

      var builder = new MaterialAlertDialogBuilder(activity);
      builder.SetTitle(isCopy ? Resource.String.old_master_password_title : Resource.String.master_password_changed_title);
      builder.SetMessage(message);
      builder.SetView(frame);
      builder.SetPositiveButton(Android.Resource.String.Ok, (s, e) => Answer(version, current =>
        current.OtherVersion.EnterMasterKey(MasterKeyUtil.WithPassword(current.KpDatabase.MasterKey, field.Text ?? ""))));
      builder.SetNegativeButton(Android.Resource.String.Cancel, (s, e) => state.Answered = UnreadableVersion.None);
      if (isCopy && wasWrong)
      {
        string? path = GetUnmergedCopy(database);
        builder.SetNeutralButton(Resource.String.old_master_password_delete, (s, e) => Answer(UnreadableVersion.None, _ =>
        {
          if (path != null)
            File.Delete(path);
        }));
      }
      builder.SetCancelable(false);

      AlertDialog dialog = builder.Create();
      dialog.OwnerActivity = activity;
      Util.MakeSecureDialog(dialog, activity);
      // Also after a click on a button, which is handled first
      dialog.DismissEvent += (s, e) => field.Text = "";
      dialog.Show();
      _current = dialog;

      void Answer(UnreadableVersion triedVersion, Action<Database> prepare)
      {
        if (FindUnlocked(database) is not { } current)
          return;
        prepare(current);
        current.OtherVersion.Answered = triedVersion;
        new SyncUtil(activity).StartSynchronizeDatabase(current, true);
      }
    }

    private static string? GetUnmergedCopy(Database database)
    {
      return (App.Kp2a.GetFileStorage(database.Ioc) as CachingFileStorage)?.GetUnmergedCopies(database.Ioc).FirstOrDefault();
    }
  }
}
