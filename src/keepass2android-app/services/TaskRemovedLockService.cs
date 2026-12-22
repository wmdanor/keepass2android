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

using System;
using Android.App;
using Android.Content;
using Android.OS;

namespace keepass2android
{
  /// <summary>
  /// Locks the database when the user swipes the app away while the vault status notification is turned off.
  /// OngoingNotificationsService does this only when it runs, i.e. with the notification turned on.
  /// This one has no notification, so Android stops it about a minute after the app went to the background.
  /// It is started again with the next activity. Afterwards the lock timeout applies.
  /// </summary>
  [Service(Exported = false)]
  public class TaskRemovedLockService : Service
  {
    public static void Update(Context ctx)
    {
      var intent = new Intent(ctx, typeof(TaskRemovedLockService));
      try
      {
        if (App.Kp2a.DatabaseIsUnlocked
            && keepass2android.modern.UiInterfacePreference.IsModern(ctx)
            && !keepass2android.modern.ModernNotificationPreferences.IsVaultStatusNotificationEnabled(ctx))
        {
          ctx.StartService(intent);
        }
        else
        {
          ctx.StopService(intent);
        }
      }
      catch (Exception e)
      {
        // Android 8+ does not allow to start a service from the background. The next resumed activity tries again.
        Kp2aLog.Log("Could not update TaskRemovedLockService: " + e.Message);
      }
    }

    public override StartCommandResult OnStartCommand(Intent intent, StartCommandFlags flags, int startId)
    {
      return StartCommandResult.NotSticky;
    }

    public override void OnTaskRemoved(Intent rootIntent)
    {
      base.OnTaskRemoved(rootIntent);

      Kp2aLog.Log("TaskRemovedLockService.OnTaskRemoved");
      if (App.Kp2a.DatabaseIsUnlocked)
        App.Kp2a.Lock();
    }

    public override IBinder OnBind(Intent intent)
    {
      return null;
    }
  }
}
