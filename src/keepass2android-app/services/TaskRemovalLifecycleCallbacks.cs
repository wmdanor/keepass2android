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
using Android.App;
using Android.OS;
using keepass2android.modern.Core;

namespace keepass2android
{
  /// <summary>
  /// Locks the database when the app is swiped away and its process survives, e.g. because the autofill service or the
  /// keyboard is in use. Works without TaskRemovedLockService, which Android stops soon after the app is left.
  /// </summary>
  public class TaskRemovalLifecycleCallbacks : Java.Lang.Object, Application.IActivityLifecycleCallbacks
  {
    private readonly TaskRemovalDetector _detector = new TaskRemovalDetector();

    private static int IdOf(Activity activity) => Java.Lang.JavaSystem.IdentityHashCode(activity);

    public void OnActivityCreated(Activity activity, Bundle? savedInstanceState) => _detector.OnCreated(IdOf(activity));

    public void OnActivityStarted(Activity activity) => _detector.OnStarted(IdOf(activity));

    public void OnActivityResumed(Activity activity) { }

    public void OnActivityPaused(Activity activity) { }

    public void OnActivityStopped(Activity activity) => _detector.OnStopped(IdOf(activity), activity.IsFinishing);

    public void OnActivitySaveInstanceState(Activity activity, Bundle outState) { }

    public void OnActivityDestroyed(Activity activity)
    {
      if (_detector.OnDestroyed(IdOf(activity), activity.IsFinishing)
          && App.Kp2a.DatabaseIsUnlocked
          && keepass2android.modern.UiInterfacePreference.IsModern(activity))
      {
        Kp2aLog.Log("App was swiped away, locking");
        App.Kp2a.Lock();
      }
    }
  }
}
