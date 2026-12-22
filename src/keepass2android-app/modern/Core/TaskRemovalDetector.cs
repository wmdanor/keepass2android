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
using System.Collections.Generic;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Recognizes from activity lifecycle events that the user swiped the app away. An activity which finishes itself is
  /// already finishing when it stops. When the task is removed, activities are finished after they were stopped.
  /// </summary>
  public sealed class TaskRemovalDetector
  {
    private readonly HashSet<int> _alive = new HashSet<int>();
    private readonly HashSet<int> _stoppedWithoutFinishing = new HashSet<int>();

    public void OnCreated(int activityId) => _alive.Add(activityId);

    public void OnStarted(int activityId)
    {
      _alive.Add(activityId);
      _stoppedWithoutFinishing.Remove(activityId);
    }

    public void OnStopped(int activityId, bool isFinishing)
    {
      if (!isFinishing)
        _stoppedWithoutFinishing.Add(activityId);
    }

    /// <summary>Returns true if this was the last activity and it was removed from the outside.</summary>
    public bool OnDestroyed(int activityId, bool isFinishing)
    {
      _alive.Remove(activityId);
      bool wasStopped = _stoppedWithoutFinishing.Remove(activityId);
      return isFinishing && wasStopped && _alive.Count == 0;
    }
  }
}
