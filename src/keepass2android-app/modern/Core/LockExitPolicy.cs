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
namespace keepass2android.modern.Core
{
  /// <summary>
  /// Decides what happens to the screens of the app after the database was locked. This never affects whether it is locked.
  /// </summary>
  public static class LockExitPolicy
  {
    /// <summary>
    /// Returns true if the app should ask to unlock when it is next shown, and false if it should close now. It closes
    /// only if the user locked it while looking at it. Closing is delivered to the screens when they are resumed, so
    /// after a lock in the background the app would close at the moment when the user opens it again.
    /// </summary>
    public static bool ReturnsToUnlock(bool lockedByTimeout, bool lockedByScreenOff, bool appIsVisible) =>
      lockedByTimeout || lockedByScreenOff || !appIsVisible;
  }
}
