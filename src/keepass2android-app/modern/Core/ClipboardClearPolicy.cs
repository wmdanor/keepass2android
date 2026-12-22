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
  /// Decides whether the timed clipboard clear may overwrite the current clipboard content.
  /// </summary>
  public static class ClipboardClearPolicy
  {
    /// <param name="currentClip">
    /// The current clipboard text. Null or empty if it cannot be read: since Android 10 only the focused app and the
    /// default keyboard may read the clipboard, but every app may still overwrite it.
    /// </param>
    /// <param name="copiedText">The text which was copied when the clear was scheduled.</param>
    /// <param name="supersededByNewerCopy">True if the app copied something else since, which has its own timer.</param>
    public static bool ShouldClear(string? currentClip, string copiedText, bool supersededByNewerCopy)
    {
      if (supersededByNewerCopy)
        return false;

      // Unreadable: the secret is most likely still there, so clear it instead of silently keeping it
      if (string.IsNullOrEmpty(currentClip))
        return true;

      return string.Equals(currentClip, copiedText, System.StringComparison.Ordinal);
    }
  }
}
