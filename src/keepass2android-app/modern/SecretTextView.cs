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
using Android.Content;
using Android.Runtime;
using Android.Widget;

namespace keepass2android.modern
{
  /// <summary>
  /// Selectable text which copies through CopyToClipboardService. The copy command of a normal TextView neither marks
  /// the text as sensitive nor clears it after the clipboard timeout.
  /// </summary>
  public class SecretTextView : TextView
  {
    public SecretTextView(Context context) : base(context)
    {
    }

    protected SecretTextView(IntPtr javaReference, JniHandleOwnership transfer) : base(javaReference, transfer)
    {
    }

    public override bool OnTextContextMenuItem(int id)
    {
      if (id != Android.Resource.Id.Copy)
        return base.OnTextContextMenuItem(id);

      string text = Text ?? string.Empty;
      int start = Math.Clamp(Math.Min(SelectionStart, SelectionEnd), 0, text.Length);
      int end = Math.Clamp(Math.Max(SelectionStart, SelectionEnd), 0, text.Length);
      if (end > start && Context != null)
        CopyToClipboardService.CopyValueToClipboardWithTimeout(Context, text.Substring(start, end - start), true);
      ClearFocus(); // closes the selection menu
      return true;
    }
  }
}
