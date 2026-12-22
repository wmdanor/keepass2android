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
using System.Text;
using System.Threading.Tasks;
using Android.Content;
using Android.Database;
using Android.OS;
using Android.Preferences;
using Android.Views.InputMethods;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  /// <summary>
  /// Serves a copied secret to the app it is pasted into. Keyboards such as Gboard keep every copied text in their own
  /// clipboard history and don't remove it when the clipboard is cleared. With a link they have nothing to keep, because
  /// they are not allowed to read it. The app which gets the text reads it itself when the user taps Paste.
  /// </summary>
  [ContentProvider(new[] { Authority }, Exported = false, GrantUriPermissions = true)]
  public class SecretClipProvider : ContentProvider
  {
    public const string Authority = "keepass2android." + AppNames.PackagePart + ".secretclip";
    public const string PreferenceKey = "modern_copy_secrets_as_link";
    private const string MimeType = "text/plain";

    private static readonly SecretClipStore Store = new SecretClipStore();

    public static bool IsEnabled(Context ctx)
    {
      return UiInterfacePreference.IsModern(ctx)
             && PreferenceManager.GetDefaultSharedPreferences(ctx)?.GetBoolean(PreferenceKey, true) == true;
    }

    public static ClipData CreateClip(string secret)
    {
      var uri = Android.Net.Uri.Parse("content://" + Authority + "/" + Store.Put(secret));
      return new ClipData("KP2A", new[] { MimeType }, new ClipData.Item(uri));
    }

    public static void Clear() => Store.Clear();

    public override bool OnCreate() => true;

    public override string? GetType(Android.Net.Uri uri) => MimeType;

    public override ParcelFileDescriptor? OpenFile(Android.Net.Uri uri, string mode)
    {
      string? secret = SecretClipStore.MayRead(CallingPackage, Context?.PackageName, GetKeyboardPackages())
          ? Store.Read(uri.LastPathSegment)
          : null;
      if (mode != "r" || secret == null)
        throw new Java.IO.FileNotFoundException("The copied text is no longer available");

      ParcelFileDescriptor[] pipe = ParcelFileDescriptor.CreatePipe()!;
      // Not on this thread: a text larger than the pipe buffer blocks until the other app reads it
      Task.Run(() =>
      {
        var output = new ParcelFileDescriptor.AutoCloseOutputStream(pipe[1]);
        try
        {
          output.Write(Encoding.UTF8.GetBytes(secret));
        }
        catch (Exception e)
        {
          Kp2aLog.Log("Pasting app stopped reading: " + e.GetType().Name);
        }
        finally
        {
          // Dispose alone does not close the pipe, and the reader would wait forever
          try { output.Close(); } catch (Java.IO.IOException) { }
        }
      });
      return pipe[0];
    }

    private List<string> GetKeyboardPackages()
    {
      var packages = new List<string>();
      if (Context?.GetSystemService(Context.InputMethodService) is InputMethodManager manager)
      {
        foreach (InputMethodInfo keyboard in manager.EnabledInputMethodList)
        {
          if (keyboard.PackageName != null)
            packages.Add(keyboard.PackageName);
        }
      }
      return packages;
    }

    public override ICursor? Query(Android.Net.Uri uri, string[]? projection, string? selection, string[]? selectionArgs, string? sortOrder) => null;
    public override Android.Net.Uri? Insert(Android.Net.Uri uri, ContentValues? values) => null;
    public override int Update(Android.Net.Uri uri, ContentValues? values, string? selection, string[]? selectionArgs) => 0;
    public override int Delete(Android.Net.Uri uri, string? selection, string[]? selectionArgs) => 0;
  }
}
