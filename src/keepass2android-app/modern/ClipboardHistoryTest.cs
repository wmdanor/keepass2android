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
using Android.App;
using Android.Content;
using Android.OS;
using Android.Widget;
using Google.Android.Material.Dialog;

namespace keepass2android.modern
{
  /// <summary>
  /// TEMPORARY, must not be merged. Copies harmless markers to find out which kind of clip the clipboard history of the
  /// keyboard (Gboard) does not keep. The history seems to hold only the five newest items, so a missing marker only
  /// counts as skipped if first-control is still there.
  /// </summary>
  public static class ClipboardHistoryTest
  {
    private const int StepDelayMs = 2500;

    private sealed record Step(string Marker, Func<string, ClipData> CreateClip, Action<ClipboardManager>? Clear = null);

    private static readonly Step[] Steps =
    {
      new Step("first-control", TextClip),
      new Step("1-bitwarden", TextClip, c =>
      {
        c.PrimaryClip = TextClip("");
        c.ClearPrimaryClip();
      }),
      new Step("2-octet-stream", m => TypedClip(m, "application/octet-stream")),
      new Step("3-own-type", m => TypedClip(m, "application/x-secret")),
      new Step("4-two-items", TwoItemClip),
      new Step("last-control", TextClip)
    };

    public static void Show(Activity activity)
    {
      var clipboard = (ClipboardManager)activity.GetSystemService(Context.ClipboardService)!;
      var status = new TextView(activity) { Text = "Tap the field so that Gboard opens, then tap Start." };
      var input = new EditText(activity) { Hint = "Tap here" };
      input.SetMinLines(3);
      var start = new Button(activity) { Text = "Start" };
      var layout = new LinearLayout(activity) { Orientation = Orientation.Vertical };
      int padding = (int)(20 * activity.Resources!.DisplayMetrics!.Density);
      layout.SetPadding(padding, padding / 2, padding, 0);
      layout.AddView(status);
      layout.AddView(input);
      layout.AddView(start);
      AddPasteButton("Copy paste-A", () => TypedClip("paste-A", "application/x-secret"));
      AddPasteButton("Copy paste-B", () => TwoItemClip("paste-B"));

      var scroll = new ScrollView(activity);
      scroll.AddView(layout);
      var handler = new Handler(Looper.MainLooper!);
      start.Click += (sender, args) =>
      {
        start.Enabled = false;
        Run(0);
      };
      new MaterialAlertDialogBuilder(activity)
          .SetTitle("Gboard clipboard test 2")
          .SetView(scroll)
          .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => { })
          .SetCancelable(false)
          .SetOnDismissListener(new DismissListener(() => handler.RemoveCallbacksAndMessages(null)))
          .Show();

      void AddPasteButton(string text, Func<ClipData> createClip)
      {
        var button = new Button(activity) { Text = text };
        button.Click += (sender, args) => Try(() => clipboard.PrimaryClip = createClip());
        layout.AddView(button);
      }

      void Run(int index)
      {
        if (index == Steps.Length)
        {
          status.Text = "Done. Open the Gboard clipboard, tap every new item so that it lands in the field, "
              + "and take a screenshot.";
          start.Enabled = true;
          return;
        }

        Step step = Steps[index];
        status.Text = $"Please wait and keep Gboard open: {index + 1} of {Steps.Length}";
        Try(() => clipboard.PrimaryClip = step.CreateClip(step.Marker));
        handler.PostDelayed(() =>
        {
          if (step.Clear == null)
          {
            Run(index + 1);
            return;
          }
          Try(() => step.Clear(clipboard));
          handler.PostDelayed(() => Run(index + 1), StepDelayMs);
        }, StepDelayMs);
      }
    }

    private static void Try(Action action)
    {
      try
      {
        action();
      }
      catch (Exception e)
      {
        Kp2aLog.LogUnexpectedError(e);
      }
    }

    private static ClipData TextClip(string text) => Flag(ClipData.NewPlainText("", text)!);

    private static ClipData TypedClip(string text, string mimeType) =>
        Flag(new ClipData("", new[] { mimeType }, new ClipData.Item(text)));

    private static ClipData TwoItemClip(string text)
    {
      ClipData clip = ClipData.NewPlainText("", "")!;
      clip.AddItem(new ClipData.Item(text));
      return Flag(clip);
    }

    private static ClipData Flag(ClipData clip)
    {
      if ((int)Build.VERSION.SdkInt >= 24)
      {
        var extras = new PersistableBundle();
        extras.PutBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.Description!.Extras = extras;
      }
      return clip;
    }

    private sealed class DismissListener : Java.Lang.Object, IDialogInterfaceOnDismissListener
    {
      private readonly Action _action;
      public DismissListener(Action action) => _action = action;
      public void OnDismiss(IDialogInterface? dialog) => _action();
    }
  }
}
