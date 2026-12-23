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
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics.Drawables;
using Android.Views;
using Android.Widget;
using AndroidX.RecyclerView.Widget;
using Google.Android.Material.Dialog;
using keepass2android.modern.Core;
using keepass2android.services.Kp2aCredentialProvider;

namespace keepass2android.modern
{
  /// <summary>
  /// Shows an app with its icon, name and package name, and lets the user pick one of the installed apps.
  /// </summary>
  public static class ModernAppPicker
  {
    /// <summary>
    /// Creates a row for a linked app. Apps which aren't installed only have a package name.
    /// </summary>
    public static LinearLayout CreateAppRow(Context context, string packageName)
    {
      var row = (LinearLayout)LayoutInflater.From(context)!.Inflate(Resource.Layout.modern_app_row, null)!;
      row.SetPadding(0, row.PaddingTop, 0, row.PaddingBottom);
      BindText(row, new AppChoice(PrivilegedAppsAllowlist.GetAppLabel(context, packageName), packageName));
      row.FindViewById<ImageView>(Resource.Id.app_row_icon)!.SetImageDrawable(LoadIcon(context, packageName));
      return row;
    }

    /// <summary>
    /// Shows the app list. The caller has to dismiss the dialog when its activity is destroyed.
    /// </summary>
    public static Dialog Show(Activity activity, Action<string> onPicked)
    {
      int pad = ModernUiWidgets.Dp(activity, 16);
      var content = new LinearLayout(activity) { Orientation = Orientation.Vertical };
      content.SetPadding(pad, pad / 2, pad, 0);

      var search = ModernUiWidgets.CreateInputBox(
          activity, string.Empty, activity.GetString(Resource.String.modern_app_picker_search));
      search.InputType = Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextFlagNoSuggestions;
      content.AddView(search, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      var status = new TextView(activity) { Text = activity.GetString(Resource.String.modern_app_picker_loading), TextSize = 13f };
      status.SetTextColor(ModernUiWidgets.ColorToken(activity, Resource.Color.modern_text_secondary));
      status.SetPadding(0, pad / 2, 0, pad / 2);
      content.AddView(status);

      var list = new RecyclerView(activity);
      list.SetLayoutManager(new LinearLayoutManager(activity));
      // Keeps the dialog from jumping while the user types
      list.SetMinimumHeight(ModernUiWidgets.Dp(activity, 240));
      content.AddView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, 0, 1f));

      var dialog = new MaterialAlertDialogBuilder(activity)
          .SetTitle(Resource.String.modern_app_picker_title)!
          .SetView(content)!
          .SetNegativeButton(Android.Resource.String.Cancel, (s, e) => { })!
          .Create();

      var adapter = new AppAdapter(activity);
      adapter.ItemClick += app =>
      {
        dialog.Dismiss();
        onPicked(app.PackageName);
      };
      list.SetAdapter(adapter);

      List<AppChoice>? apps = null;
      void Refresh()
      {
        if (apps == null)
          return;
        var matches = AppPickerFilter.Filter(apps, search.Text);
        adapter.SubmitList(matches);
        status.Text = activity.GetString(Resource.String.modern_app_picker_none);
        status.Visibility = matches.Count == 0 ? ViewStates.Visible : ViewStates.Gone;
      }
      search.TextChanged += (s, e) =>
      {
        Refresh();
        list.ScrollToPosition(0);
      };

      dialog.Show();

      // Reading the names of all apps can take a second
      _ = Task.Run(() =>
      {
        var installed = GetLaunchableApps(activity);
        activity.RunOnUiThread(() =>
        {
          if (!dialog.IsShowing)
            return;
          apps = installed;
          Refresh();
        });
      });
      return dialog;
    }

    /// <summary>
    /// Returns all apps with a launcher icon except this one. They are visible through the queries in the manifest,
    /// which don't need the permission to see every installed package.
    /// </summary>
    private static List<AppChoice> GetLaunchableApps(Context context)
    {
      try
      {
        var intent = new Intent(Intent.ActionMain);
        intent.AddCategory(Intent.CategoryLauncher);
        return context.PackageManager!.QueryIntentActivities(intent, (PackageInfoFlags)0)
          .Select(r => r.ActivityInfo?.PackageName)
          .OfType<string>()
          .Where(p => p != context.PackageName)
          .Distinct()
          .Select(p => new AppChoice(PrivilegedAppsAllowlist.GetAppLabel(context, p), p))
          .ToList();
      }
      catch (Exception e)
      {
        Kp2aLog.Log($"ModernAppPicker: failed to list apps: {e.Message}");
        return new List<AppChoice>(); // A package name can still be typed
      }
    }

    private static Drawable? LoadIcon(Context context, string packageName)
    {
      var packageManager = context.PackageManager!;
      try
      {
        return packageManager.GetApplicationIcon(packageName);
      }
      catch (Exception)
      {
        return packageManager.DefaultActivityIcon;
      }
    }

    private static void BindText(View row, AppChoice app)
    {
      row.FindViewById<TextView>(Resource.Id.app_row_name)!.Text = app.Name;
      var package = row.FindViewById<TextView>(Resource.Id.app_row_package)!;
      package.Text = app.PackageName;
      package.Visibility = app.Name == app.PackageName ? ViewStates.Gone : ViewStates.Visible;
    }

    private sealed class AppAdapter : RecyclerView.Adapter
    {
      private readonly Activity _activity;
      private List<AppChoice> _items = new List<AppChoice>();

      public event Action<AppChoice>? ItemClick;

      public AppAdapter(Activity activity)
      {
        _activity = activity;
      }

      public void SubmitList(List<AppChoice> items)
      {
        _items = items;
        NotifyDataSetChanged();
      }

      public override int ItemCount => _items.Count;

      public override RecyclerView.ViewHolder OnCreateViewHolder(ViewGroup parent, int viewType)
      {
        View v = LayoutInflater.From(parent.Context)!.Inflate(Resource.Layout.modern_app_row, parent, false)!;
        var holder = new AppViewHolder(v);
        v.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count)
            ItemClick?.Invoke(_items[pos]);
        };
        return holder;
      }

      public override void OnBindViewHolder(RecyclerView.ViewHolder rawHolder, int position)
      {
        var holder = (AppViewHolder)rawHolder;
        string packageName = _items[position].PackageName;
        BindText(holder.ItemView, _items[position]);

        holder.PackageName = packageName;
        holder.Icon.SetImageDrawable(null);
        _ = Task.Run(() =>
        {
          var icon = LoadIcon(_activity, packageName);
          _activity.RunOnUiThread(() =>
          {
            // The row may show another app by now
            if (holder.PackageName == packageName)
              holder.Icon.SetImageDrawable(icon);
          });
        });
      }
    }

    private sealed class AppViewHolder : RecyclerView.ViewHolder
    {
      public AppViewHolder(View view) : base(view)
      {
        Icon = view.FindViewById<ImageView>(Resource.Id.app_row_icon)!;
      }

      public ImageView Icon { get; }
      public string? PackageName { get; set; }
    }
  }
}
