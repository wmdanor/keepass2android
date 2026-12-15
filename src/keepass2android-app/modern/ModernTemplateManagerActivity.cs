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
using Android.Content.PM;
using Android.Graphics;
using Android.OS;
using Android.Runtime;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using KeePassLib;
using keepass2android.modern.Core;
using keepass2android.Utils;
using keepass2android.views;

namespace keepass2android.modern
{
  [Activity(
      Label = "@string/modern_templates_title",
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_BlueNoActionBar")]
  public class ModernTemplateManagerActivity : LockCloseActivity, IProgressUiProvider
  {
    private const string ExtraTargetGroupHex = "modern_tmpl_target_group";

    private ActivityDesign _activityDesign;
    private PwUuid? _targetGroupUuid;
    private LinearLayout _listContainer = null!;

    public ModernTemplateManagerActivity()
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected ModernTemplateManagerActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected override View? SnackbarAnchorView => FindViewById(Resource.Id.main_content);
    public IProgressUi? ProgressUi => FindViewById<BackgroundOperationContainer>(Resource.Id.background_ops_container);

    public static void Launch(Activity act, PwGroup? targetGroup = null)
    {
      var i = new Intent(act, typeof(ModernTemplateManagerActivity));
      if (targetGroup != null)
        i.PutExtra(ExtraTargetGroupHex, targetGroup.Uuid.ToHexString());
      act.StartActivityForResult(i, 0);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      _activityDesign.ApplyTheme();
      base.OnCreate(savedInstanceState);
      SetContentView(Resource.Layout.modern_template_manager);

      var db = App.Kp2a.CurrentDb;
      if (db == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }

      string? groupHex = Intent?.GetStringExtra(ExtraTargetGroupHex);
      if (!string.IsNullOrEmpty(groupHex))
        _targetGroupUuid = new PwUuid(KeePassLib.Utility.MemUtil.HexStringToByteArray(groupHex));

      _listContainer = FindViewById<LinearLayout>(Resource.Id.tmpl_mgr_list_container)!;
      FindViewById<ImageButton>(Resource.Id.btn_tmpl_mgr_back)!.Click += (s, e) => Finish();

      var newBtn = FindViewById<Button>(Resource.Id.btn_tmpl_mgr_new)!;
      if (db.CanWrite)
      {
        newBtn.Visibility = ViewStates.Visible;
        newBtn.Click += (s, e) => ModernTemplateEditorActivity.LaunchNew(this);
      }
      else
      {
        newBtn.Visibility = ViewStates.Gone;
      }

      RenderList();
    }

    protected override void OnResume()
    {
      base.OnResume();
      _activityDesign.ReapplyTheme();
      if (App.Kp2a.CurrentDb == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        Finish();
        return;
      }
      App.Kp2a.MessagePresenter = new ChainedSnackbarPresenter(SnackbarAnchorView);
      RenderList();
    }

    protected override void OnPause()
    {
      App.Kp2a.MessagePresenter = new NonePresenter();
      base.OnPause();
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
      base.OnActivityResult(requestCode, resultCode, data);
      if (resultCode == KeePass.ExitRefreshTitle || resultCode == KeePass.ExitRefresh)
      {
        SetResult(KeePass.ExitRefreshTitle);
        RenderList();
      }
    }

    private void RenderList()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null)
        return;

      _listContainer.RemoveAllViews();
      var templates = ModernTemplateDbAdapter.GetTemplates(db);

      PwGroup targetGroup = (_targetGroupUuid != null && db.GroupsById.TryGetValue(_targetGroupUuid, out var g))
          ? g
          : db.Root;

      foreach (var tmpl in templates)
      {
        var card = new LinearLayout(this) { Orientation = Orientation.Vertical };
        card.SetBackgroundResource(Resource.Drawable.modern_card_bg);
        int pad = Dp(14);
        card.SetPadding(pad, pad, pad, pad);

        var topRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        topRow.SetGravity(GravityFlags.CenterVertical);

        var iconTile = new FrameLayout(this);
        iconTile.SetBackgroundResource(Resource.Drawable.modern_icon_tile_bg);
        var iv = new ImageView(this);
        var iconId = Enum.IsDefined(typeof(PwIcon), tmpl.IconNumber) ? (PwIcon)tmpl.IconNumber : PwIcon.Key;
        var customUuid = (tmpl.CustomIconUuidBytes != null && tmpl.CustomIconUuidBytes.Length == 16)
            ? new PwUuid(tmpl.CustomIconUuidBytes)
            : PwUuid.Zero;
        db.DrawableFactory.AssignDrawableTo(iv, this, db.KpDatabase, iconId, customUuid, false);
        iconTile.AddView(iv, new FrameLayout.LayoutParams(Dp(24), Dp(24)) { Gravity = GravityFlags.Center });
        topRow.AddView(iconTile, new LinearLayout.LayoutParams(Dp(40), Dp(40)) { MarginEnd = Dp(12) });

        var infoCol = new LinearLayout(this) { Orientation = Orientation.Vertical };
        var nameTv = new TextView(this) { Text = tmpl.Name, TextSize = 15f };
        nameTv.SetTypeface(null, TypefaceStyle.Bold);
        nameTv.SetTextColor(ColorToken(Resource.Color.modern_text_primary));
        infoCol.AddView(nameTv);

        var subTv = new TextView(this) { Text = $"{tmpl.Fields.Count} fields", TextSize = 12f };
        subTv.SetTextColor(ColorToken(Resource.Color.modern_text_secondary));
        infoCol.AddView(subTv);
        topRow.AddView(infoCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

        var badge = new TextView(this)
        {
          Text = GetString(tmpl.IsBuiltIn ? Resource.String.modern_built_in_badge : Resource.String.modern_saved_template_badge),
          TextSize = 11f
        };
        badge.SetTypeface(null, TypefaceStyle.Bold);
        badge.SetBackgroundResource(Resource.Drawable.modern_pill_bg);
        badge.SetTextColor(ColorToken(tmpl.IsBuiltIn ? Resource.Color.modern_text_secondary : Resource.Color.modern_on_accent_soft));
        badge.SetPadding(Dp(8), Dp(3), Dp(8), Dp(3));
        topRow.AddView(badge);

        card.AddView(topRow);

        if (db.CanWrite)
        {
          var actionsRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
          actionsRow.SetPadding(0, Dp(10), 0, 0);

          var useBtn = CreatePillBtn(GetString(Resource.String.modern_use_template), primary: true);
          useBtn.Click += (s, e) =>
          {
            if (tmpl.EntryUuidBytes != null)
              ModernEntryEditActivity.LaunchNew(this, targetGroup, new PwUuid(tmpl.EntryUuidBytes), new NullTask());
            else
              ModernEntryEditActivity.LaunchForBuiltInTemplate(this, targetGroup, tmpl.Id, new NullTask());
          };
          actionsRow.AddView(useBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginEnd = Dp(8) });

          var editBtn = CreatePillBtn(GetString(tmpl.IsBuiltIn ? Resource.String.modern_customize_template : Resource.String.menu_edit), primary: false);
          editBtn.Click += (s, e) => ModernTemplateEditorActivity.LaunchEdit(this, tmpl.Id, duplicate: false);
          actionsRow.AddView(editBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginEnd = Dp(8) });

          var dupBtn = CreatePillBtn(GetString(Resource.String.modern_duplicate_template), primary: false);
          dupBtn.Click += (s, e) => ModernTemplateEditorActivity.LaunchEdit(this, tmpl.Id, duplicate: true);
          actionsRow.AddView(dupBtn);

          card.AddView(actionsRow);
        }

        _listContainer.AddView(card, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
        {
          BottomMargin = Dp(10)
        });
      }
    }

    private Button CreatePillBtn(string text, bool primary)
    {
      var btn = new Button(this) { Text = text, TextSize = 12f };
      btn.SetAllCaps(false);
      btn.SetMinHeight(Dp(34));
      btn.SetMinimumHeight(Dp(34));
      btn.SetPadding(Dp(12), Dp(4), Dp(12), Dp(4));
      if (primary)
      {
        btn.SetBackgroundColor(ColorToken(Resource.Color.modern_accent_primary));
        btn.SetTextColor(ColorToken(Resource.Color.modern_on_accent));
      }
      else
      {
        btn.SetBackgroundResource(Resource.Drawable.modern_pill_bg);
        btn.SetTextColor(ColorToken(Resource.Color.modern_on_accent_soft));
      }
      return btn;
    }

    private Color ColorToken(int res) => new Color(ContextCompat.GetColor(this, res));
    private int Dp(int dp) => (int)Util.convertDpToPixel(dp, this);
  }
}
