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
using Android.Content;
using Android.Content.Res;
using Android.Graphics;
using Android.Text;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using AndroidX.Core.View.InputMethod;
using AndroidX.Core.Widget;
using KeePassLib;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  public enum ModernButtonVariant
  {
    Primary,
    Tonal,
    Outlined,
    Danger
  }

  /// <summary>
  /// Shared factory for cohesive, rounded, elevation-free programmatic Modern UI controls
  /// matching the XML style system across every Modern screen.
  /// </summary>
  public static class ModernUiWidgets
  {
    public static int Dp(Context context, int dp) => (int)Util.convertDpToPixel(dp, context);

    public static Color ColorToken(Context context, int colorResId) =>
        new Color(ContextCompat.GetColor(context, colorResId));

    /// <summary>
    /// Opens a URL stored in an entry in another app, unless its scheme is blocked by EntryUrlPolicy.
    /// </summary>
    public static void LaunchEntryUrl(Context context, string rawUrl)
    {
      if (!EntryUrlPolicy.TryGetLaunchableUrl(rawUrl, out string url))
      {
        App.Kp2a.ShowMessage(context, Resource.String.modern_url_blocked, MessageSeverity.Warning);
        return;
      }

      try
      {
        Util.GotoUrl(context, url);
      }
      catch (ActivityNotFoundException)
      {
        App.Kp2a.ShowMessage(context, Resource.String.no_url_handler, MessageSeverity.Error);
      }
    }

    /// <summary>
    /// Sets the keyboard action without dropping the "no personalized learning" flag set by CreateInputBox.
    /// </summary>
    public static void SetImeAction(EditText edit, Android.Views.InputMethods.ImeAction action)
    {
      edit.ImeOptions = action | (edit.ImeOptions & (Android.Views.InputMethods.ImeAction)EditorInfoCompat.ImeFlagNoPersonalizedLearning);
    }

    public static Button CreateButton(
        Context context,
        string text,
        ModernButtonVariant variant,
        float textSizeSp = 12f,
        int minHeightDp = 36,
        int horizPadDp = 12)
    {
      var btn = new Button(context)
      {
        Text = text,
        TextSize = textSizeSp,
        Gravity = GravityFlags.Center,
        StateListAnimator = null,
        Elevation = 0f
      };
      btn.SetAllCaps(false);
      btn.SetTypeface(Typeface.Create("sans-serif-medium", TypefaceStyle.Normal), TypefaceStyle.Normal);

      int minHeightPx = Dp(context, minHeightDp);
      btn.SetMinHeight(minHeightPx);
      btn.SetMinimumHeight(minHeightPx);
      btn.SetMinWidth(minHeightPx);
      btn.SetMinimumWidth(minHeightPx);

      int padH = Dp(context, horizPadDp);
      int padV = Dp(context, 4);
      btn.SetPadding(padH, padV, padH, padV);

      int bgRes;
      int fgRes;
      switch (variant)
      {
        case ModernButtonVariant.Primary:
          bgRes = Resource.Drawable.modern_btn_primary_bg;
          fgRes = Resource.Color.modern_on_accent;
          break;
        case ModernButtonVariant.Tonal:
          bgRes = Resource.Drawable.modern_btn_tonal_bg;
          fgRes = Resource.Color.modern_on_accent_soft;
          break;
        case ModernButtonVariant.Danger:
          bgRes = Resource.Drawable.modern_btn_danger_bg;
          fgRes = Resource.Color.modern_danger;
          break;
        case ModernButtonVariant.Outlined:
        default:
          bgRes = Resource.Drawable.modern_btn_outlined_bg;
          fgRes = Resource.Color.modern_text_primary;
          break;
      }

      btn.SetBackgroundResource(bgRes);
      btn.SetTextColor(ColorToken(context, fgRes));
      return btn;
    }

    public static EditText CreateInputBox(
        Context context,
        string text,
        string hint,
        float textSizeSp = 14f,
        bool onAltSurface = false)
    {
      var edit = new EditText(context)
      {
        Text = text,
        Hint = hint,
        TextSize = textSizeSp
      };
      edit.SetBackgroundResource(onAltSurface ? Resource.Drawable.modern_card_bg : Resource.Drawable.modern_search_bar_bg);
      int minH = Dp(context, 44);
      edit.SetMinHeight(minH);
      edit.SetMinimumHeight(minH);
      edit.SetPadding(Dp(context, 10), Dp(context, 8), Dp(context, 10), Dp(context, 8));
      edit.SetTextColor(ColorToken(context, Resource.Color.modern_text_primary));
      edit.SetHintTextColor(ColorToken(context, Resource.Color.modern_text_hint));
      Util.SetNoPersonalizedLearning(edit);
      return edit;
    }

    public static void StyleSpinner(
        Context context,
        Spinner spinner,
        IList<string> items,
        int selectedIndex = 0)
    {
      spinner.SetBackgroundResource(Resource.Drawable.modern_spinner_bg);
      int minH = Dp(context, 44);
      spinner.SetMinimumHeight(minH);
      var adapter = new ArrayAdapter<string>(context, Resource.Layout.modern_spinner_item, items.ToList());
      adapter.SetDropDownViewResource(Resource.Layout.modern_spinner_dropdown_item);
      spinner.Adapter = adapter;
      if (selectedIndex >= 0 && selectedIndex < items.Count)
        spinner.SetSelection(selectedIndex);
    }

    public static void StyleCheckBox(Context context, CheckBox cb)
    {
      cb.SetTextColor(ColorToken(context, Resource.Color.modern_text_primary));
      CompoundButtonCompat.SetButtonTintList(cb, ColorStateList.ValueOf(ColorToken(context, Resource.Color.modern_accent_primary)));
    }

    public static CheckBox CreateCheckBox(Context context, string text, bool isChecked = false)
    {
      var cb = new CheckBox(context)
      {
        Text = text,
        Checked = isChecked,
        TextSize = 14f
      };
      StyleCheckBox(context, cb);
      return cb;
    }

    public static RadioButton CreateRadioButton(Context context, string text, bool isChecked = false)
    {
      var rb = new RadioButton(context)
      {
        Text = text,
        Checked = isChecked,
        TextSize = 14f
      };
      rb.SetTextColor(ColorToken(context, Resource.Color.modern_text_primary));
      CompoundButtonCompat.SetButtonTintList(rb, ColorStateList.ValueOf(ColorToken(context, Resource.Color.modern_accent_primary)));
      return rb;
    }

    public static TextView CreateFilterChip(Context context, string label, bool active, Action onClick)
    {
      var chip = new TextView(context)
      {
        Text = label,
        TextSize = 12f,
        Clickable = true,
        Focusable = true,
        Gravity = GravityFlags.Center
      };
      chip.SetSingleLine(true);
      chip.Ellipsize = TextUtils.TruncateAt.End;
      chip.SetTypeface(Typeface.Create("sans-serif-medium", active ? TypefaceStyle.Bold : TypefaceStyle.Normal), active ? TypefaceStyle.Bold : TypefaceStyle.Normal);
      chip.SetBackgroundResource(active ? Resource.Drawable.modern_chip_active_bg : Resource.Drawable.modern_chip_inactive_bg);
      chip.SetTextColor(ColorToken(context, active ? Resource.Color.modern_on_accent : Resource.Color.modern_text_secondary));
      chip.SetPadding(Dp(context, 12), Dp(context, 6), Dp(context, 12), Dp(context, 6));
      int minH = Dp(context, 32);
      chip.SetMinHeight(minH);
      chip.SetMinimumHeight(minH);
      var lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent)
      {
        MarginEnd = Dp(context, 6)
      };
      chip.LayoutParameters = lp;
      chip.Click += (s, e) => onClick();
      return chip;
    }

    public static void AssignVaultIcon(
        ImageView imageView,
        Context context,
        Database? db,
        PwIcon iconId,
        PwUuid? customIconUuid,
        bool forGroup)
    {
      imageView.ClearColorFilter();
      ImageViewCompat.SetImageTintList(imageView, null);
      if (db?.KpDatabase == null)
        return;

      db.DrawableFactory.AssignDrawableTo(imageView, context, db.KpDatabase, iconId, customIconUuid ?? PwUuid.Zero, forGroup);

      bool isCustomIcon = customIconUuid != null && !customIconUuid.Equals(PwUuid.Zero);
      if (!isCustomIcon && db.DrawableFactory.IsWhiteIconSet)
      {
        imageView.SetColorFilter(ColorToken(context, Resource.Color.modern_text_primary), PorterDuff.Mode.SrcIn!);
      }
    }
  }

  /// <summary>
  /// Wrapping horizontal flow layout used for action strips and tag/template pills
  /// so controls wrap onto a new line instead of clipping horizontally off-card.
  /// </summary>
  public sealed class ModernFlowLayout : ViewGroup
  {
    private readonly int _horizontalSpacingPx;
    private readonly int _verticalSpacingPx;

    public ModernFlowLayout(IntPtr javaReference, Android.Runtime.JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }

    public ModernFlowLayout(Context context, int horizontalSpacingPx = 0, int verticalSpacingPx = 0)
        : base(context)
    {
      _horizontalSpacingPx = Math.Max(0, horizontalSpacingPx);
      _verticalSpacingPx = Math.Max(0, verticalSpacingPx);
    }

    protected override void OnMeasure(int widthMeasureSpec, int heightMeasureSpec)
    {
      var widthMode = MeasureSpec.GetMode(widthMeasureSpec);
      int specWidth = MeasureSpec.GetSize(widthMeasureSpec);
      bool hasBoundedWidth = widthMode != MeasureSpecMode.Unspecified;
      int maxContentWidth = hasBoundedWidth ? Math.Max(0, specWidth - PaddingLeft - PaddingRight) : int.MaxValue;

      int curLineWidth = 0;
      int curLineHeight = 0;
      int curLineCount = 0;
      int maxUsedWidth = 0;
      int totalHeight = 0;

      for (int i = 0; i < ChildCount; i++)
      {
        View? child = GetChildAt(i);
        if (child == null || child.Visibility == ViewStates.Gone)
          continue;

        var lp = child.LayoutParameters ?? new LayoutParams(LayoutParams.WrapContent, LayoutParams.WrapContent);
        int childWSpec = GetChildMeasureSpec(
            hasBoundedWidth
                ? MeasureSpec.MakeMeasureSpec(specWidth, MeasureSpecMode.AtMost)
                : MeasureSpec.MakeMeasureSpec(0, MeasureSpecMode.Unspecified),
            PaddingLeft + PaddingRight,
            lp.Width);
        int childHSpec = GetChildMeasureSpec(
            MeasureSpec.GetMode(heightMeasureSpec) == MeasureSpecMode.Unspecified
                ? MeasureSpec.MakeMeasureSpec(0, MeasureSpecMode.Unspecified)
                : MeasureSpec.MakeMeasureSpec(MeasureSpec.GetSize(heightMeasureSpec), MeasureSpecMode.AtMost),
            PaddingTop + PaddingBottom,
            lp.Height);
        child.Measure(childWSpec, childHSpec);

        int cw = child.MeasuredWidth;
        int ch = child.MeasuredHeight;
        int neededWidth = curLineCount == 0 ? cw : curLineWidth + _horizontalSpacingPx + cw;

        if (curLineCount > 0 && hasBoundedWidth && neededWidth > maxContentWidth)
        {
          maxUsedWidth = Math.Max(maxUsedWidth, curLineWidth);
          totalHeight += curLineHeight + _verticalSpacingPx;
          curLineWidth = cw;
          curLineHeight = ch;
          curLineCount = 1;
        }
        else
        {
          curLineWidth = neededWidth;
          curLineHeight = Math.Max(curLineHeight, ch);
          curLineCount++;
        }
      }

      if (curLineCount > 0)
      {
        maxUsedWidth = Math.Max(maxUsedWidth, curLineWidth);
        totalHeight += curLineHeight;
      }

      int desiredWidth = maxUsedWidth + PaddingLeft + PaddingRight;
      int desiredHeight = totalHeight + PaddingTop + PaddingBottom;

      SetMeasuredDimension(
          ResolveSize(Math.Max(desiredWidth, SuggestedMinimumWidth), widthMeasureSpec),
          ResolveSize(Math.Max(desiredHeight, SuggestedMinimumHeight), heightMeasureSpec));
    }

    protected override void OnLayout(bool changed, int l, int t, int r, int b)
    {
      int containerWidth = r - l;
      int availRight = containerWidth - PaddingRight;
      int x = PaddingLeft;
      int y = PaddingTop;
      int curLineHeight = 0;
      int curLineCount = 0;
      bool isRtl = LayoutDirection == Android.Views.LayoutDirection.Rtl;

      for (int i = 0; i < ChildCount; i++)
      {
        View? child = GetChildAt(i);
        if (child == null || child.Visibility == ViewStates.Gone)
          continue;

        int cw = child.MeasuredWidth;
        int ch = child.MeasuredHeight;

        if (curLineCount > 0 && x + _horizontalSpacingPx + cw > availRight)
        {
          x = PaddingLeft;
          y += curLineHeight + _verticalSpacingPx;
          curLineHeight = 0;
          curLineCount = 0;
        }

        int childStart = curLineCount == 0 ? x : x + _horizontalSpacingPx;
        int childEnd = childStart + cw;
        if (isRtl)
        {
          int rtlLeft = containerWidth - childEnd;
          int rtlRight = containerWidth - childStart;
          child.Layout(rtlLeft, y, rtlRight, y + ch);
        }
        else
        {
          child.Layout(childStart, y, childEnd, y + ch);
        }

        x = childEnd;
        curLineHeight = Math.Max(curLineHeight, ch);
        curLineCount++;
      }
    }
  }
}
