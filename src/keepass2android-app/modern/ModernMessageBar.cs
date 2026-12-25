using Android.App;
using Android.Content;
using Android.Views;
using Android.Widget;
using AndroidX.CoordinatorLayout.Widget;
using Google.Android.Material.Behavior;
using Google.Android.Material.Dialog;
using Google.Android.Material.Snackbar;
using keepass2android.Utils;

namespace keepass2android.modern
{
  /// <summary>
  /// Keeps the messages at the bottom of the screen out of the way: they are short, can be swiped away in both
  /// directions, have a close button and do not cover the navigation bar. A tap on a shortened message shows all of it.
  /// </summary>
  internal static class ModernMessageBar
  {
    private const int MaxLines = 3;

    public static Snackbar Make(View anchorView, Message message)
    {
      var snackbar = Snackbar.Make(FindParent(anchorView), message.Text, BaseTransientBottomBar.LengthLong);
      snackbar.SetTextMaxLines(MaxLines);
      if (!string.IsNullOrEmpty(message.ActionText) && message.Action != null)
      {
        snackbar.SetAction(message.ActionText, _ => message.Action());
      }
      else
      {
        // The snackbar closes itself after a click on its button
        snackbar.SetAction(Resource.String.menu_close, _ => { });
      }

      var behavior = new BaseTransientBottomBar.Behavior();
      behavior.SetSwipeDirection(SwipeDismissBehavior.SwipeDirectionAny);
      snackbar.SetBehavior(behavior);

      if (anchorView.RootView?.FindViewById(Resource.Id.modern_bottom_nav) is { IsShown: true } bottomNav)
        snackbar.SetAnchorView(bottomNav);

      snackbar.View.Click += (_, _) =>
      {
        if (IsShortened(snackbar.View))
          ShowWholeMessage(anchorView.Context, message.Text);
      };
      return snackbar;
    }

    /// <summary>
    /// A snackbar can only be swiped away inside a CoordinatorLayout. Screens without one get an empty one on top.
    /// </summary>
    private static View FindParent(View anchorView)
    {
      for (var view = anchorView; view != null; view = view.Parent as View)
      {
        if (view is CoordinatorLayout)
          return view;
      }

      if (anchorView.RootView?.FindViewById(Android.Resource.Id.Content) is not FrameLayout content)
        return anchorView;

      var overlay = content.FindViewById(Resource.Id.modern_message_overlay);
      if (overlay == null)
      {
        overlay = new CoordinatorLayout(anchorView.Context!) { Id = Resource.Id.modern_message_overlay };
        content.AddView(overlay, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.MatchParent));
      }
      return overlay;
    }

    private static bool IsShortened(View snackbarView)
    {
      var layout = snackbarView.FindViewById<TextView>(Resource.Id.snackbar_text)?.Layout;
      return layout != null && layout.LineCount > 0 && layout.GetEllipsisCount(layout.LineCount - 1) > 0;
    }

    private static void ShowWholeMessage(Context? context, string text)
    {
      if (context is Activity { IsFinishing: false, IsDestroyed: false } activity)
      {
        var dialog = new MaterialAlertDialogBuilder(activity)
            .SetMessage(text)!
            .SetPositiveButton(Resource.String.menu_close, (IDialogInterfaceOnClickListener?)null)!
            .Create();
        Util.MakeSecureDialog(dialog, activity);
        dialog.Show();
      }
    }
  }
}
