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
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Graphics;
using Android.Views;
using Android.Widget;
using AndroidX.AppCompat.App;
using Google.Android.Material.Dialog;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  /// <summary>
  /// Interactive Material dialog for checking, downloading, cryptographically verifying,
  /// and installing Stable and PR Preview releases from <c>github.com/wmdanor/keepasswm-android</c>.
  /// Renders all release metadata strictly as plain text via native Android TextView controls.
  /// </summary>
  public sealed class ModernUpdateDialog
  {
    private readonly Activity _activity;
    private readonly ModernInstalledAppIdentity _installed;
    private readonly Action<ModernReleaseCatalog>? _onCatalogUpdated;

    private AndroidX.AppCompat.App.AlertDialog? _dialog;
    private ModernReleaseCatalog? _catalog;
    private ModernReleaseChannel _selectedChannel = ModernReleaseChannel.Stable;
    private CancellationTokenSource? _activeCts;
    private bool _isBusy;
    private string? _pendingVerifiedApkPath;
    private ModernReleaseInfo? _pendingVerifiedRelease;

    // UI references
    private Button _btnTabStable = null!;
    private Button _btnTabPreviews = null!;
    private TextView _statusText = null!;
    private LinearLayout _progressBox = null!;
    private TextView _progressLabel = null!;
    private ProgressBar _progressBar = null!;
    private Button _btnCancelActive = null!;
    private LinearLayout _permissionBox = null!;
    private Button _btnOpenSettings = null!;
    private Button _btnInstallReady = null!;
    private LinearLayout _releasesContainer = null!;
    private CheckBox _chkAutoCheck = null!;

    private ModernUpdateDialog(
        Activity activity,
        ModernReleaseCatalog? initialCatalog,
        Action<ModernReleaseCatalog>? onCatalogUpdated)
    {
      _activity = activity;
      _installed = ModernAppUpdater.GetInstalledAppIdentity(activity);
      _catalog = initialCatalog;
      _onCatalogUpdated = onCatalogUpdated;
    }

    public static void Show(
        Activity activity,
        ModernReleaseCatalog? initialCatalog = null,
        ModernReleaseChannel initialChannel = ModernReleaseChannel.Stable,
        Action<ModernReleaseCatalog>? onCatalogUpdated = null)
    {
      if (!ModernAppUpdater.IsSupportedInThisBuild || activity.IsFinishing || activity.IsDestroyed)
        return;

      var controller = new ModernUpdateDialog(activity, initialCatalog, onCatalogUpdated)
      {
        _selectedChannel = initialChannel
      };
      controller.ShowInternal();
    }

    private void ShowInternal()
    {
      int pad = ModernUiWidgets.Dp(_activity, 16);
      int gap = ModernUiWidgets.Dp(_activity, 10);
      int smallGap = ModernUiWidgets.Dp(_activity, 6);

      var root = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      root.SetPadding(pad, gap, pad, smallGap);

      // Installed identity + verified trust boundary summary
      var identityCard = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      identityCard.SetBackgroundResource(Resource.Drawable.modern_search_bar_bg);
      identityCard.SetPadding(ModernUiWidgets.Dp(_activity, 12), ModernUiWidgets.Dp(_activity, 10), ModernUiWidgets.Dp(_activity, 12), ModernUiWidgets.Dp(_activity, 10));

      var installedLabel = new TextView(_activity)
      {
        Text = $"{_installed.VersionName} (build {_installed.VersionCode})",
        TextSize = 13f
      };
      installedLabel.SetTypeface(null, TypefaceStyle.Bold);
      installedLabel.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_primary));
      identityCard.AddView(installedLabel);

      var keyLabel = new TextView(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_updates_signing_key_label, _installed.PrimaryShortFingerprint),
        TextSize = 11.5f
      };
      keyLabel.SetTypeface(Typeface.Monospace, TypefaceStyle.Normal);
      keyLabel.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
      identityCard.AddView(keyLabel, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 2) });

      var trustLabel = new TextView(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_updates_trust_caption),
        TextSize = 11f
      };
      trustLabel.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_hint));
      identityCard.AddView(trustLabel, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 4) });

      root.AddView(identityCard, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      // Auto-check toggle
      _chkAutoCheck = new CheckBox(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_updates_auto_check_toggle),
        TextSize = 12.5f,
        Checked = ModernAppUpdater.IsAutoCheckStableEnabled(_activity)
      };
      ModernUiWidgets.StyleCheckBox(_activity, _chkAutoCheck);
      _chkAutoCheck.CheckedChange += (s, e) => ModernAppUpdater.SetAutoCheckStableEnabled(_activity, e.IsChecked);
      root.AddView(_chkAutoCheck, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = smallGap });

      // Channel tabs (Stable | Previews (PR))
      var tabRow = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      _btnTabStable = ModernUiWidgets.CreateButton(_activity, _activity.GetString(Resource.String.modern_updates_tab_stable), ModernButtonVariant.Tonal, textSizeSp: 13f, minHeightDp: 38);
      _btnTabPreviews = ModernUiWidgets.CreateButton(_activity, _activity.GetString(Resource.String.modern_updates_tab_previews), ModernButtonVariant.Outlined, textSizeSp: 13f, minHeightDp: 38);
      _btnTabStable.Click += (s, e) =>
      {
        _selectedChannel = ModernReleaseChannel.Stable;
        UpdateTabStyling();
        RenderReleases();
      };
      _btnTabPreviews.Click += (s, e) =>
      {
        _selectedChannel = ModernReleaseChannel.Preview;
        UpdateTabStyling();
        RenderReleases();
      };

      tabRow.AddView(_btnTabStable, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
      tabRow.AddView(_btnTabPreviews, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { MarginStart = ModernUiWidgets.Dp(_activity, 8) });
      root.AddView(tabRow, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = gap });

      // Status banner text
      _statusText = new TextView(_activity) { TextSize = 12.5f };
      _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
      root.AddView(_statusText, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = gap });

      // Progress box (hidden until active download/verification)
      _progressBox = new LinearLayout(_activity)
      {
        Orientation = Orientation.Vertical,
        Visibility = ViewStates.Gone
      };
      _progressBox.SetBackgroundResource(Resource.Drawable.modern_card_bg);
      _progressBox.SetPadding(ModernUiWidgets.Dp(_activity, 12), ModernUiWidgets.Dp(_activity, 10), ModernUiWidgets.Dp(_activity, 12), ModernUiWidgets.Dp(_activity, 10));

      _progressLabel = new TextView(_activity) { TextSize = 12.5f };
      _progressLabel.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_primary));
      _progressBox.AddView(_progressLabel);

      _progressBar = new ProgressBar(_activity, null, Android.Resource.Attribute.ProgressBarStyleHorizontal)
      {
        Max = 100,
        Indeterminate = true
      };
      _progressBox.AddView(_progressBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = smallGap });

      _btnCancelActive = ModernUiWidgets.CreateButton(_activity, _activity.GetString(Resource.String.modern_updates_cancel), ModernButtonVariant.Outlined, textSizeSp: 12f, minHeightDp: 34);
      _btnCancelActive.Click += (s, e) => CancelActiveOperation();
      var cancelLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent)
      {
        TopMargin = smallGap,
        Gravity = GravityFlags.End
      };
      _progressBox.AddView(_btnCancelActive, cancelLp);
      root.AddView(_progressBox, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = smallGap });

      // Permission helper box (shown only if Android "Allow from this source" is off after APK verification)
      _permissionBox = new LinearLayout(_activity)
      {
        Orientation = Orientation.Vertical,
        Visibility = ViewStates.Gone
      };
      _permissionBox.SetBackgroundResource(Resource.Drawable.modern_card_bg);
      _permissionBox.SetPadding(ModernUiWidgets.Dp(_activity, 12), ModernUiWidgets.Dp(_activity, 10), ModernUiWidgets.Dp(_activity, 12), ModernUiWidgets.Dp(_activity, 10));

      var permTitle = new TextView(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_updates_permission_title),
        TextSize = 13.5f
      };
      permTitle.SetTypeface(null, TypefaceStyle.Bold);
      permTitle.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_primary));
      _permissionBox.AddView(permTitle);

      var permMsg = new TextView(_activity)
      {
        Text = _activity.GetString(Resource.String.modern_updates_permission_msg),
        TextSize = 12f
      };
      permMsg.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
      _permissionBox.AddView(permMsg, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 4) });

      var permActions = new LinearLayout(_activity) { Orientation = Orientation.Horizontal };
      _btnOpenSettings = ModernUiWidgets.CreateButton(_activity, _activity.GetString(Resource.String.modern_updates_open_settings), ModernButtonVariant.Tonal, textSizeSp: 12f, minHeightDp: 36);
      _btnOpenSettings.Click += (s, e) => ModernAppUpdater.OpenUnknownAppSourcesSettings(_activity);

      _btnInstallReady = ModernUiWidgets.CreateButton(_activity, _activity.GetString(Resource.String.modern_updates_install_verified_now), ModernButtonVariant.Primary, textSizeSp: 12f, minHeightDp: 36);
      _btnInstallReady.Click += (s, e) => TryLaunchPendingVerifiedApk();

      permActions.AddView(_btnOpenSettings, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));
      permActions.AddView(_btnInstallReady, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { MarginStart = ModernUiWidgets.Dp(_activity, 8) });
      _permissionBox.AddView(permActions, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = smallGap });

      root.AddView(_permissionBox, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = smallGap });

      // Releases list container
      _releasesContainer = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      root.AddView(_releasesContainer, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = smallGap });

      var scroll = new ScrollView(_activity);
      scroll.AddView(root, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent));

      _dialog = new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.modern_updates_card_title)
          .SetView(scroll)
          .SetNeutralButton(Resource.String.modern_updates_refresh, (s, e) => { })
          .SetNegativeButton(Resource.String.modern_updates_close, (s, e) => CancelActiveOperation())
          .Create();

      _dialog.DismissEvent += (s, e) => CancelActiveOperation();
      _dialog.Show();

      // Override Neutral ("Refresh") click so it refreshes without closing the dialog.
      var refreshBtn = _dialog.GetButton((int)DialogButtonType.Neutral);
      if (refreshBtn != null)
      {
        refreshBtn.Click += (s, e) =>
        {
          if (!_isBusy)
            _ = FetchReleasesAsync();
        };
      }

      UpdateTabStyling();
      if (_catalog != null)
      {
        UpdateSummaryStatus();
        RenderReleases();
      }
      else
      {
        _ = FetchReleasesAsync();
      }
    }

    private void UpdateTabStyling()
    {
      bool stableActive = _selectedChannel == ModernReleaseChannel.Stable;
      ApplyTabStyle(_btnTabStable, stableActive);
      ApplyTabStyle(_btnTabPreviews, !stableActive);

      string stableText = _activity.GetString(Resource.String.modern_updates_tab_stable);
      string previewText = _activity.GetString(Resource.String.modern_updates_tab_previews);
      if (_catalog != null && _catalog.PreviewReleases.Count > 0)
        previewText = $"{previewText} ({_catalog.PreviewReleases.Count})";

      _btnTabStable.Text = stableText;
      _btnTabPreviews.Text = previewText;
    }

    private void ApplyTabStyle(Button btn, bool active)
    {
      btn.SetBackgroundResource(active ? Resource.Drawable.modern_btn_tonal_bg : Resource.Drawable.modern_btn_outlined_bg);
      btn.SetTextColor(ModernUiWidgets.ColorToken(_activity, active ? Resource.Color.modern_on_accent_soft : Resource.Color.modern_text_primary));
    }

    private async Task FetchReleasesAsync()
    {
      if (_isBusy || _activity.IsFinishing || _activity.IsDestroyed)
        return;

      CancelActiveOperation();
      _activeCts = new CancellationTokenSource();
      CancellationToken ct = _activeCts.Token;

      _isBusy = true;
      _permissionBox.Visibility = ViewStates.Gone;
      SetProgressUi(true, _activity.GetString(Resource.String.modern_updates_checking), indeterminate: true, percent: 0);
      _statusText.Text = _activity.GetString(Resource.String.modern_updates_checking);
      _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));

      try
      {
        ModernReleaseCatalog catalog = await ModernAppUpdater.FetchCatalogAsync(_activity, ct);
        if (ct.IsCancellationRequested || _activity.IsFinishing || _activity.IsDestroyed)
          return;

        _catalog = catalog;
        _onCatalogUpdated?.Invoke(catalog);
        UpdateTabStyling();
        UpdateSummaryStatus();
        RenderReleases();
      }
      catch (System.OperationCanceledException)
      {
        // Cancelled by user or dialog close
      }
      catch (ModernUpdateRateLimitException)
      {
        ShowErrorStatus(_activity.GetString(Resource.String.modern_updates_error_rate_limit));
      }
      catch (ModernUpdateSecurityException secEx)
      {
        ShowErrorStatus(_activity.GetString(Resource.String.modern_updates_error_security, secEx.Message));
      }
      catch (Exception ex)
      {
        Kp2aLog.Log($"ModernUpdateDialog fetch failed: {ex.GetType().Name}");
        ShowErrorStatus(_activity.GetString(Resource.String.modern_updates_error_network));
      }
      finally
      {
        _isBusy = false;
        SetProgressUi(false, string.Empty, indeterminate: true, percent: 0);
      }
    }

    private void UpdateSummaryStatus()
    {
      if (_catalog == null)
        return;

      ModernReleaseInfo? latest = _catalog.LatestStable;
      if (latest == null)
      {
        _statusText.Text = _activity.GetString(Resource.String.modern_updates_no_stable);
        _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
        return;
      }

      var state = ModernReleaseUpdateHelper.EvaluateInstallState(latest, _installed.VersionCode, _installed.VersionName);
      if (state == ModernReleaseInstallState.UpdateAvailable)
      {
        _statusText.Text = _activity.GetString(Resource.String.modern_updates_available_summary, latest.TagName);
        _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_accent_primary));
      }
      else
      {
        _statusText.Text = _activity.GetString(Resource.String.modern_updates_up_to_date);
        _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
      }
    }

    private void ShowErrorStatus(string message)
    {
      if (_activity.IsFinishing || _activity.IsDestroyed)
        return;
      _statusText.Text = message;
      _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_danger));
    }

    private void RenderReleases()
    {
      _releasesContainer.RemoveAllViews();
      if (_catalog == null)
        return;

      IReadOnlyList<ModernReleaseInfo> list = _selectedChannel == ModernReleaseChannel.Stable
          ? _catalog.StableReleases
          : _catalog.PreviewReleases;

      if (list.Count == 0)
      {
        var empty = new TextView(_activity)
        {
          Text = _activity.GetString(_selectedChannel == ModernReleaseChannel.Stable
              ? Resource.String.modern_updates_no_stable
              : Resource.String.modern_updates_no_previews),
          TextSize = 13f
        };
        empty.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_hint));
        empty.SetPadding(0, ModernUiWidgets.Dp(_activity, 12), 0, ModernUiWidgets.Dp(_activity, 12));
        _releasesContainer.AddView(empty);
        return;
      }

      int maxVisible = _selectedChannel == ModernReleaseChannel.Stable ? Math.Min(list.Count, 8) : Math.Min(list.Count, 12);
      int cardGap = ModernUiWidgets.Dp(_activity, 10);

      for (int i = 0; i < maxVisible; i++)
      {
        View card = BuildReleaseCard(list[i], isLatestStable: _selectedChannel == ModernReleaseChannel.Stable && i == 0);
        var lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent);
        if (i > 0)
          lp.TopMargin = cardGap;
        _releasesContainer.AddView(card, lp);
      }
    }

    private View BuildReleaseCard(ModernReleaseInfo release, bool isLatestStable)
    {
      var card = new LinearLayout(_activity) { Orientation = Orientation.Vertical };
      card.SetBackgroundResource(Resource.Drawable.modern_card_bg);
      int pad = ModernUiWidgets.Dp(_activity, 12);
      card.SetPadding(pad, pad, pad, pad);

      ModernReleaseInstallState state = ModernReleaseUpdateHelper.EvaluateInstallState(
          release, _installed.VersionCode, _installed.VersionName);

      // Top row: Title + status badge
      var headerRow = new LinearLayout(_activity)
      {
        Orientation = Orientation.Horizontal
      };
      headerRow.SetGravity(GravityFlags.CenterVertical);

      string primaryTitle = release.Channel == ModernReleaseChannel.Preview
          ? $"PR #{release.PullRequestNumber} Preview"
          : (isLatestStable ? $"{release.TagName} · Latest" : release.TagName);

      var titleView = new TextView(_activity)
      {
        Text = primaryTitle,
        TextSize = 14.5f
      };
      titleView.SetTypeface(null, TypefaceStyle.Bold);
      titleView.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_primary));
      headerRow.AddView(titleView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

      var badge = new TextView(_activity) { TextSize = 11f };
      badge.SetTypeface(null, TypefaceStyle.Bold);
      badge.SetBackgroundResource(Resource.Drawable.modern_pill_bg);
      badge.SetPadding(ModernUiWidgets.Dp(_activity, 8), ModernUiWidgets.Dp(_activity, 3), ModernUiWidgets.Dp(_activity, 8), ModernUiWidgets.Dp(_activity, 3));
      switch (state)
      {
        case ModernReleaseInstallState.Installed:
          badge.Text = _activity.GetString(Resource.String.modern_updates_badge_installed);
          badge.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_on_accent_soft));
          break;
        case ModernReleaseInstallState.UpdateAvailable:
          badge.Text = _activity.GetString(Resource.String.modern_updates_badge_update);
          badge.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_accent_primary));
          break;
        case ModernReleaseInstallState.SameBuildDifferentCommit:
          badge.Text = _activity.GetString(Resource.String.modern_updates_badge_reinstall);
          badge.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_primary));
          break;
        case ModernReleaseInstallState.OlderBuild:
        default:
          badge.Text = _activity.GetString(Resource.String.modern_updates_badge_older);
          badge.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_hint));
          break;
      }
      headerRow.AddView(badge, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = ModernUiWidgets.Dp(_activity, 8) });
      card.AddView(headerRow);

      // Metadata line: versionName, build code, size, date
      string dateStr = release.PublishedAtUtc != DateTimeOffset.MinValue
          ? release.PublishedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture)
          : string.Empty;
      string sizeStr = ModernReleaseUpdateHelper.FormatFileSize(release.AssetSizeBytes);
      string meta = $"{release.VersionName} · build {release.VersionCode} · {sizeStr}";
      if (!string.IsNullOrEmpty(dateStr))
        meta += $" · {dateStr}";

      var metaView = new TextView(_activity)
      {
        Text = meta,
        TextSize = 11.5f
      };
      metaView.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
      card.AddView(metaView, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 3) });

      // Optional plain-text summary (PR title or changelog bullets)
      if (!string.IsNullOrWhiteSpace(release.SummaryText))
      {
        var summaryView = new TextView(_activity)
        {
          Text = release.SummaryText,
          TextSize = 12f
        };
        summaryView.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_primary));
        card.AddView(summaryView, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 6) });
      }

      // Verified SHA-256 preview line
      string shortDigest = ModernReleaseUpdateHelper.FormatShortFingerprint(release.ExpectedSha256Hex);
      var shaView = new TextView(_activity)
      {
        Text = $"SHA-256: {shortDigest} · {release.PublisherLogin}",
        TextSize = 10.5f
      };
      shaView.SetTypeface(Typeface.Monospace, TypefaceStyle.Normal);
      shaView.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_hint));
      card.AddView(shaView, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 4) });

      // Action button / downgrade explanation
      if (ModernReleaseUpdateHelper.CanInstallInPlace(state))
      {
        string btnText;
        ModernButtonVariant variant;
        if (state == ModernReleaseInstallState.SameBuildDifferentCommit)
        {
          btnText = _activity.GetString(Resource.String.modern_updates_reinstall);
          variant = ModernButtonVariant.Tonal;
        }
        else if (release.Channel == ModernReleaseChannel.Preview)
        {
          btnText = _activity.GetString(Resource.String.modern_updates_install_preview);
          variant = ModernButtonVariant.Tonal;
        }
        else
        {
          btnText = _activity.GetString(Resource.String.modern_updates_install_update);
          variant = isLatestStable ? ModernButtonVariant.Primary : ModernButtonVariant.Tonal;
        }

        var installBtn = ModernUiWidgets.CreateButton(_activity, btnText, variant, textSizeSp: 12.5f, minHeightDp: 38);
        installBtn.Click += (s, e) =>
        {
          if (!_isBusy)
            _ = DownloadAndInstallAsync(release);
        };
        card.AddView(installBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 8) });
      }
      else if (state == ModernReleaseInstallState.OlderBuild)
      {
        var olderHint = new TextView(_activity)
        {
          Text = _activity.GetString(Resource.String.modern_updates_older_hint, _installed.VersionCode),
          TextSize = 11.5f
        };
        olderHint.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_hint));
        card.AddView(olderHint, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent) { TopMargin = ModernUiWidgets.Dp(_activity, 6) });
      }

      return card;
    }

    private async Task DownloadAndInstallAsync(ModernReleaseInfo release)
    {
      if (_isBusy || _activity.IsFinishing || _activity.IsDestroyed)
        return;

      CancelActiveOperation();
      _activeCts = new CancellationTokenSource();
      CancellationToken ct = _activeCts.Token;

      _isBusy = true;
      _permissionBox.Visibility = ViewStates.Gone;
      _pendingVerifiedApkPath = null;
      _pendingVerifiedRelease = null;

      SetProgressUi(
          true,
          _activity.GetString(
              Resource.String.modern_updates_downloading,
              release.TagName,
              0,
              ModernReleaseUpdateHelper.FormatFileSize(0),
              ModernReleaseUpdateHelper.FormatFileSize(release.AssetSizeBytes)),
          indeterminate: false,
          percent: 0);

      var progress = new Progress<ModernUpdateProgress>(p =>
      {
        if (_activity.IsFinishing || _activity.IsDestroyed)
          return;
        if (p.Phase == ModernUpdatePhase.Downloading)
        {
          SetProgressUi(
              true,
              _activity.GetString(
                  Resource.String.modern_updates_downloading,
                  release.TagName,
                  p.Percent,
                  ModernReleaseUpdateHelper.FormatFileSize(p.BytesReceived),
                  ModernReleaseUpdateHelper.FormatFileSize(p.TotalBytes)),
              indeterminate: p.TotalBytes <= 0,
              percent: p.Percent);
        }
        else if (p.Phase == ModernUpdatePhase.Verifying)
        {
          SetProgressUi(true, _activity.GetString(Resource.String.modern_updates_verifying), indeterminate: true, percent: 100);
        }
        else if (p.Phase == ModernUpdatePhase.ReadyToInstall)
        {
          SetProgressUi(true, _activity.GetString(Resource.String.modern_updates_launching_installer), indeterminate: true, percent: 100);
        }
      });

      try
      {
        ModernVerifiedApkResult verified = await ModernAppUpdater.DownloadAndVerifyApkAsync(_activity, release, progress, ct);
        if (ct.IsCancellationRequested || _activity.IsFinishing || _activity.IsDestroyed)
          return;

        _pendingVerifiedApkPath = verified.VerifiedApkPath;
        _pendingVerifiedRelease = release;
        TryLaunchPendingVerifiedApk();
      }
      catch (System.OperationCanceledException)
      {
        _statusText.Text = _activity.GetString(Resource.String.modern_updates_cancel);
        _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_text_secondary));
      }
      catch (ModernUpdateSecurityException secEx)
      {
        ShowErrorStatus(_activity.GetString(Resource.String.modern_updates_error_security, secEx.Message));
      }
      catch (Exception ex)
      {
        Kp2aLog.Log($"ModernUpdateDialog download failed: {ex.GetType().Name}");
        ShowErrorStatus(_activity.GetString(Resource.String.modern_updates_error_network));
      }
      finally
      {
        _isBusy = false;
        SetProgressUi(false, string.Empty, indeterminate: true, percent: 0);
      }
    }

    private void TryLaunchPendingVerifiedApk()
    {
      if (string.IsNullOrEmpty(_pendingVerifiedApkPath) || _activity.IsFinishing || _activity.IsDestroyed)
        return;

      ModernInstallLaunchResult result = ModernAppUpdater.LaunchVerifiedApkInstaller(_activity, _pendingVerifiedApkPath);
      if (result == ModernInstallLaunchResult.NeedsUnknownSourcesPermission)
      {
        _permissionBox.Visibility = ViewStates.Visible;
        _statusText.Text = _activity.GetString(Resource.String.modern_updates_permission_title);
        _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_accent_primary));
      }
      else if (result == ModernInstallLaunchResult.InstallerLaunched)
      {
        _permissionBox.Visibility = ViewStates.Gone;
        string tag = _pendingVerifiedRelease?.TagName ?? string.Empty;
        _statusText.Text = string.IsNullOrEmpty(tag)
            ? _activity.GetString(Resource.String.modern_updates_launching_installer)
            : $"{_activity.GetString(Resource.String.modern_updates_launching_installer)} ({tag})";
        _statusText.SetTextColor(ModernUiWidgets.ColorToken(_activity, Resource.Color.modern_accent_primary));
      }
      else
      {
        ShowErrorStatus(_activity.GetString(Resource.String.modern_updates_error_security, "Could not launch Android package installer."));
      }
    }

    private void SetProgressUi(bool visible, string message, bool indeterminate, int percent)
    {
      if (_activity.IsFinishing || _activity.IsDestroyed)
        return;
      _progressBox.Visibility = visible ? ViewStates.Visible : ViewStates.Gone;
      if (visible)
      {
        _progressLabel.Text = message;
        _progressBar.Indeterminate = indeterminate;
        if (!indeterminate)
          _progressBar.Progress = Math.Clamp(percent, 0, 100);
      }
    }

    private void CancelActiveOperation()
    {
      try
      {
        _activeCts?.Cancel();
        _activeCts?.Dispose();
      }
      catch { }
      _activeCts = null;
    }
  }
}
