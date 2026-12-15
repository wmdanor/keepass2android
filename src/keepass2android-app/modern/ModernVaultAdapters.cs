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
using Android.Content;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using AndroidX.RecyclerView.Widget;
using KeePassLib;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  public sealed class ModernEntryRowItem
  {
    public ModernEntryRowItem(PwEntry entry, ModernVaultEntrySummary summary)
    {
      Entry = entry;
      Summary = summary;
    }

    public PwEntry Entry { get; }
    public ModernVaultEntrySummary Summary { get; }
  }

  public sealed class ModernEntryAdapter : RecyclerView.Adapter
  {
    private readonly Context _context;
    private readonly List<ModernEntryRowItem> _items = new List<ModernEntryRowItem>();
    private readonly HashSet<PwUuid> _selectedUuids = new HashSet<PwUuid>();
    private Database? _db;
    private PwUuid? _activeEntryUuid;
    private bool _compactMode;
    private bool _maskNotes;

    public event Action<ModernEntryRowItem, int>? ItemClick;
    public event Action<ModernEntryRowItem, int>? ItemLongClick;
    public event Action<ModernEntryRowItem, View>? MoreClick;

    public ModernEntryAdapter(Context context)
    {
      _context = context;
    }

    public bool IsSelectionMode => _selectedUuids.Count > 0;
    public int SelectedCount => _selectedUuids.Count;
    public IReadOnlyCollection<PwUuid> SelectedUuids => _selectedUuids;

    public void SubmitList(Database? db, List<ModernEntryRowItem> items, bool compactMode, bool maskNotes, PwUuid? activeEntryUuid)
    {
      _db = db;
      _compactMode = compactMode;
      _maskNotes = maskNotes;
      _activeEntryUuid = activeEntryUuid;
      _items.Clear();
      _items.AddRange(items);
      NotifyDataSetChanged();
    }

    public void ToggleSelection(PwUuid uuid)
    {
      if (!_selectedUuids.Add(uuid))
        _selectedUuids.Remove(uuid);
      NotifyDataSetChanged();
    }

    public void ClearSelection()
    {
      if (_selectedUuids.Count == 0)
        return;
      _selectedUuids.Clear();
      NotifyDataSetChanged();
    }

    public List<PwEntry> GetSelectedEntries()
    {
      var list = new List<PwEntry>();
      foreach (var item in _items)
      {
        if (_selectedUuids.Contains(item.Entry.Uuid))
          list.Add(item.Entry);
      }
      return list;
    }

    public void SetActiveEntry(PwUuid? uuid)
    {
      _activeEntryUuid = uuid;
      NotifyDataSetChanged();
    }

    public override int ItemCount => _items.Count;

    public override RecyclerView.ViewHolder OnCreateViewHolder(ViewGroup parent, int viewType)
    {
      View v = LayoutInflater.From(parent.Context)!.Inflate(Resource.Layout.modern_entry_row, parent, false)!;
      var holder = new EntryViewHolder(v);
      v.Click += (sender, args) =>
      {
        int pos = holder.BindingAdapterPosition;
        if (pos >= 0 && pos < _items.Count)
          ItemClick?.Invoke(_items[pos], pos);
      };
      v.LongClick += (sender, args) =>
      {
        int pos = holder.BindingAdapterPosition;
        if (pos >= 0 && pos < _items.Count)
        {
          ItemLongClick?.Invoke(_items[pos], pos);
          args.Handled = true;
        }
      };
      holder.MoreButton.Click += (sender, args) =>
      {
        int pos = holder.BindingAdapterPosition;
        if (pos >= 0 && pos < _items.Count)
          MoreClick?.Invoke(_items[pos], holder.MoreButton);
      };
      return holder;
    }

    public override void OnBindViewHolder(RecyclerView.ViewHolder rawHolder, int position)
    {
      var holder = (EntryViewHolder)rawHolder;
      var item = _items[position];
      var s = item.Summary;

      int vertPadDp = _compactMode ? 8 : 12;
      int vertPadPx = (int)Util.convertDpToPixel(vertPadDp, _context);
      int startPadPx = (int)Util.convertDpToPixel(12, _context);
      int endPadPx = (int)Util.convertDpToPixel(8, _context);
      holder.Root.SetPadding(startPadPx, vertPadPx, endPadPx, vertPadPx);

      bool isSelected = _selectedUuids.Contains(item.Entry.Uuid);
      bool isActivePane = _activeEntryUuid != null && _activeEntryUuid.Equals(item.Entry.Uuid);
      holder.Root.SetBackgroundResource(isSelected || isActivePane
          ? Resource.Drawable.modern_card_selected_bg
          : Resource.Drawable.modern_card_bg);

      if (isSelected)
      {
        holder.Icon.Visibility = ViewStates.Gone;
        holder.CheckedIcon.Visibility = ViewStates.Visible;
      }
      else
      {
        holder.CheckedIcon.Visibility = ViewStates.Gone;
        holder.Icon.Visibility = ViewStates.Visible;
        if (_db != null)
        {
          _db.DrawableFactory.AssignDrawableTo(holder.Icon, _context, _db.KpDatabase, item.Entry.IconId, item.Entry.CustomIconUuid, false);
        }
      }

      holder.Title.Text = string.IsNullOrWhiteSpace(s.Title) ? "(Untitled)" : s.Title;
      string subtitle = ModernVaultFilterEngine.BuildEntrySubtitle(s, showUsername: true, maskNotes: _maskNotes);
      if (string.IsNullOrWhiteSpace(subtitle))
      {
        holder.Subtitle.Visibility = ViewStates.Gone;
      }
      else
      {
        holder.Subtitle.Visibility = ViewStates.Visible;
        holder.Subtitle.Text = subtitle;
      }

      holder.PillTotp.Visibility = s.HasTotp ? ViewStates.Visible : ViewStates.Gone;
      holder.PillPasskey.Visibility = s.HasPasskey ? ViewStates.Visible : ViewStates.Gone;

      if (s.IsExpired)
      {
        holder.PillWarning.Text = "Expired";
        holder.PillWarning.Visibility = ViewStates.Visible;
      }
      else if (s.IsWeak)
      {
        holder.PillWarning.Text = PasswordHealthEvaluator.QualityLabel(s.PasswordQuality);
        holder.PillWarning.Visibility = ViewStates.Visible;
      }
      else
      {
        holder.PillWarning.Visibility = ViewStates.Gone;
      }

      bool anyBadge = holder.PillTotp.Visibility == ViewStates.Visible
          || holder.PillPasskey.Visibility == ViewStates.Visible
          || holder.PillWarning.Visibility == ViewStates.Visible;
      holder.BadgesRow.Visibility = anyBadge ? ViewStates.Visible : ViewStates.Gone;
    }

    private sealed class EntryViewHolder : RecyclerView.ViewHolder
    {
      public View Root { get; }
      public ImageView Icon { get; }
      public ImageView CheckedIcon { get; }
      public TextView Title { get; }
      public TextView Subtitle { get; }
      public View BadgesRow { get; }
      public TextView PillTotp { get; }
      public TextView PillPasskey { get; }
      public TextView PillWarning { get; }
      public ImageButton MoreButton { get; }

      public EntryViewHolder(View itemView) : base(itemView)
      {
        Root = itemView.FindViewById(Resource.Id.entry_row_root)!;
        Icon = itemView.FindViewById<ImageView>(Resource.Id.entry_row_icon)!;
        CheckedIcon = itemView.FindViewById<ImageView>(Resource.Id.entry_row_checked)!;
        Title = itemView.FindViewById<TextView>(Resource.Id.entry_row_title)!;
        Subtitle = itemView.FindViewById<TextView>(Resource.Id.entry_row_subtitle)!;
        BadgesRow = itemView.FindViewById(Resource.Id.entry_row_badges)!;
        PillTotp = itemView.FindViewById<TextView>(Resource.Id.entry_pill_totp)!;
        PillPasskey = itemView.FindViewById<TextView>(Resource.Id.entry_pill_passkey)!;
        PillWarning = itemView.FindViewById<TextView>(Resource.Id.entry_pill_warning)!;
        MoreButton = itemView.FindViewById<ImageButton>(Resource.Id.btn_entry_row_more)!;
      }
    }
  }

  public enum ModernBrowseRowKind
  {
    Filter = 0,
    Folder = 1,
    NewFolder = 2,
    ManageTemplates = 3
  }

  public sealed class ModernCategoryRowItem
  {
    public ModernBrowseRowKind RowKind { get; set; } = ModernBrowseRowKind.Filter;
    public string? SectionHeader { get; set; }
    public string Title { get; set; } = string.Empty;
    public string? Subtitle { get; set; }
    public int Count { get; set; }
    public bool ShowCount { get; set; } = true;
    public bool HighlightDangerCount { get; set; }
    public int DrawableResId { get; set; }
    public int KeePassIconNumber { get; set; } = -1;
    public PwUuid? CustomIconUuid { get; set; }
    public PwGroup? FolderGroup { get; set; }
    public ModernFilterKind FilterKind { get; set; }
    public string? TemplateIdOrName { get; set; }
    public string? TagName { get; set; }
    public int ExtraHealthModeValue { get; set; }
  }

  public sealed class ModernCategoryAdapter : RecyclerView.Adapter
  {
    private readonly Context _context;
    private readonly List<ModernCategoryRowItem> _items = new List<ModernCategoryRowItem>();
    private Database? _db;

    public event Action<ModernCategoryRowItem>? CategoryClick;
    public event Action<PwGroup, View>? FolderMoreClick;

    public ModernCategoryAdapter(Context context)
    {
      _context = context;
    }

    public void SubmitList(Database? db, List<ModernCategoryRowItem> items)
    {
      _db = db;
      _items.Clear();
      _items.AddRange(items);
      NotifyDataSetChanged();
    }

    public override int ItemCount => _items.Count;

    public override RecyclerView.ViewHolder OnCreateViewHolder(ViewGroup parent, int viewType)
    {
      View v = LayoutInflater.From(parent.Context)!.Inflate(Resource.Layout.modern_category_row, parent, false)!;
      var holder = new CategoryViewHolder(v);
      holder.Card.Click += (sender, args) =>
      {
        int pos = holder.BindingAdapterPosition;
        if (pos >= 0 && pos < _items.Count)
          CategoryClick?.Invoke(_items[pos]);
      };
      holder.MoreButton.Click += (sender, args) =>
      {
        int pos = holder.BindingAdapterPosition;
        if (pos >= 0 && pos < _items.Count && _items[pos].FolderGroup != null)
          FolderMoreClick?.Invoke(_items[pos].FolderGroup!, holder.MoreButton);
      };
      return holder;
    }

    public override void OnBindViewHolder(RecyclerView.ViewHolder rawHolder, int position)
    {
      var holder = (CategoryViewHolder)rawHolder;
      var item = _items[position];

      if (string.IsNullOrEmpty(item.SectionHeader))
      {
        holder.Section.Visibility = ViewStates.Gone;
      }
      else
      {
        holder.Section.Visibility = ViewStates.Visible;
        holder.Section.Text = item.SectionHeader;
      }

      holder.Title.Text = item.Title;

      if (string.IsNullOrWhiteSpace(item.Subtitle))
      {
        holder.Subtitle.Visibility = ViewStates.Gone;
      }
      else
      {
        holder.Subtitle.Visibility = ViewStates.Visible;
        holder.Subtitle.Text = item.Subtitle;
      }

      if (item.ShowCount)
      {
        holder.Count.Visibility = ViewStates.Visible;
        holder.Count.Text = item.Count.ToString();
        bool isDanger = item.HighlightDangerCount && item.Count > 0;
        holder.Count.SetBackgroundResource(isDanger
            ? Resource.Drawable.modern_danger_banner_bg
            : Resource.Drawable.modern_pill_bg);
        holder.Count.SetTextColor(new Android.Graphics.Color(ContextCompat.GetColor(
            _context,
            isDanger ? Resource.Color.modern_danger : Resource.Color.modern_on_accent_soft)));
      }
      else
      {
        holder.Count.Visibility = ViewStates.Gone;
      }

      bool showMore = item.FolderGroup != null && _db?.CanWrite == true;
      holder.MoreButton.Visibility = showMore ? ViewStates.Visible : ViewStates.Gone;
      holder.Chevron.Visibility = showMore ? ViewStates.Gone : ViewStates.Visible;

      if (item.FolderGroup != null && _db != null)
      {
        holder.Icon.ClearColorFilter();
        _db.DrawableFactory.AssignDrawableTo(
            holder.Icon,
            _context,
            _db.KpDatabase,
            item.FolderGroup.IconId,
            item.FolderGroup.CustomIconUuid,
            true);
      }
      else if (_db != null && item.KeePassIconNumber >= 0 && Enum.IsDefined(typeof(PwIcon), item.KeePassIconNumber))
      {
        holder.Icon.ClearColorFilter();
        _db.DrawableFactory.AssignDrawableTo(
            holder.Icon,
            _context,
            _db.KpDatabase,
            (PwIcon)item.KeePassIconNumber,
            item.CustomIconUuid ?? PwUuid.Zero,
            false);
      }
      else
      {
        int resId = item.DrawableResId != 0 ? item.DrawableResId : Resource.Drawable.ic_modern_items_24;
        holder.Icon.SetImageResource(resId);
        int tintColorRes = (item.HighlightDangerCount && item.Count > 0)
            ? Resource.Color.modern_danger
            : Resource.Color.modern_accent_primary;
        holder.Icon.SetColorFilter(new Android.Graphics.Color(ContextCompat.GetColor(_context, tintColorRes)));
      }
    }

    private sealed class CategoryViewHolder : RecyclerView.ViewHolder
    {
      public TextView Section { get; }
      public View Card { get; }
      public ImageView Icon { get; }
      public TextView Title { get; }
      public TextView Subtitle { get; }
      public TextView Count { get; }
      public ImageButton MoreButton { get; }
      public ImageView Chevron { get; }

      public CategoryViewHolder(View itemView) : base(itemView)
      {
        Section = itemView.FindViewById<TextView>(Resource.Id.cat_row_section)!;
        Card = itemView.FindViewById(Resource.Id.cat_row_card)!;
        Icon = itemView.FindViewById<ImageView>(Resource.Id.cat_row_icon)!;
        Title = itemView.FindViewById<TextView>(Resource.Id.cat_row_title)!;
        Subtitle = itemView.FindViewById<TextView>(Resource.Id.cat_row_subtitle)!;
        Count = itemView.FindViewById<TextView>(Resource.Id.cat_row_count)!;
        MoreButton = itemView.FindViewById<ImageButton>(Resource.Id.btn_cat_row_more)!;
        Chevron = itemView.FindViewById<ImageView>(Resource.Id.cat_row_chevron)!;
      }
    }
  }

  public sealed class ModernFolderRowItem
  {
    public PwGroup? Group { get; set; }
    public ModernEntryRowItem? Entry { get; set; }
    public bool IsGroup => Group != null;
  }

  public sealed class ModernFolderAdapter : RecyclerView.Adapter
  {
    private const int ViewTypeGroup = 0;
    private const int ViewTypeEntry = 1;

    private readonly Context _context;
    private readonly List<ModernFolderRowItem> _items = new List<ModernFolderRowItem>();
    private Database? _db;
    private PwUuid? _activeEntryUuid;
    private bool _compactMode;
    private bool _maskNotes;

    public event Action<PwGroup>? FolderClick;
    public event Action<PwGroup, View>? FolderMoreClick;
    public event Action<ModernEntryRowItem, int>? EntryClick;
    public event Action<ModernEntryRowItem, int>? EntryLongClick;
    public event Action<ModernEntryRowItem, View>? EntryMoreClick;

    public ModernFolderAdapter(Context context)
    {
      _context = context;
    }

    public void SubmitList(Database? db, List<ModernFolderRowItem> items, bool compactMode, bool maskNotes, PwUuid? activeEntryUuid)
    {
      _db = db;
      _compactMode = compactMode;
      _maskNotes = maskNotes;
      _activeEntryUuid = activeEntryUuid;
      _items.Clear();
      _items.AddRange(items);
      NotifyDataSetChanged();
    }

    public override int ItemCount => _items.Count;

    public override int GetItemViewType(int position)
    {
      return _items[position].IsGroup ? ViewTypeGroup : ViewTypeEntry;
    }

    public override RecyclerView.ViewHolder OnCreateViewHolder(ViewGroup parent, int viewType)
    {
      var inflater = LayoutInflater.From(parent.Context)!;
      if (viewType == ViewTypeGroup)
      {
        View v = inflater.Inflate(Resource.Layout.modern_folder_row, parent, false)!;
        var holder = new FolderViewHolder(v);
        v.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count && _items[pos].Group != null)
            FolderClick?.Invoke(_items[pos].Group!);
        };
        holder.MoreButton.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count && _items[pos].Group != null)
            FolderMoreClick?.Invoke(_items[pos].Group!, holder.MoreButton);
        };
        return holder;
      }
      else
      {
        View v = inflater.Inflate(Resource.Layout.modern_entry_row, parent, false)!;
        var holder = new EntryInFolderViewHolder(v);
        v.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count && _items[pos].Entry != null)
            EntryClick?.Invoke(_items[pos].Entry!, pos);
        };
        v.LongClick += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count && _items[pos].Entry != null)
          {
            EntryLongClick?.Invoke(_items[pos].Entry!, pos);
            args.Handled = true;
          }
        };
        holder.MoreButton.Click += (sender, args) =>
        {
          int pos = holder.BindingAdapterPosition;
          if (pos >= 0 && pos < _items.Count && _items[pos].Entry != null)
            EntryMoreClick?.Invoke(_items[pos].Entry!, holder.MoreButton);
        };
        return holder;
      }
    }

    public override void OnBindViewHolder(RecyclerView.ViewHolder rawHolder, int position)
    {
      var row = _items[position];
      if (row.IsGroup && rawHolder is FolderViewHolder fh && row.Group != null)
      {
        var g = row.Group;
        fh.Name.Text = string.IsNullOrEmpty(g.Name) ? _context.GetString(Resource.String.root) : g.Name;
        uint folderCount = g.Groups.UCount;
        uint entryCount = g.Entries.UCount;
        fh.Counts.Text = $"{folderCount} folders · {entryCount} items";
        if (_db != null)
        {
          _db.DrawableFactory.AssignDrawableTo(fh.Icon, _context, _db.KpDatabase, g.IconId, g.CustomIconUuid, true);
        }
      }
      else if (row.Entry != null && rawHolder is EntryInFolderViewHolder eh)
      {
        var s = row.Entry.Summary;
        int vertPadDp = _compactMode ? 8 : 12;
        eh.Root.SetPadding(
            (int)Util.convertDpToPixel(12, _context),
            (int)Util.convertDpToPixel(vertPadDp, _context),
            (int)Util.convertDpToPixel(8, _context),
            (int)Util.convertDpToPixel(vertPadDp, _context));

        bool isActivePane = _activeEntryUuid != null && _activeEntryUuid.Equals(row.Entry.Entry.Uuid);
        eh.Root.SetBackgroundResource(isActivePane
            ? Resource.Drawable.modern_card_selected_bg
            : Resource.Drawable.modern_card_bg);

        eh.CheckedIcon.Visibility = ViewStates.Gone;
        eh.Icon.Visibility = ViewStates.Visible;
        if (_db != null)
        {
          _db.DrawableFactory.AssignDrawableTo(eh.Icon, _context, _db.KpDatabase, row.Entry.Entry.IconId, row.Entry.Entry.CustomIconUuid, false);
        }
        eh.Title.Text = string.IsNullOrWhiteSpace(s.Title) ? "(Untitled)" : s.Title;
        string sub = ModernVaultFilterEngine.BuildEntrySubtitle(s, showUsername: true, maskNotes: _maskNotes);
        eh.Subtitle.Visibility = string.IsNullOrWhiteSpace(sub) ? ViewStates.Gone : ViewStates.Visible;
        eh.Subtitle.Text = sub;

        eh.PillTotp.Visibility = s.HasTotp ? ViewStates.Visible : ViewStates.Gone;
        eh.PillPasskey.Visibility = s.HasPasskey ? ViewStates.Visible : ViewStates.Gone;
        if (s.IsExpired)
        {
          eh.PillWarning.Text = "Expired";
          eh.PillWarning.Visibility = ViewStates.Visible;
        }
        else if (s.IsWeak)
        {
          eh.PillWarning.Text = PasswordHealthEvaluator.QualityLabel(s.PasswordQuality);
          eh.PillWarning.Visibility = ViewStates.Visible;
        }
        else
        {
          eh.PillWarning.Visibility = ViewStates.Gone;
        }
        eh.BadgesRow.Visibility = (eh.PillTotp.Visibility == ViewStates.Visible
            || eh.PillPasskey.Visibility == ViewStates.Visible
            || eh.PillWarning.Visibility == ViewStates.Visible) ? ViewStates.Visible : ViewStates.Gone;
      }
    }

    private sealed class FolderViewHolder : RecyclerView.ViewHolder
    {
      public ImageView Icon { get; }
      public TextView Name { get; }
      public TextView Counts { get; }
      public ImageButton MoreButton { get; }

      public FolderViewHolder(View itemView) : base(itemView)
      {
        Icon = itemView.FindViewById<ImageView>(Resource.Id.folder_row_icon)!;
        Name = itemView.FindViewById<TextView>(Resource.Id.folder_row_name)!;
        Counts = itemView.FindViewById<TextView>(Resource.Id.folder_row_counts)!;
        MoreButton = itemView.FindViewById<ImageButton>(Resource.Id.btn_folder_row_more)!;
      }
    }

    private sealed class EntryInFolderViewHolder : RecyclerView.ViewHolder
    {
      public View Root { get; }
      public ImageView Icon { get; }
      public ImageView CheckedIcon { get; }
      public TextView Title { get; }
      public TextView Subtitle { get; }
      public View BadgesRow { get; }
      public TextView PillTotp { get; }
      public TextView PillPasskey { get; }
      public TextView PillWarning { get; }
      public ImageButton MoreButton { get; }

      public EntryInFolderViewHolder(View itemView) : base(itemView)
      {
        Root = itemView.FindViewById(Resource.Id.entry_row_root)!;
        Icon = itemView.FindViewById<ImageView>(Resource.Id.entry_row_icon)!;
        CheckedIcon = itemView.FindViewById<ImageView>(Resource.Id.entry_row_checked)!;
        Title = itemView.FindViewById<TextView>(Resource.Id.entry_row_title)!;
        Subtitle = itemView.FindViewById<TextView>(Resource.Id.entry_row_subtitle)!;
        BadgesRow = itemView.FindViewById(Resource.Id.entry_row_badges)!;
        PillTotp = itemView.FindViewById<TextView>(Resource.Id.entry_pill_totp)!;
        PillPasskey = itemView.FindViewById<TextView>(Resource.Id.entry_pill_passkey)!;
        PillWarning = itemView.FindViewById<TextView>(Resource.Id.entry_pill_warning)!;
        MoreButton = itemView.FindViewById<ImageButton>(Resource.Id.btn_entry_row_more)!;
      }
    }
  }
}
