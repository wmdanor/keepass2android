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
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics;
using Android.OS;
using Android.Runtime;
using Android.Views;
using Android.Widget;
using AndroidX.Core.Content;
using Google.Android.Material.Dialog;
using KeePassLib;
using KeePassLib.Utility;
using keepass2android.modern.Core;
using keepass2android.Utils;
using keepass2android.views;

namespace keepass2android.modern
{
  [Activity(
      Label = AppNames.AppName,
      ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden,
      Theme = "@style/Kp2aTheme_BlueNoActionBar",
      WindowSoftInputMode = SoftInput.AdjustResize)]
  public class ModernTemplateEditorActivity : LockCloseActivity, IProgressUiProvider
  {
    private const string ExtraTemplateId = "modern_tmpl_id";
    private const string ExtraSourceEntryUuid = "modern_tmpl_source_entry";
    private const string ExtraDuplicatePrefix = "modern_tmpl_duplicate";

    private static readonly ModernFieldType[] SelectableTypes =
    {
      ModernFieldType.Inline,
      ModernFieldType.ProtectedInline,
      ModernFieldType.Multiline,
      ModernFieldType.ProtectedMultiline,
      ModernFieldType.Url,
      ModernFieldType.Date
    };

    private static readonly string[] TypeDisplayLabels =
    {
      "Text",
      "Protected",
      "Multiline",
      "Protected Multiline",
      "URL",
      "Date"
    };

    private ActivityDesign _activityDesign;
    private bool _holdsReadLock;
    private PwEntry? _existingTemplateEntry;
    private PwIcon _selectedIcon = PwIcon.Key;
    private PwUuid _selectedCustomIconUuid = PwUuid.Zero;
    private readonly List<EditableFieldRow> _rows = new List<EditableFieldRow>();

    private EditText _nameInput = null!;
    private EditText _notesInput = null!;
    private ImageButton _iconBtn = null!;
    private LinearLayout _fieldsContainer = null!;
    private Button _deleteBtn = null!;

    private sealed class EditableFieldRow
    {
      public ModernTemplateField Field { get; set; } = new ModernTemplateField();
      public View? RowView { get; set; }
      public EditText? LabelEdit { get; set; }
      public EditText? DefaultEdit { get; set; }
      public Spinner? TypeSpinner { get; set; }
    }

    public ModernTemplateEditorActivity()
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected ModernTemplateEditorActivity(IntPtr javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
      _activityDesign = new ActivityDesign(this);
    }

    protected override View? SnackbarAnchorView => FindViewById(Resource.Id.main_content);
    public IProgressUi? ProgressUi => FindViewById<BackgroundOperationContainer>(Resource.Id.background_ops_container);

    public static void LaunchNew(Activity act)
    {
      var i = new Intent(act, typeof(ModernTemplateEditorActivity));
      act.StartActivityForResult(i, 0);
    }

    public static void LaunchEdit(Activity act, string templateId, bool duplicate = false)
    {
      var i = new Intent(act, typeof(ModernTemplateEditorActivity));
      i.PutExtra(ExtraTemplateId, templateId);
      i.PutExtra(ExtraDuplicatePrefix, duplicate);
      act.StartActivityForResult(i, 0);
    }

    public static void LaunchFromEntry(Activity act, PwEntry sourceEntry)
    {
      var i = new Intent(act, typeof(ModernTemplateEditorActivity));
      i.PutExtra(ExtraSourceEntryUuid, sourceEntry.Uuid.ToHexString());
      act.StartActivityForResult(i, 0);
    }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
      if (App.Kp2a.DatabasesBackgroundModificationLock.TryEnterReadLock(TimeSpan.FromSeconds(5)))
      {
        _holdsReadLock = true;
      }
      else
      {
        App.Kp2a.ShowMessage(this, GetString(Resource.String.failed_to_access_database), MessageSeverity.Error);
        Finish();
        return;
      }

      _activityDesign.ApplyTheme();
      base.OnCreate(savedInstanceState);
      SetContentView(Resource.Layout.modern_template_editor);
      var tmplTopBar = FindViewById(Resource.Id.modern_tmpl_edit_top_bar);
      if (tmplTopBar != null)
        Util.InsetListener.ForTopElement(tmplTopBar).Apply();
      var tmplScroll = FindViewById(Resource.Id.tmpl_editor_scroll);
      if (tmplScroll != null)
        Util.InsetListener.ForBottomElement(tmplScroll).Apply();
      Util.SetNoPersonalizedLearning(FindViewById(Resource.Id.main_content));

      var db = App.Kp2a.CurrentDb;
      if (db == null || !App.Kp2a.DatabaseIsUnlocked || !db.CanWrite)
      {
        Finish();
        return;
      }

      _nameInput = FindViewById<EditText>(Resource.Id.tmpl_edit_name)!;
      _notesInput = FindViewById<EditText>(Resource.Id.tmpl_edit_notes)!;
      _iconBtn = FindViewById<ImageButton>(Resource.Id.tmpl_edit_icon_btn)!;
      _fieldsContainer = FindViewById<LinearLayout>(Resource.Id.tmpl_edit_fields_container)!;
      _deleteBtn = FindViewById<Button>(Resource.Id.btn_tmpl_delete)!;

      var titleBar = FindViewById<TextView>(Resource.Id.tmpl_editor_title)!;
      FindViewById<ImageButton>(Resource.Id.btn_tmpl_edit_cancel)!.Click += (s, e) => Finish();
      FindViewById<Button>(Resource.Id.btn_tmpl_edit_save)!.Click += (s, e) => SaveTemplate();
      _iconBtn.Click += (s, e) => IconPickerActivity.Launch(this);

      FindViewById<Button>(Resource.Id.btn_tmpl_add_field)!.Click += (s, e) =>
      {
        SyncRowsFromUi();
        _rows.Add(new EditableFieldRow
        {
          Field = new ModernTemplateField
          {
            Key = string.Empty,
            Label = string.Empty,
            FieldType = ModernFieldType.Inline,
            IsProtected = false,
            IsCustom = true,
            Position = _rows.Count
          }
        });
        RebuildFieldRows();
      };

      FindViewById<Button>(Resource.Id.btn_tmpl_add_divider)!.Click += (s, e) =>
      {
        SyncRowsFromUi();
        _rows.Add(new EditableFieldRow
        {
          Field = new ModernTemplateField
          {
            Key = string.Empty,
            Label = "Section",
            FieldType = ModernFieldType.Divider,
            IsProtected = false,
            IsCustom = true,
            Position = _rows.Count
          }
        });
        RebuildFieldRows();
      };

      ModernTemplateDefinitionEdit? initialEdit = null;
      string? tmplId = Intent?.GetStringExtra(ExtraTemplateId);
      string? sourceUuidHex = Intent?.GetStringExtra(ExtraSourceEntryUuid);
      bool duplicate = Intent?.GetBooleanExtra(ExtraDuplicatePrefix, false) ?? false;

      if (!string.IsNullOrEmpty(sourceUuidHex))
      {
        var uuid = new PwUuid(MemUtil.HexStringToByteArray(sourceUuidHex));
        if (db.EntriesById.TryGetValue(uuid, out var srcEntry) && srcEntry != null)
          initialEdit = ModernTemplateDbAdapter.BuildTemplateEditFromEntry(db, srcEntry);
      }
      else if (!string.IsNullOrEmpty(tmplId))
      {
        initialEdit = ModernTemplateDbAdapter.GetTemplateEdit(db, tmplId);
        if (!duplicate
            && !tmplId.StartsWith(ModernTemplateSchema.BuiltInPrefix, StringComparison.Ordinal)
            && ModernTemplateSchema.TryParseTemplateUuidBytes(tmplId, out byte[] rawBytes))
        {
          var uuid = new PwUuid(rawBytes);
          if (db.EntriesById.TryGetValue(uuid, out var existing) && ModernTemplateDbAdapter.IsTemplateEntry(db, existing))
            _existingTemplateEntry = existing;
        }
        else if (!duplicate
            && tmplId.StartsWith(ModernTemplateSchema.BuiltInPrefix, StringComparison.Ordinal)
            && initialEdit != null)
        {
          // If already materialized in DB with matching name, bind _existingTemplateEntry
          var live = ModernTemplateDbAdapter.GetTemplates(db).FirstOrDefault(t =>
              !t.IsBuiltIn && string.Equals(t.Name, initialEdit.Name, StringComparison.OrdinalIgnoreCase));
          if (live?.EntryUuidBytes != null && db.EntriesById.TryGetValue(new PwUuid(live.EntryUuidBytes), out var matEntry))
            _existingTemplateEntry = matEntry;
        }

        if (duplicate && initialEdit != null)
          initialEdit.Name = initialEdit.Name + " Copy";
      }

      if (initialEdit == null)
      {
        titleBar.SetText(Resource.String.modern_template_new_title);
        initialEdit = new ModernTemplateDefinitionEdit
        {
          Name = string.Empty,
          IconNumber = (int)PwIcon.Key,
          Fields = new List<ModernTemplateField>
          {
            new() { Key = PwDefs.UserNameField, Label = "Username", FieldType = ModernFieldType.Inline, IsCustom = false, Position = 0 },
            new() { Key = PwDefs.PasswordField, Label = "Password", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = false, Position = 1 }
          }
        };
      }
      else
      {
        titleBar.SetText(_existingTemplateEntry != null ? Resource.String.modern_template_editor_title : Resource.String.modern_template_new_title);
      }

      _selectedIcon = Enum.IsDefined(typeof(PwIcon), initialEdit.IconNumber) ? (PwIcon)initialEdit.IconNumber : PwIcon.Key;
      _selectedCustomIconUuid = (initialEdit.CustomIconUuidBytes != null && initialEdit.CustomIconUuidBytes.Length == 16)
          ? new PwUuid(initialEdit.CustomIconUuidBytes)
          : PwUuid.Zero;
      _nameInput.Text = initialEdit.Name;
      _notesInput.Text = initialEdit.Notes;

      foreach (var f in initialEdit.Fields)
        _rows.Add(new EditableFieldRow { Field = CloneField(f) });

      UpdateIconView(db);
      RebuildFieldRows();

      if (_existingTemplateEntry != null)
      {
        _deleteBtn.Visibility = ViewStates.Visible;
        _deleteBtn.Click += (s, e) => ConfirmDeleteTemplate();
      }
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
    }

    protected override void OnPause()
    {
      App.Kp2a.MessagePresenter = new NonePresenter();
      base.OnPause();
    }

    protected override void OnDestroy()
    {
      base.OnDestroy();
      if (_holdsReadLock)
      {
        _holdsReadLock = false;
        App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
      }
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
      base.OnActivityResult(requestCode, resultCode, data);
      if (resultCode == (Result)EntryEditActivity.ResultOkIconPicker && data?.Extras != null)
      {
        _selectedIcon = (PwIcon)data.Extras.GetInt(IconPickerActivity.KeyIconId, (int)PwIcon.Key);
        string? customHex = data.Extras.GetString(IconPickerActivity.KeyCustomIconId);
        _selectedCustomIconUuid = !string.IsNullOrEmpty(customHex)
            ? new PwUuid(MemUtil.HexStringToByteArray(customHex))
            : PwUuid.Zero;
        if (App.Kp2a.CurrentDb != null)
          UpdateIconView(App.Kp2a.CurrentDb);
      }
    }

    private void UpdateIconView(Database db)
    {
      ModernUiWidgets.AssignVaultIcon(_iconBtn, this, db, _selectedIcon, _selectedCustomIconUuid, false);
    }

    private void SyncRowsFromUi()
    {
      for (int i = 0; i < _rows.Count; i++)
      {
        var r = _rows[i];
        if (r.LabelEdit != null)
        {
          string txt = r.LabelEdit.Text?.Trim() ?? string.Empty;
          r.Field.Label = txt;
          if (r.Field.FieldType != ModernFieldType.Divider && r.Field.IsCustom)
            r.Field.Key = txt;
        }
        if (r.DefaultEdit != null)
          r.Field.DefaultValue = r.DefaultEdit.Text ?? string.Empty;
        if (r.TypeSpinner != null && r.Field.FieldType != ModernFieldType.Divider)
        {
          int pos = Math.Clamp(r.TypeSpinner.SelectedItemPosition, 0, SelectableTypes.Length - 1);
          r.Field.FieldType = SelectableTypes[pos];
          r.Field.IsProtected = ModernTemplateSchema.IsProtectedFieldType(r.Field.FieldType)
              || r.Field.Key == PwDefs.PasswordField;
        }
        r.Field.Position = i;
      }
    }

    private void RebuildFieldRows()
    {
      _fieldsContainer.RemoveAllViews();
      for (int idx = 0; idx < _rows.Count; idx++)
      {
        int rowIdx = idx;
        var rowModel = _rows[idx];
        var box = new LinearLayout(this) { Orientation = Orientation.Vertical };
        box.SetBackgroundResource(Resource.Drawable.modern_search_bar_bg);
        int pad = Dp(10);
        box.SetPadding(pad, pad, pad, pad);

        bool isDivider = rowModel.Field.FieldType == ModernFieldType.Divider;

        // Top controls: label + Up/Down/Delete
        var headerRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
        headerRow.SetGravity(GravityFlags.CenterVertical);

        var labelEdit = ModernUiWidgets.CreateInputBox(
            this,
            rowModel.Field.Label,
            GetString(isDivider ? Resource.String.modern_add_divider : Resource.String.modern_field_label_hint),
            textSizeSp: 14f,
            onAltSurface: true);
        ModernUiWidgets.SetImeAction(labelEdit, Android.Views.InputMethods.ImeAction.Next);
        rowModel.LabelEdit = labelEdit;
        headerRow.AddView(labelEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

        var upBtn = CreateCompactBtn(GetString(Resource.String.modern_move_up), danger: false);
        upBtn.Enabled = rowIdx > 0;
        upBtn.Alpha = upBtn.Enabled ? 1.0f : 0.4f;
        upBtn.Click += (s, e) =>
        {
          if (rowIdx > 0)
          {
            SyncRowsFromUi();
            (_rows[rowIdx - 1], _rows[rowIdx]) = (_rows[rowIdx], _rows[rowIdx - 1]);
            RebuildFieldRows();
          }
        };
        headerRow.AddView(upBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        var downBtn = CreateCompactBtn(GetString(Resource.String.modern_move_down), danger: false);
        downBtn.Enabled = rowIdx < _rows.Count - 1;
        downBtn.Alpha = downBtn.Enabled ? 1.0f : 0.4f;
        downBtn.Click += (s, e) =>
        {
          if (rowIdx < _rows.Count - 1)
          {
            SyncRowsFromUi();
            (_rows[rowIdx + 1], _rows[rowIdx]) = (_rows[rowIdx], _rows[rowIdx + 1]);
            RebuildFieldRows();
          }
        };
        headerRow.AddView(downBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        var delBtn = CreateCompactBtn("✕", danger: true);
        delBtn.Click += (s, e) =>
        {
          SyncRowsFromUi();
          _rows.RemoveAt(rowIdx);
          RebuildFieldRows();
        };
        headerRow.AddView(delBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WrapContent, ViewGroup.LayoutParams.WrapContent) { MarginStart = Dp(4) });

        box.AddView(headerRow);

        if (!isDivider)
        {
          var subRow = new LinearLayout(this) { Orientation = Orientation.Horizontal };
          subRow.SetGravity(GravityFlags.CenterVertical);
          subRow.SetPadding(0, Dp(8), 0, 0);

          var spinner = new Spinner(this);
          int typeIdx = Array.IndexOf(SelectableTypes, rowModel.Field.FieldType);
          ModernUiWidgets.StyleSpinner(this, spinner, TypeDisplayLabels, typeIdx >= 0 ? typeIdx : 0);
          rowModel.TypeSpinner = spinner;
          subRow.AddView(spinner, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f));

          var defEdit = ModernUiWidgets.CreateInputBox(
              this,
              rowModel.Field.DefaultValue,
              GetString(Resource.String.modern_field_default_hint),
              textSizeSp: 13f,
              onAltSurface: true);
          rowModel.DefaultEdit = defEdit;
          subRow.AddView(defEdit, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WrapContent, 1f) { MarginStart = Dp(6) });

          box.AddView(subRow);
        }

        rowModel.RowView = box;
        _fieldsContainer.AddView(box, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, ViewGroup.LayoutParams.WrapContent)
        {
          BottomMargin = Dp(8)
        });
      }
    }

    private void SaveTemplate()
    {
      var db = App.Kp2a.CurrentDb;
      if (db == null || !db.CanWrite)
        return;

      SyncRowsFromUi();

      var edit = new ModernTemplateDefinitionEdit
      {
        Name = _nameInput.Text?.Trim() ?? string.Empty,
        IconNumber = (int)_selectedIcon,
        CustomIconUuidBytes = (_selectedCustomIconUuid != null && !_selectedCustomIconUuid.Equals(PwUuid.Zero))
            ? _selectedCustomIconUuid.UuidBytes
            : null,
        Notes = _notesInput.Text ?? string.Empty,
        Fields = _rows.Select(r => CloneField(r.Field)).ToList()
      };

      var doneHandler = new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (success, message, context) =>
      {
        if (success)
        {
          if (context is Activity act)
          {
            act.SetResult(KeePass.ExitRefreshTitle);
            act.Finish();
          }
        }
        else
        {
          OnOperationFinishedHandler.DisplayMessage(context, message, true);
        }
      });

      if (_existingTemplateEntry != null)
      {
        PwEntry initial;
        string? error = null;
        bool writeOk;
        App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
        try
        {
          lock (App.Kp2a.LiveDatabaseEditLock)
          {
            initial = _existingTemplateEntry.CloneDeep();
            _existingTemplateEntry.History = _existingTemplateEntry.History.CloneDeep();
            _existingTemplateEntry.CreateBackup(null);

            writeOk = ModernTemplateDbAdapter.WriteTemplateEntry(db, _existingTemplateEntry, edit, out error);
            if (!writeOk)
              _existingTemplateEntry.RestoreFromBackup(0, db.KpDatabase);
            else
              _existingTemplateEntry.MaintainBackups(db.KpDatabase);
          }
        }
        finally
        {
          App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
        }

        if (!writeOk)
        {
          App.Kp2a.ShowMessage(this, error ?? "Invalid template definition", MessageSeverity.Error);
          return;
        }

        var update = new UpdateEntry(App.Kp2a, initial, _existingTemplateEntry, doneHandler);
        new BlockingOperationStarter(App.Kp2a, update).Run();
      }
      else
      {
        var newEntry = new PwEntry(true, true);
        if (!ModernTemplateDbAdapter.WriteTemplateEntry(db, newEntry, edit, out string? error))
        {
          App.Kp2a.ShowMessage(this, error ?? "Invalid template definition", MessageSeverity.Error);
          return;
        }

        PwGroup templatesGroup;
        App.Kp2a.DatabasesBackgroundModificationLock.EnterReadLock();
        try
        {
          lock (App.Kp2a.LiveDatabaseEditLock)
          {
            templatesGroup = ModernTemplateDbAdapter.EnsureTemplatesGroup(db, App.Kp2a);
          }
        }
        finally
        {
          App.Kp2a.DatabasesBackgroundModificationLock.ExitReadLock();
        }
        var addTask = AddEntry.GetInstance(App.Kp2a, newEntry, templatesGroup, doneHandler, db);
        new BlockingOperationStarter(App.Kp2a, addTask).Run();
      }
    }

    private void ConfirmDeleteTemplate()
    {
      if (_existingTemplateEntry == null)
        return;

      new MaterialAlertDialogBuilder(this)
          .SetTitle(Resource.String.modern_delete_template)
          .SetMessage(Resource.String.modern_delete_template_confirm)
          .SetPositiveButton(Android.Resource.String.Yes, (s, e) =>
          {
            new DeleteEntry(App.Kp2a, _existingTemplateEntry, new ActionInContextInstanceOnOperationFinished(ContextInstanceId, App.Kp2a, (ok, msg, ctx) =>
            {
              if (ok && ctx is Activity act)
              {
                act.SetResult(KeePass.ExitRefreshTitle);
                act.Finish();
              }
            })).Start();
          })
          .SetNegativeButton(Android.Resource.String.No, (s, e) => { })
          .Show();
    }

    private Button CreateCompactBtn(string text, bool danger) =>
        ModernUiWidgets.CreateButton(
            this,
            text,
            danger ? ModernButtonVariant.Danger : ModernButtonVariant.Outlined,
            textSizeSp: 11f,
            minHeightDp: 34,
            horizPadDp: 9);

    private static ModernTemplateField CloneField(ModernTemplateField src) => new ModernTemplateField
    {
      Key = src.Key,
      Label = src.Label,
      FieldType = src.FieldType,
      IsProtected = src.IsProtected,
      IsCustom = src.IsCustom,
      Position = src.Position,
      DefaultValue = src.DefaultValue
    };

    private Color ColorToken(int res) => new Color(ContextCompat.GetColor(this, res));
    private int Dp(int dp) => (int)Util.convertDpToPixel(dp, this);
  }
}
