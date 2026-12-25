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
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;
using Kp2aPasskey.Core;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Bridges Keepass2Android's PwDatabase / PwEntry / PwGroup / Database cache model
  /// with ModernTemplateSchema, CustomFieldOrderHelper, PasswordHealthEvaluator, and ModernVaultFilterEngine.
  /// </summary>
  public static class ModernTemplateDbAdapter
  {
    public static PwGroup? GetRecycleBinGroup(Database? db)
    {
      if (db?.KpDatabase == null || !db.KpDatabase.RecycleBinEnabled)
        return null;

      var binUuid = db.KpDatabase.RecycleBinUuid;
      if (binUuid == null || binUuid.Equals(PwUuid.Zero))
        return null;

      db.GroupsById.TryGetValue(binUuid, out var binGroup);
      return binGroup ?? db.Root?.FindGroup(binUuid, true);
    }

    public static PwGroup? GetEntryTemplatesGroup(Database? db)
    {
      if (db?.KpDatabase == null)
        return null;

      var tmplUuid = db.KpDatabase.EntryTemplatesGroup;
      if (tmplUuid == null || tmplUuid.Equals(PwUuid.Zero))
        return null;

      db.GroupsById.TryGetValue(tmplUuid, out var tmplGroup);
      tmplGroup ??= db.Root?.FindGroup(tmplUuid, true);
      if (tmplGroup != null && IsRecycled(db, tmplGroup))
        return null;

      return tmplGroup;
    }

    public static bool IsRecycled(Database? db, PwGroup? group)
    {
      if (db == null || group == null)
        return false;

      var bin = GetRecycleBinGroup(db);
      if (bin == null)
        return false;

      return group == bin || group.IsContainedIn(bin);
    }

    public static bool IsRecycled(Database? db, PwEntry? entry)
    {
      if (db == null || entry == null)
        return false;

      var bin = GetRecycleBinGroup(db);
      if (bin == null)
        return false;

      return entry.IsContainedIn(bin);
    }

    public static Dictionary<string, ModernStringValue> ToAttributeDictionary(PwEntry entry)
    {
      var dict = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal);
      foreach (var key in entry.Strings.GetKeys())
      {
        if (string.IsNullOrEmpty(key))
          continue;

        var ps = entry.Strings.Get(key);
        dict[key] = new ModernStringValue
        {
          Value = ps?.ReadString() ?? string.Empty,
          IsProtected = ps?.IsProtected ?? false
        };
      }
      return dict;
    }

    /// <summary>
    /// Extracts an entry's attribute metadata without decrypting any ProtectedString values into
    /// managed strings. Protected keys remain present with an empty Value, IsProtected = true,
    /// and HasValue = !IsEmpty so callers can inspect field presence (e.g. template/card/SSH
    /// detection) without materializing vault secrets into managed heap memory.
    /// When <paramref name="detectProtectedMultiline"/> is true (single-entry Save-as-Template),
    /// protected fields are scanned for '\n' via a transient UTF-8 buffer that is zeroed immediately.
    /// </summary>
    public static Dictionary<string, ModernStringValue> ToUnprotectedAttributeDictionary(
        PwEntry entry,
        bool detectProtectedMultiline = false)
    {
      var dict = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal);
      foreach (var key in entry.Strings.GetKeys())
      {
        if (string.IsNullOrEmpty(key))
          continue;

        var ps = entry.Strings.Get(key);
        bool isProtected = ps?.IsProtected ?? false;
        bool hasValue = ps != null && !ps.IsEmpty;
        string value = isProtected ? string.Empty : (ps?.ReadString() ?? string.Empty);
        bool isMultiline = isProtected
            ? (detectProtectedMultiline && hasValue && HasNewlineUtf8(ps))
            : value.Contains('\n');

        dict[key] = new ModernStringValue
        {
          Value = value,
          IsProtected = isProtected,
          HasValue = hasValue,
          IsMultiline = isMultiline
        };
      }
      return dict;
    }

    private static bool HasNewlineUtf8(ProtectedString? ps)
    {
      if (ps == null || ps.IsEmpty)
        return false;

      byte[] utf8 = ps.ReadUtf8();
      try
      {
        return Array.IndexOf(utf8, (byte)'\n') >= 0;
      }
      finally
      {
        Array.Clear(utf8, 0, utf8.Length);
      }
    }

    /// <summary>
    /// Reads an unprotected string field without decrypting protected values.
    /// Deliberately returns empty for standard fields (Title/UserName/URL/Notes) if the user
    /// enabled KDBX MemoryProtection on those fields, so vault-wide lists/pickers never
    /// materialize protected fields in managed memory (values remain visible when opening the entry).
    /// </summary>
    public static string ReadUnprotectedSafe(PwEntry entry, string key)
    {
      var ps = entry.Strings.Get(key);
      if (ps == null || ps.IsProtected)
        return string.Empty;

      return ps.ReadString();
    }

    public static bool IsTemplateEntry(Database? db, PwEntry? entry)
    {
      if (db == null || entry == null || IsRecycled(db, entry))
        return false;

      if (entry.Strings.Exists(ModernTemplateSchema.TemplateMarkerKey))
        return ModernTemplateSchema.IsTemplateMarkerValue(entry.Strings.ReadSafe(ModernTemplateSchema.TemplateMarkerKey));

      var templatesGroup = GetEntryTemplatesGroup(db);
      return templatesGroup != null && entry.IsContainedIn(templatesGroup);
    }

    public static PwEntry? FindTemplateEntry(Database? db, PwEntry? entry)
    {
      if (db == null || entry == null || !entry.Strings.Exists(ModernTemplateSchema.TemplateUuidKey))
        return null;

      string rawLink = entry.Strings.ReadSafe(ModernTemplateSchema.TemplateUuidKey);
      if (!ModernTemplateSchema.TryParseTemplateUuidBytes(rawLink, out byte[] bytes))
        return null;

      var uuid = new PwUuid(bytes);
      if (!db.EntriesById.TryGetValue(uuid, out var def) || def == null)
        return null;

      if (def.Strings.Exists(ModernTemplateSchema.TemplateMarkerKey))
      {
        if (ModernTemplateSchema.IsTemplateMarkerValue(def.Strings.ReadSafe(ModernTemplateSchema.TemplateMarkerKey)))
          return def;
      }

      var templatesGroup = GetEntryTemplatesGroup(db);
      if (templatesGroup != null && def.IsContainedIn(templatesGroup))
        return def;

      return null;
    }

    public static List<ModernTemplateInfo> GetTemplates(Database? db)
    {
      if (db == null)
        return ModernTemplateSchema.BuiltInTemplates();

      var dbTemplates = new List<ModernTemplateInfo>();
      foreach (var entry in db.EntriesById.Values)
      {
        if (entry == null || !IsTemplateEntry(db, entry))
          continue;

        string name = ReadUnprotectedSafe(entry, PwDefs.TitleField);
        if (string.IsNullOrWhiteSpace(name))
          name = "Untitled template";

        var attrs = ToUnprotectedAttributeDictionary(entry);
        var info = new ModernTemplateInfo
        {
          Id = entry.Uuid.ToHexString().ToUpperInvariant(),
          EntryUuidBytes = entry.Uuid.UuidBytes,
          Name = name,
          IconNumber = (int)entry.IconId,
          CustomIconUuidBytes = (entry.CustomIconUuid != null && !entry.CustomIconUuid.Equals(PwUuid.Zero))
              ? entry.CustomIconUuid.UuidBytes
              : null,
          IsBuiltIn = false,
          Fields = ModernTemplateSchema.ParseTemplateSchema(attrs)
        };
        dbTemplates.Add(info);
      }

      return ModernTemplateSchema.MergeTemplates(dbTemplates);
    }

    public static ModernTemplateDefinitionEdit? GetTemplateEdit(Database? db, string? templateId)
    {
      if (string.IsNullOrWhiteSpace(templateId))
        return null;

      string trimmed = templateId.Trim();
      if (trimmed.StartsWith(ModernTemplateSchema.BuiltInPrefix, StringComparison.Ordinal))
      {
        var builtIn = ModernTemplateSchema.FindBuiltInById(trimmed);
        if (builtIn == null)
          return null;

        // If already materialized by name in DB, return that live template's details
        if (db != null)
        {
          var liveMatch = GetTemplates(db).FirstOrDefault(t =>
              !t.IsBuiltIn && string.Equals(t.Name, builtIn.Name, StringComparison.OrdinalIgnoreCase));
          if (liveMatch != null && liveMatch.EntryUuidBytes != null)
            return GetTemplateEdit(db, ModernTemplateSchema.ToUppercaseHexUuid(liveMatch.EntryUuidBytes));
        }

        return new ModernTemplateDefinitionEdit
        {
          Name = builtIn.Name,
          IconNumber = builtIn.IconNumber,
          CustomIconUuidBytes = builtIn.CustomIconUuidBytes,
          Notes = string.Empty,
          Fields = builtIn.Fields.Select(CloneField).ToList()
        };
      }

      if (db == null || !ModernTemplateSchema.TryParseTemplateUuidBytes(trimmed, out byte[] bytes))
        return null;

      var uuid = new PwUuid(bytes);
      if (!db.EntriesById.TryGetValue(uuid, out var entry) || entry == null || !IsTemplateEntry(db, entry))
        return null;

      // Single template opened explicitly for editing: load full attributes so protected default values are preserved on save.
      var attrs = ToAttributeDictionary(entry);
      return new ModernTemplateDefinitionEdit
      {
        Name = entry.Strings.ReadSafe(PwDefs.TitleField),
        IconNumber = (int)entry.IconId,
        CustomIconUuidBytes = (entry.CustomIconUuid != null && !entry.CustomIconUuid.Equals(PwUuid.Zero))
            ? entry.CustomIconUuid.UuidBytes
            : null,
        Notes = entry.Strings.ReadSafe(PwDefs.NotesField),
        Fields = ModernTemplateSchema.ParseTemplateSchema(attrs)
      };
    }

    public static PwGroup EnsureTemplatesGroup(Database db, IKp2aApp app, string groupName = "Templates")
    {
      var existing = GetEntryTemplatesGroup(db);
      if (existing != null)
        return existing;

      var bin = GetRecycleBinGroup(db);
      foreach (var child in db.Root.Groups)
      {
        if (child == null || child == bin || IsRecycled(db, child))
          continue;

        if (string.Equals(child.Name, groupName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(child.Name, "Templates", StringComparison.OrdinalIgnoreCase))
        {
          db.KpDatabase.EntryTemplatesGroup = child.Uuid;
          db.KpDatabase.EntryTemplatesGroupChanged = DateTime.UtcNow;
          app.DirtyGroups.Add(db.Root);
          return child;
        }
      }

      var templateGroup = new PwGroup(true, true, groupName, PwIcon.Folder)
      {
        EnableSearching = false,
        EnableAutoType = false
      };

      db.Root.AddGroup(templateGroup, true);
      db.KpDatabase.EntryTemplatesGroup = templateGroup.Uuid;
      db.KpDatabase.EntryTemplatesGroupChanged = DateTime.UtcNow;

      // Register in Database caches and mark Root dirty so UI immediately sees the group
      db.GroupsById[templateGroup.Uuid] = templateGroup;
      db.Elements.Add(templateGroup);
      app.DirtyGroups.Add(db.Root);
      app.DirtyGroups.Add(templateGroup);

      return templateGroup;
    }

    public static bool WriteTemplateEntry(
        Database db,
        PwEntry entry,
        ModernTemplateDefinitionEdit edit,
        out string? error)
    {
      if (!ModernTemplateSchema.SerializeTemplateAttributes(
          edit,
          out var attrs,
          out error,
          protectTitle: db.KpDatabase.MemoryProtection.ProtectTitle,
          protectUserName: db.KpDatabase.MemoryProtection.ProtectUserName,
          protectPassword: db.KpDatabase.MemoryProtection.ProtectPassword,
          protectUrl: db.KpDatabase.MemoryProtection.ProtectUrl,
          protectNotes: db.KpDatabase.MemoryProtection.ProtectNotes))
      {
        return false;
      }

      entry.IconId = Enum.IsDefined(typeof(PwIcon), edit.IconNumber) ? (PwIcon)edit.IconNumber : PwIcon.Key;
      entry.CustomIconUuid = (edit.CustomIconUuidBytes != null && edit.CustomIconUuidBytes.Length == 16)
          ? new PwUuid(edit.CustomIconUuidBytes)
          : PwUuid.Zero;

      // Remove stale template and non-reserved custom keys before rewriting
      var existingKeys = entry.Strings.GetKeys().ToList();
      foreach (string k in existingKeys)
      {
        if (k == PwDefs.TitleField || k == PwDefs.NotesField)
          continue;

        if (k.StartsWith(ModernTemplateSchema.TemplatePrefix, StringComparison.Ordinal)
            || (!k.StartsWith("_", StringComparison.Ordinal)
                && !ModernTemplateSchema.IsTotpAttributeKey(k)
                && !ModernTemplateSchema.IsPasskeyAttributeKey(k)))
        {
          entry.Strings.Remove(k);
        }
      }

      foreach (var kv in attrs)
        entry.Strings.Set(kv.Key, new ProtectedString(kv.Value.IsProtected, kv.Value.Value));

      entry.Touch(true, false);
      return true;
    }

    public static PwEntry? CreateTemplateEntryInMemory(
        Database db,
        IKp2aApp app,
        ModernTemplateDefinitionEdit edit,
        out string? error)
    {
      var entry = new PwEntry(true, true);
      if (!WriteTemplateEntry(db, entry, edit, out error))
        return null;

      var group = EnsureTemplatesGroup(db, app);
      group.AddEntry(entry, true);
      db.EntriesById[entry.Uuid] = entry;
      db.Elements.Add(entry);
      app.DirtyGroups.Add(group);
      return entry;
    }

    /// <summary>
    /// Lazily materializes one of KeePassXC's built-in templates into the database's Templates group
    /// without persisting yet (call SaveDb / AddEntry / UpdateEntry afterward).
    /// </summary>
    public static PwEntry? MaterializeBuiltInTemplateInMemory(
        Database db,
        IKp2aApp app,
        string builtInId,
        out string? error)
    {
      error = null;
      var builtIn = ModernTemplateSchema.FindBuiltInById(builtInId);
      if (builtIn == null)
      {
        error = "Built-in template not found.";
        return null;
      }

      // Reuse existing DB template with same name if present
      foreach (var candidate in db.EntriesById.Values)
      {
        if (candidate != null && IsTemplateEntry(db, candidate)
            && string.Equals(candidate.Strings.ReadSafe(PwDefs.TitleField), builtIn.Name, StringComparison.OrdinalIgnoreCase))
        {
          return candidate;
        }
      }

      var edit = new ModernTemplateDefinitionEdit
      {
        Name = builtIn.Name,
        IconNumber = builtIn.IconNumber,
        CustomIconUuidBytes = builtIn.CustomIconUuidBytes,
        Notes = string.Empty,
        Fields = builtIn.Fields.Select(CloneField).ToList()
      };

      return CreateTemplateEntryInMemory(db, app, edit, out error);
    }

    public static ModernTemplateDefinitionEdit? BuildTemplateEditFromEntry(Database db, PwEntry? entry)
    {
      if (db == null || entry == null || IsRecycled(db, entry))
        return null;

      if (IsTemplateEntry(db, entry))
        return GetTemplateEdit(db, entry.Uuid.ToHexString());

      var attrs = ToUnprotectedAttributeDictionary(entry, detectProtectedMultiline: true);
      var templateDef = FindTemplateEntry(db, entry);
      var schema = templateDef != null ? ModernTemplateSchema.ParseTemplateSchema(ToUnprotectedAttributeDictionary(templateDef)) : null;
      string? customOrder = entry.CustomData.Get(ModernTemplateSchema.CustomFieldOrderKey);

      return ModernTemplateSchema.BuildTemplateEditFromEntry(
          ReadUnprotectedSafe(entry, PwDefs.TitleField),
          (int)entry.IconId,
          (entry.CustomIconUuid != null && !entry.CustomIconUuid.Equals(PwUuid.Zero)) ? entry.CustomIconUuid.UuidBytes : null,
          attrs,
          schema,
          customOrder);
    }

    public static void SetCustomFieldOrder(PwEntry entry, IReadOnlyList<string> orderedCustomKeys)
    {
      string? serialized = CustomFieldOrderHelper.SerializeOrder(orderedCustomKeys);
      if (string.IsNullOrEmpty(serialized))
      {
        entry.CustomData.Remove(ModernTemplateSchema.CustomFieldOrderKey);
      }
      else
      {
        entry.CustomData.Set(ModernTemplateSchema.CustomFieldOrderKey, serialized);
      }
    }

    public static KeeAgentSettingsInfo ParseKeeAgentSettings(PwEntry? entry)
    {
      if (entry == null)
        return new KeeAgentSettingsInfo();

      foreach (var kvp in entry.Binaries)
      {
        if (!ModernSshKeyHelper.IsKeeAgentSettingsName(kvp.Key) || kvp.Value == null)
          continue;

        byte[] raw = kvp.Value.ReadData();
        try
        {
          return ModernSshKeyHelper.ParseKeeAgentSettings(raw);
        }
        finally
        {
          MemUtil.ZeroByteArray(raw);
        }
      }

      return new KeeAgentSettingsInfo();
    }

    public static ModernVaultEntrySummary BuildEntrySummary(
        Database db,
        PwEntry entry,
        bool evaluatePasswordStrength = false)
    {
      var attrs = ToUnprotectedAttributeDictionary(entry);
      var templateEntry = FindTemplateEntry(db, entry);
      bool isTemplateDef = IsTemplateEntry(db, entry);
      bool isRecycled = IsRecycled(db, entry);
      bool isExpired = entry.Expires && entry.ExpiryTime.ToUniversalTime() <= DateTime.UtcNow;

      bool hasTotp = entry.Strings.GetKeys().Any(ModernTemplateSchema.IsTotpAttributeKey);
      bool hasPasskey = !string.IsNullOrEmpty(PasskeyStorage.GetCredentialIdField(entry));

      var binaryKeys = entry.Binaries.Select(b => b.Key).ToList();
      string? templateId = templateEntry != null ? templateEntry.Uuid.ToHexString().ToUpperInvariant() : null;
      string? templateName = templateEntry != null ? ReadUnprotectedSafe(templateEntry, PwDefs.TitleField) : null;

      bool isSshKey = !isTemplateDef && ModernSshKeyHelper.IsSshKeyEntry(attrs, templateName, binaryKeys);
      if (isSshKey && string.IsNullOrEmpty(templateId) && string.IsNullOrEmpty(templateName))
      {
        templateId = ModernTemplateSchema.BuiltInSshKeyId;
        templateName = ModernSshKeyHelper.SshKeyTemplateTitle;
      }

      var passwordQuality = PasswordQuality.Empty;
      if (evaluatePasswordStrength && !isTemplateDef && !isRecycled)
      {
        var pwdProtected = entry.Strings.Get(PwDefs.PasswordField);
        if (pwdProtected != null && !pwdProtected.IsEmpty)
        {
          byte[] pwdUtf8 = pwdProtected.ReadUtf8();
          try
          {
            if (pwdUtf8.Length > 0)
              passwordQuality = PasswordHealthEvaluator.EvaluateCachedUtf8(pwdUtf8).Quality;
          }
          finally
          {
            Array.Clear(pwdUtf8, 0, pwdUtf8.Length);
          }
        }
      }

      return new ModernVaultEntrySummary
      {
        UuidHex = entry.Uuid.ToHexString().ToUpperInvariant(),
        GroupUuidHex = entry.ParentGroup != null ? entry.ParentGroup.Uuid.ToHexString().ToUpperInvariant() : string.Empty,
        GroupName = entry.ParentGroup?.Name ?? string.Empty,
        Title = ReadUnprotectedSafe(entry, PwDefs.TitleField),
        Username = ReadUnprotectedSafe(entry, PwDefs.UserNameField),
        Url = ReadUnprotectedSafe(entry, PwDefs.UrlField),
        Notes = ReadUnprotectedSafe(entry, PwDefs.NotesField),
        TemplateId = templateId,
        TemplateName = templateName,
        IsTemplateDefinition = isTemplateDef,
        IsRecycled = isRecycled,
        IsExpired = isExpired,
        HasTotp = hasTotp,
        HasPasskey = hasPasskey,
        HasAttachments = entry.Binaries.UCount > 0,
        IsSshKey = isSshKey,
        PasswordQuality = passwordQuality,
        Tags = new List<string>(entry.Tags),
        Attributes = attrs,
        CreationTimeUtc = entry.CreationTime.ToUniversalTime(),
        LastModificationTimeUtc = entry.LastModificationTime.ToUniversalTime()
      };
    }

    private static ModernTemplateField CloneField(ModernTemplateField src)
    {
      return new ModernTemplateField
      {
        Key = src.Key,
        Label = src.Label,
        FieldType = src.FieldType,
        IsProtected = src.IsProtected,
        IsCustom = src.IsCustom,
        Position = src.Position,
        DefaultValue = src.DefaultValue
      };
    }
  }
}
