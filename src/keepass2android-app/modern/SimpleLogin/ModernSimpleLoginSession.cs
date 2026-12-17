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
#if !NoNet

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Android.App;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;
using Kp2aSimpleLogin;
using keepass2android.database.edit;

namespace keepass2android.modern.SimpleLogin
{
  /// <summary>
  /// Bridges unlocked KDBX vault state with Kp2aSimpleLogin:
  /// - Reads API keys on-demand from Database.EntriesById (never SharedPreferences/Intent/logs)
  /// - Stores only non-secret vault settings (Entry-UUID + field name + defaults) in PwDatabase.CustomData
  /// - Holds transient mailbox/domain caches that are wiped immediately on App.Kp2a.Lock(...)
  /// </summary>
  public static class ModernSimpleLoginSession
  {
    private sealed class CachedAccountData
    {
      public string VaultKey = string.Empty;
      public string InstanceUrl = string.Empty;
      public List<SimpleLoginMailbox>? Mailboxes;
      public List<SimpleLoginDomain>? Domains;
    }

    private static readonly object CacheLock = new object();
    private static CachedAccountData? _cache;

    /// <summary>
    /// Wipes all transient in-memory SimpleLogin caches (called on vault lock / QuickLock).
    /// </summary>
    public static void ClearCache()
    {
      lock (CacheLock)
      {
        _cache = null;
      }
    }

    public static SimpleLoginVaultConfig ReadConfig(Database db)
    {
      return SimpleLoginMetadata.ReadConfig(k => db.KpDatabase.CustomData.Get(k));
    }

    public static void SaveConfig(Activity activity, Database db, SimpleLoginVaultConfig cfg, Action<bool, string?>? onFinished = null)
    {
      SimpleLoginMetadata.WriteConfig(cfg, (key, value) =>
      {
        if (value == null)
          db.KpDatabase.CustomData.Remove(key);
        else
          db.KpDatabase.CustomData.Set(key, value);
      });

      ClearCache();

      var save = new SaveDb(App.Kp2a, db, new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
      {
        activity.RunOnUiThread(() => onFinished?.Invoke(success, msg));
      }));
      new BlockingOperationStarter(App.Kp2a, save).Run();
    }

    public static PwEntry? FindCredentialEntry(Database db, SimpleLoginVaultConfig cfg)
    {
      if (string.IsNullOrWhiteSpace(cfg.CredentialEntryUuid))
        return null;

      string normalized = SimpleLoginMetadata.NormalizeUuidHex(cfg.CredentialEntryUuid);
      if (normalized.Length != 32)
        return null;

      try
      {
        var uuid = new PwUuid(MemUtil.HexStringToByteArray(normalized));
        return db.EntriesById.TryGetValue(uuid, out var entry) ? entry : null;
      }
      catch
      {
        return null;
      }
    }

    public static string ResolveInstanceUrl(Database db, SimpleLoginVaultConfig cfg)
    {
      if (!string.IsNullOrWhiteSpace(cfg.InstanceUrlOverride)
          && SimpleLoginUrlValidator.TryValidateInstanceUrl(cfg.InstanceUrlOverride, out var overrideUri, out _)
          && overrideUri != null)
      {
        return overrideUri.AbsoluteUri.TrimEnd('/');
      }

      var credEntry = FindCredentialEntry(db, cfg);
      if (credEntry != null)
      {
        string entryUrl = credEntry.Strings.ReadSafe(PwDefs.UrlField);
        if (!string.IsNullOrWhiteSpace(entryUrl)
            && SimpleLoginUrlValidator.TryValidateInstanceUrl(entryUrl, out var entryUri, out _)
            && entryUri != null)
        {
          return entryUri.AbsoluteUri.TrimEnd('/');
        }
      }

      return SimpleLoginUrlValidator.DefaultInstanceUrl;
    }

    public static bool TryCreateClient(
        Database? db,
        out SimpleLoginClient? client,
        out SimpleLoginVaultConfig? config,
        out string? instanceUrl,
        out string? error)
    {
      client = null;
      config = null;
      instanceUrl = null;
      error = null;

      if (db == null || !App.Kp2a.DatabaseIsUnlocked)
      {
        error = "Vault is locked.";
        return false;
      }

      config = ReadConfig(db);
      var credEntry = FindCredentialEntry(db, config);
      if (credEntry == null)
      {
        error = "No SimpleLogin credential entry is linked for this vault.";
        return false;
      }

      string fieldName = config.ApiKeyFieldName ?? string.Empty;
      if (string.IsNullOrWhiteSpace(fieldName))
      {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string k in credEntry.Strings.GetKeys())
          fields[k] = credEntry.Strings.ReadSafe(k);
        fieldName = SimpleLoginMetadata.DetectApiKeyFieldName(fields);
      }

      string apiKey = credEntry.Strings.ReadSafe(fieldName).Trim();
      if (string.IsNullOrEmpty(apiKey))
      {
        error = $"Field '{fieldName}' on the linked SimpleLogin entry is empty.";
        return false;
      }

      instanceUrl = ResolveInstanceUrl(db, config);
      if (!SimpleLoginUrlValidator.TryValidateInstanceUrl(instanceUrl, out _, out string? urlError))
      {
        error = urlError ?? "Invalid SimpleLogin instance URL.";
        return false;
      }

      client = new SimpleLoginClient(instanceUrl, apiKey);
      return true;
    }

    public static List<SimpleLoginMailbox>? GetCachedMailboxes(Database db, string instanceUrl)
    {
      string vaultKey = db.Ioc?.Path ?? string.Empty;
      lock (CacheLock)
      {
        if (_cache != null
            && _cache.VaultKey == vaultKey
            && string.Equals(_cache.InstanceUrl, instanceUrl, StringComparison.OrdinalIgnoreCase)
            && _cache.Mailboxes != null)
        {
          return new List<SimpleLoginMailbox>(_cache.Mailboxes);
        }
      }
      return null;
    }

    public static void SetCachedMailboxes(Database db, string instanceUrl, List<SimpleLoginMailbox> mailboxes)
    {
      string vaultKey = db.Ioc?.Path ?? string.Empty;
      lock (CacheLock)
      {
        if (_cache == null || _cache.VaultKey != vaultKey || !string.Equals(_cache.InstanceUrl, instanceUrl, StringComparison.OrdinalIgnoreCase))
          _cache = new CachedAccountData { VaultKey = vaultKey, InstanceUrl = instanceUrl };
        _cache.Mailboxes = new List<SimpleLoginMailbox>(mailboxes);
      }
    }

    public static List<SimpleLoginDomain>? GetCachedDomains(Database db, string instanceUrl)
    {
      string vaultKey = db.Ioc?.Path ?? string.Empty;
      lock (CacheLock)
      {
        if (_cache != null
            && _cache.VaultKey == vaultKey
            && string.Equals(_cache.InstanceUrl, instanceUrl, StringComparison.OrdinalIgnoreCase)
            && _cache.Domains != null)
        {
          return new List<SimpleLoginDomain>(_cache.Domains);
        }
      }
      return null;
    }

    public static void SetCachedDomains(Database db, string instanceUrl, List<SimpleLoginDomain> domains)
    {
      string vaultKey = db.Ioc?.Path ?? string.Empty;
      lock (CacheLock)
      {
        if (_cache == null || _cache.VaultKey != vaultKey || !string.Equals(_cache.InstanceUrl, instanceUrl, StringComparison.OrdinalIgnoreCase))
          _cache = new CachedAccountData { VaultKey = vaultKey, InstanceUrl = instanceUrl };
        _cache.Domains = new List<SimpleLoginDomain>(domains);
      }
    }

    public static bool TryReadLinkedAlias(PwEntry entry, out int aliasId, out string aliasEmail, out string instanceUrl)
    {
      aliasId = 0;
      aliasEmail = entry.Strings.ReadSafe(SimpleLoginMetadata.EntryAttrAliasEmail);
      instanceUrl = entry.Strings.ReadSafe(SimpleLoginMetadata.EntryAttrInstance);
      string rawId = entry.Strings.ReadSafe(SimpleLoginMetadata.EntryAttrAliasId);
      bool hasId = int.TryParse(rawId, NumberStyles.Integer, CultureInfo.InvariantCulture, out aliasId) && aliasId > 0;
      return hasId || !string.IsNullOrWhiteSpace(aliasEmail);
    }

    public static void ApplyLinkAttributes(PwEntry entry, int aliasId, string aliasEmail, string instanceUrl)
    {
      if (aliasId > 0)
        entry.Strings.Set(SimpleLoginMetadata.EntryAttrAliasId, new ProtectedString(false, aliasId.ToString(CultureInfo.InvariantCulture)));
      if (!string.IsNullOrWhiteSpace(aliasEmail))
        entry.Strings.Set(SimpleLoginMetadata.EntryAttrAliasEmail, new ProtectedString(false, aliasEmail.Trim()));
      if (!string.IsNullOrWhiteSpace(instanceUrl))
        entry.Strings.Set(SimpleLoginMetadata.EntryAttrInstance, new ProtectedString(false, instanceUrl.Trim().TrimEnd('/')));
    }

    public static string BuildEntryNote(
        Database db,
        SimpleLoginVaultConfig cfg,
        string? title,
        string? url,
        string? groupPath,
        string? entryUuidHex,
        string? userNote = null)
    {
      string vaultName = string.IsNullOrWhiteSpace(db.KpDatabase.Name)
          ? App.Kp2a.GetFileStorage(db.Ioc).GetDisplayName(db.Ioc)
          : db.KpDatabase.Name;

      var meta = new SimpleLoginNoteMetadata
      {
        Header = SimpleLoginNoteHelper.Kp2aHeader,
        Title = title,
        Url = url,
        Vault = vaultName,
        Group = groupPath,
        EntryUuid = entryUuidHex,
        UserNote = userNote
      };
      return SimpleLoginNoteHelper.BuildNote(meta, cfg.NoteOptions);
    }

    public static void CreateCredentialEntry(
        Activity activity,
        Database db,
        string title,
        string instanceUrl,
        string apiKey,
        Action<bool, PwEntry?, string?> onFinished)
    {
      var entry = new PwEntry(true, true);
      entry.IconId = PwIcon.Key;
      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, string.IsNullOrWhiteSpace(title) ? "SimpleLogin API Key" : title.Trim()));
      entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, instanceUrl.Trim().TrimEnd('/')));
      entry.Strings.Set("SimpleLogin_API_Key", new ProtectedString(true, apiKey.Trim()));

      var addOp = AddEntry.GetInstance(App.Kp2a, entry, db.Root, new ActionOnOperationFinished(App.Kp2a, (success, msg, ctx) =>
      {
        activity.RunOnUiThread(() => onFinished(success, success ? entry : null, msg));
      }), db);
      new BlockingOperationStarter(App.Kp2a, addOp).Run();
    }
  }
}
#endif
