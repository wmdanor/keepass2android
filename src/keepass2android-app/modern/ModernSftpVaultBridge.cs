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
using System.IO;
using System.Linq;
using System.Text;
using Android.App;
using Android.Content;
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Serialization;
using KeePassLib.Utility;
using keepass2android.Io;
using keepass2android.modern.Core;

namespace keepass2android.modern
{
  public sealed class SftpBootstrapConfig
  {
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 22;
    public string Username { get; set; } = string.Empty;
    public string RemotePath { get; set; } = string.Empty;
    public int ConnectTimeoutSec { get; set; } = -1;
    public string KeySelector { get; set; } = ModernSftpVaultKeyHelper.AutoSelector;
    public string? KexAlgorithms { get; set; }
    public string? ServerHostKeyAlgorithms { get; set; }
  }

  public sealed class VaultSshKeyOption
  {
    public string Selector { get; set; } = ModernSftpVaultKeyHelper.AutoSelector;
    public string DisplayLabel { get; set; } = string.Empty;
  }

  /// <summary>
  /// Bridges unlocked KDBX SSH Key entries into SftpFileStorage strictly in memory (zero disk persistence)
  /// and implements the self-bootstrapping local-seed -> SFTP sync setup flow.
  /// </summary>
  public static class ModernSftpVaultBridge
  {
    public static bool IsSftpSupported
    {
      get
      {
#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
        return true;
#else
        return false;
#endif
      }
    }

#if !EXCLUDE_JAVAFILESTORAGE && !NoNet
    /// <summary>
    /// Resolves ephemeral SSH identities strictly in memory from unlocked databases.
    /// Returns empty immediately if the vault is locked or QuickLocked.
    /// </summary>
    public static IReadOnlyList<VaultSshIdentityMaterial> ResolveIdentities(
        string keySelector,
        string host,
        int port,
        string username)
    {
      if (!App.Kp2a.DatabaseIsUnlocked || App.Kp2a.QuickLocked)
        return Array.Empty<VaultSshIdentityMaterial>();

      var databases = new List<Database>();
      if (App.Kp2a.CurrentDb != null)
        databases.Add(App.Kp2a.CurrentDb);
      foreach (var openDb in App.Kp2a.OpenDatabases)
      {
        if (openDb != null && !databases.Contains(openDb))
          databases.Add(openDb);
      }

      if (databases.Count == 0)
        return Array.Empty<VaultSshIdentityMaterial>();

      var candidateEntries = new List<(SshKeyCandidateInfo Info, PwEntry Entry, Database Db)>();
      var candidateLookup = new Dictionary<string, (SshKeyCandidateInfo Info, PwEntry Entry, Database Db)>(StringComparer.OrdinalIgnoreCase);

      foreach (var db in databases)
      {
        foreach (var entry in db.EntriesById.Values)
        {
          if (entry == null)
            continue;

          bool isRecycled = ModernTemplateDbAdapter.IsRecycled(db, entry);
          bool isTemplateDef = ModernTemplateDbAdapter.IsTemplateEntry(db, entry);
          if (isRecycled || isTemplateDef)
            continue;

          var attrs = ModernTemplateDbAdapter.ToUnprotectedAttributeDictionary(entry);
          var binaryKeys = entry.Binaries.Select(b => b.Key).ToList();
          var templateEntry = ModernTemplateDbAdapter.FindTemplateEntry(db, entry);
          string? templateName = templateEntry != null
              ? ModernTemplateDbAdapter.ReadUnprotectedSafe(templateEntry, PwDefs.TitleField)
              : null;

          if (!ModernSshKeyHelper.IsSshKeyEntry(attrs, templateName, binaryKeys))
            continue;

          var keeAgent = ModernTemplateDbAdapter.ParseKeeAgentSettings(entry);
          string? managedAttachment = ModernSshKeyHelper.FindManagedPrivateKeyAttachmentKey(binaryKeys, keeAgent);
          if (string.IsNullOrEmpty(managedAttachment))
            continue;

          string uuidHex = entry.Uuid.ToHexString().ToUpperInvariant();
          if (candidateLookup.ContainsKey(uuidHex))
            continue;

          var info = new SshKeyCandidateInfo
          {
            UuidHex = uuidHex,
            Title = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, PwDefs.TitleField),
            Username = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, PwDefs.UserNameField),
            Url = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, PwDefs.UrlField),
            Notes = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, PwDefs.NotesField),
            KeyType = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, ModernSshKeyHelper.KeyTypeField),
            Fingerprint = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, ModernSshKeyHelper.FingerprintField),
            AttachmentName = managedAttachment,
            AllowUseOfSshKey = !keeAgent.HasValidSettings || keeAgent.AllowUseOfSshKey,
            AddAtDatabaseOpen = keeAgent.HasValidSettings && keeAgent.AddAtDatabaseOpen,
            IsRecycled = false,
            IsTemplateDefinition = false
          };

          candidateEntries.Add((info, entry, db));
          candidateLookup[uuidHex] = (info, entry, db);
        }
      }

      var selected = ModernSftpVaultKeyHelper.SelectCandidates(
          candidateEntries.Select(c => c.Info),
          keySelector,
          host,
          username);

      var materials = new List<VaultSshIdentityMaterial>(selected.Count);
      foreach (var item in selected)
      {
        if (!candidateLookup.TryGetValue(item.UuidHex, out var match) || string.IsNullOrEmpty(item.AttachmentName))
          continue;

        var binary = match.Entry.Binaries.Get(item.AttachmentName);
        if (binary == null)
          continue;

        byte[] keyBytes = binary.ReadData();
        if (keyBytes == null || keyBytes.Length == 0)
          continue;

        byte[]? passBytes = null;
        var pwdProtected = match.Entry.Strings.Get(PwDefs.PasswordField);
        if (pwdProtected != null && !pwdProtected.IsEmpty)
        {
          byte[] utf8 = pwdProtected.ReadUtf8();
          if (utf8 != null && utf8.Length > 0)
          {
            if (Array.IndexOf(utf8, (byte)'{') >= 0)
            {
              try
              {
                string raw = Encoding.UTF8.GetString(utf8);
                string compiled = SprEngine.Compile(raw, new SprContext(match.Entry, match.Db.KpDatabase, SprCompileFlags.All));
                if (!string.IsNullOrEmpty(compiled))
                  passBytes = Encoding.UTF8.GetBytes(compiled);
              }
              finally
              {
                Array.Clear(utf8, 0, utf8.Length);
              }
            }
            else
            {
              passBytes = utf8;
            }
          }
        }

        string displayName = !string.IsNullOrWhiteSpace(item.Title)
            ? item.Title.Trim()
            : item.AttachmentName;

        // Pass PublicKey = null so JSch derives the exact public key blob directly from PrivateKey
        // (matching jsch.addIdentity(keyFilePath) behavior and avoiding Public Key text format mismatches).
        materials.Add(new VaultSshIdentityMaterial
        {
          Name = displayName,
          PrivateKey = keyBytes,
          PublicKey = null,
          Passphrase = passBytes
        });
      }

      return materials;
    }

    public static List<VaultSshKeyOption> ListAvailableVaultSshKeys(Database? db, string autoLabel)
    {
      var options = new List<VaultSshKeyOption>
      {
        new VaultSshKeyOption
        {
          Selector = ModernSftpVaultKeyHelper.AutoSelector,
          DisplayLabel = autoLabel
        }
      };

      if (db == null)
        return options;

      var items = new List<VaultSshKeyOption>();
      foreach (var entry in db.EntriesById.Values)
      {
        if (entry == null
            || ModernTemplateDbAdapter.IsRecycled(db, entry)
            || ModernTemplateDbAdapter.IsTemplateEntry(db, entry))
        {
          continue;
        }

        var attrs = ModernTemplateDbAdapter.ToUnprotectedAttributeDictionary(entry);
        var binaryKeys = entry.Binaries.Select(b => b.Key).ToList();
        var templateEntry = ModernTemplateDbAdapter.FindTemplateEntry(db, entry);
        string? templateName = templateEntry != null
            ? ModernTemplateDbAdapter.ReadUnprotectedSafe(templateEntry, PwDefs.TitleField)
            : null;

        if (!ModernSshKeyHelper.IsSshKeyEntry(attrs, templateName, binaryKeys))
          continue;

        var keeAgent = ModernTemplateDbAdapter.ParseKeeAgentSettings(entry);
        string? managedAttachment = ModernSshKeyHelper.FindManagedPrivateKeyAttachmentKey(binaryKeys, keeAgent);
        if (string.IsNullOrEmpty(managedAttachment))
          continue;

        string title = ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, PwDefs.TitleField);
        if (string.IsNullOrWhiteSpace(title))
          title = "(Untitled SSH Key)";

        string? sub = ModernSshKeyHelper.FormatSshKeySubtitle(
            ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, ModernSshKeyHelper.KeyTypeField),
            ModernTemplateDbAdapter.ReadUnprotectedSafe(entry, ModernSshKeyHelper.FingerprintField));

        items.Add(new VaultSshKeyOption
        {
          Selector = entry.Uuid.ToHexString().ToUpperInvariant(),
          DisplayLabel = !string.IsNullOrEmpty(sub) ? $"{title} ({sub})" : title
        });
      }

      items.Sort((a, b) => string.Compare(a.DisplayLabel, b.DisplayLabel, StringComparison.OrdinalIgnoreCase));
      options.AddRange(items);
      return options;
    }

    public static bool TryParseExistingSftpConfig(Context ctx, IOConnectionInfo? ioc, out SftpBootstrapConfig config)
    {
      config = new SftpBootstrapConfig();
      if (ioc == null || string.IsNullOrWhiteSpace(ioc.Path)
          || !ioc.Path.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
      {
        return false;
      }

      try
      {
        var sftp = new Keepass2android.Javafilestorage.SftpStorage(ctx.ApplicationContext);
        var ci = sftp.SplitStringToConnectionInfo(ioc.Path);
        if (ci == null)
          return false;

        config.Host = ci.Host ?? string.Empty;
        config.Port = ci.Port > 0 ? ci.Port : Keepass2android.Javafilestorage.SftpStorage.DefaultSftpPort;
        config.Username = ci.Username ?? string.Empty;
        config.RemotePath = ci.LocalPath ?? string.Empty;
        config.ConnectTimeoutSec = ci.ConnectTimeoutSec;
        if (ModernSftpVaultKeyHelper.TryExtractVaultKeySelector(ci.KeyName, out string selector))
          config.KeySelector = selector;

        if (ci.ConfigOpts != null)
        {
          if (ci.ConfigOpts.Contains(Keepass2android.Javafilestorage.SftpStorage.SshCfgKex))
            config.KexAlgorithms = ci.ConfigOpts[Keepass2android.Javafilestorage.SftpStorage.SshCfgKex]?.ToString();
          if (ci.ConfigOpts.Contains(Keepass2android.Javafilestorage.SftpStorage.SshCfgServerHostKey))
            config.ServerHostKeyAlgorithms = ci.ConfigOpts[Keepass2android.Javafilestorage.SftpStorage.SshCfgServerHostKey]?.ToString();
        }
        return true;
      }
      catch
      {
        return false;
      }
    }

    /// <summary>
    /// Self-bootstraps the currently unlocked local (or existing) database onto an SFTP sync target
    /// using an in-database SSH key, seeding CachingFileStorage and preserving keyfile/hardware-key bindings.
    /// </summary>
    public static bool TryBootstrapCurrentDatabaseToSftp(
        Activity activity,
        Database db,
        SftpBootstrapConfig config,
        out string? error)
    {
      if (!ModernSftpVaultKeyHelper.TryValidateBootstrapTarget(
          config.Host,
          config.Username,
          config.RemotePath,
          out string host,
          out string username,
          out string remotePath,
          out error))
      {
        return false;
      }

      int port = config.Port > 0 && config.Port <= 65535
          ? config.Port
          : Keepass2android.Javafilestorage.SftpStorage.DefaultSftpPort;

      string keyName = ModernSftpVaultKeyHelper.BuildVaultKeyName(config.KeySelector);
      var sftpStorage = new Keepass2android.Javafilestorage.SftpStorage(activity.ApplicationContext);
      string sftpPath = sftpStorage.BuildFullPath(
          host,
          port,
          remotePath,
          username,
          null,
          config.ConnectTimeoutSec > 0 ? config.ConnectTimeoutSec : Keepass2android.Javafilestorage.SftpStorage.UnsetSftpConnectTimeout,
          keyName,
          null,
          string.IsNullOrWhiteSpace(config.KexAlgorithms) ? null : config.KexAlgorithms!.Trim(),
          string.IsNullOrWhiteSpace(config.ServerHostKeyAlgorithms) ? null : config.ServerHostKeyAlgorithms!.Trim());

      var sftpIoc = IOConnectionInfo.FromPath(sftpPath);
      var targetStorage = App.Kp2a.GetFileStorage(sftpIoc, allowCache: true) as CachingFileStorage;
      if (targetStorage == null)
      {
        error = "Offline cache storage is required for vault-key SFTP synchronization.";
        return false;
      }

      byte[]? seedBytes = null;
      try
      {
        seedBytes = ReadSeedDatabaseBytes(db);
        targetStorage.SeedLocalCache(sftpIoc, seedBytes);
      }
      catch (Exception ex)
      {
        error = Util.GetErrorMessage(ex);
        return false;
      }
      finally
      {
        if (seedBytes != null)
          MemUtil.ZeroByteArray(seedBytes);
      }

      string existingKeyFile = App.Kp2a.FileDbHelper.GetKeyFileForFile(db.Ioc.Path) ?? string.Empty;
      App.Kp2a.StoreOpenedFileAsRecent(sftpIoc, existingKeyFile, updateTimestamp: true);
      db.KpDatabase.IOConnectionInfo.Path = sftpIoc.Path;
      db.KpDatabase.IOConnectionInfo.UserName = string.Empty;
      db.KpDatabase.IOConnectionInfo.Password = string.Empty;
      db.KpDatabase.IOConnectionInfo.CredSaveMode = IOCredSaveMode.NoSave;
      return true;
    }

    private static byte[] ReadSeedDatabaseBytes(Database db)
    {
      try
      {
        var currentStorage = App.Kp2a.GetFileStorage(db.Ioc);
        if (currentStorage is CachingFileStorage cfs && cfs.IsCached(db.Ioc))
        {
          using var cached = cfs.OpenFileForRead(db.Ioc);
          using var ms = new MemoryStream();
          cached.CopyTo(ms);
          byte[] bytes = ms.ToArray();
          if (bytes.Length > 0)
            return bytes;
        }
        else if (db.Ioc.IsLocalFile() || (db.Ioc.Path?.StartsWith("content://", StringComparison.OrdinalIgnoreCase) == true))
        {
          using var src = currentStorage.OpenFileForRead(db.Ioc);
          using var ms = new MemoryStream();
          src.CopyTo(ms);
          byte[] bytes = ms.ToArray();
          if (bytes.Length > 0)
            return bytes;
        }
      }
      catch
      {
        // Fall through to in-memory serialization below
      }

      using var fallbackMs = new MemoryStream();
      db.DatabaseFormat.Save(db.KpDatabase, fallbackMs);
      return fallbackMs.ToArray();
    }
#endif
  }
}
