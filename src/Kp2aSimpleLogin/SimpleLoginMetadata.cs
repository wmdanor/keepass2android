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
using System.Linq;

namespace Kp2aSimpleLogin
{
  public enum SimpleLoginCreationMode
  {
    Custom = 0,
    Random = 1
  }

  public enum SimpleLoginRandomMode
  {
    Word = 0,
    Uuid = 1
  }

  public enum SimpleLoginPrefixSource
  {
    Hostname = 0,
    Title = 1,
    Manual = 2
  }

  /// <summary>
  /// Vault-level SimpleLogin configuration persisted in PwDatabase.CustomData so settings
  /// (referencing only the credential Entry-UUID and field name, never the API key itself)
  /// travel safely with the .kdbx file across KeePass2Android and KeePassXC.
  /// </summary>
  public sealed class SimpleLoginVaultConfig
  {
    public string? CredentialEntryUuid { get; set; }
    public string? ApiKeyFieldName { get; set; }
    public string? InstanceUrlOverride { get; set; }
    public SimpleLoginCreationMode DefaultCreationMode { get; set; } = SimpleLoginCreationMode.Custom;
    public SimpleLoginRandomMode DefaultRandomMode { get; set; } = SimpleLoginRandomMode.Word;
    public string? DefaultSuffix { get; set; }
    public List<int> DefaultMailboxIds { get; set; } = new List<int>();
    public SimpleLoginPrefixSource PrefixSource { get; set; } = SimpleLoginPrefixSource.Hostname;
    public SimpleLoginNoteOptions NoteOptions { get; set; } = new SimpleLoginNoteOptions();

    public bool IsConfigured => !string.IsNullOrWhiteSpace(CredentialEntryUuid);
  }

  public static class SimpleLoginMetadata
  {
    // Canonical KDBX entry custom string attributes (interoperable with wmdanor/keepassxc#25)
    public const string EntryAttrAliasId = "SimpleLogin_AliasId";
    public const string EntryAttrInstance = "SimpleLogin_Instance";
    public const string EntryAttrAliasEmail = "SimpleLogin_AliasEmail";

    // Canonical PwDatabase.CustomData keys (interoperable with wmdanor/keepassxc#25)
    public const string CustomDataCredentialEntryUuid = "SimpleLogin.CredentialEntryUuid";
    public const string CustomDataApiKeyFieldName = "SimpleLogin.ApiKeyFieldName";
    public const string CustomDataInstanceUrlOverride = "SimpleLogin.InstanceUrlOverride";
    public const string CustomDataDefaultCreationMode = "SimpleLogin.DefaultCreationMode";
    public const string CustomDataDefaultRandomMode = "SimpleLogin.DefaultRandomMode";
    public const string CustomDataDefaultSuffix = "SimpleLogin.DefaultSuffix";
    public const string CustomDataDefaultMailboxIds = "SimpleLogin.DefaultMailboxIds";
    public const string CustomDataPrefixSource = "SimpleLogin.PrefixSource";
    public const string CustomDataNoteIncludeTitle = "SimpleLogin.NoteIncludeTitle";
    public const string CustomDataNoteIncludeUrl = "SimpleLogin.NoteIncludeUrl";
    public const string CustomDataNoteIncludeVault = "SimpleLogin.NoteIncludeVault";
    public const string CustomDataNoteIncludeGroup = "SimpleLogin.NoteIncludeGroup";
    public const string CustomDataNoteIncludeEntryUuid = "SimpleLogin.NoteIncludeEntryUuid";

    private static readonly string[] PreferredApiKeyFieldNames =
    {
      "SimpleLogin_API_Key",
      "SimpleLogin API Key",
      "API Key",
      "ApiKey",
      "API_Key",
      "Token",
      "Password"
    };

    public static bool IsSimpleLoginAttributeKey(string? key)
    {
      if (string.IsNullOrEmpty(key))
        return false;
      return key.Equals(EntryAttrAliasId, StringComparison.OrdinalIgnoreCase)
          || key.Equals(EntryAttrInstance, StringComparison.OrdinalIgnoreCase)
          || key.Equals(EntryAttrAliasEmail, StringComparison.OrdinalIgnoreCase);
    }

    public static string DetectApiKeyFieldName(IReadOnlyDictionary<string, string> entryFields)
    {
      foreach (string candidate in PreferredApiKeyFieldNames)
      {
        foreach (var kv in entryFields)
        {
          if (kv.Key.Equals(candidate, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(kv.Value))
            return kv.Key;
        }
      }

      return "Password";
    }

    public static string NormalizeUuidHex(string? uuid)
    {
      if (string.IsNullOrWhiteSpace(uuid))
        return string.Empty;
      return uuid.Trim().Replace("-", string.Empty).Replace("{", string.Empty).Replace("}", string.Empty).ToUpperInvariant();
    }

    public static SimpleLoginVaultConfig ReadConfig(Func<string, string?> getter)
    {
      var cfg = new SimpleLoginVaultConfig
      {
        CredentialEntryUuid = NullIfBlank(getter(CustomDataCredentialEntryUuid)),
        ApiKeyFieldName = NullIfBlank(getter(CustomDataApiKeyFieldName)),
        InstanceUrlOverride = NullIfBlank(getter(CustomDataInstanceUrlOverride)),
        DefaultSuffix = NullIfBlank(getter(CustomDataDefaultSuffix))
      };

      string? mode = getter(CustomDataDefaultCreationMode);
      if (string.Equals(mode, "random", StringComparison.OrdinalIgnoreCase))
        cfg.DefaultCreationMode = SimpleLoginCreationMode.Random;

      string? randMode = getter(CustomDataDefaultRandomMode);
      if (string.Equals(randMode, "uuid", StringComparison.OrdinalIgnoreCase))
        cfg.DefaultRandomMode = SimpleLoginRandomMode.Uuid;

      string? prefixSrc = getter(CustomDataPrefixSource);
      if (string.Equals(prefixSrc, "title", StringComparison.OrdinalIgnoreCase))
        cfg.PrefixSource = SimpleLoginPrefixSource.Title;
      else if (string.Equals(prefixSrc, "manual", StringComparison.OrdinalIgnoreCase))
        cfg.PrefixSource = SimpleLoginPrefixSource.Manual;

      string? mbCsv = getter(CustomDataDefaultMailboxIds);
      if (!string.IsNullOrWhiteSpace(mbCsv))
      {
        foreach (string part in mbCsv.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
          if (int.TryParse(part.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int id) && id > 0)
            cfg.DefaultMailboxIds.Add(id);
        }
      }

      cfg.NoteOptions = new SimpleLoginNoteOptions
      {
        IncludeTitle = ParseBool(getter(CustomDataNoteIncludeTitle), defaultValue: true),
        IncludeUrl = ParseBool(getter(CustomDataNoteIncludeUrl), defaultValue: true),
        IncludeVault = ParseBool(getter(CustomDataNoteIncludeVault), defaultValue: true),
        IncludeGroup = ParseBool(getter(CustomDataNoteIncludeGroup), defaultValue: true),
        IncludeEntryUuid = ParseBool(getter(CustomDataNoteIncludeEntryUuid), defaultValue: true)
      };

      return cfg;
    }

    public static void WriteConfig(SimpleLoginVaultConfig cfg, Action<string, string?> setter)
    {
      setter(CustomDataCredentialEntryUuid, NullIfBlank(NormalizeUuidHex(cfg.CredentialEntryUuid)));
      setter(CustomDataApiKeyFieldName, NullIfBlank(cfg.ApiKeyFieldName));
      setter(CustomDataInstanceUrlOverride, NullIfBlank(cfg.InstanceUrlOverride));
      setter(CustomDataDefaultCreationMode, cfg.DefaultCreationMode == SimpleLoginCreationMode.Random ? "random" : "custom");
      setter(CustomDataDefaultRandomMode, cfg.DefaultRandomMode == SimpleLoginRandomMode.Uuid ? "uuid" : "word");
      setter(CustomDataDefaultSuffix, NullIfBlank(cfg.DefaultSuffix));

      string? mbCsv = cfg.DefaultMailboxIds != null && cfg.DefaultMailboxIds.Count > 0
          ? string.Join(",", cfg.DefaultMailboxIds.Distinct().Where(id => id > 0).Select(id => id.ToString(CultureInfo.InvariantCulture)))
          : null;
      setter(CustomDataDefaultMailboxIds, mbCsv);

      setter(CustomDataPrefixSource, cfg.PrefixSource switch
      {
        SimpleLoginPrefixSource.Title => "title",
        SimpleLoginPrefixSource.Manual => "manual",
        _ => "hostname"
      });

      var n = cfg.NoteOptions ?? new SimpleLoginNoteOptions();
      setter(CustomDataNoteIncludeTitle, n.IncludeTitle ? "1" : "0");
      setter(CustomDataNoteIncludeUrl, n.IncludeUrl ? "1" : "0");
      setter(CustomDataNoteIncludeVault, n.IncludeVault ? "1" : "0");
      setter(CustomDataNoteIncludeGroup, n.IncludeGroup ? "1" : "0");
      setter(CustomDataNoteIncludeEntryUuid, n.IncludeEntryUuid ? "1" : "0");
    }

    private static string? NullIfBlank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static bool ParseBool(string? value, bool defaultValue)
    {
      if (string.IsNullOrWhiteSpace(value))
        return defaultValue;
      string v = value.Trim();
      if (v == "1" || v.Equals("true", StringComparison.OrdinalIgnoreCase))
        return true;
      if (v == "0" || v.Equals("false", StringComparison.OrdinalIgnoreCase))
        return false;
      return defaultValue;
    }
  }
}
