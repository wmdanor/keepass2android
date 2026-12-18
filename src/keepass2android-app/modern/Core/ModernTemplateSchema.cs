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

namespace keepass2android.modern.Core
{
  public enum ModernFieldType
  {
    Inline,
    ProtectedInline,
    Multiline,
    ProtectedMultiline,
    Url,
    Date,
    Divider
  }

  public sealed class ModernTemplateField
  {
    public string Key { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public ModernFieldType FieldType { get; set; } = ModernFieldType.Inline;
    public bool IsProtected { get; set; }
    public bool IsCustom { get; set; } = true;
    public int Position { get; set; }
    public string DefaultValue { get; set; } = string.Empty;
  }

  public sealed class ModernTemplateInfo
  {
    public string Id { get; set; } = string.Empty;
    public byte[]? EntryUuidBytes { get; set; }
    public string Name { get; set; } = string.Empty;
    public int IconNumber { get; set; }
    public byte[]? CustomIconUuidBytes { get; set; }
    public bool IsBuiltIn { get; set; }
    public List<ModernTemplateField> Fields { get; set; } = new List<ModernTemplateField>();
  }

  public sealed class ModernTemplateDefinitionEdit
  {
    public string Name { get; set; } = string.Empty;
    public int IconNumber { get; set; }
    public byte[]? CustomIconUuidBytes { get; set; }
    public string Notes { get; set; } = string.Empty;
    public List<ModernTemplateField> Fields { get; set; } = new List<ModernTemplateField>();
  }

  public sealed class ModernEntryFieldItem
  {
    public string Key { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public bool IsProtected { get; set; }
    public bool HasValue { get; set; }
    public bool IsCustom { get; set; }
    public bool CanRename { get; set; }
    public bool FromTemplate { get; set; }
    public ModernFieldType FieldType { get; set; } = ModernFieldType.Inline;
    public int TemplatePosition { get; set; } = -1;
    public bool ExistsOnEntry { get; set; } = true;
  }

  public sealed class ModernStringValue
  {
    public string Value { get; set; } = string.Empty;
    public bool IsProtected { get; set; }
  }

  /// <summary>
  /// Pure C# implementation of KeePassXC modern-ui + Keepass2Android _etm_* template schema,
  /// built-in template definitions, UUID normalization, and legacy special-key compatibility.
  /// Zero Android or KeePassLib dependencies so it can be exhaustively unit-tested on net9.0.
  /// </summary>
  public static class ModernTemplateSchema
  {
    public const string TitleKey = "Title";
    public const string UserNameKey = "UserName";
    public const string PasswordKey = "Password";
    public const string UrlKey = "URL";
    public const string NotesKey = "Notes";

    public const string TemplateUuidKey = "_etm_template_uuid";
    public const string TemplateMarkerKey = "_etm_template";
    public const string TemplatePrefix = "_etm_";
    public const string TemplatePositionPrefix = "_etm_position_";
    public const string TemplateTitlePrefix = "_etm_title_";
    public const string TemplateTypePrefix = "_etm_type_";
    public const string CustomFieldOrderKey = "KeePassXC.CustomFieldOrder";

    public const string SpecialTagsKey = "@tags";
    public const string SpecialOverrideUrlKey = "@override";
    public const string SpecialExpDateKey = "@exp_date";
    public const string SpecialConfirmType = "@confirm";
    public const string Kp2aTemplateIdKey = "KP2A_TemplateId";
    public const string AdditionalUrlPrefix = "KP2A_URL_";
    public const string RememberCmdExecKey = "KPH: RememberCmdExec";

    public const string BuiltInPrefix = "builtin:";
    public const string BuiltInCreditCardId = "builtin:credit-card";
    public const string BuiltInBankAccountId = "builtin:bank-account";
    public const string BuiltInSecureNoteId = "builtin:secure-note";
    public const string BuiltInWifiId = "builtin:wifi";
    public const string BuiltInIdentityId = "builtin:identity";
    public const string BuiltInSshKeyId = "builtin:ssh-key";

    public static readonly IReadOnlyList<string> DefaultAttributeKeys = new[]
    {
      TitleKey,
      UserNameKey,
      PasswordKey,
      UrlKey,
      NotesKey
    };

    public static bool IsStandardFieldKey(string? key)
    {
      if (string.IsNullOrEmpty(key))
        return false;

      return key == TitleKey
          || key == UserNameKey
          || key == PasswordKey
          || key == UrlKey
          || key == NotesKey;
    }

    public static bool IsTotpAttributeKey(string? key)
    {
      if (string.IsNullOrEmpty(key))
        return false;

      return key == "otp"
          || key == "TOTP Seed"
          || key == "TOTP Settings"
          || key == "TimeOtp-Secret"
          || key == "TimeOtp-Secret-Hex"
          || key == "TimeOtp-Secret-Base32"
          || key == "TimeOtp-Secret-Base64"
          || key == "TimeOtp-Algorithm"
          || key == "TimeOtp-Length"
          || key == "TimeOtp-Period";
    }

    public static bool IsPasskeyAttributeKey(string? key)
    {
      if (string.IsNullOrEmpty(key))
        return false;

      return key.StartsWith("KPEX_PASSKEY_", StringComparison.Ordinal)
          || key.StartsWith("KPXC_PASSKEY_", StringComparison.Ordinal);
    }

    public static bool IsAdditionalUrlAttributeKey(string? key)
    {
      if (string.IsNullOrEmpty(key))
        return false;

      return !IsStandardFieldKey(key) && key.Contains(AdditionalUrlPrefix, StringComparison.Ordinal);
    }

    public static string FormatAdditionalUrlLabel(string? key)
    {
      if (string.IsNullOrWhiteSpace(key))
        return "URL";

      string trimmed = key.Trim();
      if (trimmed.StartsWith(AdditionalUrlPrefix, StringComparison.Ordinal))
      {
        string suffix = trimmed.Substring(AdditionalUrlPrefix.Length).Trim();
        if (string.IsNullOrEmpty(suffix))
          return "URL";

        bool allDigits = true;
        for (int i = 0; i < suffix.Length; i++)
        {
          if (!char.IsDigit(suffix[i]))
          {
            allDigits = false;
            break;
          }
        }
        return allDigits ? $"URL {suffix}" : suffix;
      }

      return trimmed;
    }

    public static bool IsFieldVisibleKey(string? key)
    {
      if (string.IsNullOrEmpty(key))
        return false;

      return !key.StartsWith(TemplatePrefix, StringComparison.Ordinal)
          && !IsPasskeyAttributeKey(key)
          && key != RememberCmdExecKey
          && key != Kp2aTemplateIdKey
          && !IsTotpAttributeKey(key)
          && !IsAdditionalUrlAttributeKey(key);
    }

    public static bool IsCustomFieldKey(string? key)
    {
      return !IsStandardFieldKey(key) && IsFieldVisibleKey(key);
    }

    public static bool IsSpecialTemplateFieldKey(string? key)
    {
      return key == SpecialTagsKey
          || key == SpecialOverrideUrlKey
          || key == SpecialExpDateKey;
    }

    public static bool IsTemplateMarkerValue(string? value)
    {
      if (string.IsNullOrWhiteSpace(value))
        return false;

      var trimmed = value.Trim();
      return trimmed != "0" && !string.Equals(trimmed, "false", StringComparison.OrdinalIgnoreCase);
    }

    public static bool TryParseTemplateUuidBytes(string? rawLink, out byte[] uuidBytes)
    {
      uuidBytes = Array.Empty<byte>();
      if (string.IsNullOrWhiteSpace(rawLink))
        return false;

      var trimmed = rawLink.Trim();
      if (trimmed.Length == 32 && IsAllHex(trimmed))
      {
        uuidBytes = Convert.FromHexString(trimmed);
        return uuidBytes.Length == 16;
      }

      if (Guid.TryParse(trimmed, out var guid))
      {
        uuidBytes = guid.ToByteArray(bigEndian: true);
        return uuidBytes.Length == 16;
      }

      return false;
    }

    public static string ToUppercaseHexUuid(byte[] uuidBytes)
    {
      if (uuidBytes == null || uuidBytes.Length != 16)
        throw new ArgumentException("UUID must be 16 bytes.", nameof(uuidBytes));

      return Convert.ToHexString(uuidBytes);
    }

    private static bool IsAllHex(string s)
    {
      for (int i = 0; i < s.Length; i++)
      {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9')
               || (c >= 'a' && c <= 'f')
               || (c >= 'A' && c <= 'F');
        if (!ok)
          return false;
      }
      return true;
    }

    public static ModernFieldType ParseFieldType(string? typeString, bool isProtectedAttr, string? key)
    {
      var trimmed = (typeString ?? string.Empty).Trim();
      if (string.Equals(trimmed, "Divider", StringComparison.OrdinalIgnoreCase))
        return ModernFieldType.Divider;
      if (string.Equals(trimmed, "Protected Inline", StringComparison.OrdinalIgnoreCase))
        return ModernFieldType.ProtectedInline;
      if (string.Equals(trimmed, "Protected Multiline", StringComparison.OrdinalIgnoreCase)
          || string.Equals(trimmed, "Protected MultiLine", StringComparison.OrdinalIgnoreCase))
        return ModernFieldType.ProtectedMultiline;
      if (string.Equals(trimmed, "Multiline", StringComparison.OrdinalIgnoreCase)
          || string.Equals(trimmed, "MultiLine", StringComparison.OrdinalIgnoreCase)
          || string.Equals(trimmed, "RichText", StringComparison.OrdinalIgnoreCase))
        return isProtectedAttr ? ModernFieldType.ProtectedMultiline : ModernFieldType.Multiline;
      if (string.Equals(trimmed, "Inline URL", StringComparison.OrdinalIgnoreCase)
          || string.Equals(trimmed, "URL", StringComparison.OrdinalIgnoreCase))
        return ModernFieldType.Url;
      if (string.Equals(trimmed, "Date", StringComparison.OrdinalIgnoreCase)
          || string.Equals(trimmed, "Date Time", StringComparison.OrdinalIgnoreCase))
        return ModernFieldType.Date;
      if (string.Equals(trimmed, "Inline", StringComparison.OrdinalIgnoreCase))
        return isProtectedAttr ? ModernFieldType.ProtectedInline : ModernFieldType.Inline;

      if (key == UrlKey || key == SpecialOverrideUrlKey)
        return ModernFieldType.Url;
      if (key == SpecialExpDateKey)
        return ModernFieldType.Date;
      if (key == NotesKey)
        return isProtectedAttr ? ModernFieldType.ProtectedMultiline : ModernFieldType.Multiline;
      if (isProtectedAttr || key == PasswordKey)
        return ModernFieldType.ProtectedInline;

      return ModernFieldType.Inline;
    }

    public static string FormatFieldType(ModernFieldType type)
    {
      return type switch
      {
        ModernFieldType.Inline => "Inline",
        ModernFieldType.ProtectedInline => "Protected Inline",
        ModernFieldType.Multiline => "Multiline",
        ModernFieldType.ProtectedMultiline => "Protected Multiline",
        ModernFieldType.Url => "Inline URL",
        ModernFieldType.Date => "Date Time",
        ModernFieldType.Divider => "Divider",
        _ => "Inline"
      };
    }

    public static bool IsProtectedFieldType(ModernFieldType type)
    {
      return type == ModernFieldType.ProtectedInline || type == ModernFieldType.ProtectedMultiline;
    }

    public static string DefaultLabelForKey(string key)
    {
      return key switch
      {
        UserNameKey => "Username",
        PasswordKey => "Password",
        UrlKey => "URL",
        NotesKey => "Notes",
        SpecialExpDateKey => "Expiry Date",
        SpecialOverrideUrlKey => "Override URL",
        SpecialTagsKey => "Tags",
        _ => key
      };
    }

    /// <summary>
    /// Exact 5 built-in templates matching wmdanor/keepassxc (src/core/VaultSession.cpp).
    /// IconNumbers correspond to KeePass PwIcon enum indices (66=Money, 37=Homebanking, 44=Note, 1=World, 9=Identity).
    /// </summary>
    public static List<ModernTemplateInfo> BuiltInTemplates()
    {
      return new List<ModernTemplateInfo>
      {
        new ModernTemplateInfo
        {
          Id = BuiltInCreditCardId,
          Name = "Credit Card",
          IconNumber = 66,
          IsBuiltIn = true,
          Fields = new List<ModernTemplateField>
          {
            new ModernTemplateField { Key = "Cardholder", Label = "Cardholder", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 0 },
            new ModernTemplateField { Key = "Card Number", Label = "Card Number", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 1 },
            new ModernTemplateField { Key = "Expiration Date", Label = "Expiration Date", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 2 },
            new ModernTemplateField { Key = "CVV", Label = "CVV", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = true, Position = 3 },
            new ModernTemplateField { Key = "PIN", Label = "PIN", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = true, Position = 4 },
            new ModernTemplateField { Key = "Issuer", Label = "Issuer", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 5 },
          }
        },
        new ModernTemplateInfo
        {
          Id = BuiltInBankAccountId,
          Name = "Bank Account",
          IconNumber = 37,
          IsBuiltIn = true,
          Fields = new List<ModernTemplateField>
          {
            new ModernTemplateField { Key = "Bank Name", Label = "Bank Name", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 0 },
            new ModernTemplateField { Key = "Account Holder", Label = "Account Holder", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 1 },
            new ModernTemplateField { Key = "Account Number", Label = "Account Number", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = true, Position = 2 },
            new ModernTemplateField { Key = "Routing / Sort Code", Label = "Routing / Sort Code", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 3 },
            new ModernTemplateField { Key = "IBAN", Label = "IBAN", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 4 },
            new ModernTemplateField { Key = "SWIFT / BIC", Label = "SWIFT / BIC", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 5 },
            new ModernTemplateField { Key = "PIN", Label = "PIN", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = true, Position = 6 },
          }
        },
        new ModernTemplateInfo
        {
          Id = BuiltInSecureNoteId,
          Name = "Secure Note",
          IconNumber = 44,
          IsBuiltIn = true,
          Fields = new List<ModernTemplateField>
          {
            new ModernTemplateField { Key = NotesKey, Label = "Notes", FieldType = ModernFieldType.Multiline, IsProtected = false, IsCustom = false, Position = 0 },
          }
        },
        new ModernTemplateInfo
        {
          Id = BuiltInWifiId,
          Name = "Wi-Fi Network",
          IconNumber = 1,
          IsBuiltIn = true,
          Fields = new List<ModernTemplateField>
          {
            new ModernTemplateField { Key = "SSID", Label = "SSID", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 0 },
            new ModernTemplateField { Key = PasswordKey, Label = "Password", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = false, Position = 1 },
            new ModernTemplateField { Key = "Security", Label = "Security", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 2 },
          }
        },
        new ModernTemplateInfo
        {
          Id = BuiltInIdentityId,
          Name = "Identity",
          IconNumber = 9,
          IsBuiltIn = true,
          Fields = new List<ModernTemplateField>
          {
            new ModernTemplateField { Key = "Full Name", Label = "Full Name", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 0 },
            new ModernTemplateField { Key = "Email", Label = "Email", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 1 },
            new ModernTemplateField { Key = "Phone", Label = "Phone", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 2 },
            new ModernTemplateField { Key = "Address", Label = "Address", FieldType = ModernFieldType.Multiline, IsProtected = false, IsCustom = true, Position = 3 },
            new ModernTemplateField { Key = "ID Number", Label = "ID Number", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = true, Position = 4 },
          }
        },
        new ModernTemplateInfo
        {
          Id = BuiltInSshKeyId,
          Name = ModernSshKeyHelper.SshKeyTemplateTitle,
          IconNumber = 30,
          IsBuiltIn = true,
          Fields = new List<ModernTemplateField>
          {
            new ModernTemplateField { Key = ModernSshKeyHelper.KeyTypeField, Label = "Key Type", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 0 },
            new ModernTemplateField { Key = ModernSshKeyHelper.FingerprintField, Label = "Fingerprint", FieldType = ModernFieldType.Inline, IsProtected = false, IsCustom = true, Position = 1 },
            new ModernTemplateField { Key = ModernSshKeyHelper.PublicKeyField, Label = "Public Key", FieldType = ModernFieldType.Multiline, IsProtected = false, IsCustom = true, Position = 2 },
            new ModernTemplateField { Key = PasswordKey, Label = "Passphrase", FieldType = ModernFieldType.ProtectedInline, IsProtected = true, IsCustom = false, Position = 3 },
          }
        }
      };
    }

    public static ModernTemplateInfo? FindBuiltInById(string? id)
    {
      if (string.IsNullOrWhiteSpace(id))
        return null;

      return BuiltInTemplates().FirstOrDefault(t => string.Equals(t.Id, id.Trim(), StringComparison.Ordinal));
    }

    /// <summary>
    /// Parses template schema from a template entry's attribute dictionary.
    /// Supports both _etm_position_* templates (KeePassXC/KP2A) and plain Templates-group entries without _etm_position_*.
    /// </summary>
    public static List<ModernTemplateField> ParseTemplateSchema(IReadOnlyDictionary<string, ModernStringValue> attributes)
    {
      var positioned = new List<(string Key, int Position)>();
      foreach (var kvp in attributes)
      {
        if (!kvp.Key.StartsWith(TemplatePositionPrefix, StringComparison.Ordinal))
          continue;

        string fieldKey = kvp.Key.Substring(TemplatePositionPrefix.Length);
        if (string.IsNullOrEmpty(fieldKey) || fieldKey.StartsWith(TemplatePrefix, StringComparison.Ordinal))
          continue;

        int pos = int.TryParse(kvp.Value.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
          ? parsed
          : int.MaxValue;
        positioned.Add((fieldKey, pos));
      }

      var fields = new List<ModernTemplateField>();
      if (positioned.Count > 0)
      {
        positioned.Sort((a, b) =>
        {
          int cmp = a.Position.CompareTo(b.Position);
          return cmp != 0 ? cmp : string.Compare(a.Key, b.Key, StringComparison.OrdinalIgnoreCase);
        });

        foreach (var (key, position) in positioned)
        {
          string typeKey = TemplateTypePrefix + key;
          attributes.TryGetValue(typeKey, out var typeAttr);
          string? typeStr = (typeAttr != null && !typeAttr.IsProtected) ? typeAttr.Value : null;

          // Ignore legacy KP2A password confirmation pseudo-fields in Modern view/editor
          if (string.Equals(typeStr?.Trim(), SpecialConfirmType, StringComparison.OrdinalIgnoreCase))
            continue;

          attributes.TryGetValue(key, out var valAttr);
          bool isProtectedAttr = valAttr?.IsProtected ?? false;
          var fieldType = ParseFieldType(typeStr, isProtectedAttr, key);
          bool isDivider = fieldType == ModernFieldType.Divider;

          string titleKey = TemplateTitlePrefix + key;
          string label = DefaultLabelForKey(key);
          if (attributes.TryGetValue(titleKey, out var titleAttr)
              && !titleAttr.IsProtected
              && !string.IsNullOrEmpty(titleAttr.Value)
              && !titleAttr.Value.StartsWith("@", StringComparison.Ordinal))
          {
            label = titleAttr.Value;
          }

          bool isProtected = !isDivider
              && (IsProtectedFieldType(fieldType) || isProtectedAttr || key == PasswordKey);
          bool isCustom = isDivider || (!IsStandardFieldKey(key) && !IsSpecialTemplateFieldKey(key));
          string defaultVal = isDivider ? string.Empty : (valAttr?.Value ?? string.Empty);

          fields.Add(new ModernTemplateField
          {
            Key = key,
            Label = label,
            FieldType = fieldType,
            IsProtected = isProtected,
            IsCustom = isCustom,
            Position = position,
            DefaultValue = defaultVal
          });
        }
        return fields;
      }

      // Plain KeePass templates without _etm_position_* attributes: derive fields from populated attributes
      int fallbackPos = 0;
      foreach (string key in DefaultAttributeKeys)
      {
        if (key == TitleKey)
          continue;

        attributes.TryGetValue(key, out var valAttr);
        bool hasVal = valAttr != null && !string.IsNullOrEmpty(valAttr.Value);
        if (hasVal || attributes.ContainsKey(TemplateTitlePrefix + key) || attributes.ContainsKey(TemplateTypePrefix + key))
        {
          string titleKey = TemplateTitlePrefix + key;
          string label = DefaultLabelForKey(key);
          if (attributes.TryGetValue(titleKey, out var titleAttr)
              && !titleAttr.IsProtected
              && !string.IsNullOrEmpty(titleAttr.Value)
              && !titleAttr.Value.StartsWith("@", StringComparison.Ordinal))
            label = titleAttr.Value;

          attributes.TryGetValue(TemplateTypePrefix + key, out var typeAttr);
          string? typeStr = (typeAttr != null && !typeAttr.IsProtected) ? typeAttr.Value : null;
          bool isProtectedAttr = valAttr?.IsProtected ?? false;
          var fieldType = ParseFieldType(typeStr, isProtectedAttr, key);
          bool isProtected = IsProtectedFieldType(fieldType) || isProtectedAttr || key == PasswordKey;

          fields.Add(new ModernTemplateField
          {
            Key = key,
            Label = label,
            FieldType = fieldType,
            IsProtected = isProtected,
            IsCustom = false,
            Position = fallbackPos++,
            DefaultValue = valAttr?.Value ?? string.Empty
          });
        }
      }

      foreach (var kvp in attributes)
      {
        if (!IsCustomFieldKey(kvp.Key))
          continue;

        string key = kvp.Key;
        string titleKey = TemplateTitlePrefix + key;
        string label = key;
        if (attributes.TryGetValue(titleKey, out var titleAttr)
            && !titleAttr.IsProtected
            && !string.IsNullOrEmpty(titleAttr.Value)
            && !titleAttr.Value.StartsWith("@", StringComparison.Ordinal))
          label = titleAttr.Value;

        attributes.TryGetValue(TemplateTypePrefix + key, out var typeAttr);
        string? typeStr = (typeAttr != null && !typeAttr.IsProtected) ? typeAttr.Value : null;
        bool isProtectedAttr = kvp.Value.IsProtected;
        var fieldType = ParseFieldType(typeStr, isProtectedAttr, key);
        bool isProtected = IsProtectedFieldType(fieldType) || isProtectedAttr;

        fields.Add(new ModernTemplateField
        {
          Key = key,
          Label = label,
          FieldType = fieldType,
          IsProtected = isProtected,
          IsCustom = true,
          Position = fallbackPos++,
          DefaultValue = kvp.Value.Value
        });
      }

      return fields;
    }

    /// <summary>
    /// Validates and normalizes a template definition edit into deterministic ordered fields and _etm_* string entries.
    /// Compatible with KeePassXC VaultSession::validateAndWriteTemplateEntry.
    /// </summary>
    public static bool TryValidateTemplateEdit(
        ModernTemplateDefinitionEdit edit,
        out List<ModernTemplateField> normalizedFields,
        out string? error)
    {
      normalizedFields = new List<ModernTemplateField>();
      error = null;

      string trimmedName = (edit.Name ?? string.Empty).Trim();
      if (string.IsNullOrEmpty(trimmedName))
      {
        error = "Template name cannot be empty.";
        return false;
      }

      var usedKeys = new HashSet<string>(StringComparer.Ordinal);
      int dividerCounter = 1;

      foreach (var rawField in edit.Fields)
      {
        string rawLabel = (rawField.Label ?? string.Empty).Trim();
        string rawKey = (rawField.Key ?? string.Empty).Trim();

        if (rawField.FieldType == ModernFieldType.Divider)
        {
          string dividerKey = rawKey;
          if (string.IsNullOrEmpty(dividerKey)
              || !dividerKey.StartsWith("Divider", StringComparison.OrdinalIgnoreCase)
              || usedKeys.Contains(dividerKey))
          {
            do
            {
              dividerKey = $"Divider{dividerCounter++}";
            } while (usedKeys.Contains(dividerKey));
          }
          usedKeys.Add(dividerKey);
          normalizedFields.Add(new ModernTemplateField
          {
            Key = dividerKey,
            Label = string.IsNullOrEmpty(rawLabel) ? "Section" : rawLabel,
            FieldType = ModernFieldType.Divider,
            IsProtected = false,
            IsCustom = true,
            Position = normalizedFields.Count,
            DefaultValue = string.Empty
          });
          continue;
        }

        string effectiveKey = !rawField.IsCustom && !string.IsNullOrEmpty(rawKey)
            ? rawKey
            : (!string.IsNullOrEmpty(rawLabel) ? rawLabel : rawKey);

        if (string.IsNullOrEmpty(effectiveKey))
        {
          error = "Template field labels cannot be empty.";
          return false;
        }
        if (effectiveKey == TitleKey)
        {
          error = "Title is always present and cannot be added as a template field.";
          return false;
        }
        if (effectiveKey.StartsWith(TemplatePrefix, StringComparison.Ordinal)
            || IsTotpAttributeKey(effectiveKey)
            || IsPasskeyAttributeKey(effectiveKey)
            || IsAdditionalUrlAttributeKey(effectiveKey)
            || effectiveKey == Kp2aTemplateIdKey
            || effectiveKey == RememberCmdExecKey)
        {
          error = $"Field name '{effectiveKey}' is reserved and cannot be used in a template.";
          return false;
        }
        if (!usedKeys.Add(effectiveKey))
        {
          error = $"Duplicate template field '{effectiveKey}'.";
          return false;
        }

        string label = string.IsNullOrEmpty(rawLabel) ? effectiveKey : rawLabel;
        var fieldType = rawField.FieldType;
        if (effectiveKey == PasswordKey && fieldType == ModernFieldType.Inline)
          fieldType = ModernFieldType.ProtectedInline;

        bool isProtected = IsProtectedFieldType(fieldType) || effectiveKey == PasswordKey;
        bool isCustom = !IsStandardFieldKey(effectiveKey) && !IsSpecialTemplateFieldKey(effectiveKey);

        normalizedFields.Add(new ModernTemplateField
        {
          Key = effectiveKey,
          Label = label,
          FieldType = fieldType,
          IsProtected = isProtected,
          IsCustom = isCustom,
          Position = normalizedFields.Count,
          DefaultValue = rawField.DefaultValue ?? string.Empty
        });
      }

      return true;
    }

    /// <summary>
    /// Serializes a validated ModernTemplateDefinitionEdit into canonical KeePass / KeePassXC _etm_* entry attributes.
    /// Shared by database adapters and cross-platform KDBX XML round-trip tests.
    /// </summary>
    public static bool SerializeTemplateAttributes(
        ModernTemplateDefinitionEdit edit,
        out Dictionary<string, ModernStringValue> attributes,
        out string? error,
        bool protectTitle = false,
        bool protectUserName = false,
        bool protectPassword = true,
        bool protectUrl = false,
        bool protectNotes = false)
    {
      attributes = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal);
      if (!TryValidateTemplateEdit(edit, out var normalized, out error))
        return false;

      attributes[TitleKey] = new ModernStringValue { Value = edit.Name.Trim(), IsProtected = protectTitle };
      attributes[NotesKey] = new ModernStringValue { Value = edit.Notes ?? string.Empty, IsProtected = protectNotes };
      attributes[TemplateMarkerKey] = new ModernStringValue { Value = "1", IsProtected = false };

      int position = 0;
      foreach (var field in normalized)
      {
        string posStr = position.ToString(CultureInfo.InvariantCulture);
        attributes[TemplatePositionPrefix + field.Key] = new ModernStringValue { Value = posStr, IsProtected = false };
        attributes[TemplateTitlePrefix + field.Key] = new ModernStringValue { Value = field.Label, IsProtected = false };
        attributes[TemplateTypePrefix + field.Key] = new ModernStringValue { Value = FormatFieldType(field.FieldType), IsProtected = false };
        position++;

        if (field.FieldType != ModernFieldType.Divider
            && !IsSpecialTemplateFieldKey(field.Key)
            && !string.IsNullOrEmpty(field.DefaultValue)
            && field.Key != NotesKey)
        {
          bool protect = field.IsProtected;
          if (field.Key == UserNameKey) protect = protectUserName;
          else if (field.Key == PasswordKey) protect = protectPassword;
          else if (field.Key == UrlKey) protect = protectUrl;

          attributes[field.Key] = new ModernStringValue { Value = field.DefaultValue, IsProtected = protect };
        }
      }

      return true;
    }

    /// <summary>
    /// Builds a reusable template definition from an existing entry while stripping all live secret values and notes.
    /// Matches KeePassXC VaultSession::templateEditFromEntry.
    /// </summary>
    public static ModernTemplateDefinitionEdit BuildTemplateEditFromEntry(
        string entryTitle,
        int iconNumber,
        byte[]? customIconUuidBytes,
        IReadOnlyDictionary<string, ModernStringValue> entryAttributes,
        IReadOnlyList<ModernTemplateField>? existingTemplateSchema,
        string? customFieldOrderJson)
    {
      var edit = new ModernTemplateDefinitionEdit
      {
        Name = string.IsNullOrWhiteSpace(entryTitle) ? "Custom Template" : entryTitle.Trim(),
        IconNumber = iconNumber,
        CustomIconUuidBytes = customIconUuidBytes,
        Notes = string.Empty
      };

      var seenKeys = new HashSet<string>(StringComparer.Ordinal);
      int pos = 0;

      if (existingTemplateSchema != null && existingTemplateSchema.Count > 0)
      {
        foreach (var sf in existingTemplateSchema)
        {
          if (sf.FieldType == ModernFieldType.Divider)
          {
            edit.Fields.Add(new ModernTemplateField
            {
              Key = sf.Key,
              Label = sf.Label,
              FieldType = ModernFieldType.Divider,
              IsProtected = false,
              IsCustom = true,
              Position = pos++,
              DefaultValue = string.Empty
            });
            continue;
          }

          if (!seenKeys.Add(sf.Key))
            continue;

          edit.Fields.Add(new ModernTemplateField
          {
            Key = sf.Key,
            Label = sf.Label,
            FieldType = sf.FieldType,
            IsProtected = sf.IsProtected,
            IsCustom = sf.IsCustom,
            Position = pos++,
            DefaultValue = string.Empty
          });
        }
      }
      else
      {
        foreach (string key in new[] { UserNameKey, PasswordKey, UrlKey, NotesKey })
        {
          if (entryAttributes.TryGetValue(key, out var val) && !string.IsNullOrEmpty(val.Value))
          {
            seenKeys.Add(key);
            var type = ParseFieldType(null, val.IsProtected, key);
            edit.Fields.Add(new ModernTemplateField
            {
              Key = key,
              Label = DefaultLabelForKey(key),
              FieldType = type,
              IsProtected = IsProtectedFieldType(type) || val.IsProtected || key == PasswordKey,
              IsCustom = false,
              Position = pos++,
              DefaultValue = string.Empty
            });
          }
        }
      }

      var rawCustomKeys = entryAttributes.Keys.Where(IsCustomFieldKey).ToList();
      var orderedCustomKeys = CustomFieldOrderHelper.OrderKeys(rawCustomKeys, customFieldOrderJson);
      foreach (string key in orderedCustomKeys)
      {
        if (!seenKeys.Add(key))
          continue;

        entryAttributes.TryGetValue(key, out var val);
        bool isProtected = val?.IsProtected ?? false;
        var fieldType = isProtected ? ModernFieldType.ProtectedInline : ModernFieldType.Inline;
        if (val != null && val.Value.Contains('\n'))
          fieldType = isProtected ? ModernFieldType.ProtectedMultiline : ModernFieldType.Multiline;

        edit.Fields.Add(new ModernTemplateField
        {
          Key = key,
          Label = key,
          FieldType = fieldType,
          IsProtected = isProtected,
          IsCustom = true,
          Position = pos++,
          DefaultValue = string.Empty
        });
      }

      return edit;
    }

    /// <summary>
    /// Combines DB templates (sorted A-Z) with non-colliding built-in templates (preserving KeePassXC order).
    /// </summary>
    public static List<ModernTemplateInfo> MergeTemplates(IEnumerable<ModernTemplateInfo> databaseTemplates)
    {
      var dbList = databaseTemplates.ToList();
      dbList.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));

      var existingNames = new HashSet<string>(dbList.Select(t => t.Name), StringComparer.OrdinalIgnoreCase);
      var result = new List<ModernTemplateInfo>(dbList);
      foreach (var builtIn in BuiltInTemplates())
      {
        if (!existingNames.Contains(builtIn.Name))
          result.Add(builtIn);
      }
      return result;
    }

    /// <summary>
    /// Resolves ordered detail fields for an entry (both templated and standard login entries),
    /// matching KeePassXC VaultSession::details field ordering and label resolution.
    /// </summary>
    public static List<ModernEntryFieldItem> ResolveEntryFields(
        IReadOnlyDictionary<string, ModernStringValue> entryAttributes,
        IReadOnlyList<ModernTemplateField>? templateSchema,
        string? customFieldOrderJson)
    {
      var items = new List<ModernEntryFieldItem>();
      var usedKeys = new HashSet<string>(StringComparer.Ordinal);
      bool hasSchema = templateSchema != null && templateSchema.Count > 0;

      // Always keep Title first
      entryAttributes.TryGetValue(TitleKey, out var titleVal);
      items.Add(new ModernEntryFieldItem
      {
        Key = TitleKey,
        Label = "Title",
        Value = titleVal?.Value ?? string.Empty,
        IsProtected = titleVal?.IsProtected ?? false,
        HasValue = !string.IsNullOrEmpty(titleVal?.Value),
        IsCustom = false,
        CanRename = false,
        FromTemplate = false,
        FieldType = ModernFieldType.Inline,
        ExistsOnEntry = entryAttributes.ContainsKey(TitleKey)
      });
      usedKeys.Add(TitleKey);

      if (hasSchema)
      {
        foreach (var sf in templateSchema!)
        {
          if (sf.FieldType == ModernFieldType.Divider)
          {
            items.Add(new ModernEntryFieldItem
            {
              Key = sf.Key,
              Label = sf.Label,
              Value = string.Empty,
              IsProtected = false,
              HasValue = true,
              IsCustom = true,
              CanRename = false,
              FromTemplate = true,
              FieldType = ModernFieldType.Divider,
              TemplatePosition = sf.Position,
              ExistsOnEntry = false
            });
            continue;
          }

          if (IsSpecialTemplateFieldKey(sf.Key))
            continue; // Handled via dedicated entry properties (Tags, OverrideUrl, ExpiryTime)

          usedKeys.Add(sf.Key);
          bool exists = entryAttributes.TryGetValue(sf.Key, out var val);
          string strVal = val?.Value ?? string.Empty;
          bool isProtected = (val?.IsProtected ?? false) || sf.IsProtected || sf.Key == PasswordKey;

          items.Add(new ModernEntryFieldItem
          {
            Key = sf.Key,
            Label = sf.Label,
            Value = strVal,
            IsProtected = isProtected,
            HasValue = !string.IsNullOrEmpty(strVal),
            IsCustom = sf.IsCustom,
            CanRename = false,
            FromTemplate = true,
            FieldType = sf.FieldType,
            TemplatePosition = sf.Position,
            ExistsOnEntry = exists
          });
        }
      }

      // Standard fields not already covered by template schema
      foreach (string stdKey in new[] { UserNameKey, PasswordKey, UrlKey, NotesKey })
      {
        if (!usedKeys.Add(stdKey))
          continue;

        bool exists = entryAttributes.TryGetValue(stdKey, out var val);
        string strVal = val?.Value ?? string.Empty;
        bool isProtected = (val?.IsProtected ?? false) || stdKey == PasswordKey;
        var fieldType = ParseFieldType(null, isProtected, stdKey);

        items.Add(new ModernEntryFieldItem
        {
          Key = stdKey,
          Label = DefaultLabelForKey(stdKey),
          Value = strVal,
          IsProtected = isProtected,
          HasValue = !string.IsNullOrEmpty(strVal),
          IsCustom = false,
          CanRename = false,
          FromTemplate = false,
          FieldType = fieldType,
          ExistsOnEntry = exists
        });
      }

      // Remaining custom fields ordered by KeePassXC.CustomFieldOrder
      var extraKeys = entryAttributes.Keys
          .Where(k => IsCustomFieldKey(k) && !usedKeys.Contains(k))
          .ToList();
      var orderedExtraKeys = CustomFieldOrderHelper.OrderKeys(extraKeys, customFieldOrderJson);

      foreach (string key in orderedExtraKeys)
      {
        usedKeys.Add(key);
        var val = entryAttributes[key];
        bool isProtected = val.IsProtected;
        var fieldType = isProtected
            ? (val.Value.Contains('\n') ? ModernFieldType.ProtectedMultiline : ModernFieldType.ProtectedInline)
            : (val.Value.Contains('\n') ? ModernFieldType.Multiline : ModernFieldType.Inline);

        items.Add(new ModernEntryFieldItem
        {
          Key = key,
          Label = key,
          Value = val.Value,
          IsProtected = isProtected,
          HasValue = !string.IsNullOrEmpty(val.Value),
          IsCustom = true,
          CanRename = true,
          FromTemplate = false,
          FieldType = fieldType,
          ExistsOnEntry = true
        });
      }

      return items;
    }
  }
}
