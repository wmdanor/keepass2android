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
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;

namespace keepass2android.modern.Core
{
  public enum KeeAgentLocationType
  {
    None,
    Attachment,
    File
  }

  public sealed class KeeAgentSettingsInfo
  {
    public bool HasValidSettings { get; set; }
    public bool AllowUseOfSshKey { get; set; }
    public bool AddAtDatabaseOpen { get; set; }
    public bool RemoveAtDatabaseClose { get; set; }
    public bool UseConfirmConstraintWhenAdding { get; set; }
    public bool UseLifetimeConstraintWhenAdding { get; set; }
    public int LifetimeConstraintDuration { get; set; }
    public KeeAgentLocationType LocationType { get; set; } = KeeAgentLocationType.None;
    public string? AttachmentName { get; set; }
    public string? FileName { get; set; }
  }

  /// <summary>
  /// Pure C# helper for SSH Key entry detection, defensive KeeAgent.settings XML parsing,
  /// private key attachment protection, UTF-8 key text decoding, and smart subtitle formatting.
  /// Zero Android or KeePassLib dependencies so it can be exhaustively unit-tested on net9.0.
  /// </summary>
  public static class ModernSshKeyHelper
  {
    public const string KeeAgentSettingsAttachmentName = "KeeAgent.settings";
    public const string SshKeyTemplateTitle = "SSH Key";

    public const string KeyTypeField = "Key Type";
    public const string FingerprintField = "Fingerprint";
    public const string PublicKeyField = "Public Key";

    public const string PrivateKeyMaskedPlaceholder = "••••••••";
    private const int MaxKeeAgentXmlChars = 256 * 1024;
    private const int FingerprintTruncateThreshold = 22;
    private const int FingerprintTruncatePrefixLength = 18;

    /// <summary>
    /// Detects whether an entry should be treated as a native SSH Key entry:
    /// 1. Custom attribute KP2A_TemplateId == "builtin:ssh-key", OR
    /// 2. Resolved KDBX template title == "SSH Key" (case-insensitive), OR
    /// 3. Entry contains a KeeAgent.settings attachment.
    /// </summary>
    public static bool IsSshKeyEntry(
        IReadOnlyDictionary<string, ModernStringValue>? attributes,
        string? resolvedTemplateName,
        IEnumerable<string>? attachmentNames)
    {
      if (attributes != null
          && attributes.TryGetValue(ModernTemplateSchema.Kp2aTemplateIdKey, out var kp2aTemplateId)
          && !string.IsNullOrWhiteSpace(kp2aTemplateId.Value)
          && string.Equals(kp2aTemplateId.Value.Trim(), ModernTemplateSchema.BuiltInSshKeyId, StringComparison.OrdinalIgnoreCase))
      {
        return true;
      }

      if (!string.IsNullOrWhiteSpace(resolvedTemplateName)
          && string.Equals(resolvedTemplateName.Trim(), SshKeyTemplateTitle, StringComparison.OrdinalIgnoreCase))
      {
        return true;
      }

      if (attachmentNames != null)
      {
        foreach (string name in attachmentNames)
        {
          if (IsKeeAgentSettingsName(name))
            return true;
        }
      }

      return false;
    }

    public static bool IsKeeAgentSettingsName(string? attachmentName)
    {
      return !string.IsNullOrWhiteSpace(attachmentName)
          && string.Equals(attachmentName.Trim(), KeeAgentSettingsAttachmentName, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Defensively parses KeeAgent.settings XML bytes with DTDs and external entities disabled.
    /// Returns HasValidSettings = false on null, empty, invalid UTF-8, malformed XML, or XXE payloads.
    /// </summary>
    public static KeeAgentSettingsInfo ParseKeeAgentSettings(byte[]? xmlBytes)
    {
      if (xmlBytes == null || xmlBytes.Length == 0)
        return new KeeAgentSettingsInfo();

      try
      {
        var utf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        string xml = utf8.GetString(xmlBytes);
        if (xml.Length > 0 && xml[0] == '\uFEFF')
          xml = xml.Substring(1);
        return ParseKeeAgentSettings(xml);
      }
      catch
      {
        return new KeeAgentSettingsInfo();
      }
    }

    /// <summary>
    /// Defensively parses KeeAgent.settings XML text with DTDs and external entities prohibited.
    /// </summary>
    public static KeeAgentSettingsInfo ParseKeeAgentSettings(string? xmlText)
    {
      var result = new KeeAgentSettingsInfo();
      if (string.IsNullOrWhiteSpace(xmlText) || xmlText.Length > MaxKeeAgentXmlChars)
        return result;

      try
      {
        var settings = new XmlReaderSettings
        {
          DtdProcessing = DtdProcessing.Prohibit,
          XmlResolver = null,
          IgnoreComments = true,
          IgnoreProcessingInstructions = true,
          IgnoreWhitespace = true,
          MaxCharactersFromEntities = 0,
          MaxCharactersInDocument = MaxKeeAgentXmlChars
        };

        using var sr = new StringReader(xmlText);
        using var reader = XmlReader.Create(sr, settings);

        if (reader.MoveToContent() != XmlNodeType.Element
            || !string.Equals(reader.LocalName, "EntrySettings", StringComparison.OrdinalIgnoreCase))
        {
          return result;
        }

        string? selectedType = null;
        string? attachmentName = null;
        string? fileName = null;

        int rootDepth = reader.Depth;
        while (reader.Read())
        {
          if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == rootDepth)
            break;

          if (reader.NodeType != XmlNodeType.Element)
            continue;

          if (reader.Depth == rootDepth + 1)
          {
            string elemName = reader.LocalName;
            if (string.Equals(elemName, "AllowUseOfSshKey", StringComparison.OrdinalIgnoreCase))
            {
              result.AllowUseOfSshKey = ParseBoolSafe(ReadElementTextSafe(reader));
            }
            else if (string.Equals(elemName, "AddAtDatabaseOpen", StringComparison.OrdinalIgnoreCase))
            {
              result.AddAtDatabaseOpen = ParseBoolSafe(ReadElementTextSafe(reader));
            }
            else if (string.Equals(elemName, "RemoveAtDatabaseClose", StringComparison.OrdinalIgnoreCase))
            {
              result.RemoveAtDatabaseClose = ParseBoolSafe(ReadElementTextSafe(reader));
            }
            else if (string.Equals(elemName, "UseConfirmConstraintWhenAdding", StringComparison.OrdinalIgnoreCase))
            {
              result.UseConfirmConstraintWhenAdding = ParseBoolSafe(ReadElementTextSafe(reader));
            }
            else if (string.Equals(elemName, "UseLifetimeConstraintWhenAdding", StringComparison.OrdinalIgnoreCase))
            {
              result.UseLifetimeConstraintWhenAdding = ParseBoolSafe(ReadElementTextSafe(reader));
            }
            else if (string.Equals(elemName, "LifetimeConstraintDuration", StringComparison.OrdinalIgnoreCase))
            {
              result.LifetimeConstraintDuration = ParsePositiveIntSafe(ReadElementTextSafe(reader));
            }
            else if (string.Equals(elemName, "Location", StringComparison.OrdinalIgnoreCase) && !reader.IsEmptyElement)
            {
              int locDepth = reader.Depth;
              while (reader.Read())
              {
                if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == locDepth)
                  break;

                if (reader.NodeType != XmlNodeType.Element || reader.Depth != locDepth + 1)
                  continue;

                string locElem = reader.LocalName;
                if (string.Equals(locElem, "SelectedType", StringComparison.OrdinalIgnoreCase))
                {
                  selectedType = ReadElementTextSafe(reader).Trim();
                }
                else if (string.Equals(locElem, "AttachmentName", StringComparison.OrdinalIgnoreCase))
                {
                  attachmentName = ReadElementTextSafe(reader).Trim();
                }
                else if (string.Equals(locElem, "FileName", StringComparison.OrdinalIgnoreCase))
                {
                  fileName = ReadElementTextSafe(reader).Trim();
                }
              }
            }
          }
        }

        if (string.Equals(selectedType, "attachment", StringComparison.OrdinalIgnoreCase))
        {
          result.LocationType = KeeAgentLocationType.Attachment;
          result.AttachmentName = string.IsNullOrWhiteSpace(attachmentName) ? null : attachmentName;
        }
        else if (string.Equals(selectedType, "file", StringComparison.OrdinalIgnoreCase))
        {
          result.LocationType = KeeAgentLocationType.File;
          result.FileName = string.IsNullOrWhiteSpace(fileName) ? null : fileName;
        }
        else
        {
          result.LocationType = KeeAgentLocationType.None;
        }

        result.HasValidSettings = true;
        return result;
      }
      catch
      {
        return new KeeAgentSettingsInfo();
      }
    }

    /// <summary>
    /// Returns true if the attachment is either KeeAgent.settings or the managed SSH private key
    /// referenced by a valid KeeAgent.settings Location (SelectedType = attachment).
    /// </summary>
    public static bool IsProtectedSshAttachment(string? attachmentName, KeeAgentSettingsInfo? settings)
    {
      if (string.IsNullOrWhiteSpace(attachmentName))
        return false;

      if (IsKeeAgentSettingsName(attachmentName))
        return true;

      if (settings != null
          && settings.HasValidSettings
          && settings.LocationType == KeeAgentLocationType.Attachment
          && !string.IsNullOrWhiteSpace(settings.AttachmentName))
      {
        if (string.Equals(attachmentName, settings.AttachmentName, StringComparison.Ordinal)
            || string.Equals(attachmentName, settings.AttachmentName, StringComparison.OrdinalIgnoreCase))
        {
          return true;
        }
      }

      return false;
    }

    /// <summary>
    /// Filters out KeeAgent.settings and any managed private key attachment from generic attachment lists.
    /// When KeeAgent.settings is missing or malformed, unrelated attachments are preserved.
    /// </summary>
    public static List<string> FilterGenericAttachments(
        IEnumerable<string>? attachmentNames,
        KeeAgentSettingsInfo? settings)
    {
      var result = new List<string>();
      if (attachmentNames == null)
        return result;

      foreach (string name in attachmentNames)
      {
        if (!IsProtectedSshAttachment(name, settings))
          result.Add(name);
      }
      return result;
    }

    /// <summary>
    /// Finds the exact attachment key in the entry's binary dictionary matching the managed private key name.
    /// Prefers exact ordinal match, falling back to case-insensitive match.
    /// </summary>
    public static string? FindManagedPrivateKeyAttachmentKey(
        IEnumerable<string>? attachmentNames,
        KeeAgentSettingsInfo? settings)
    {
      if (attachmentNames == null
          || settings == null
          || !settings.HasValidSettings
          || settings.LocationType != KeeAgentLocationType.Attachment
          || string.IsNullOrWhiteSpace(settings.AttachmentName))
      {
        return null;
      }

      string? caseInsensitiveMatch = null;
      foreach (string name in attachmentNames)
      {
        if (string.Equals(name, settings.AttachmentName, StringComparison.Ordinal))
          return name;
        if (caseInsensitiveMatch == null
            && string.Equals(name, settings.AttachmentName, StringComparison.OrdinalIgnoreCase))
          caseInsensitiveMatch = name;
      }

      return caseInsensitiveMatch;
    }

    /// <summary>
    /// Decodes raw private key bytes as strict UTF-8 text when printable (PEM/OpenSSH/PPK text).
    /// Returns false for binary/non-UTF-8 keys so callers display a safe byte-size summary instead of garbled text.
    /// </summary>
    public static bool TryDecodePrivateKeyUtf8(byte[]? rawBytes, out string? utf8Text)
    {
      utf8Text = null;
      if (rawBytes == null || rawBytes.Length == 0)
        return false;

      try
      {
        var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
        string decoded = strictUtf8.GetString(rawBytes);
        if (decoded.Length > 0 && decoded[0] == '\uFEFF')
          decoded = decoded.Substring(1);

        if (string.IsNullOrWhiteSpace(decoded))
          return false;

        for (int i = 0; i < decoded.Length; i++)
        {
          char c = decoded[i];
          if (c == '\0')
            return false;
          if (char.IsControl(c) && c != '\r' && c != '\n' && c != '\t')
            return false;
        }

        utf8Text = decoded;
        return true;
      }
      catch
      {
        return false;
      }
    }

    /// <summary>
    /// Formats the smart list subtitle for an SSH Key entry when Username is empty:
    /// "Key Type · truncated Fingerprint" (e.g. "Ed25519 · SHA256:AqTp1vvRRg…").
    /// Fingerprints longer than 22 characters are truncated to the first 18 characters + "…".
    /// </summary>
    public static string? FormatSshKeySubtitle(string? keyType, string? fingerprint)
    {
      string? cleanType = string.IsNullOrWhiteSpace(keyType) ? null : keyType.Trim();
      string? cleanFp = string.IsNullOrWhiteSpace(fingerprint) ? null : fingerprint.Trim();

      if (!string.IsNullOrEmpty(cleanFp) && cleanFp.Length > FingerprintTruncateThreshold)
        cleanFp = cleanFp.Substring(0, FingerprintTruncatePrefixLength) + "…";

      if (!string.IsNullOrEmpty(cleanType) && !string.IsNullOrEmpty(cleanFp))
        return $"{cleanType} · {cleanFp}";

      if (!string.IsNullOrEmpty(cleanType))
        return cleanType;

      if (!string.IsNullOrEmpty(cleanFp))
        return cleanFp;

      return null;
    }

    /// <summary>
    /// Builds read-only policy chip labels from parsed KeeAgent.settings.
    /// </summary>
    public static List<string> GetPolicyChips(KeeAgentSettingsInfo? settings)
    {
      var chips = new List<string>();
      if (settings == null || !settings.HasValidSettings)
        return chips;

      if (settings.AddAtDatabaseOpen)
        chips.Add("Add at unlock");
      if (settings.RemoveAtDatabaseClose)
        chips.Add("Remove at lock");
      if (settings.UseConfirmConstraintWhenAdding)
        chips.Add("Confirm on use");
      if (settings.UseLifetimeConstraintWhenAdding && settings.LifetimeConstraintDuration > 0)
        chips.Add($"Lifetime {settings.LifetimeConstraintDuration}s");

      return chips;
    }

    private static string ReadElementTextSafe(XmlReader reader)
    {
      if (reader.IsEmptyElement)
        return string.Empty;

      var sb = new StringBuilder();
      int depth = reader.Depth;
      while (reader.Read())
      {
        if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == depth)
          break;
        if (reader.NodeType == XmlNodeType.Text || reader.NodeType == XmlNodeType.CDATA || reader.NodeType == XmlNodeType.SignificantWhitespace)
          sb.Append(reader.Value);
      }
      return sb.ToString();
    }

    private static bool ParseBoolSafe(string? raw)
    {
      if (string.IsNullOrWhiteSpace(raw))
        return false;
      return bool.TryParse(raw.Trim(), out bool parsed) && parsed;
    }

    private static int ParsePositiveIntSafe(string? raw)
    {
      if (string.IsNullOrWhiteSpace(raw))
        return 0;
      return int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed) && parsed > 0
          ? parsed
          : 0;
    }
  }
}
