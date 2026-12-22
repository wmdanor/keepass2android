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

namespace keepass2android.modern.Core
{
  public enum ModernFilterKind
  {
    AllItems,
    Favorites,
    OneTimePasswords,
    Passkeys,
    WeakPasswords,
    Expired,
    RecycleBin,
    LoginItems,
    Template,
    Group,
    Tag
  }

  public enum ModernSortOrder
  {
    TitleAsc,
    TitleDesc,
    ModifiedDesc,
    CreatedDesc,
    FolderAsc
  }

  /// <summary>
  /// Converts the item list sort order to and from its stored preference value. Names are stored
  /// instead of numbers, so reordering the enum cannot change a saved choice.
  /// </summary>
  public static class ModernSortOrderSetting
  {
    public const ModernSortOrder Default = ModernSortOrder.TitleAsc;

    public static string ToStoredValue(ModernSortOrder order) => order.ToString();

    public static ModernSortOrder FromStoredValue(string? stored)
    {
      foreach (ModernSortOrder order in Enum.GetValues<ModernSortOrder>())
      {
        if (string.Equals(ToStoredValue(order), stored, StringComparison.Ordinal))
          return order;
      }
      return Default;
    }
  }

  public sealed class ModernVaultFilter
  {
    public ModernFilterKind Kind { get; set; } = ModernFilterKind.AllItems;
    public string? GroupUuidHex { get; set; }
    public string? TagName { get; set; }
    public string? TemplateIdOrName { get; set; }
    public string? Query { get; set; }
    public ModernSortOrder SortOrder { get; set; } = ModernSortOrder.TitleAsc;
  }

  public sealed class ModernVaultEntrySummary
  {
    public string UuidHex { get; set; } = string.Empty;
    public string GroupUuidHex { get; set; } = string.Empty;
    public string GroupName { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public string? TemplateId { get; set; }
    public string? TemplateName { get; set; }
    public bool IsTemplateDefinition { get; set; }
    public bool IsRecycled { get; set; }
    public bool IsExpired { get; set; }
    public bool HasTotp { get; set; }
    public bool HasPasskey { get; set; }
    public bool HasAttachments { get; set; }
    public bool IsSshKey { get; set; }
    public PasswordQuality PasswordQuality { get; set; } = PasswordQuality.Empty;
    public List<string> Tags { get; set; } = new List<string>();
    public IReadOnlyDictionary<string, ModernStringValue> Attributes { get; set; } =
        new Dictionary<string, ModernStringValue>(StringComparer.Ordinal);
    public DateTime CreationTimeUtc { get; set; }
    public DateTime LastModificationTimeUtc { get; set; }

    public bool IsFavorite => Tags.Any(t => string.Equals(t, "Favorite", StringComparison.OrdinalIgnoreCase));
    public bool IsWeak => PasswordQuality == PasswordQuality.Bad || PasswordQuality == PasswordQuality.Poor || PasswordQuality == PasswordQuality.Weak;
  }

  /// <summary>
  /// Pure C# filtering, search query syntax parsing, sorting, and 1Password-style smart row subtitle formatting.
  /// </summary>
  public static class ModernVaultFilterEngine
  {
    public const string FavoriteTag = "Favorite";

    public static bool Matches(ModernVaultEntrySummary entry, ModernVaultFilter filter)
    {
      if (entry.IsTemplateDefinition)
        return false;

      // Recycle bin isolation: regular views exclude recycled entries unless specifically viewing RecycleBin
      if (filter.Kind == ModernFilterKind.RecycleBin)
      {
        if (!entry.IsRecycled)
          return false;
      }
      else if (entry.IsRecycled)
      {
        return false;
      }

      switch (filter.Kind)
      {
        case ModernFilterKind.Favorites:
          if (!entry.IsFavorite)
            return false;
          break;
        case ModernFilterKind.OneTimePasswords:
          if (!entry.HasTotp)
            return false;
          break;
        case ModernFilterKind.Passkeys:
          if (!entry.HasPasskey)
            return false;
          break;
        case ModernFilterKind.WeakPasswords:
          if (!entry.IsWeak)
            return false;
          break;
        case ModernFilterKind.Expired:
          if (!entry.IsExpired)
            return false;
          break;
        case ModernFilterKind.LoginItems:
          if (!string.IsNullOrEmpty(entry.TemplateName) || !string.IsNullOrEmpty(entry.TemplateId) || entry.IsSshKey)
            return false;
          break;
        case ModernFilterKind.Template:
          if (!MatchesTemplateFilter(entry, filter.TemplateIdOrName))
            return false;
          break;
        case ModernFilterKind.Group:
          if (!string.IsNullOrEmpty(filter.GroupUuidHex)
              && !string.Equals(entry.GroupUuidHex, filter.GroupUuidHex, StringComparison.OrdinalIgnoreCase))
            return false;
          break;
        case ModernFilterKind.Tag:
          if (!string.IsNullOrEmpty(filter.TagName)
              && !entry.Tags.Any(t => string.Equals(t, filter.TagName, StringComparison.OrdinalIgnoreCase)))
            return false;
          break;
      }

      return MatchesQuery(entry, filter.Query);
    }

    public static bool MatchesTemplateFilter(ModernVaultEntrySummary entry, string? templateIdOrName)
    {
      if (string.IsNullOrWhiteSpace(templateIdOrName))
        return true;

      string target = templateIdOrName.Trim();
      if (!string.IsNullOrEmpty(entry.TemplateId)
          && string.Equals(entry.TemplateId, target, StringComparison.OrdinalIgnoreCase))
        return true;

      if (!string.IsNullOrEmpty(entry.TemplateName)
          && string.Equals(entry.TemplateName, target, StringComparison.OrdinalIgnoreCase))
        return true;

      var builtIn = ModernTemplateSchema.FindBuiltInById(target);
      if (builtIn != null && !string.IsNullOrEmpty(entry.TemplateName)
          && string.Equals(entry.TemplateName, builtIn.Name, StringComparison.OrdinalIgnoreCase))
        return true;

      if (entry.IsSshKey
          && (string.Equals(target, ModernTemplateSchema.BuiltInSshKeyId, StringComparison.OrdinalIgnoreCase)
              || string.Equals(target, ModernSshKeyHelper.SshKeyTemplateTitle, StringComparison.OrdinalIgnoreCase)))
        return true;

      return false;
    }

    /// <summary>
    /// Resolves a human-readable display name for a template filter key (UUID hex, built-in ID, or name).
    /// Never returns a raw UUID hex string or internal "builtin:*" identifier.
    /// </summary>
    public static string ResolveTemplateDisplayName(
        string? templateIdOrName,
        IEnumerable<ModernTemplateInfo>? availableTemplates,
        string fallbackLabel = "Template")
    {
      if (string.IsNullOrWhiteSpace(templateIdOrName))
        return fallbackLabel;

      string target = templateIdOrName.Trim();
      if (availableTemplates != null)
      {
        ModernTemplateInfo? nameMatch = null;
        foreach (var t in availableTemplates)
        {
          if (t == null)
            continue;

          if (!string.IsNullOrEmpty(t.Id)
              && string.Equals(t.Id, target, StringComparison.OrdinalIgnoreCase)
              && !string.IsNullOrWhiteSpace(t.Name))
          {
            return t.Name;
          }

          if (nameMatch == null
              && !string.IsNullOrWhiteSpace(t.Name)
              && string.Equals(t.Name, target, StringComparison.OrdinalIgnoreCase))
          {
            nameMatch = t;
          }
        }

        if (nameMatch != null)
          return nameMatch.Name;
      }

      var builtIn = ModernTemplateSchema.FindBuiltInById(target);
      if (builtIn != null && !string.IsNullOrWhiteSpace(builtIn.Name))
        return builtIn.Name;

      if (target.StartsWith(ModernTemplateSchema.BuiltInPrefix, StringComparison.OrdinalIgnoreCase)
          || ModernTemplateSchema.TryParseTemplateUuidBytes(target, out _))
      {
        return fallbackLabel;
      }

      return target;
    }

    public static bool MatchesQuery(ModernVaultEntrySummary entry, string? rawQuery)
    {
      if (string.IsNullOrWhiteSpace(rawQuery))
        return true;

      var tokens = Tokenize(rawQuery);
      foreach (string token in tokens)
      {
        if (!MatchesToken(entry, token))
          return false;
      }
      return true;
    }

    private static bool MatchesToken(ModernVaultEntrySummary entry, string token)
    {
      int colon = token.IndexOf(':');
      if (colon > 0 && colon < token.Length - 1)
      {
        string prefix = token.Substring(0, colon).ToLowerInvariant();
        string arg = token.Substring(colon + 1);
        switch (prefix)
        {
          case "tag":
            return entry.Tags.Any(t => t.Contains(arg, StringComparison.OrdinalIgnoreCase));
          case "group":
            return entry.GroupName.Contains(arg, StringComparison.OrdinalIgnoreCase);
          case "url":
            return entry.Url.Contains(arg, StringComparison.OrdinalIgnoreCase) || HasLinkContaining(entry, arg);
          case "user":
          case "username":
            return entry.Username.Contains(arg, StringComparison.OrdinalIgnoreCase);
          case "title":
            return entry.Title.Contains(arg, StringComparison.OrdinalIgnoreCase);
          case "is":
            return arg.ToLowerInvariant() switch
            {
              "totp" or "otp" or "2fa" => entry.HasTotp,
              "passkey" => entry.HasPasskey,
              "ssh" or "sshkey" => entry.IsSshKey,
              "weak" => entry.IsWeak,
              "expired" => entry.IsExpired,
              "favorite" or "fav" => entry.IsFavorite,
              "recycled" => entry.IsRecycled,
              _ => false
            };
        }
      }

      if (entry.Title.Contains(token, StringComparison.OrdinalIgnoreCase)
          || entry.Username.Contains(token, StringComparison.OrdinalIgnoreCase)
          || entry.Url.Contains(token, StringComparison.OrdinalIgnoreCase)
          || entry.Notes.Contains(token, StringComparison.OrdinalIgnoreCase)
          || entry.GroupName.Contains(token, StringComparison.OrdinalIgnoreCase)
          || (!string.IsNullOrEmpty(entry.TemplateName) && entry.TemplateName.Contains(token, StringComparison.OrdinalIgnoreCase))
          || entry.Tags.Any(t => t.Contains(token, StringComparison.OrdinalIgnoreCase)))
      {
        return true;
      }

      foreach (var kvp in entry.Attributes)
      {
        if (!ModernTemplateSchema.IsCustomFieldKey(kvp.Key) || kvp.Value.IsProtected)
          continue;

        if (kvp.Key.Contains(token, StringComparison.OrdinalIgnoreCase)
            || kvp.Value.Value.Contains(token, StringComparison.OrdinalIgnoreCase))
          return true;
      }

      return HasLinkContaining(entry, token);
    }

    private static bool HasLinkContaining(ModernVaultEntrySummary entry, string text) =>
      EntryLinkFields.Read(entry.Attributes).Any(l => !l.IsProtected && l.Value.Contains(text, StringComparison.OrdinalIgnoreCase));

    public static List<ModernVaultEntrySummary> FilterAndSort(
        IEnumerable<ModernVaultEntrySummary> entries,
        ModernVaultFilter filter)
    {
      var list = entries.Where(e => Matches(e, filter)).ToList();

      Comparison<ModernVaultEntrySummary> cmp = filter.SortOrder switch
      {
        ModernSortOrder.TitleDesc => (a, b) => string.Compare(b.Title, a.Title, StringComparison.OrdinalIgnoreCase),
        ModernSortOrder.ModifiedDesc => (a, b) =>
        {
          int t = b.LastModificationTimeUtc.CompareTo(a.LastModificationTimeUtc);
          return t != 0 ? t : string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase);
        },
        ModernSortOrder.CreatedDesc => (a, b) =>
        {
          int t = b.CreationTimeUtc.CompareTo(a.CreationTimeUtc);
          return t != 0 ? t : string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase);
        },
        ModernSortOrder.FolderAsc => (a, b) =>
        {
          int g = string.Compare(a.GroupName, b.GroupName, StringComparison.OrdinalIgnoreCase);
          return g != 0 ? g : string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase);
        },
        _ => (a, b) => string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase)
      };

      list.Sort(cmp);
      return list;
    }

    /// <summary>
    /// Formats a clean 1Password-style secondary line for an entry row, honoring template fields,
    /// credit-card last-4 masking, bank/Wi-Fi/identity fields, URL host extraction, and maskNotes setting.
    /// </summary>
    public static string BuildEntrySubtitle(
        ModernVaultEntrySummary entry,
        bool showUsername = true,
        bool maskNotes = false)
    {
      if (showUsername && !string.IsNullOrWhiteSpace(entry.Username))
        return entry.Username.Trim();

      // SSH Key smart subtitle: "Key Type · <truncated Fingerprint>"
      if (entry.IsSshKey
          || string.Equals(entry.TemplateId, ModernTemplateSchema.BuiltInSshKeyId, StringComparison.OrdinalIgnoreCase)
          || string.Equals(entry.TemplateName, ModernSshKeyHelper.SshKeyTemplateTitle, StringComparison.OrdinalIgnoreCase))
      {
        string? keyType = TryGetNonEmptyUnprotectedAttr(entry.Attributes, ModernSshKeyHelper.KeyTypeField);
        string? fingerprint = TryGetNonEmptyUnprotectedAttr(entry.Attributes, ModernSshKeyHelper.FingerprintField);
        string? sshSubtitle = ModernSshKeyHelper.FormatSshKeySubtitle(keyType, fingerprint);
        if (!string.IsNullOrEmpty(sshSubtitle))
          return sshSubtitle;
      }

      // Credit card last-4 masking
      string? cardNumber = TryGetNonEmptyUnprotectedAttr(entry.Attributes, "Card Number")
          ?? TryGetNonEmptyUnprotectedAttr(entry.Attributes, "Number");
      if (!string.IsNullOrEmpty(cardNumber) && IsCardLikeEntry(entry))
      {
        string digits = new string(cardNumber.Where(char.IsDigit).ToArray());
        if (digits.Length >= 4)
          return $"•••• {digits.Substring(digits.Length - 4)}";
      }

      // Bank account / Wi-Fi / Identity fields
      string? bankHolder = TryGetNonEmptyUnprotectedAttr(entry.Attributes, "Bank Name")
          ?? TryGetNonEmptyUnprotectedAttr(entry.Attributes, "Account Holder");
      if (!string.IsNullOrEmpty(bankHolder))
        return bankHolder;

      string? ssid = TryGetNonEmptyUnprotectedAttr(entry.Attributes, "SSID");
      if (!string.IsNullOrEmpty(ssid))
        return ssid;

      string? identitySub = TryGetNonEmptyUnprotectedAttr(entry.Attributes, "Email")
          ?? TryGetNonEmptyUnprotectedAttr(entry.Attributes, "Full Name");
      if (!string.IsNullOrEmpty(identitySub))
        return identitySub;

      if (!string.IsNullOrWhiteSpace(entry.Url))
      {
        if (Uri.TryCreate(entry.Url.Trim(), UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
          return uri.Host;
        return entry.Url.Trim();
      }

      if (!maskNotes && !string.IsNullOrWhiteSpace(entry.Notes))
      {
        foreach (string line in entry.Notes.Split('\n'))
        {
          string trimmed = line.Trim();
          if (!string.IsNullOrEmpty(trimmed))
            return trimmed;
        }
      }

      return entry.GroupName;
    }

    private static bool IsCardLikeEntry(ModernVaultEntrySummary entry)
    {
      if (!string.IsNullOrEmpty(entry.TemplateName)
          && entry.TemplateName.Contains("Card", StringComparison.OrdinalIgnoreCase))
        return true;

      return entry.Attributes.ContainsKey("Card Number")
          || entry.Attributes.ContainsKey("CVV")
          || entry.Attributes.ContainsKey("Cardholder");
    }

    private static string? TryGetNonEmptyUnprotectedAttr(
        IReadOnlyDictionary<string, ModernStringValue> attrs,
        string key)
    {
      if (attrs.TryGetValue(key, out var val) && !val.IsProtected && !string.IsNullOrWhiteSpace(val.Value))
        return val.Value.Trim();
      return null;
    }

    private static List<string> Tokenize(string input)
    {
      var tokens = new List<string>();
      int i = 0;
      while (i < input.Length)
      {
        while (i < input.Length && char.IsWhiteSpace(input[i]))
          i++;
        if (i >= input.Length)
          break;

        if (input[i] == '"')
        {
          i++;
          int start = i;
          while (i < input.Length && input[i] != '"')
            i++;
          if (i > start)
            tokens.Add(input.Substring(start, i - start));
          if (i < input.Length && input[i] == '"')
            i++;
        }
        else
        {
          int start = i;
          while (i < input.Length && !char.IsWhiteSpace(input[i]))
            i++;
          tokens.Add(input.Substring(start, i - start));
        }
      }
      return tokens;
    }
  }
}
