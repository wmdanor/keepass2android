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
  /// <summary>
  /// A website or Android app which an entry is linked to, apart from the main URL.
  /// </summary>
  public sealed class EntryLink
  {
    /// <summary>Entry field which contains the link, or null if it isn't saved yet.</summary>
    public string? Key { get; set; }

    /// <summary>A URL, or the package name of an app.</summary>
    public string Value { get; set; } = string.Empty;

    public bool IsApp { get; set; }
    public bool IsProtected { get; set; }

    /// <summary>The entry contains the app's signature, so the app may use the entry's passkey.</summary>
    public bool IsVerifiedApp { get; set; }
  }

  /// <summary>
  /// Reads and writes the entry fields for linked websites and apps. See "Websites and apps" in
  /// docs/CROSS_PLATFORM_UX_DECISIONS.md for the names used by the different KeePass apps.
  /// </summary>
  public static class EntryLinkFields
  {
    private const string AppPrefix = "AndroidApp";
    private const string AppSignaturePrefix = "AndroidApp Signature";
    private const string NewUrlPrefix = EntryLinkMatcher.AdditionalUrlPrefix + "_";

    /// <summary>True for additional websites and apps, but not for the main URL.</summary>
    public static bool IsLinkKey(string? key) => key != EntryLinkMatcher.UrlField && EntryLinkMatcher.IsLinkField(key);

    /// <summary>True for "AndroidApp Signature" and "AndroidApp Signature_1".</summary>
    public static bool IsAppSignatureKey(string? key) =>
      key != null && key.StartsWith(AppSignaturePrefix, StringComparison.Ordinal)
      && (key.Length == AppSignaturePrefix.Length
          || (key[AppSignaturePrefix.Length] == '_' && TryParseNumber(key.Substring(AppSignaturePrefix.Length + 1), out _)));

    /// <summary>
    /// Returns the field with the signature of an app, or null if there can't be one: "AndroidApp1" is written without.
    /// </summary>
    public static string? GetAppSignatureKey(string? key)
    {
      if (key == null || !EntryLinkMatcher.IsAppField(key))
        return null;
      string suffix = key.Substring(AppPrefix.Length);
      return suffix.Length == 0 || suffix[0] == '_' ? AppSignaturePrefix + suffix : null;
    }

    /// <summary>
    /// Returns the name which a user gave to a website, for example "Work" for "KP2A_URL_Work", or null.
    /// </summary>
    public static string? GetCustomLabel(string? key)
    {
      if (key == null || !key.StartsWith(NewUrlPrefix, StringComparison.Ordinal))
        return null;
      string label = key.Substring(NewUrlPrefix.Length).Trim();
      return label.Length == 0 || TryParseNumber(label, out _) ? null : label;
    }

    /// <summary>
    /// Creates a link from what a user typed: a URL, or "androidapp://" followed by a package name.
    /// </summary>
    public static EntryLink Parse(string? text)
    {
      string value = (text ?? string.Empty).Trim();
      string? package = EntryLinkMatcher.GetPackageName(value);
      return new EntryLink { Value = package ?? value, IsApp = package != null };
    }

    /// <summary>
    /// False if a user typed something which can never match a website. Values which were like this before are accepted:
    /// KeePassXC supports wildcards and quoted URLs, which are kept but never match here. So are placeholders.
    /// </summary>
    public static bool IsAcceptedEdit(string originalValue, EntryLink link)
    {
      var parsed = Parse(link.Value);
      return link.IsApp || parsed.IsApp || parsed.Value.Length == 0
             || parsed.Value == originalValue
             || parsed.Value.Contains('{')
             || EntryLinkMatcher.GetHost(parsed.Value) != null
             || (originalValue.Length > 0 && EntryLinkMatcher.GetHost(originalValue) == null);
    }

    /// <summary>
    /// Returns the linked websites followed by the linked apps. Empty fields are left out.
    /// </summary>
    public static List<EntryLink> Read(IEnumerable<KeyValuePair<string, ModernStringValue>> fields)
    {
      var byKey = fields.Where(f => IsLinkKey(f.Key) || IsAppSignatureKey(f.Key)).ToDictionary(f => f.Key, f => f.Value);
      var links = new List<EntryLink>();
      foreach (var field in byKey.Where(f => IsLinkKey(f.Key)))
      {
        var link = Parse(field.Value.Value);
        if (link.Value.Length == 0)
          continue;

        link.Key = field.Key;
        link.IsApp |= EntryLinkMatcher.IsAppField(field.Key);
        link.IsProtected = field.Value.IsProtected;
        string? signatureKey = GetAppSignatureKey(field.Key);
        link.IsVerifiedApp = signatureKey != null && byKey.TryGetValue(signatureKey, out var signature)
                             && !string.IsNullOrWhiteSpace(signature.Value);
        links.Add(link);
      }

      // KP2A_URL_2 comes before KP2A_URL_10
      return links.OrderBy(l => l.IsApp)
        .ThenBy(l => l.Key!.TrimEnd(Digits), StringComparer.Ordinal)
        .ThenBy(l => TryParseNumber(l.Key!.Substring(l.Key!.TrimEnd(Digits).Length), out ulong number) ? number : 0)
        .ToList();
    }

    /// <summary>
    /// Returns all link fields of an entry after its links were edited to <paramref name="links"/>.
    /// Fields of links which didn't change keep their name and value, so other KeePass apps still find them.
    /// </summary>
    /// <param name="original">The fields before editing.</param>
    /// <param name="links">All links which the entry should have.</param>
    /// <param name="otherKeys">Names which are used by other fields of the entry.</param>
    public static Dictionary<string, ModernStringValue> Write(
      IReadOnlyDictionary<string, ModernStringValue> original, IEnumerable<EntryLink> links, ICollection<string> otherKeys)
    {
      var result = new Dictionary<string, ModernStringValue>(StringComparer.Ordinal);
      var added = new List<EntryLink>();
      foreach (var link in links)
      {
        // Older Keepass2Android versions show a website without a number as a custom field, so it gets a new name
        if (link.Key == null || link.Key == EntryLinkMatcher.AdditionalUrlPrefix || !original.TryGetValue(link.Key, out var field))
        {
          added.Add(link);
          continue;
        }

        var before = Parse(field.Value);
        var after = Parse(link.Value);
        if (after.Value == before.Value)
        {
          result[link.Key] = field;
          string? signatureKey = GetAppSignatureKey(link.Key);
          if (signatureKey != null && original.TryGetValue(signatureKey, out var signature))
            result[signatureKey] = signature;
        }
        else if (link.IsApp || after.IsApp)
          added.Add(link); // The signature belongs to the previous app
        else if (after.Value.Length > 0)
          result[link.Key] = new ModernStringValue { Value = after.Value, IsProtected = field.IsProtected };
      }

      foreach (var link in added)
      {
        var parsed = Parse(link.Value);
        if (parsed.Value.Length == 0)
          continue;

        bool isApp = link.IsApp || parsed.IsApp;
        string prefix = isApp ? AppPrefix : NewUrlPrefix;
        int number = 1;
        while (result.ContainsKey(prefix + number) || otherKeys.Contains(prefix + number))
          number++;
        result[prefix + number] = new ModernStringValue
        {
          Value = isApp ? EntryLinkMatcher.AndroidAppScheme + parsed.Value : parsed.Value,
          IsProtected = link.IsProtected
        };
      }
      return result;
    }

    private static readonly char[] Digits = "0123456789".ToCharArray();

    private static bool TryParseNumber(string text, out ulong number) =>
      ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number);
  }
}
