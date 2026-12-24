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
  public sealed class SshKeyCandidateInfo
  {
    public string UuidHex { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public string KeyType { get; set; } = string.Empty;
    public string Fingerprint { get; set; } = string.Empty;
    public string? AttachmentName { get; set; }
    public bool AllowUseOfSshKey { get; set; } = true;
    public bool AddAtDatabaseOpen { get; set; }
    public bool IsRecycled { get; set; }
    public bool IsTemplateDefinition { get; set; }
  }

  /// <summary>
  /// Pure C# helper for vault-backed SFTP SSH key selectors (vault:auto / vault:&lt;UUID&gt;),
  /// and deterministic candidate ranking respecting SSH MaxAuthTries.
  /// Zero Android or KeePassLib dependencies so it can be exhaustively unit-tested on net9.0.
  /// </summary>
  public static class ModernSftpVaultKeyHelper
  {
    public const string VaultKeyPrefix = "vault:";
    public const string AutoSelector = "auto";
    public const string AutoKeyName = VaultKeyPrefix + AutoSelector;
    public const int MaxAutoCandidates = 5;

    public static bool IsVaultKeyName(string? keyName)
    {
      if (string.IsNullOrWhiteSpace(keyName))
        return false;

      return keyName.Trim().StartsWith(VaultKeyPrefix, StringComparison.OrdinalIgnoreCase);
    }

    public static string BuildVaultKeyName(string? entryUuidHex)
    {
      if (string.IsNullOrWhiteSpace(entryUuidHex)
          || string.Equals(entryUuidHex.Trim(), AutoSelector, StringComparison.OrdinalIgnoreCase))
      {
        return AutoKeyName;
      }

      string trimmed = entryUuidHex.Trim();
      if (ModernTemplateSchema.TryParseTemplateUuidBytes(trimmed, out byte[] bytes))
        return VaultKeyPrefix + ModernTemplateSchema.ToUppercaseHexUuid(bytes);

      return AutoKeyName;
    }

    public static bool TryExtractVaultKeySelector(string? keyName, out string selector)
    {
      selector = string.Empty;
      if (!IsVaultKeyName(keyName))
        return false;

      string raw = keyName!.Trim().Substring(VaultKeyPrefix.Length).Trim();
      if (string.IsNullOrEmpty(raw))
      {
        selector = AutoSelector;
        return true;
      }

      if (string.Equals(raw, AutoSelector, StringComparison.OrdinalIgnoreCase))
      {
        selector = AutoSelector;
        return true;
      }

      if (ModernTemplateSchema.TryParseTemplateUuidBytes(raw, out byte[] bytes))
      {
        selector = ModernTemplateSchema.ToUppercaseHexUuid(bytes);
        return true;
      }

      return false;
    }

    /// <summary>
    /// Selects and orders eligible SSH Key candidates from the unlocked vault for a given
    /// vault selector ("auto" or 32-char uppercase UUID hex) and SFTP target.
    /// Never returns recycled entries, template definitions, or entries without a private key attachment.
    /// </summary>
    public static List<SshKeyCandidateInfo> SelectCandidates(
        IEnumerable<SshKeyCandidateInfo>? entries,
        string? selector,
        string? host,
        string? username,
        string? lastWorkingUuidHex = null,
        int maxAutoCandidates = MaxAutoCandidates)
    {
      var result = new List<SshKeyCandidateInfo>();
      if (entries == null)
        return result;

      var eligible = entries
          .Where(e => e != null
              && !e.IsRecycled
              && !e.IsTemplateDefinition
              && !string.IsNullOrWhiteSpace(e.UuidHex)
              && !string.IsNullOrWhiteSpace(e.AttachmentName))
          .ToList();

      if (eligible.Count == 0)
        return result;

      string cleanSelector = (selector ?? AutoSelector).Trim();
      if (!string.IsNullOrEmpty(cleanSelector)
          && !string.Equals(cleanSelector, AutoSelector, StringComparison.OrdinalIgnoreCase))
      {
        string normalizedTarget = ModernTemplateSchema.TryParseTemplateUuidBytes(cleanSelector, out byte[] targetBytes)
            ? ModernTemplateSchema.ToUppercaseHexUuid(targetBytes)
            : cleanSelector;

        var exact = eligible.FirstOrDefault(e =>
            string.Equals(e.UuidHex.Trim(), normalizedTarget, StringComparison.OrdinalIgnoreCase));
        if (exact != null)
          result.Add(exact);
        return result;
      }

      string cleanHost = (host ?? string.Empty).Trim();
      string cleanUser = (username ?? string.Empty).Trim();
      string cleanLastWorking = (lastWorkingUuidHex ?? string.Empty).Trim();

      // Do not offer keys which are disabled for the SSH agent to a server they are not meant for.
      // If no key is enabled, the user never configured this, so all of them remain candidates.
      if (eligible.Any(e => e.AllowUseOfSshKey))
        eligible = eligible.Where(e => e.AllowUseOfSshKey || MatchesTarget(e, cleanHost)).ToList();

      var ranked = eligible
          .OrderByDescending(e => !string.IsNullOrEmpty(cleanLastWorking)
              && string.Equals(e.UuidHex.Trim(), cleanLastWorking, StringComparison.OrdinalIgnoreCase))
          .ThenByDescending(e => e.AllowUseOfSshKey)
          .ThenByDescending(e => MatchesTarget(e, cleanHost))
          .ThenByDescending(e => MatchesTarget(e, cleanUser))
          .ThenByDescending(e => e.AddAtDatabaseOpen)
          .ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase)
          .ThenBy(e => e.UuidHex, StringComparer.OrdinalIgnoreCase);

      int cap = maxAutoCandidates > 0 ? maxAutoCandidates : MaxAutoCandidates;
      result.AddRange(ranked.Take(cap));
      return result;
    }

    /// <summary>
    /// Validates user-supplied SFTP bootstrap target fields before building an sftp:// URI.
    /// Rejects control characters, invalid authority delimiters in host, and query/fragment
    /// delimiters ('?', '#') in remotePath to prevent SFTP option injection.
    /// </summary>
    public static bool TryValidateBootstrapTarget(
        string? host,
        string? username,
        string? remotePath,
        out string normalizedHost,
        out string normalizedUsername,
        out string normalizedRemotePath,
        out string? error)
    {
      string rawHost = host ?? string.Empty;
      string rawUsername = username ?? string.Empty;
      string rawRemotePath = remotePath ?? string.Empty;
      normalizedHost = rawHost.Trim();
      normalizedUsername = rawUsername.Trim();
      normalizedRemotePath = rawRemotePath.Trim();
      error = null;

      if (ContainsControlChar(rawHost))
      {
        error = "SFTP host contains invalid characters.";
        return false;
      }
      if (string.IsNullOrEmpty(normalizedHost))
      {
        error = "SFTP host is required.";
        return false;
      }
      if (ContainsControlOrWhitespace(normalizedHost) || normalizedHost.IndexOfAny(new[] { '/', '?', '#', '@' }) >= 0)
      {
        error = "SFTP host contains invalid characters.";
        return false;
      }

      if (ContainsControlChar(rawUsername))
      {
        error = "SFTP username contains invalid control characters.";
        return false;
      }
      if (string.IsNullOrEmpty(normalizedUsername))
      {
        error = "SFTP username is required.";
        return false;
      }

      if (ContainsControlChar(rawRemotePath))
      {
        error = "Remote database path must not contain '?', '#', or control characters.";
        return false;
      }
      if (string.IsNullOrEmpty(normalizedRemotePath))
      {
        error = "Remote database path is required (e.g. /path/to/vault.kdbx).";
        return false;
      }
      if (normalizedRemotePath.IndexOfAny(new[] { '?', '#' }) >= 0)
      {
        error = "Remote database path must not contain '?', '#', or control characters.";
        return false;
      }

      if (!normalizedRemotePath.StartsWith("/", StringComparison.Ordinal))
        normalizedRemotePath = "/" + normalizedRemotePath;

      return true;
    }

    /// <summary>
    /// Validates interactive SFTP connection dialog inputs (host, port text, username, password,
    /// and initial directory) before building an sftp:// URI, returning a clear error message
    /// instead of throwing on incomplete or malformed fields.
    /// </summary>
    public static bool TryValidateConnectionInput(
        string? host,
        string? portText,
        int defaultPort,
        string? username,
        string? password,
        string? initialPath,
        out string normalizedHost,
        out int port,
        out string normalizedUsername,
        out string normalizedInitialPath,
        out string? error)
    {
      string rawHost = host ?? string.Empty;
      string rawUsername = username ?? string.Empty;
      string rawInitialPath = initialPath ?? string.Empty;
      normalizedHost = rawHost.Trim();
      normalizedUsername = rawUsername.Trim();
      normalizedInitialPath = rawInitialPath.Trim();
      port = defaultPort;
      error = null;

      if (ContainsControlChar(rawHost)
          || string.IsNullOrEmpty(normalizedHost)
          || ContainsControlOrWhitespace(normalizedHost)
          || normalizedHost.IndexOfAny(new[] { '/', '?', '#', '@' }) >= 0)
      {
        error = string.IsNullOrEmpty(normalizedHost)
            ? "SFTP host is required."
            : "SFTP host contains invalid characters.";
        return false;
      }

      string trimmedPort = (portText ?? string.Empty).Trim();
      if (!string.IsNullOrEmpty(trimmedPort))
      {
        if (!int.TryParse(
                trimmedPort,
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out int parsedPort)
            || parsedPort < 1 || parsedPort > 65535)
        {
          error = "SFTP port must be a number between 1 and 65535.";
          return false;
        }
        port = parsedPort;
      }

      if (ContainsControlChar(rawUsername))
      {
        error = "SFTP username contains invalid control characters.";
        return false;
      }
      if (string.IsNullOrEmpty(normalizedUsername))
      {
        error = "SFTP username is required.";
        return false;
      }

      if (password != null && ContainsControlChar(password))
      {
        error = "SFTP password contains invalid control characters.";
        return false;
      }

      if (ContainsControlChar(rawInitialPath))
      {
        error = "SFTP initial path contains invalid control characters.";
        return false;
      }
      if (string.IsNullOrEmpty(normalizedInitialPath))
        normalizedInitialPath = "/";
      else if (!normalizedInitialPath.StartsWith("/", StringComparison.Ordinal))
        normalizedInitialPath = "/" + normalizedInitialPath;

      return true;
    }

    private static bool ContainsControlChar(string value)
    {
      foreach (char c in value)
      {
        if (char.IsControl(c))
          return true;
      }
      return false;
    }

    private static bool ContainsControlOrWhitespace(string value)
    {
      foreach (char c in value)
      {
        if (char.IsControl(c) || char.IsWhiteSpace(c))
          return true;
      }
      return false;
    }

    private static bool MatchesTarget(SshKeyCandidateInfo entry, string needle)
    {
      if (string.IsNullOrWhiteSpace(needle))
        return false;

      return (!string.IsNullOrEmpty(entry.Url) && entry.Url.Contains(needle, StringComparison.OrdinalIgnoreCase))
          || (!string.IsNullOrEmpty(entry.Title) && entry.Title.Contains(needle, StringComparison.OrdinalIgnoreCase))
          || (!string.IsNullOrEmpty(entry.Username) && entry.Username.Contains(needle, StringComparison.OrdinalIgnoreCase))
          || (!string.IsNullOrEmpty(entry.Notes) && entry.Notes.Contains(needle, StringComparison.OrdinalIgnoreCase));
    }

    public sealed class StoredPathRow
    {
      public long Id { get; set; }
      public string FileName { get; set; } = string.Empty;
      public string KeyFile { get; set; } = string.Empty;
    }

    public sealed class StoredPathChange
    {
      public StoredPathChange(string oldPath, string newPath)
      {
        OldPath = oldPath;
        NewPath = newPath;
      }

      public string OldPath { get; }
      public string NewPath { get; }
    }

    public sealed class StoredPathMigrationAction
    {
      public long Id { get; set; }
      public bool Delete { get; set; }
      public string NewFileName { get; set; } = string.Empty;
      public bool FileChanged { get; set; }
      public string NewKeyFile { get; set; } = string.Empty;
      public bool KeyChanged { get; set; }
    }

    /// <summary>
    /// Computes stored database/keyfile migration actions from rows ordered newest-first.
    /// Deduplicates only against final migrated target filenames so non-colliding rows are
    /// never deleted and genuine collisions always retain the newest row. Returns cache/pref
    /// rename steps ordered so chains (e.g. A->B, B->C) move B->C before A->B.
    /// </summary>
    public static List<StoredPathMigrationAction> PlanStoredPathMigrations(
        IReadOnlyList<StoredPathRow> rowsNewestFirst,
        Func<string, string?> migrateFileName,
        Func<string, (string NewKeyFile, StoredPathChange? PathChange)> migrateKeyFile,
        out List<StoredPathChange> orderedPathChanges)
    {
      var actions = new List<StoredPathMigrationAction>();
      var rawPathChanges = new List<StoredPathChange>();
      var seenTargetPaths = new HashSet<string>(StringComparer.Ordinal);
      var migratedTargetPaths = new HashSet<string>(StringComparer.Ordinal);

      foreach (var row in rowsNewestFirst)
      {
        string newFileName = migrateFileName(row.FileName) ?? row.FileName;
        var keyResult = migrateKeyFile(row.KeyFile);
        string newKeyFile = keyResult.NewKeyFile ?? row.KeyFile;
        bool fileChanged = !string.Equals(newFileName, row.FileName, StringComparison.Ordinal);
        bool keyChanged = !string.Equals(newKeyFile, row.KeyFile, StringComparison.Ordinal);

        if (seenTargetPaths.Contains(newFileName) && (fileChanged || migratedTargetPaths.Contains(newFileName)))
        {
          actions.Add(new StoredPathMigrationAction
          {
            Id = row.Id,
            Delete = true
          });
          continue;
        }

        seenTargetPaths.Add(newFileName);
        if (fileChanged)
          migratedTargetPaths.Add(newFileName);

        if (!fileChanged && !keyChanged)
          continue;

        actions.Add(new StoredPathMigrationAction
        {
          Id = row.Id,
          NewFileName = newFileName,
          FileChanged = fileChanged,
          NewKeyFile = newKeyFile,
          KeyChanged = keyChanged
        });

        if (fileChanged)
          AddUniquePathChange(rawPathChanges, row.FileName, newFileName);
        if (keyResult.PathChange != null)
          AddUniquePathChange(rawPathChanges, keyResult.PathChange.OldPath, keyResult.PathChange.NewPath);
      }

      orderedPathChanges = OrderPathChangesForSafeRename(rawPathChanges);
      return actions;
    }

    private static void AddUniquePathChange(List<StoredPathChange> changes, string oldPath, string newPath)
    {
      if (string.IsNullOrEmpty(oldPath) || string.IsNullOrEmpty(newPath)
          || string.Equals(oldPath, newPath, StringComparison.Ordinal))
      {
        return;
      }

      foreach (var existing in changes)
      {
        if (string.Equals(existing.OldPath, oldPath, StringComparison.Ordinal)
            && string.Equals(existing.NewPath, newPath, StringComparison.Ordinal))
        {
          return;
        }
      }

      changes.Add(new StoredPathChange(oldPath, newPath));
    }

    private static List<StoredPathChange> OrderPathChangesForSafeRename(List<StoredPathChange> changes)
    {
      var ordered = new List<StoredPathChange>(changes.Count);
      var remaining = new List<StoredPathChange>(changes);

      while (remaining.Count > 0)
      {
        var remainingSources = new HashSet<string>(remaining.Select(c => c.OldPath), StringComparer.Ordinal);
        bool progressed = false;
        for (int i = 0; i < remaining.Count; )
        {
          if (!remainingSources.Contains(remaining[i].NewPath))
          {
            ordered.Add(remaining[i]);
            remaining.RemoveAt(i);
            progressed = true;
          }
          else
          {
            i++;
          }
        }

        if (!progressed)
        {
          ordered.AddRange(remaining);
          break;
        }
      }

      return ordered;
    }
  }
}
