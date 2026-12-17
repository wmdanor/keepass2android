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
using System.Text;

namespace Kp2aSimpleLogin
{
  public sealed class SimpleLoginNoteOptions
  {
    public bool IncludeTitle { get; set; } = true;
    public bool IncludeUrl { get; set; } = true;
    public bool IncludeVault { get; set; } = true;
    public bool IncludeGroup { get; set; } = true;
    public bool IncludeEntryUuid { get; set; } = true;
  }

  public sealed class SimpleLoginNoteMetadata
  {
    public string Header { get; set; } = SimpleLoginNoteHelper.Kp2aHeader;
    public string? Title { get; set; }
    public string? Url { get; set; }
    public string? Vault { get; set; }
    public string? Group { get; set; }
    public string? EntryUuid { get; set; }
    public string? UserNote { get; set; }
  }

  /// <summary>
  /// Builds and parses standardized, searchable, KeePassXC-interoperable SimpleLogin alias notes.
  /// Accepts [KeePass2Android], [KeePassXC], and [KeePass] headers interchangeably.
  /// Never includes passwords, TOTP secrets, or protected strings.
  /// </summary>
  public static class SimpleLoginNoteHelper
  {
    public const string Kp2aHeader = "[KeePass2Android]";
    public const string KeepassXcHeader = "[KeePassXC]";
    public const string GenericHeader = "[KeePass]";
    private const string Divider = "---";

    public static string BuildNote(SimpleLoginNoteMetadata metadata, SimpleLoginNoteOptions? options = null)
    {
      options ??= new SimpleLoginNoteOptions();

      var headerLines = new List<string>();
      if (options.IncludeTitle && !string.IsNullOrWhiteSpace(metadata.Title))
        headerLines.Add("Title: " + CleanSingleLine(metadata.Title!));
      if (options.IncludeUrl && !string.IsNullOrWhiteSpace(metadata.Url))
        headerLines.Add("URL: " + CleanSingleLine(metadata.Url!));
      if (options.IncludeVault && !string.IsNullOrWhiteSpace(metadata.Vault))
        headerLines.Add("Vault: " + CleanSingleLine(metadata.Vault!));
      if (options.IncludeGroup && !string.IsNullOrWhiteSpace(metadata.Group))
        headerLines.Add("Group: " + CleanSingleLine(metadata.Group!));
      if (options.IncludeEntryUuid && !string.IsNullOrWhiteSpace(metadata.EntryUuid))
        headerLines.Add("Entry-UUID: " + CleanSingleLine(metadata.EntryUuid!).ToUpperInvariant());

      string userNote = (metadata.UserNote ?? string.Empty).Replace("\r\n", "\n").Trim();

      if (headerLines.Count == 0)
        return userNote;

      var sb = new StringBuilder();
      sb.Append(string.IsNullOrWhiteSpace(metadata.Header) ? Kp2aHeader : metadata.Header.Trim());
      foreach (string line in headerLines)
      {
        sb.Append('\n');
        sb.Append(line);
      }

      if (!string.IsNullOrEmpty(userNote))
      {
        sb.Append('\n');
        sb.Append(Divider);
        sb.Append('\n');
        sb.Append(userNote);
      }

      return sb.ToString();
    }

    public static bool TryParseNote(string? rawNote, out SimpleLoginNoteMetadata? metadata)
    {
      metadata = null;
      if (string.IsNullOrWhiteSpace(rawNote))
        return false;

      string normalized = rawNote.Replace("\r\n", "\n").Trim();
      string[] lines = normalized.Split('\n');
      if (lines.Length == 0)
        return false;

      string first = lines[0].Trim();
      if (!string.Equals(first, Kp2aHeader, StringComparison.OrdinalIgnoreCase)
          && !string.Equals(first, KeepassXcHeader, StringComparison.OrdinalIgnoreCase)
          && !string.Equals(first, GenericHeader, StringComparison.OrdinalIgnoreCase))
      {
        return false;
      }

      var result = new SimpleLoginNoteMetadata { Header = first };
      int userNoteStart = -1;

      for (int i = 1; i < lines.Length; i++)
      {
        string line = lines[i];
        if (line.Trim() == Divider)
        {
          userNoteStart = i + 1;
          break;
        }

        int colonIdx = line.IndexOf(':');
        if (colonIdx <= 0)
          continue;

        string key = line.Substring(0, colonIdx).Trim();
        string val = line.Substring(colonIdx + 1).Trim();
        if (string.IsNullOrEmpty(val))
          continue;

        if (key.Equals("Title", StringComparison.OrdinalIgnoreCase))
          result.Title = val;
        else if (key.Equals("URL", StringComparison.OrdinalIgnoreCase))
          result.Url = val;
        else if (key.Equals("Vault", StringComparison.OrdinalIgnoreCase))
          result.Vault = val;
        else if (key.Equals("Group", StringComparison.OrdinalIgnoreCase))
          result.Group = val;
        else if (key.Equals("Entry-UUID", StringComparison.OrdinalIgnoreCase))
          result.EntryUuid = val.ToUpperInvariant();
      }

      if (userNoteStart >= 0 && userNoteStart < lines.Length)
      {
        string remainder = string.Join("\n", lines, userNoteStart, lines.Length - userNoteStart).Trim();
        if (!string.IsNullOrEmpty(remainder))
          result.UserNote = remainder;
      }

      metadata = result;
      return true;
    }

    private static string CleanSingleLine(string value) =>
        value.Replace("\r", " ").Replace("\n", " ").Trim();
  }
}
