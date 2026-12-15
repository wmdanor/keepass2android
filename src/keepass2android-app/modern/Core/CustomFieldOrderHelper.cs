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
using System.Text.Json;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Reads and writes KeePassXC's "KeePassXC.CustomFieldOrder" CustomData JSON string array
  /// so custom field ordering stays synchronized between KeePassXC desktop and Keepass2Android.
  /// </summary>
  public static class CustomFieldOrderHelper
  {
    public static List<string> ParseOrder(string? json)
    {
      var result = new List<string>();
      if (string.IsNullOrWhiteSpace(json))
        return result;

      try
      {
        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
          return result;

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in doc.RootElement.EnumerateArray())
        {
          if (item.ValueKind == JsonValueKind.String)
          {
            string? val = item.GetString();
            if (!string.IsNullOrEmpty(val) && seen.Add(val))
              result.Add(val);
          }
        }
      }
      catch (JsonException)
      {
        return new List<string>();
      }

      return result;
    }

    public static List<string> OrderKeys(IEnumerable<string> keys, string? savedOrderJson)
    {
      var remaining = new List<string>(keys);
      var result = new List<string>(remaining.Count);
      var savedOrder = ParseOrder(savedOrderJson);

      foreach (string key in savedOrder)
      {
        int idx = remaining.IndexOf(key);
        if (idx >= 0)
        {
          result.Add(key);
          remaining.RemoveAt(idx);
        }
      }

      result.AddRange(remaining);
      return result;
    }

    public static string? SerializeOrder(IReadOnlyList<string>? keys)
    {
      if (keys == null || keys.Count == 0)
        return null;

      var deduped = new List<string>(keys.Count);
      var seen = new HashSet<string>(StringComparer.Ordinal);
      foreach (string k in keys)
      {
        if (!string.IsNullOrEmpty(k) && seen.Add(k))
          deduped.Add(k);
      }

      if (deduped.Count == 0)
        return null;

      return JsonSerializer.Serialize(deduped);
    }
  }
}
