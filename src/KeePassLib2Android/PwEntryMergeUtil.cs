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

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

using KeePassLib.Collections;
using KeePassLib.Security;
using KeePassLib.Utility;

namespace KeePassLib
{
  /// <summary>
  /// Helpers for KDBX 1-second timestamp comparison, memory-safe entry content comparison
  /// (without demoting <see cref="ProtectedString"/> to plaintext strings), deterministic
  /// same-second merge tie-breaking, and in-place change detection for entry views.
  /// </summary>
  public static class PwEntryMergeUtil
  {
    private static readonly DateTime UnknownMinUtc =
        new DateTime(2999, 12, 27, 23, 59, 59, DateTimeKind.Utc);
    private static readonly DateTime UnknownMaxUtc =
        new DateTime(2999, 12, 29, 23, 59, 59, DateTimeKind.Utc);

    public static long ToUtcSeconds(DateTime dt)
    {
      return TimeUtil.ToUtc(dt, true).Ticks / TimeSpan.TicksPerSecond;
    }

    public static DateTime TruncateToUtcSeconds(DateTime dt)
    {
      long wholeSecondsTicks = ToUtcSeconds(dt) * TimeSpan.TicksPerSecond;
      return new DateTime(wholeSecondsTicks, DateTimeKind.Utc);
    }

    /// <summary>
    /// Compares two timestamps at KDBX4 1-second UTC granularity while honoring KeePass 1.x
    /// unknown-time sentinels when <paramref name="unknownIsPast"/> is true.
    /// </summary>
    public static int CompareUtcSeconds(DateTime dtA, DateTime dtB, bool unknownIsPast)
    {
      DateTime utcA = TimeUtil.ToUtc(dtA, true);
      DateTime utcB = TimeUtil.ToUtc(dtB, true);

      if (unknownIsPast)
      {
        bool invA = utcA >= UnknownMinUtc && utcA <= UnknownMaxUtc && utcA.Minute == 59 && utcA.Second == 59;
        bool invB = utcB >= UnknownMinUtc && utcB <= UnknownMaxUtc && utcB.Minute == 59 && utcB.Second == 59;

        if (invA) return invB ? 0 : -1;
        if (invB) return 1;
      }

      long secA = utcA.Ticks / TimeSpan.TicksPerSecond;
      long secB = utcB.Ticks / TimeSpan.TicksPerSecond;
      return secA.CompareTo(secB);
    }

    /// <summary>
    /// Compares two entries' content (ignoring parent group, last-modification time, last-access
    /// time, usage count, and history) at KDBX 1-second precision for CreationTime/ExpiryTime.
    /// Never calls <see cref="ProtectedString.ReadString"/> so protected values stay encrypted.
    /// </summary>
    public static bool EqualsContentAtSecondPrecision(PwEntry a, PwEntry b)
    {
      if (ReferenceEquals(a, b)) return true;
      if (a == null || b == null) return false;

      if (!a.Uuid.Equals(b.Uuid)) return false;
      if (!ProtectedStringDictionariesEqual(a.Strings, b.Strings)) return false;
      if (!ProtectedBinaryDictionariesEqual(a.Binaries, b.Binaries)) return false;
      if (!AutoTypeEqualsCanonical(a.AutoType, b.AutoType)) return false;

      if (a.IconId != b.IconId) return false;
      if (!a.CustomIconUuid.Equals(b.CustomIconUuid)) return false;
      if (a.ForegroundColor != b.ForegroundColor) return false;
      if (a.BackgroundColor != b.BackgroundColor) return false;

      if (CompareUtcSeconds(a.CreationTime, b.CreationTime, false) != 0) return false;
      if (a.Expires != b.Expires) return false;
      if (CompareUtcSeconds(a.ExpiryTime, b.ExpiryTime, false) != 0) return false;

      if (CanonicalizePlainText(a.OverrideUrl) != CanonicalizePlainText(b.OverrideUrl)) return false;
      if (a.QualityCheck != b.QualityCheck) return false;
      if (!CanonicalStringListsEqual(a.Tags, b.Tags)) return false;
      if (!a.CustomData.Equals(b.CustomData)) return false;

      return true;
    }

    public static bool HasBackupWithContent(
        PwEntry entry,
        PwEntry candidate,
        bool requireSameSecond,
        bool allowEarlierSecond = false)
    {
      if (entry == null || candidate == null)
        return false;

      foreach (PwEntry hist in entry.History)
      {
        if (requireSameSecond)
        {
          int cmp = CompareUtcSeconds(hist.LastModificationTime, candidate.LastModificationTime, true);
          if (allowEarlierSecond ? cmp > 0 : cmp != 0)
            continue;
        }
        if (EqualsContentAtSecondPrecision(hist, candidate))
          return true;
      }

      return false;
    }

    /// <summary>
    /// Computes a deterministic SHA-256 digest of an entry's canonical content (excluding
    /// LastModificationTime, LastAccessTime, UsageCount, ParentGroup, and History) for
    /// symmetric same-second conflict tie-breaking. Never demotes <see cref="ProtectedString"/>.
    /// </summary>
    public static byte[] ComputeContentDigest(PwEntry entry)
    {
      if (entry == null) throw new ArgumentNullException(nameof(entry));

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
      AppendEntryContent(hash, entry, includeProtectionFlags: false, nullEmptyEquivStd: true, canonicalizeText: true);
      return hash.GetHashAndReset();
    }

    /// <summary>
    /// Computes a 32-byte SHA-256 fingerprint of an entry's rendered state (content, protection
    /// flags, parent group UUID, LastModificationTime, and History; excluding LastAccessTime
    /// and UsageCount) for detecting in-place mutations without retaining secret copies in RAM.
    /// </summary>
    public static byte[] ComputeRenderFingerprint(PwEntry entry)
    {
      if (entry == null) throw new ArgumentNullException(nameof(entry));

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
      AppendEntryContent(hash, entry, includeProtectionFlags: true, nullEmptyEquivStd: false, canonicalizeText: false);

      bool hasParent = entry.ParentGroup != null;
      AppendBool(hash, hasParent);
      if (hasParent)
        AppendBytes(hash, entry.ParentGroup.Uuid.UuidBytes);

      AppendInt64(hash, TimeUtil.ToUtc(entry.LastModificationTime, true).Ticks);

      AppendInt32(hash, (int)entry.History.UCount);
      foreach (PwEntry hist in entry.History)
      {
        AppendInt64(hash, TimeUtil.ToUtc(hist.LastModificationTime, true).Ticks);
        AppendEntryContent(hash, hist, includeProtectionFlags: true, nullEmptyEquivStd: false, canonicalizeText: false);
      }

      return hash.GetHashAndReset();
    }

    public static int CompareDigestsUnsigned(byte[] a, byte[] b)
    {
      int len = Math.Min(a.Length, b.Length);
      for (int i = 0; i < len; ++i)
      {
        int cmp = a[i].CompareTo(b[i]);
        if (cmp != 0)
          return cmp;
      }
      return a.Length.CompareTo(b.Length);
    }

    /// <summary>
    /// Finds a deterministic UTC whole-second timestamp for a conflict backup copy that does not
    /// collide with any existing history item in either <paramref name="historyA"/> or
    /// <paramref name="historyB"/>. When <paramref name="allowExactSecond"/> is false (same-second
    /// tie), starts one second earlier so later edits to the winning entry cannot collide with the
    /// preserved tie-break backup in timestamp-keyed history maps.
    /// </summary>
    public static DateTime FindDistinctBackupTime(
        DateTime targetTime,
        PwObjectList<PwEntry> historyA,
        PwObjectList<PwEntry> historyB,
        bool allowExactSecond)
    {
      var occupiedSeconds = new HashSet<long>();
      if (historyA != null)
      {
        foreach (PwEntry h in historyA)
          occupiedSeconds.Add(ToUtcSeconds(h.LastModificationTime));
      }
      if (historyB != null)
      {
        foreach (PwEntry h in historyB)
          occupiedSeconds.Add(ToUtcSeconds(h.LastModificationTime));
      }

      DateTime candidate = TruncateToUtcSeconds(targetTime);
      if (!allowExactSecond && candidate > DateTime.MinValue.AddSeconds(1))
        candidate = candidate.AddSeconds(-1);

      while (occupiedSeconds.Contains(ToUtcSeconds(candidate)) && candidate > DateTime.MinValue.AddSeconds(1))
      {
        candidate = candidate.AddSeconds(-1);
      }

      return candidate;
    }

    public static PwEntry CreateBackupCopyAt(PwEntry source, DateTime lastModificationTimeUtc)
    {
      PwEntry copy = source.CloneDeep();
      copy.History.Clear();
      copy.LastModificationTime = lastModificationTimeUtc;
      return copy;
    }

    private static string CanonicalizePlainText(string value)
    {
      if (string.IsNullOrEmpty(value))
        return string.Empty;
      return StrUtil.SafeXmlString(StrUtil.NormalizeNewLines(value, false));
    }

    private static bool CanonicalStringListsEqual(List<string> a, List<string> b)
    {
      if (a.Count != b.Count)
        return false;
      for (int i = 0; i < a.Count; ++i)
      {
        if (!string.Equals(CanonicalizePlainText(a[i]), CanonicalizePlainText(b[i]), StringComparison.Ordinal))
          return false;
      }
      return true;
    }

    private static bool AutoTypeEqualsCanonical(AutoTypeConfig a, AutoTypeConfig b)
    {
      if (ReferenceEquals(a, b))
        return true;
      if (a == null || b == null)
        return false;
      if (a.Enabled != b.Enabled)
        return false;
      if (a.ObfuscationOptions != b.ObfuscationOptions)
        return false;
      if (!string.Equals(CanonicalizePlainText(a.DefaultSequence), CanonicalizePlainText(b.DefaultSequence), StringComparison.Ordinal))
        return false;
      if (a.AssociationsCount != b.AssociationsCount)
        return false;
      for (int i = 0; i < a.AssociationsCount; ++i)
      {
        AutoTypeAssociation assocA = a.GetAt(i);
        AutoTypeAssociation assocB = b.GetAt(i);
        if (!string.Equals(CanonicalizePlainText(assocA.WindowName), CanonicalizePlainText(assocB.WindowName), StringComparison.Ordinal))
          return false;
        if (!string.Equals(CanonicalizePlainText(assocA.Sequence), CanonicalizePlainText(assocB.Sequence), StringComparison.Ordinal))
          return false;
      }
      return true;
    }

    // Normalizes CRLF/CR to LF and strips XML 1.0 invalid characters (matching
    // StrUtil.SafeXmlString + XML EOL normalization) directly on UTF-8 bytes so
    // ProtectedString secrets are never demoted to managed strings.
    private static int CanonicalizeUtf8Into(byte[] src, byte[] dst)
    {
      int outLen = 0;
      for (int i = 0; i < src.Length; ++i)
      {
        byte b = src[i];
        if (b == (byte)'\r')
        {
          if (i + 1 < src.Length && src[i + 1] == (byte)'\n')
            ++i;
          dst[outLen++] = (byte)'\n';
          continue;
        }
        if (b < 0x20 && b != (byte)'\t' && b != (byte)'\n')
          continue;
        if (b == 0xEF && i + 2 < src.Length && src[i + 1] == 0xBF
            && (src[i + 2] == 0xBE || src[i + 2] == 0xBF))
        {
          i += 2;
          continue;
        }
        dst[outLen++] = b;
      }
      return outLen;
    }

    private static bool ProtectedStringDictionariesEqual(ProtectedStringDictionary a, ProtectedStringDictionary b)
    {
      foreach (KeyValuePair<string, ProtectedString> kvp in a)
      {
        bool isStd = PwDefs.IsStandardField(kvp.Key);
        ProtectedString other = b.Get(kvp.Key);
        if (other == null && isStd)
          other = ProtectedString.Empty;
        if (other == null)
          return false;
        if (!ProtectedStringsEqual(kvp.Value, other))
          return false;
      }

      foreach (KeyValuePair<string, ProtectedString> kvp in b)
      {
        if (a.Exists(kvp.Key))
          continue;
        if (!PwDefs.IsStandardField(kvp.Key))
          return false;
        if (!ProtectedStringsEqual(kvp.Value, ProtectedString.Empty))
          return false;
      }

      return true;
    }

    private static bool ProtectedStringsEqual(ProtectedString a, ProtectedString b)
    {
      if (ReferenceEquals(a, b))
        return true;

      byte[] bytesA = (a ?? ProtectedString.Empty).ReadUtf8();
      byte[] bytesB = (b ?? ProtectedString.Empty).ReadUtf8();
      byte[] canonA = bytesA.Length > 0 ? new byte[bytesA.Length] : Array.Empty<byte>();
      byte[] canonB = bytesB.Length > 0 ? new byte[bytesB.Length] : Array.Empty<byte>();
      try
      {
        int lenA = CanonicalizeUtf8Into(bytesA, canonA);
        int lenB = CanonicalizeUtf8Into(bytesB, canonB);
        return CryptographicOperations.FixedTimeEquals(canonA.AsSpan(0, lenA), canonB.AsSpan(0, lenB));
      }
      finally
      {
        MemUtil.ZeroByteArray(bytesA);
        MemUtil.ZeroByteArray(bytesB);
        MemUtil.ZeroByteArray(canonA);
        MemUtil.ZeroByteArray(canonB);
      }
    }

    private static bool ProtectedBinaryDictionariesEqual(ProtectedBinaryDictionary a, ProtectedBinaryDictionary b)
    {
      if (a.UCount != b.UCount)
        return false;

      foreach (KeyValuePair<string, ProtectedBinary> kvp in a)
      {
        ProtectedBinary other = b.Get(kvp.Key);
        if (other == null)
          return false;
        if (!ProtectedBinariesEqual(kvp.Value, other))
          return false;
      }

      return true;
    }

    private static bool ProtectedBinariesEqual(ProtectedBinary a, ProtectedBinary b)
    {
      if (ReferenceEquals(a, b))
        return true;
      if (a == null || b == null)
        return false;
      if (a.Length != b.Length)
        return false;

      byte[] bytesA = a.ReadData();
      byte[] bytesB = b.ReadData();
      try
      {
        return CryptographicOperations.FixedTimeEquals(bytesA, bytesB);
      }
      finally
      {
        MemUtil.ZeroByteArray(bytesA);
        MemUtil.ZeroByteArray(bytesB);
      }
    }

    private static void AppendEntryContent(
        IncrementalHash hash,
        PwEntry entry,
        bool includeProtectionFlags,
        bool nullEmptyEquivStd,
        bool canonicalizeText)
    {
      AppendBytes(hash, entry.Uuid.UuidBytes);

      var stringEntries = new List<KeyValuePair<string, ProtectedString>>();
      foreach (KeyValuePair<string, ProtectedString> kvp in entry.Strings)
      {
        if (nullEmptyEquivStd && PwDefs.IsStandardField(kvp.Key) && kvp.Value.IsEmpty)
          continue;
        stringEntries.Add(kvp);
      }
      stringEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      var canonicalStrings = new List<(string Key, bool IsProtected, byte[] Bytes, int Length)>(stringEntries.Count);
      try
      {
        foreach (KeyValuePair<string, ProtectedString> kvp in stringEntries)
        {
          byte[] utf8 = kvp.Value.ReadUtf8();
          if (canonicalizeText)
          {
            byte[] canon = utf8.Length > 0 ? new byte[utf8.Length] : Array.Empty<byte>();
            int canonLen;
            try
            {
              canonLen = CanonicalizeUtf8Into(utf8, canon);
            }
            finally
            {
              MemUtil.ZeroByteArray(utf8);
            }
            if (nullEmptyEquivStd && PwDefs.IsStandardField(kvp.Key) && canonLen == 0)
            {
              MemUtil.ZeroByteArray(canon);
              continue;
            }
            canonicalStrings.Add((kvp.Key, kvp.Value.IsProtected, canon, canonLen));
          }
          else
          {
            canonicalStrings.Add((kvp.Key, kvp.Value.IsProtected, utf8, utf8.Length));
          }
        }

        AppendInt32(hash, canonicalStrings.Count);
        foreach (var item in canonicalStrings)
        {
          AppendString(hash, item.Key);
          if (includeProtectionFlags)
            AppendBool(hash, item.IsProtected);
          AppendBytes(hash, item.Bytes, item.Length);
        }
      }
      finally
      {
        foreach (var item in canonicalStrings)
          MemUtil.ZeroByteArray(item.Bytes);
      }

      var binaryEntries = new List<KeyValuePair<string, ProtectedBinary>>();
      foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
        binaryEntries.Add(kvp);
      binaryEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, binaryEntries.Count);
      foreach (KeyValuePair<string, ProtectedBinary> kvp in binaryEntries)
      {
        AppendString(hash, kvp.Key);
        if (includeProtectionFlags)
          AppendBool(hash, kvp.Value.IsProtected);
        byte[] data = kvp.Value.ReadData();
        try
        {
          AppendBytes(hash, data);
        }
        finally
        {
          MemUtil.ZeroByteArray(data);
        }
      }

      string Text(string value) => canonicalizeText ? CanonicalizePlainText(value) : (value ?? string.Empty);

      AppendBool(hash, entry.AutoType.Enabled);
      AppendInt32(hash, (int)entry.AutoType.ObfuscationOptions);
      AppendString(hash, Text(entry.AutoType.DefaultSequence));
      AppendInt32(hash, entry.AutoType.AssociationsCount);
      foreach (AutoTypeAssociation assoc in entry.AutoType.Associations)
      {
        AppendString(hash, Text(assoc.WindowName));
        AppendString(hash, Text(assoc.Sequence));
      }

      AppendInt32(hash, (int)entry.IconId);
      AppendBytes(hash, entry.CustomIconUuid.UuidBytes);
      AppendInt32(hash, entry.ForegroundColor.ToArgb());
      AppendInt32(hash, entry.BackgroundColor.ToArgb());

      AppendInt64(hash, ToUtcSeconds(entry.CreationTime));
      AppendBool(hash, entry.Expires);
      AppendInt64(hash, ToUtcSeconds(entry.ExpiryTime));

      AppendString(hash, Text(entry.OverrideUrl));
      AppendBool(hash, entry.QualityCheck);

      List<string> tags = entry.Tags;
      AppendInt32(hash, tags.Count);
      foreach (string tag in tags)
        AppendString(hash, Text(tag));

      var customDataEntries = new List<KeyValuePair<string, string>>();
      foreach (KeyValuePair<string, string> kvp in entry.CustomData)
        customDataEntries.Add(kvp);
      customDataEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, customDataEntries.Count);
      foreach (KeyValuePair<string, string> kvp in customDataEntries)
      {
        AppendString(hash, kvp.Key);
        AppendString(hash, kvp.Value ?? string.Empty);
      }
    }

    private static void AppendBool(IncrementalHash hash, bool value)
    {
      hash.AppendData(value ? new byte[] { 1 } : new byte[] { 0 });
    }

    private static void AppendInt32(IncrementalHash hash, int value)
    {
      Span<byte> buf = stackalloc byte[4];
      BinaryPrimitives.WriteInt32BigEndian(buf, value);
      hash.AppendData(buf);
    }

    private static void AppendInt64(IncrementalHash hash, long value)
    {
      Span<byte> buf = stackalloc byte[8];
      BinaryPrimitives.WriteInt64BigEndian(buf, value);
      hash.AppendData(buf);
    }

    private static void AppendBytes(IncrementalHash hash, byte[] bytes)
    {
      AppendBytes(hash, bytes, bytes?.Length ?? 0);
    }

    private static void AppendBytes(IncrementalHash hash, byte[] bytes, int length)
    {
      if (bytes == null)
      {
        AppendInt32(hash, -1);
        return;
      }

      AppendInt32(hash, length);
      if (length > 0)
        hash.AppendData(bytes.AsSpan(0, length));
    }

    private static void AppendString(IncrementalHash hash, string value)
    {
      if (value == null)
      {
        AppendInt32(hash, -1);
        return;
      }

      byte[] utf8 = Encoding.UTF8.GetBytes(value);
      AppendBytes(hash, utf8);
    }
  }
}
