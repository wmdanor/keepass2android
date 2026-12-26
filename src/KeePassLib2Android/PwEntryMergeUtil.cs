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
using System.Drawing;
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
  /// cross-platform same-second merge tie-breaking (<c>kpwm-entry-digest-v1</c>), and
  /// in-place change detection for entry views.
  /// </summary>
  public static class PwEntryMergeUtil
  {
    private static readonly byte[] CanonicalDigestDomainSeparator =
        Encoding.ASCII.GetBytes("kpwm-entry-digest-v1\0");

    private static readonly string[] StandardStringFields =
    {
      PwDefs.NotesField,
      PwDefs.PasswordField,
      PwDefs.TitleField,
      PwDefs.UrlField,
      PwDefs.UserNameField,
    };

    private static readonly char[] AsciiWhitespaceChars = { ' ', '\t', '\n', '\r', '\v', '\f' };

    private static readonly byte[] ZeroUuidBytes = new byte[PwUuid.UuidSize];

    private static readonly DateTime UnknownMinUtc =
        new DateTime(2999, 12, 27, 23, 59, 59, DateTimeKind.Utc);
    private static readonly DateTime UnknownMaxUtc =
        new DateTime(2999, 12, 29, 23, 59, 59, DateTimeKind.Utc);

    /// <summary>
    /// Returns true for volatile auto-generated Desktop (KeePassXC / KeePassWM) CustomData keys
    /// that are refreshed on open/save and must be excluded from canonical content equality and digesting.
    /// </summary>
    public static bool IsVolatileCustomDataKey(string key)
    {
      return string.Equals(key, "_LAST_MODIFIED", StringComparison.Ordinal)
          || string.Equals(key, "KPXC_RANDOM_SLUG", StringComparison.Ordinal);
    }

    public static long ToUtcSeconds(DateTime dt)
    {
      return TimeUtil.ToUtc(dt, true).Ticks / TimeSpan.TicksPerSecond;
    }

    public static long ToUnixEpochSecondsUtc(DateTime dt)
    {
      return new DateTimeOffset(TimeUtil.ToUtc(dt, true)).ToUnixTimeSeconds();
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
    /// Compares two entries' canonical content (matching <c>kpwm-entry-digest-v1</c>: ignoring
    /// parent group, creation/modification/access times, usage count, history, ExpiryTime when
    /// Expires is false, Protection flags, volatile Desktop CustomData keys <c>_LAST_MODIFIED</c>
    /// and <c>KPXC_RANDOM_SLUG</c>, and per-item CustomData modification timestamps).
    /// Never calls <see cref="ProtectedString.ReadString"/> so protected values stay encrypted.
    /// </summary>
    public static bool EqualsContentAtSecondPrecision(PwEntry a, PwEntry b)
    {
      if (ReferenceEquals(a, b)) return true;
      if (a == null || b == null) return false;

      if (!a.Uuid.Equals(b.Uuid)) return false;
      if (!ProtectedStringDictionariesEqual(a.Strings, b.Strings)) return false;
      if (!ProtectedBinaryDictionariesEqual(a.Binaries, b.Binaries)) return false;
      if (!CanonicalTagsEqual(a.Tags, b.Tags)) return false;

      if (!PlainXmlTextEquals(a.OverrideUrl, b.OverrideUrl)) return false;

      if (a.Expires != b.Expires) return false;
      if (a.Expires && CompareUtcSeconds(a.ExpiryTime, b.ExpiryTime, false) != 0) return false;

      bool hasCustomIconA = HasCustomIcon(a.CustomIconUuid);
      bool hasCustomIconB = HasCustomIcon(b.CustomIconUuid);
      if (hasCustomIconA != hasCustomIconB) return false;
      if (hasCustomIconA)
      {
        if (!a.CustomIconUuid.Equals(b.CustomIconUuid)) return false;
      }
      else if (a.IconId != b.IconId)
      {
        return false;
      }

      if (!string.Equals(NormalizeColorHex(a.ForegroundColor), NormalizeColorHex(b.ForegroundColor), StringComparison.Ordinal))
        return false;
      if (!string.Equals(NormalizeColorHex(a.BackgroundColor), NormalizeColorHex(b.BackgroundColor), StringComparison.Ordinal))
        return false;

      if (!AutoTypeEqualsCanonical(a.AutoType, b.AutoType)) return false;
      if (!CustomDataEqualsCanonical(a.CustomData, b.CustomData)) return false;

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
    /// Returns true if <paramref name="entry"/>'s history already contains any snapshot with the
    /// exact canonical content digest <paramref name="candidateDigest"/>, regardless of timestamp.
    /// </summary>
    public static bool HasBackupWithContentDigest(PwEntry entry, byte[] candidateDigest)
    {
      if (entry == null || candidateDigest == null)
        return false;

      foreach (PwEntry hist in entry.History)
      {
        byte[] histDigest = ComputeContentDigest(hist);
        if (CryptographicOperations.FixedTimeEquals(histDigest, candidateDigest))
          return true;
      }

      return false;
    }

    public static bool HasBackupWithContentDigest(PwEntry entry, PwEntry candidate)
    {
      if (entry == null || candidate == null)
        return false;

      return HasBackupWithContentDigest(entry, ComputeContentDigest(candidate));
    }

    /// <summary>
    /// Computes the shared cross-platform <c>kpwm-entry-digest-v1</c> SHA-256 digest of an
    /// entry's canonical content so Android and Desktop always pick the exact same winner on
    /// same-second conflicts. Never demotes <see cref="ProtectedString"/> to plaintext strings.
    /// </summary>
    public static byte[] ComputeContentDigest(PwEntry entry)
    {
      if (entry == null) throw new ArgumentNullException(nameof(entry));

      using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

      // Domain separator: ASCII "kpwm-entry-digest-v1\0" (21 bytes)
      hash.AppendData(CanonicalDigestDomainSeparator);

      // 1. UUID: 16 raw UUID bytes
      AppendRawUuid(hash, entry.Uuid);

      // 2. Strings: ensure all 5 standard keys present (default ""), sorted by raw UTF-8 bytes
      var stringEntries = new List<(byte[] KeyUtf8, ProtectedString Value)>();
      var seenStandard = new HashSet<string>(StringComparer.Ordinal);
      foreach (KeyValuePair<string, ProtectedString> kvp in entry.Strings)
      {
        if (PwDefs.IsStandardField(kvp.Key))
          seenStandard.Add(kvp.Key);
        stringEntries.Add((Encoding.UTF8.GetBytes(kvp.Key), kvp.Value ?? ProtectedString.Empty));
      }
      foreach (string stdKey in StandardStringFields)
      {
        if (!seenStandard.Contains(stdKey))
          stringEntries.Add((Encoding.UTF8.GetBytes(stdKey), ProtectedString.Empty));
      }
      stringEntries.Sort((x, y) => CompareBytesUnsigned(x.KeyUtf8, y.KeyUtf8));

      AppendUInt32(hash, (uint)stringEntries.Count);
      foreach (var item in stringEntries)
      {
        AppendBytes(hash, item.KeyUtf8);

        byte[] rawUtf8 = null;
        byte[] canonUtf8 = null;
        try
        {
          rawUtf8 = item.Value.ReadUtf8();
          canonUtf8 = rawUtf8.Length > 0 ? new byte[rawUtf8.Length] : Array.Empty<byte>();
          int canonLen = CanonicalizeUtf8Into(rawUtf8, canonUtf8);
          AppendBytes(hash, canonUtf8, canonLen);
        }
        finally
        {
          if (rawUtf8 != null)
            MemUtil.ZeroByteArray(rawUtf8);
          if (canonUtf8 != null)
            MemUtil.ZeroByteArray(canonUtf8);
        }
      }

      // 3. Binaries: sorted lexicographically by raw UTF-8 bytes of name
      var binaryEntries = new List<(byte[] NameUtf8, ProtectedBinary Value)>();
      foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
        binaryEntries.Add((Encoding.UTF8.GetBytes(kvp.Key), kvp.Value));
      binaryEntries.Sort((x, y) => CompareBytesUnsigned(x.NameUtf8, y.NameUtf8));

      AppendUInt32(hash, (uint)binaryEntries.Count);
      foreach (var item in binaryEntries)
      {
        AppendBytes(hash, item.NameUtf8);
        byte[] data = null;
        try
        {
          data = item.Value != null ? item.Value.ReadData() : Array.Empty<byte>();
          AppendBytes(hash, data);
        }
        finally
        {
          if (data != null)
            MemUtil.ZeroByteArray(data);
        }
      }

      // 4. Tags: trim leading/trailing ASCII whitespace, drop empty, deduplicate, sort by raw UTF-8 bytes
      List<byte[]> tagsUtf8 = GetCanonicalTagsUtf8(entry.Tags);
      AppendUInt32(hash, (uint)tagsUtf8.Count);
      foreach (byte[] tagUtf8 in tagsUtf8)
        AppendBytes(hash, tagUtf8);

      // 5. OverrideUrl
      AppendCanonicalString(hash, entry.OverrideUrl ?? string.Empty);

      // 6. Expiry: u8(expires ? 1 : 0) || i64(expires ? unixEpochSecondsUtc(expiryTime) : 0)
      AppendBool(hash, entry.Expires);
      AppendInt64(hash, entry.Expires ? ToUnixEpochSecondsUtc(entry.ExpiryTime) : 0L);

      // 7. Icon: u32(effectiveIconId) || 16 raw bytes of CustomIconUuid
      bool hasCustomIcon = HasCustomIcon(entry.CustomIconUuid);
      AppendUInt32(hash, hasCustomIcon ? 0u : (uint)entry.IconId);
      AppendRawUuid(hash, hasCustomIcon ? entry.CustomIconUuid : PwUuid.Zero);

      // 8. Colors: normalized lowercase #rrggbb or ""
      AppendCanonicalString(hash, NormalizeColorHex(entry.ForegroundColor));
      AppendCanonicalString(hash, NormalizeColorHex(entry.BackgroundColor));

      // 9. AutoType: enabled, obfuscationOptions, defaultSequence, associations sorted by (win_utf8, seq_utf8)
      AutoTypeConfig autoType = entry.AutoType;
      AppendBool(hash, autoType != null && autoType.Enabled);
      AppendUInt32(hash, autoType != null ? (uint)autoType.ObfuscationOptions : 0u);
      AppendCanonicalString(hash, autoType?.DefaultSequence ?? string.Empty);

      List<(byte[] WindowUtf8, byte[] SequenceUtf8)> assocs = GetCanonicalAutoTypeAssociationsUtf8(autoType);
      AppendUInt32(hash, (uint)assocs.Count);
      foreach (var assoc in assocs)
      {
        AppendBytes(hash, assoc.WindowUtf8);
        AppendBytes(hash, assoc.SequenceUtf8);
      }

      // 10. CustomData: exclude _LAST_MODIFIED and KPXC_RANDOM_SLUG, sorted by raw UTF-8 key bytes
      var customDataEntries = new List<(byte[] KeyUtf8, string Value)>();
      if (entry.CustomData != null)
      {
        foreach (KeyValuePair<string, string> kvp in entry.CustomData)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          customDataEntries.Add((Encoding.UTF8.GetBytes(kvp.Key), kvp.Value ?? string.Empty));
        }
      }
      customDataEntries.Sort((x, y) => CompareBytesUnsigned(x.KeyUtf8, y.KeyUtf8));

      AppendUInt32(hash, (uint)customDataEntries.Count);
      foreach (var item in customDataEntries)
      {
        AppendBytes(hash, item.KeyUtf8);
        AppendCanonicalString(hash, item.Value);
      }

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
      AppendRenderEntryContent(hash, entry);

      bool hasParent = entry.ParentGroup != null;
      AppendBool(hash, hasParent);
      if (hasParent)
        AppendBytes(hash, entry.ParentGroup.Uuid.UuidBytes);

      AppendInt64(hash, TimeUtil.ToUtc(entry.LastModificationTime, true).Ticks);

      AppendInt32(hash, (int)entry.History.UCount);
      foreach (PwEntry hist in entry.History)
      {
        AppendInt64(hash, TimeUtil.ToUtc(hist.LastModificationTime, true).Ticks);
        AppendRenderEntryContent(hash, hist);
      }

      return hash.GetHashAndReset();
    }

    public static int CompareDigestsUnsigned(byte[] a, byte[] b)
    {
      return CompareBytesUnsigned(a, b);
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

      return FindDistinctBackupTime(targetTime, occupiedSeconds, allowExactSecond);
    }

    public static DateTime FindDistinctBackupTime(
        DateTime targetTime,
        HashSet<long> occupiedSeconds,
        bool allowExactSecond)
    {
      DateTime candidate = TruncateToUtcSeconds(targetTime);
      if (!allowExactSecond && candidate > DateTime.MinValue.AddSeconds(1))
        candidate = candidate.AddSeconds(-1);

      while (occupiedSeconds != null && occupiedSeconds.Contains(ToUtcSeconds(candidate)) && candidate > DateTime.MinValue.AddSeconds(1))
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

    private static int CompareBytesUnsigned(byte[] a, byte[] b)
    {
      return a.AsSpan().SequenceCompareTo(b);
    }

    private static bool HasCustomIcon(PwUuid customIconUuid)
    {
      return customIconUuid != null && !customIconUuid.Equals(PwUuid.Zero);
    }

    private static string NormalizeColorHex(Color color)
    {
      string html = StrUtil.ColorToUnnamedHtml(color, true);
      return string.IsNullOrEmpty(html) ? string.Empty : html.ToLowerInvariant();
    }

    private static string CanonicalizePlainText(string value)
    {
      if (string.IsNullOrEmpty(value))
        return string.Empty;
      return StrUtil.NormalizeNewLines(StrUtil.SafeXmlString(value), false);
    }

    private static bool IsXmlWhitespaceOnly(string value)
    {
      if (string.IsNullOrEmpty(value))
        return true;
      for (int i = 0; i < value.Length; ++i)
      {
        char c = value[i];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
          return false;
      }
      return true;
    }

    private static bool IsXmlWhitespaceOnly(ReadOnlySpan<byte> bytes)
    {
      for (int i = 0; i < bytes.Length; ++i)
      {
        byte b = bytes[i];
        if (b != (byte)' ' && b != (byte)'\t' && b != (byte)'\n' && b != (byte)'\r')
          return false;
      }
      return true;
    }

    private static bool PlainXmlTextEquals(string a, string b)
    {
      string ca = CanonicalizePlainText(a);
      string cb = CanonicalizePlainText(b);
      if (IsXmlWhitespaceOnly(ca)) ca = string.Empty;
      if (IsXmlWhitespaceOnly(cb)) cb = string.Empty;
      return string.Equals(ca, cb, StringComparison.Ordinal);
    }

    private static List<byte[]> GetCanonicalTagsUtf8(List<string> tags)
    {
      var result = new List<byte[]>();
      if (tags == null || tags.Count == 0)
        return result;

      foreach (string rawTag in tags)
      {
        string canonical = CanonicalizePlainText(rawTag).Trim(AsciiWhitespaceChars);
        if (canonical.Length > 0)
          result.Add(Encoding.UTF8.GetBytes(canonical));
      }

      if (result.Count <= 1)
        return result;

      result.Sort(CompareBytesUnsigned);

      int write = 1;
      for (int read = 1; read < result.Count; ++read)
      {
        if (!result[read].AsSpan().SequenceEqual(result[write - 1]))
          result[write++] = result[read];
      }
      if (write < result.Count)
        result.RemoveRange(write, result.Count - write);

      return result;
    }

    private static bool CanonicalTagsEqual(List<string> a, List<string> b)
    {
      List<byte[]> tagsA = GetCanonicalTagsUtf8(a);
      List<byte[]> tagsB = GetCanonicalTagsUtf8(b);
      if (tagsA.Count != tagsB.Count)
        return false;
      for (int i = 0; i < tagsA.Count; ++i)
      {
        if (!tagsA[i].AsSpan().SequenceEqual(tagsB[i]))
          return false;
      }
      return true;
    }

    private static List<(byte[] WindowUtf8, byte[] SequenceUtf8)> GetCanonicalAutoTypeAssociationsUtf8(AutoTypeConfig autoType)
    {
      var result = new List<(byte[] WindowUtf8, byte[] SequenceUtf8)>();
      if (autoType == null || autoType.AssociationsCount == 0)
        return result;

      foreach (AutoTypeAssociation assoc in autoType.Associations)
      {
        byte[] win = Encoding.UTF8.GetBytes(CanonicalizePlainText(assoc.WindowName));
        byte[] seq = Encoding.UTF8.GetBytes(CanonicalizePlainText(assoc.Sequence));
        result.Add((win, seq));
      }

      result.Sort((x, y) =>
      {
        int cmp = CompareBytesUnsigned(x.WindowUtf8, y.WindowUtf8);
        return cmp != 0 ? cmp : CompareBytesUnsigned(x.SequenceUtf8, y.SequenceUtf8);
      });

      return result;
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
      if (!PlainXmlTextEquals(a.DefaultSequence, b.DefaultSequence))
        return false;
      if (a.AssociationsCount != b.AssociationsCount)
        return false;

      var assocsA = GetCanonicalAutoTypeAssociationsUtf8(a);
      var assocsB = GetCanonicalAutoTypeAssociationsUtf8(b);
      for (int i = 0; i < assocsA.Count; ++i)
      {
        if (!assocsA[i].WindowUtf8.AsSpan().SequenceEqual(assocsB[i].WindowUtf8))
          return false;
        if (!assocsA[i].SequenceUtf8.AsSpan().SequenceEqual(assocsB[i].SequenceUtf8))
          return false;
      }
      return true;
    }

    private static bool CustomDataEqualsCanonical(StringDictionaryEx a, StringDictionaryEx b)
    {
      if (ReferenceEquals(a, b))
        return true;

      int countA = 0;
      if (a != null)
      {
        foreach (KeyValuePair<string, string> kvp in a)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          countA++;
          if (b == null || !b.Exists(kvp.Key))
            return false;
          if (!PlainXmlTextEquals(kvp.Value, b.Get(kvp.Key)))
            return false;
        }
      }

      int countB = 0;
      if (b != null)
      {
        foreach (KeyValuePair<string, string> kvp in b)
        {
          if (IsVolatileCustomDataKey(kvp.Key))
            continue;
          countB++;
        }
      }

      return countA == countB;
    }

    // Normalizes CRLF/CR to LF and strips XML 1.0 invalid characters (matching
    // StrUtil.SafeXmlString + XML EOL normalization, including CR + <ctrl> + LF) directly
    // on UTF-8 bytes so ProtectedString secrets are never demoted to managed strings.
    private static int CanonicalizeUtf8Into(byte[] src, byte[] dst)
    {
      int outLen = 0;
      bool pendingCr = false;
      for (int i = 0; i < src.Length; ++i)
      {
        byte b = src[i];
        if (b == (byte)'\r')
        {
          if (pendingCr)
            dst[outLen++] = (byte)'\n';
          pendingCr = true;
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
        if (b == (byte)'\n')
        {
          pendingCr = false;
          dst[outLen++] = (byte)'\n';
          continue;
        }
        if (pendingCr)
        {
          dst[outLen++] = (byte)'\n';
          pendingCr = false;
        }
        dst[outLen++] = b;
      }
      if (pendingCr)
        dst[outLen++] = (byte)'\n';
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

      ProtectedString safeA = a ?? ProtectedString.Empty;
      ProtectedString safeB = b ?? ProtectedString.Empty;
      bool bothUnprotected = !safeA.IsProtected && !safeB.IsProtected;

      byte[] bytesA = null;
      byte[] bytesB = null;
      byte[] canonA = null;
      byte[] canonB = null;
      try
      {
        bytesA = safeA.ReadUtf8();
        bytesB = safeB.ReadUtf8();
        canonA = bytesA.Length > 0 ? new byte[bytesA.Length] : Array.Empty<byte>();
        canonB = bytesB.Length > 0 ? new byte[bytesB.Length] : Array.Empty<byte>();

        int lenA = CanonicalizeUtf8Into(bytesA, canonA);
        int lenB = CanonicalizeUtf8Into(bytesB, canonB);

        // XmlUtilEx.CreateXmlReaderSettings sets IgnoreWhitespace = true, so unprotected XML
        // fields containing only XML whitespace load back empty. Protected values are Base64
        // encoded in XML and retain whitespace verbatim.
        if (bothUnprotected)
        {
          if (IsXmlWhitespaceOnly(canonA.AsSpan(0, lenA)))
            lenA = 0;
          if (IsXmlWhitespaceOnly(canonB.AsSpan(0, lenB)))
            lenB = 0;
        }

        return CryptographicOperations.FixedTimeEquals(canonA.AsSpan(0, lenA), canonB.AsSpan(0, lenB));
      }
      finally
      {
        if (bytesA != null) MemUtil.ZeroByteArray(bytesA);
        if (bytesB != null) MemUtil.ZeroByteArray(bytesB);
        if (canonA != null) MemUtil.ZeroByteArray(canonA);
        if (canonB != null) MemUtil.ZeroByteArray(canonB);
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

      byte[] bytesA = null;
      byte[] bytesB = null;
      try
      {
        bytesA = a.ReadData();
        bytesB = b.ReadData();
        return CryptographicOperations.FixedTimeEquals(bytesA, bytesB);
      }
      finally
      {
        if (bytesA != null) MemUtil.ZeroByteArray(bytesA);
        if (bytesB != null) MemUtil.ZeroByteArray(bytesB);
      }
    }

    private static void AppendRenderEntryContent(IncrementalHash hash, PwEntry entry)
    {
      AppendBytes(hash, entry.Uuid.UuidBytes);

      var stringEntries = new List<KeyValuePair<string, ProtectedString>>();
      foreach (KeyValuePair<string, ProtectedString> kvp in entry.Strings)
        stringEntries.Add(kvp);
      stringEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, stringEntries.Count);
      foreach (KeyValuePair<string, ProtectedString> kvp in stringEntries)
      {
        AppendString(hash, kvp.Key);
        AppendBool(hash, kvp.Value.IsProtected);
        byte[] utf8 = null;
        try
        {
          utf8 = kvp.Value.ReadUtf8();
          AppendBytes(hash, utf8);
        }
        finally
        {
          if (utf8 != null)
            MemUtil.ZeroByteArray(utf8);
        }
      }

      var binaryEntries = new List<KeyValuePair<string, ProtectedBinary>>();
      foreach (KeyValuePair<string, ProtectedBinary> kvp in entry.Binaries)
        binaryEntries.Add(kvp);
      binaryEntries.Sort((x, y) => StringComparer.Ordinal.Compare(x.Key, y.Key));

      AppendInt32(hash, binaryEntries.Count);
      foreach (KeyValuePair<string, ProtectedBinary> kvp in binaryEntries)
      {
        AppendString(hash, kvp.Key);
        AppendBool(hash, kvp.Value.IsProtected);
        byte[] data = null;
        try
        {
          data = kvp.Value.ReadData();
          AppendBytes(hash, data);
        }
        finally
        {
          if (data != null)
            MemUtil.ZeroByteArray(data);
        }
      }

      AppendBool(hash, entry.AutoType.Enabled);
      AppendInt32(hash, (int)entry.AutoType.ObfuscationOptions);
      AppendString(hash, entry.AutoType.DefaultSequence ?? string.Empty);
      AppendInt32(hash, entry.AutoType.AssociationsCount);
      foreach (AutoTypeAssociation assoc in entry.AutoType.Associations)
      {
        AppendString(hash, assoc.WindowName ?? string.Empty);
        AppendString(hash, assoc.Sequence ?? string.Empty);
      }

      AppendInt32(hash, (int)entry.IconId);
      AppendBytes(hash, entry.CustomIconUuid.UuidBytes);
      AppendInt32(hash, entry.ForegroundColor.ToArgb());
      AppendInt32(hash, entry.BackgroundColor.ToArgb());

      AppendInt64(hash, ToUtcSeconds(entry.CreationTime));
      AppendBool(hash, entry.Expires);
      AppendInt64(hash, ToUtcSeconds(entry.ExpiryTime));

      AppendString(hash, entry.OverrideUrl ?? string.Empty);
      AppendBool(hash, entry.QualityCheck);

      List<string> tags = entry.Tags;
      AppendInt32(hash, tags.Count);
      foreach (string tag in tags)
        AppendString(hash, tag ?? string.Empty);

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

    private static void AppendRawUuid(IncrementalHash hash, PwUuid uuid)
    {
      byte[] raw = uuid?.UuidBytes;
      if (raw != null && raw.Length == PwUuid.UuidSize)
        hash.AppendData(raw);
      else
        hash.AppendData(ZeroUuidBytes);
    }

    private static void AppendBool(IncrementalHash hash, bool value)
    {
      Span<byte> buf = stackalloc byte[1];
      buf[0] = value ? (byte)1 : (byte)0;
      hash.AppendData(buf);
    }

    private static void AppendInt32(IncrementalHash hash, int value)
    {
      Span<byte> buf = stackalloc byte[4];
      BinaryPrimitives.WriteInt32BigEndian(buf, value);
      hash.AppendData(buf);
    }

    private static void AppendUInt32(IncrementalHash hash, uint value)
    {
      Span<byte> buf = stackalloc byte[4];
      BinaryPrimitives.WriteUInt32BigEndian(buf, value);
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

      AppendUInt32(hash, (uint)length);
      if (length > 0)
        hash.AppendData(bytes.AsSpan(0, length));
    }

    private static void AppendCanonicalString(IncrementalHash hash, string value)
    {
      byte[] utf8 = Encoding.UTF8.GetBytes(CanonicalizePlainText(value));
      AppendBytes(hash, utf8);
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
