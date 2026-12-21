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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace keepass2android.modern.Core
{
  public enum PasswordQuality
  {
    Empty,
    Bad,
    Poor,
    Weak,
    Good,
    Excellent
  }

  public readonly record struct PasswordStrengthResult(PasswordQuality Quality, double Entropy, int Score)
  {
    public bool IsWeakOrWorse => Quality == PasswordQuality.Bad || Quality == PasswordQuality.Poor || Quality == PasswordQuality.Weak;
  }

  /// <summary>
  /// Evaluates password entropy and quality using KeePassXC quality buckets
  /// (Empty, Bad &lt;= 24, Poor &lt; 40, Weak &lt; 75, Good &lt; 100, Excellent &gt;= 100)
  /// with sequence, repetition, and common-pattern penalties plus a thread-safe SHA-256 cache.
  /// </summary>
  public static class PasswordHealthEvaluator
  {
    private static readonly HashSet<string> CommonWeakWords = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
      "password", "passwort", "123456", "12345678", "123456789", "qwerty", "abc123",
      "letmein", "admin", "administrator", "welcome", "iloveyou", "monkey", "dragon",
      "baseball", "football", "princess", "sunshine", "passw0rd", "p@ssw0rd", "changeme",
      "default", "secret", "trustno1", "master", "login", "root", "toor", "guest", "test"
    };

    private static readonly string[] KeyboardRows =
    {
      "qwertyuiop",
      "asdfghjkl",
      "zxcvbnm",
      "1234567890",
      "abcdefghijklmnopqrstuvwxyz"
    };

    private static readonly ConcurrentDictionary<string, PasswordStrengthResult> s_cache =
        new ConcurrentDictionary<string, PasswordStrengthResult>(StringComparer.Ordinal);

    public static PasswordStrengthResult Evaluate(string? password)
    {
      if (string.IsNullOrEmpty(password))
        return new PasswordStrengthResult(PasswordQuality.Empty, 0.0, 0);

      // Ignore KeePass field references ({REF:...}) from weak password counting
      if (password.StartsWith("{REF:", StringComparison.OrdinalIgnoreCase))
        return new PasswordStrengthResult(PasswordQuality.Good, 80.0, 80);

      double entropy = EstimateEntropyBits(password);
      int score = (int)Math.Round(Math.Clamp(entropy, 0.0, 200.0));
      var quality = ClassifyQuality(entropy);
      return new PasswordStrengthResult(quality, Math.Round(entropy, 1), score);
    }

    public static PasswordStrengthResult EvaluateCached(string? password)
    {
      if (string.IsNullOrEmpty(password))
        return new PasswordStrengthResult(PasswordQuality.Empty, 0.0, 0);

      string key = ComputeDigestKey(password);
      if (s_cache.TryGetValue(key, out var cached))
        return cached;

      var evaluated = Evaluate(password);
      if (s_cache.Count > 4096)
        s_cache.Clear();
      s_cache[key] = evaluated;
      return evaluated;
    }

    /// <summary>
    /// Forgets the password digests. Must be called when the database is locked.
    /// </summary>
    public static void ClearCache() => s_cache.Clear();

    internal static bool IsCached(string password) => s_cache.ContainsKey(ComputeDigestKey(password));

    public static string ComputeDigestKey(string password)
    {
      byte[] bytes = Encoding.UTF8.GetBytes(password);
      try
      {
        byte[] hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash);
      }
      finally
      {
        Array.Clear(bytes, 0, bytes.Length);
      }
    }

    public static PasswordQuality ClassifyQuality(double entropyBits)
    {
      if (entropyBits <= 0.0)
        return PasswordQuality.Bad;
      if (entropyBits < 25.0)
        return PasswordQuality.Bad;
      if (entropyBits < 40.0)
        return PasswordQuality.Poor;
      if (entropyBits < 75.0)
        return PasswordQuality.Weak;
      if (entropyBits < 100.0)
        return PasswordQuality.Good;
      return PasswordQuality.Excellent;
    }

    public static string QualityLabel(PasswordQuality quality)
    {
      return quality switch
      {
        PasswordQuality.Empty => "Empty",
        PasswordQuality.Bad => "Bad",
        PasswordQuality.Poor => "Poor",
        PasswordQuality.Weak => "Weak",
        PasswordQuality.Good => "Good",
        PasswordQuality.Excellent => "Excellent",
        _ => "Empty"
      };
    }

    public static double EstimateEntropyBits(string password)
    {
      if (string.IsNullOrEmpty(password))
        return 0.0;

      string capped = password.Length > 256 ? password.Substring(0, 256) : password;

      if (CommonWeakWords.Contains(capped.Trim()))
        return 6.0;

      bool hasLower = false;
      bool hasUpper = false;
      bool hasDigit = false;
      bool hasSymbol = false;
      bool hasExtended = false;

      var distinctChars = new HashSet<char>();
      int effectiveRuns = 0;
      int sequenceSteps = 0;

      for (int i = 0; i < capped.Length; i++)
      {
        char ch = capped[i];
        distinctChars.Add(ch);

        if (ch >= 'a' && ch <= 'z')
          hasLower = true;
        else if (ch >= 'A' && ch <= 'Z')
          hasUpper = true;
        else if (ch >= '0' && ch <= '9')
          hasDigit = true;
        else if (ch >= ' ' && ch <= '~')
          hasSymbol = true;
        else
          hasExtended = true;

        if (i == 0)
        {
          effectiveRuns++;
        }
        else
        {
          char prev = capped[i - 1];
          if (ch == prev)
          {
            // Repeated consecutive character adds almost no entropy
          }
          else if (Math.Abs(ch - prev) == 1 && char.IsLetterOrDigit(ch) && char.IsLetterOrDigit(prev))
          {
            sequenceSteps++;
            effectiveRuns++;
          }
          else
          {
            effectiveRuns++;
          }
        }
      }

      int poolSize = 0;
      if (hasLower) poolSize += 26;
      if (hasUpper) poolSize += 26;
      if (hasDigit) poolSize += 10;
      if (hasSymbol) poolSize += 33;
      if (hasExtended) poolSize += 64;
      if (poolSize == 0) poolSize = 26;

      double bitsPerChar = Math.Log2(poolSize);

      // Weight by unique character diversity and run count to penalize "aaaaaaaa" or "abababab"
      double diversityRatio = Math.Clamp((double)distinctChars.Count / capped.Length, 0.15, 1.0);
      double runLength = Math.Min(capped.Length, effectiveRuns + Math.Max(0, capped.Length - effectiveRuns) * 0.15);
      double effectiveLen = runLength * (0.45 + 0.55 * diversityRatio);

      double rawBits = effectiveLen * bitsPerChar;

      // Penalize sequential runs (e.g., "123456", "abcdef")
      if (sequenceSteps > 0)
      {
        double seqPenalty = Math.Min(rawBits * 0.6, sequenceSteps * 3.8);
        rawBits = Math.Max(4.0, rawBits - seqPenalty);
      }

      // Penalize known keyboard walks or dictionary words contained as major substring
      string lower = capped.ToLowerInvariant();
      foreach (string row in KeyboardRows)
      {
        for (int len = Math.Min(6, lower.Length); len >= 4; len--)
        {
          for (int start = 0; start <= lower.Length - len; start++)
          {
            string sub = lower.Substring(start, len);
            if (row.Contains(sub, StringComparison.Ordinal))
            {
              rawBits = Math.Max(4.0, rawBits - len * 3.2);
              goto DoneKeyboardScan;
            }
          }
        }
      }
      DoneKeyboardScan:

      // Penalize common weak words used as the bulk of the password (e.g., "password1")
      foreach (string word in CommonWeakWords)
      {
        if (word.Length >= 5 && lower.Contains(word, StringComparison.Ordinal))
        {
          double nonWordChars = Math.Max(0, capped.Length - word.Length);
          rawBits = Math.Min(rawBits, 14.0 + nonWordChars * 4.5);
          break;
        }
      }

      // Scale above 256 if caller gave huge password
      if (password.Length > 256)
      {
        double avg = rawBits / 256.0;
        rawBits += avg * (password.Length - 256);
      }

      return Math.Max(0.0, rawBits);
    }
  }
}
