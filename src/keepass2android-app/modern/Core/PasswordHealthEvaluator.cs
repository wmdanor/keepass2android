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
using System.Security.Cryptography;
using System.Text;
using KeePassLib.Cryptography;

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
  /// and KeePassLib's estimation, plus a thread-safe SHA-256 cache.
  /// </summary>
  public static partial class PasswordHealthEvaluator
  {
    private static readonly ConcurrentDictionary<string, PasswordStrengthResult> s_cache =
        new ConcurrentDictionary<string, PasswordStrengthResult>(StringComparer.Ordinal);

    private const int MaxEstimatedLength = 128;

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

    /// <summary>
    /// Estimates the strength with KeePassLib, which knows popular passwords, repetitions, sequences and numbers.
    /// </summary>
    public static double EstimateEntropyBits(string password)
    {
      if (string.IsNullOrEmpty(password))
        return 0.0;

      LoadPopularPasswords();
      // The time needed grows much faster than the length: 2000 characters would block the app for seconds
      return QualityEstimation.EstimatePasswordBits(password.ToCharArray(0, Math.Min(password.Length, MaxEstimatedLength)));
    }

    /// <summary>
    /// Gives KeePassLib the popular passwords bundled with the app. The unit tests have their own implementation.
    /// </summary>
    static partial void LoadPopularPasswords();
  }
}
