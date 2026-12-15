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
using System.Security.Cryptography;
using System.Text;

namespace keepass2android.modern.Core
{
  public enum PassphraseWordCase
  {
    Lowercase = 0,
    TitleCase = 1,
    Uppercase = 2
  }

  public sealed class PassphraseOptions
  {
    public int WordCount { get; set; } = 6;
    public string Separator { get; set; } = "-";
    public PassphraseWordCase WordCase { get; set; } = PassphraseWordCase.Lowercase;
    public bool IncludeNumber { get; set; }
  }

  /// <summary>
  /// Cryptographically random EFF diceware passphrase generator using RandomNumberGenerator.GetInt32.
  /// Also provides standalone cryptographically random character-set password generation for Tools &amp; Unit Tests.
  /// </summary>
  public static class PassphraseGeneratorEngine
  {
    public const int MinWordCount = 3;
    public const int MaxWordCount = 12;

    public static string GeneratePassphrase(PassphraseOptions options, IReadOnlyList<string>? wordList = null)
    {
      var words = wordList ?? Wordlist.DefaultWords;
      if (words.Count == 0)
        throw new InvalidOperationException("Word list cannot be empty.");

      int count = Math.Clamp(options.WordCount, MinWordCount, MaxWordCount);
      string separator = options.Separator ?? "-";

      int numberWordIndex = options.IncludeNumber ? RandomNumberGenerator.GetInt32(count) : -1;
      int appendedDigit = options.IncludeNumber ? RandomNumberGenerator.GetInt32(10) : 0;

      var sb = new StringBuilder();
      for (int i = 0; i < count; i++)
      {
        if (i > 0)
          sb.Append(separator);

        string word = words[RandomNumberGenerator.GetInt32(words.Count)];
        word = ApplyWordCase(word, options.WordCase);
        if (i == numberWordIndex)
          word += appendedDigit.ToString(CultureInfo.InvariantCulture);

        sb.Append(word);
      }

      return sb.ToString();
    }

    public static PasswordStrengthResult EvaluatePassphrase(PassphraseOptions options, int wordListSize = 0)
    {
      int size = wordListSize > 0 ? wordListSize : Wordlist.DefaultWords.Count;
      int count = Math.Clamp(options.WordCount, MinWordCount, MaxWordCount);
      double entropy = count * Math.Log2(Math.Max(2, size));
      if (options.IncludeNumber)
        entropy += Math.Log2(10 * count);
      if (options.WordCase == PassphraseWordCase.TitleCase)
        entropy += 1.0;

      var quality = PasswordHealthEvaluator.ClassifyQuality(entropy);
      int score = (int)Math.Round(Math.Clamp(entropy, 0.0, 200.0));
      return new PasswordStrengthResult(quality, Math.Round(entropy, 1), score);
    }

    public static string GenerateRandomPassword(
        int length,
        bool includeLower,
        bool includeUpper,
        bool includeDigits,
        bool includeSymbols,
        bool excludeLookAlike)
    {
      int clampedLength = Math.Clamp(length, 4, 128);

      const string lowerChars = "abcdefghijkmnopqrstuvwxyz"; // sans 'l' when excluding lookalike
      const string fullLower = "abcdefghijklmnopqrstuvwxyz";
      const string upperChars = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // sans 'I','O'
      const string fullUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
      const string digitChars = "23456789"; // sans '0','1'
      const string fullDigits = "0123456789";
      const string symbolChars = "!@#$%^&*-_=+?";

      var groups = new List<string>();
      if (includeLower) groups.Add(excludeLookAlike ? lowerChars : fullLower);
      if (includeUpper) groups.Add(excludeLookAlike ? upperChars : fullUpper);
      if (includeDigits) groups.Add(excludeLookAlike ? digitChars : fullDigits);
      if (includeSymbols) groups.Add(symbolChars);

      if (groups.Count == 0)
        groups.Add(excludeLookAlike ? lowerChars : fullLower);

      var poolBuilder = new StringBuilder();
      foreach (string g in groups)
        poolBuilder.Append(g);
      string pool = poolBuilder.ToString();

      char[] result = new char[clampedLength];
      int idx = 0;

      // Guarantee at least one character from each selected group when length permits
      if (clampedLength >= groups.Count)
      {
        foreach (string g in groups)
        {
          result[idx++] = g[RandomNumberGenerator.GetInt32(g.Length)];
        }
      }

      while (idx < clampedLength)
      {
        result[idx++] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
      }

      // Fisher-Yates shuffle using cryptographic RNG
      for (int i = result.Length - 1; i > 0; i--)
      {
        int j = RandomNumberGenerator.GetInt32(i + 1);
        (result[i], result[j]) = (result[j], result[i]);
      }

      return new string(result);
    }

    private static string ApplyWordCase(string word, PassphraseWordCase wordCase)
    {
      if (string.IsNullOrEmpty(word))
        return word;

      return wordCase switch
      {
        PassphraseWordCase.TitleCase => char.ToUpperInvariant(word[0]) + word.Substring(1).ToLowerInvariant(),
        PassphraseWordCase.Uppercase => word.ToUpperInvariant(),
        _ => word.ToLowerInvariant()
      };
    }
  }
}
