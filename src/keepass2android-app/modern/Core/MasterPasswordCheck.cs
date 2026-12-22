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
using System.Security.Cryptography;
using System.Text;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Checks the current master password before the master key is replaced, so that somebody who picks up an
  /// unlocked device cannot take over the database.
  /// </summary>
  public static class MasterPasswordCheck
  {
    /// <param name="currentKeyData">SHA-256 of the UTF-8 master password (KcpPassword.KeyData).</param>
    public static bool Matches(byte[]? currentKeyData, string? enteredPassword)
    {
      if (currentKeyData == null || currentKeyData.Length == 0)
        return false;

      byte[] entered = Encoding.UTF8.GetBytes(enteredPassword ?? string.Empty);
      byte[] hash = SHA256.HashData(entered);
      try
      {
        return CryptographicOperations.FixedTimeEquals(hash, currentKeyData);
      }
      finally
      {
        CryptographicOperations.ZeroMemory(entered);
        CryptographicOperations.ZeroMemory(hash);
      }
    }
  }
}
