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
using System.Security.Cryptography;

namespace keepass2android.modern.Core
{
  /// <summary>
  /// Holds the last copied secret in memory. The clipboard only gets a link with a random token, which stops working
  /// as soon as the secret is cleared or replaced.
  /// </summary>
  public sealed class SecretClipStore
  {
    private readonly object _lock = new object();
    private string? _token;
    private string? _secret;

    /// <summary>Replaces the current secret and returns the token of the new one.</summary>
    public string Put(string secret)
    {
      string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
      lock (_lock)
      {
        _token = token;
        _secret = secret;
      }
      return token;
    }

    /// <summary>Returns the secret, or null if the token is unknown or no longer valid.</summary>
    public string? Read(string? token)
    {
      lock (_lock)
      {
        return token != null && string.Equals(token, _token, StringComparison.Ordinal) ? _secret : null;
      }
    }

    /// <summary>Keyboards must not read the secret, except the one of this app.</summary>
    public static bool MayRead(string? callingPackage, string? ownPackage, IEnumerable<string> keyboardPackages)
    {
      if (string.IsNullOrEmpty(callingPackage))
        return false;
      return callingPackage == ownPackage || !keyboardPackages.Contains(callingPackage);
    }

    public void Clear()
    {
      lock (_lock)
      {
        _token = null;
        _secret = null;
      }
    }
  }
}
