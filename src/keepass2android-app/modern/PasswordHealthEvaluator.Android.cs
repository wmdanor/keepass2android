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
using System.IO;
using Android.App;
using KeePassLib.Cryptography;

namespace keepass2android.modern.Core
{
  public static partial class PasswordHealthEvaluator
  {
    private static readonly Lazy<bool> s_popularPasswords = new Lazy<bool>(() =>
    {
      using Stream asset = Application.Context.Assets!.Open("MostPopularPasswords.txt");
      using var buffer = new MemoryStream();
      asset.CopyTo(buffer);
      PopularPasswords.Add(buffer.ToArray(), false);
      return true;
    });

    static partial void LoadPopularPasswords() => _ = s_popularPasswords.Value;
  }
}
