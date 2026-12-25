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
using System.Linq;
using System.Web;

namespace keepass2android.Io
{
  /// <summary>
  /// Recognizes sftp:// paths which use an SSH key stored in the database (option key=vault:...).
  /// </summary>
  public static class SftpVaultKeyPath
  {
    public static bool IsVaultKeyPath(string? path)
    {
      string trimmed = (path ?? string.Empty).Trim();
      if (!trimmed.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
        return false;

      // Options start at the first '?' (new SFTP URIs percent-encode localPath via SftpUriCodec;
      // legacy pre-migration URIs may contain unencoded characters before '?').
      int options = trimmed.IndexOf('?');
      if (options < 0)
        return false;

      // SftpStorage.java uses the last value too, if an option is repeated
      string? keyName = HttpUtility.ParseQueryString(trimmed.Substring(options + 1)).GetValues("key")?.LastOrDefault();
      return keyName != null && keyName.Trim().StartsWith("vault:", StringComparison.OrdinalIgnoreCase);
    }
  }
}
