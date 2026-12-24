// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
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
using KeePassLib.Serialization;

namespace keepass2android.Io
{
  /// <summary>
  /// A file storage which can replace a file only if nobody else changed it in the meantime.
  /// </summary>
  public interface IConditionalReplace
  {
    /// <summary>
    /// Expected hash which stands for "there is no file"
    /// </summary>
    const string NoFile = "";

    bool SupportsConditionalReplace { get; }

    /// <summary>
    /// Replaces the file in one step if its SHA-256 (as hex) is still expectedHash.
    /// </summary>
    /// <returns>false if the file is a different one. It is not changed then.</returns>
    bool ReplaceIfUnchanged(IOConnectionInfo ioc, byte[] data, string expectedHash);
  }

  /// <summary>
  /// Thrown instead of overwriting a source file which another device changed since we last read it
  /// </summary>
  public class SourceFileChangedException : Exception
  {
    public SourceFileChangedException() : base("The source file was changed by another device.")
    {
    }
  }
}
