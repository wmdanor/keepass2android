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

using KeePassLib.Keys;

namespace keepass2android
{
  /// <summary>
  /// Whether a database gets the different master key of another version
  /// </summary>
  public enum AdoptMasterKey
  {
    Never,
    UnlessOlder,
    Always
  }

  public static class MasterKeyUtil
  {
    /// <summary>
    /// The same key with another password. A key file or hardware key stays the same.
    /// </summary>
    public static CompositeKey WithPassword(CompositeKey key, string password)
    {
      var result = new CompositeKey();
      //the password is always the first part
      if (password != "")
        result.AddUserKey(new KcpPassword(password));
      foreach (IUserKey userKey in key.UserKeys)
      {
        if (!(userKey is KcpPassword))
          result.AddUserKey(userKey);
      }
      return result;
    }
  }
}
