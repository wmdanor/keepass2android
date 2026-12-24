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
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Utility;

namespace keepass2android
{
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

    /// <summary>
    /// Merges another version of a database into it. If both have different master keys, the one which was set last
    /// is used from now on.
    /// </summary>
    /// <param name="ownKeyWinsTie">Which key is used if both were set at the same time. Some apps change the key
    /// without its time.</param>
    public static void Merge(PwDatabase own, PwDatabase other, bool ownKeyWinsTie = false)
    {
      own.MergeIn(other, PwMergeMethod.Synchronize, null);
      if (UsesKeyOf(own, other, ownKeyWinsTie))
      {
        own.MasterKey = other.MasterKey;
        own.MasterKeyChanged = other.MasterKeyChanged;
      }
    }

    /// <summary>
    /// True if Merge takes over the master key of the other version
    /// </summary>
    public static bool UsesKeyOf(PwDatabase own, PwDatabase other, bool ownKeyWinsTie = false)
    {
      int order = TimeUtil.ToUtc(other.MasterKeyChanged, true).CompareTo(TimeUtil.ToUtc(own.MasterKeyChanged, true));
      return other.MasterKey != own.MasterKey && (order > 0 || (order == 0 && !ownKeyWinsTie));
    }

    /// <summary>
    /// The time for a new master key. It is later than the previous one even if the clock of another device was ahead.
    /// </summary>
    public static DateTime GetTimeOfChange(DateTime now, DateTime previousChange)
    {
      DateTime previous = TimeUtil.ToUtc(previousChange, true);
      if (previous < now)
        return now;
      return previous < DateTime.MaxValue.AddSeconds(-1) ? previous.AddSeconds(1) : previous;
    }
  }
}
