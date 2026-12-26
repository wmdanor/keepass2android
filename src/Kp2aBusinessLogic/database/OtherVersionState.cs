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
  /// Other versions of an open database, whose master key was changed on this or another device. This stays the same
  /// object when the database is reloaded.
  /// </summary>
  public class OtherVersionState
  {
    /// <summary>
    /// A master key that may open other versions, for example the previous one. Null if there is none.
    /// </summary>
    public CompositeKey MasterKey { get; private set; }

    /// <summary>
    /// True if the user just entered MasterKey. Otherwise it only opens versions which were not made after the master
    /// key of the open database was set, so that a previous key never comes back unasked.
    /// </summary>
    public bool IsMasterKeyEntered { get; private set; }

    public void RememberMasterKey(CompositeKey key)
    {
      MasterKey = key;
      IsMasterKeyEntered = false;
    }

    public void EnterMasterKey(CompositeKey key)
    {
      MasterKey = key;
      IsMasterKeyEntered = true;
    }

    /// <summary>
    /// A version which the last synchronization could not open
    /// </summary>
    public UnreadableVersion Unreadable { get; set; }

    /// <summary>
    /// The version for which the user entered a password, None after canceling, or null if they were not asked yet
    /// </summary>
    public UnreadableVersion? Answered { get; set; }

    public OtherVersionState Clone()
    {
      return new OtherVersionState
      {
        MasterKey = MasterKey,
        IsMasterKeyEntered = IsMasterKeyEntered,
        Unreadable = Unreadable,
        Answered = Answered
      };
    }
  }

  public enum UnreadableVersion
  {
    None,
    /// <summary>The database on the server</summary>
    SourceFile,
    /// <summary>See CachingFileStorage.GetUnmergedCopies</summary>
    UnmergedCopy
  }
}
