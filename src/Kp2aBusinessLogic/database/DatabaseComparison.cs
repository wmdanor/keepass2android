using System;
using System.Collections.Generic;
using System.Linq;
using KeePassLib;
using KeePassLib.Utility;

namespace keepass2android
{
  /// <summary>
  /// Finds out if one version of a database was made without knowing the changes in another one
  /// </summary>
  public static class DatabaseComparison
  {
    /// <summary>
    /// Returns false if merging <paramref name="own"/> into <paramref name="other"/> would bring back a change.
    /// Deletions which are missing in <paramref name="other"/> do not count: nothing is lost if an item comes back,
    /// and apps which do not synchronize deletions would add the item again each time.
    /// </summary>
    public static bool ContainsAllChanges(PwDatabase other, PwDatabase own)
    {
      if (IsNewer(own.NameChanged, other.NameChanged)
          || IsNewer(own.DescriptionChanged, other.DescriptionChanged)
          || IsNewer(own.DefaultUserNameChanged, other.DefaultUserNameChanged)
          || IsNewer(own.RecycleBinChanged, other.RecycleBinChanged)
          || IsNewer(own.EntryTemplatesGroupChanged, other.EntryTemplatesGroupChanged))
        return false;

      var deletions = new Dictionary<PwUuid, DateTime>();
      foreach (PwDeletedObject deleted in other.DeletedObjects)
      {
        if (!deletions.TryGetValue(deleted.Uuid, out DateTime known) || IsNewer(deleted.DeletionTime, known))
          deletions[deleted.Uuid] = deleted.DeletionTime;
      }
      bool WasDeleted(PwUuid uuid, DateTime lastModification) =>
        deletions.TryGetValue(uuid, out DateTime deletion) && !IsNewer(lastModification, deletion);

      var groups = other.RootGroup.GetGroups(true).Append(other.RootGroup).ToLookup(group => group.Uuid);
      foreach (PwGroup group in own.RootGroup.GetGroups(true).Append(own.RootGroup))
      {
        PwGroup otherGroup = groups[group.Uuid].FirstOrDefault();
        if (otherGroup == null
              ? !WasDeleted(group.Uuid, group.LastModificationTime)
              : IsNewer(group.LastModificationTime, otherGroup.LastModificationTime)
                || IsNewer(group.LocationChanged, otherGroup.LocationChanged))
          return false;
      }

      var entries = other.RootGroup.GetEntries(true).ToLookup(entry => entry.Uuid);
      foreach (PwEntry entry in own.RootGroup.GetEntries(true))
      {
        PwEntry otherEntry = entries[entry.Uuid].FirstOrDefault();
        if (otherEntry == null
              ? !WasDeleted(entry.Uuid, entry.LastModificationTime)
              : !HasVersion(otherEntry, entry)
                || IsNewer(entry.LocationChanged, otherEntry.LocationChanged))
          return false;
      }

      return true;
    }

    private static bool HasVersion(PwEntry otherEntry, PwEntry ownEntry)
    {
      long ownSeconds = InSeconds(ownEntry.LastModificationTime);
      long otherSeconds = InSeconds(otherEntry.LastModificationTime);

      if (otherSeconds >= ownSeconds
          && PwEntryMergeUtil.EqualsContentAtSecondPrecision(otherEntry, ownEntry))
        return true;

      foreach (PwEntry version in otherEntry.History)
      {
        if (!PwEntryMergeUtil.EqualsContentAtSecondPrecision(version, ownEntry))
          continue;

        long versionSeconds = InSeconds(version.LastModificationTime);
        if (versionSeconds == ownSeconds || (otherSeconds >= ownSeconds && versionSeconds < ownSeconds))
          return true;
      }

      return false;
    }

    private static bool IsNewer(DateTime own, DateTime other)
    {
      return InSeconds(own) > InSeconds(other);
    }

    //the file format has no fractions of a second
    private static long InSeconds(DateTime time)
    {
      return TimeUtil.ToUtc(time, true).Ticks / TimeSpan.TicksPerSecond;
    }
  }
}
