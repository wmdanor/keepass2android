using keepass2android;
using KeePassLib;
using KeePassLib.Collections;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;

namespace KeePassLibTests
{
  /// <summary>
  /// The phone uploads a version, and another device replaces it. Did that device know the changes of the phone?
  /// </summary>
  public class DatabaseComparisonTests
  {
    private static readonly DateTime Start = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    private readonly PwDatabase _phone = new PwDatabase();
    private readonly PwEntry _entry;
    private readonly PwGroup _group;

    public DatabaseComparisonTests()
    {
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("test"));
      _phone.New(new IOConnectionInfo(), key, "db");
      _phone.RootGroup.LastModificationTime = _phone.RootGroup.LocationChanged = Start;
      _group = new PwGroup(true, true, "Group", PwIcon.Folder) { LastModificationTime = Start, LocationChanged = Start };
      _phone.RootGroup.AddGroup(_group, true);
      _group.LocationChanged = Start;
      _entry = AddEntry(_phone, _phone.RootGroup, "Entry", 0);
    }

    private static PwEntry AddEntry(PwDatabase database, PwGroup group, string title, int minute)
    {
      var entry = new PwEntry(true, true);
      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
      group.AddEntry(entry, true);
      entry.LastModificationTime = entry.LocationChanged = Start.AddMinutes(minute);
      return entry;
    }

    // As another device, which saves the version that it downloaded
    private static PwDatabase Copy(PwDatabase database)
    {
      var stream = new MemoryStream();
      var file = new KdbxFile(database);
      file.Save(stream, null, KdbxFormat.Default, new NullStatusLogger());
      var copy = new PwDatabase();
      copy.New(new IOConnectionInfo(), database.MasterKey, "db");
      new KdbxFile(copy).Load(new MemoryStream(stream.ToArray()), KdbxFormat.Default, new NullStatusLogger());
      return copy;
    }

    private static void Edit(PwEntry entry, string title, int minute)
    {
      entry.CreateBackup(null);
      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
      entry.LastModificationTime = Start.AddMinutes(minute);
    }

    private static PwEntry Find(PwDatabase database, PwEntry entry) => database.RootGroup.FindEntry(entry.Uuid, true);

    [Fact]
    public void PasswordChangedOnAnotherDeviceOpensItsVersion()
    {
      PwDatabase desktop = Copy(_phone);
      desktop.MasterKey = MasterKeyUtil.WithPassword(_phone.MasterKey, "new");
      desktop.MasterKeyChanged = _phone.MasterKeyChanged.AddMinutes(1);
      var stream = new MemoryStream();
      new KdbxFile(desktop).Save(stream, null, KdbxFormat.Default, new NullStatusLogger());

      PwDatabase Open(CompositeKey key)
      {
        var database = new PwDatabase();
        database.New(new IOConnectionInfo(), key, "db");
        new KdbxFile(database).Load(new MemoryStream(stream.ToArray()), KdbxFormat.Default, new NullStatusLogger());
        return database;
      }

      Assert.Throws<InvalidCompositeKeyException>(() => Open(_phone.MasterKey));
      Assert.Throws<InvalidCompositeKeyException>(() => Open(MasterKeyUtil.WithPassword(_phone.MasterKey, "wrong")));
      PwDatabase opened = Open(MasterKeyUtil.WithPassword(_phone.MasterKey, "new"));
      Assert.True(opened.MasterKeyChanged > _phone.MasterKeyChanged);
      Assert.True(IsContainedIn(opened));
    }

    [Fact]
    public void OtherPasswordKeepsTheKeyFile()
    {
      var keyFile = new KcpKeyFileStub();
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword("old"));
      key.AddUserKey(keyFile);

      CompositeKey changed = MasterKeyUtil.WithPassword(key, "new");
      Assert.Equal(2u, changed.UserKeyCount);
      Assert.Equal("new", ((KcpPassword)changed.UserKeys.First()).Password.ReadString());
      Assert.Same(keyFile, changed.UserKeys.Last());
      Assert.Same(keyFile, MasterKeyUtil.WithPassword(key, "").UserKeys.Single());
    }

    private class KcpKeyFileStub : IUserKey
    {
      public ProtectedBinary KeyData => new ProtectedBinary(true, new byte[32]);
      public uint GetMinKdbxVersion() => 0;
    }

    // Returns what the phone does, and checks that nothing is missing after a merge, so that it is not merged forever
    private bool IsContainedIn(PwDatabase server)
    {
      bool result = DatabaseComparison.ContainsAllChanges(server, _phone);
      _phone.MergeIn(server, PwMergeMethod.Synchronize, null);
      Assert.True(DatabaseComparison.ContainsAllChanges(Copy(_phone), _phone));
      return result;
    }

    [Theory]
    [InlineData(-1, false, false)]
    [InlineData(0, false, true)]
    [InlineData(1, false, true)]
    [InlineData(0, true, false)]
    [InlineData(1, true, true)]
    public void MasterKeyWhichWasSetLastIsKept(int minutes, bool ownKeyWinsTie, bool isTakenOver)
    {
      PwDatabase desktop = Copy(_phone);
      desktop.MasterKey = MasterKeyUtil.WithPassword(_phone.MasterKey, "new");
      // The same moment in another kind of time
      DateTime utc = new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Utc);
      _phone.MasterKeyChanged = utc;
      desktop.MasterKeyChanged = utc.AddMinutes(minutes).ToLocalTime();
      CompositeKey own = _phone.MasterKey;

      MasterKeyUtil.Merge(_phone, desktop, ownKeyWinsTie);
      Assert.Same(isTakenOver ? desktop.MasterKey : own, _phone.MasterKey);
      Assert.Equal(utc.AddMinutes(isTakenOver ? minutes : 0), _phone.MasterKeyChanged.ToUniversalTime());
    }

    [Theory]
    [InlineData(-10, 0)]
    [InlineData(0, 1)]
    [InlineData(3600, 3601)]
    public void NewMasterKeyIsLaterThanThePreviousOne(int previous, int expected)
    {
      DateTime now = new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Utc);
      Assert.Equal(now.AddSeconds(expected),
        MasterKeyUtil.GetTimeOfChange(now, now.AddSeconds(previous).ToLocalTime()));
    }

    [Fact]
    public void LastPossibleTimeOfAMasterKeyIsAccepted()
    {
      DateTime last = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc);
      Assert.Equal(last, MasterKeyUtil.GetTimeOfChange(DateTime.UtcNow, last));
    }

    [Fact]
    public void SameVersionIsContained()
    {
      _entry.LastModificationTime = Start.AddMilliseconds(400);
      Assert.True(IsContainedIn(Copy(_phone)));
    }

    [Fact]
    public void OverwrittenNewEntryIsMissingAndMergedBack()
    {
      var desktop = Copy(_phone);
      PwEntry added = AddEntry(_phone, _group, "From phone", 1);
      AddEntry(desktop, desktop.RootGroup, "From desktop", 2);
      Assert.False(IsContainedIn(desktop));
      Assert.NotNull(Find(_phone, added));
      Assert.Equal(3u, _phone.RootGroup.GetEntriesCount(true));
    }

    [Fact]
    public void OverwrittenEditIsMissingAndMergedBack()
    {
      var desktop = Copy(_phone);
      Edit(_entry, "From phone", 1);
      Assert.False(IsContainedIn(desktop));
      Assert.Equal("From phone", _entry.Strings.ReadSafe(PwDefs.TitleField));
    }

    [Fact]
    public void OverwrittenEditOfAnEntryEditedLaterElsewhereIsKeptInItsHistory()
    {
      var desktop = Copy(_phone);
      Edit(_entry, "From phone", 1);
      Edit(Find(desktop, _entry), "From desktop", 2);
      Assert.False(IsContainedIn(desktop));
      Assert.Equal("From desktop", _entry.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Contains(_entry.History, version => version.Strings.ReadSafe(PwDefs.TitleField) == "From phone");
    }

    [Fact]
    public void EditsMadeAfterSeeingTheVersionOfThePhoneAreJustLoaded()
    {
      Edit(_entry, "From phone", 1);
      var desktop = Copy(_phone);
      Edit(Find(desktop, _entry), "From desktop", 2);
      AddEntry(desktop, desktop.RootGroup, "New", 2);
      Assert.True(IsContainedIn(desktop));
    }

    [Fact]
    public void OverwrittenMoveIsMissingAndMergedBack()
    {
      var desktop = Copy(_phone);
      _phone.RootGroup.Entries.Remove(_entry);
      _group.AddEntry(_entry, true);
      _entry.LocationChanged = Start.AddMinutes(1);
      Assert.False(IsContainedIn(desktop));
      Assert.Equal(_group.Uuid, Find(_phone, _entry).ParentGroup.Uuid);
    }

    [Fact]
    public void OverwrittenGroupChangesAreMissing()
    {
      var desktop = Copy(_phone);
      _group.Name = "Renamed";
      _group.LastModificationTime = Start.AddMinutes(1);
      Assert.False(IsContainedIn(desktop));

      desktop = Copy(_phone);
      var added = new PwGroup(true, true, "New", PwIcon.Folder);
      _group.AddGroup(added, true);
      Assert.False(IsContainedIn(desktop));
      Assert.NotNull(_phone.RootGroup.FindGroup(added.Uuid, true));
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(-2, false)]
    public void EntryDeletedElsewhereIsOnlyMissingIfEditedLater(int deletedMinute, bool contained)
    {
      var desktop = Copy(_phone);
      desktop.RootGroup.Entries.Remove(Find(desktop, _entry));
      desktop.DeletedObjects.Add(new PwDeletedObject(_entry.Uuid, Start.AddMinutes(deletedMinute)));
      Assert.Equal(contained, IsContainedIn(desktop));
      Assert.Equal(contained, Find(_phone, _entry) == null);
    }

    [Theory]
    [InlineData(1, -1)]
    [InlineData(-1, 1)]
    public void LatestOfSeveralDeletionsCounts(int first, int second)
    {
      var desktop = Copy(_phone);
      desktop.RootGroup.Entries.Remove(Find(desktop, _entry));
      foreach (int minute in new[] { first, second })
        desktop.DeletedObjects.Add(new PwDeletedObject(_entry.Uuid, Start.AddMinutes(minute)));
      Assert.True(DatabaseComparison.ContainsAllChanges(desktop, _phone));
    }

    [Fact]
    public void OverwrittenDeletionDoesNotCount()
    {
      var desktop = Copy(_phone);
      _phone.RootGroup.Entries.Remove(_entry);
      _phone.DeletedObjects.Add(new PwDeletedObject(_entry.Uuid, Start.AddMinutes(1)));
      Assert.True(DatabaseComparison.ContainsAllChanges(desktop, _phone));
    }

    [Fact]
    public void OverwrittenDatabaseNameIsMissing()
    {
      var desktop = Copy(_phone);
      _phone.Name = "Renamed";
      _phone.NameChanged = DateTime.UtcNow.AddMinutes(1);
      Assert.False(IsContainedIn(desktop));
    }
  }
}
