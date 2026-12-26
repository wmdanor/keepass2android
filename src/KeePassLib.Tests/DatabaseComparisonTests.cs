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

    [Fact]
    public void InPlaceMergeInChangesRenderFingerprintWithoutDemotingProtectedStrings()
    {
      byte[] secretUtf8 = System.Text.Encoding.UTF8.GetBytes("TopSecretPassword!");
      var protectedPassword = new ProtectedString(true, secretUtf8);
      Array.Clear(secretUtf8, 0, secretUtf8.Length);
      _entry.Strings.Set(PwDefs.PasswordField, protectedPassword);

      var plainTextField = typeof(ProtectedString).GetField(
          "m_strPlainText",
          System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
      Assert.NotNull(plainTextField);

      byte[] beforeDigest = PwEntryMergeUtil.ComputeRenderFingerprint(_entry);
      Assert.Null(plainTextField!.GetValue(protectedPassword));

      // Touch(false) only updates LastAccessTime/UsageCount and must not force a view reload
      _entry.Touch(false);
      Assert.True(System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
          beforeDigest, PwEntryMergeUtil.ComputeRenderFingerprint(_entry)));
      Assert.Null(plainTextField.GetValue(protectedPassword));

      // Simulate background sync merging a newer remote edit into _entry in place
      PwDatabase remote = Copy(_phone);
      PwEntry remoteEntry = Find(remote, _entry);
      remoteEntry.CreateBackup(null);
      remoteEntry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "Updated on desktop"));
      remoteEntry.LastModificationTime = Start.AddMinutes(5);

      _phone.MergeIn(remote, PwMergeMethod.Synchronize, null);

      // PwDatabase.MergeIn mutates the existing PwEntry instance in place
      PwEntry afterEntry = Find(_phone, _entry);
      Assert.Same(_entry, afterEntry);

      byte[] afterDigest = PwEntryMergeUtil.ComputeRenderFingerprint(afterEntry);
      Assert.False(System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(beforeDigest, afterDigest));
    }

    [Fact]
    public void SameSecondConcurrentEditsConvergeDeterministicallyAndPreserveLoserInBothDirections()
    {
      DateTime tieSecond = Start.AddSeconds(10);

      PwDatabase phone = Copy(_phone);
      PwDatabase desktop = Copy(_phone);

      PwEntry phoneEntry = Find(phone, _entry);
      phoneEntry.CreateBackup(null);
      phoneEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Phone Same-Second Edit"));
      phoneEntry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, System.Text.Encoding.UTF8.GetBytes("phone-secret")));
      // Sub-second ticks in RAM while remote KDBX4 has whole-second .000 ticks
      phoneEntry.LastModificationTime = tieSecond.AddMilliseconds(750);

      PwEntry desktopEntry = Find(desktop, _entry);
      desktopEntry.CreateBackup(null);
      desktopEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Desktop Same-Second Edit"));
      desktopEntry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, System.Text.Encoding.UTF8.GetBytes("desktop-secret")));
      desktopEntry.LastModificationTime = tieSecond;

      // Bug 3b: DatabaseComparison must NOT treat differing same-second edits as contained
      Assert.False(DatabaseComparison.ContainsAllChanges(desktop, phone));
      Assert.False(DatabaseComparison.ContainsAllChanges(phone, desktop));

      // Merge in BOTH directions and verify identical winner + preserved loser
      PwDatabase phoneMerged = Copy(phone);
      phoneMerged.MergeIn(Copy(desktop), PwMergeMethod.Synchronize, null);

      PwDatabase desktopMerged = Copy(desktop);
      desktopMerged.MergeIn(Copy(phone), PwMergeMethod.Synchronize, null);

      PwEntry mergedFromPhone = Find(phoneMerged, _entry);
      PwEntry mergedFromDesktop = Find(desktopMerged, _entry);

      string winnerTitle = mergedFromPhone.Strings.ReadSafe(PwDefs.TitleField);
      Assert.Equal(winnerTitle, mergedFromDesktop.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal(
          mergedFromPhone.Strings.ReadSafe(PwDefs.PasswordField),
          mergedFromDesktop.Strings.ReadSafe(PwDefs.PasswordField));

      string loserTitle = winnerTitle == "Phone Same-Second Edit"
          ? "Desktop Same-Second Edit"
          : "Phone Same-Second Edit";

      // Both directions preserve the original base entry AND the losing same-second edit at tieSecond - 1s
      Assert.Contains(mergedFromPhone.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == loserTitle && h.LastModificationTime == tieSecond.AddSeconds(-1));
      Assert.Contains(mergedFromDesktop.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == loserTitle && h.LastModificationTime == tieSecond.AddSeconds(-1));
      Assert.Contains(mergedFromPhone.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == "Entry");
      Assert.Contains(mergedFromDesktop.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == "Entry");

      // Post-merge comparison must see both original edits as contained (no endless merge loop)
      PwDatabase persistedMerged = Copy(phoneMerged);
      Assert.True(DatabaseComparison.ContainsAllChanges(persistedMerged, phone));
      Assert.True(DatabaseComparison.ContainsAllChanges(persistedMerged, desktop));

      // A later edit to the winning entry must not clobber the tie-break loser in History
      mergedFromPhone.CreateBackup(null);
      mergedFromPhone.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Later Edit"));
      mergedFromPhone.LastModificationTime = tieSecond.AddMinutes(5);
      PwDatabase afterLaterMerge = Copy(mergedFromPhone.ParentGroup != null ? phoneMerged : phoneMerged);
      afterLaterMerge.MergeIn(persistedMerged, PwMergeMethod.Synchronize, null);
      PwEntry finalEntry = Find(afterLaterMerge, _entry);
      Assert.Equal("Later Edit", finalEntry.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Contains(finalEntry.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == winnerTitle);
      Assert.Contains(finalEntry.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == loserTitle);
    }

    [Fact]
    public void SameSecondEqualContentWithSubSecondDifferenceDoesNotCreateSpuriousHistory()
    {
      _entry.LastModificationTime = Start.AddMilliseconds(400);
      PwDatabase roundTripped = Copy(_phone);
      uint historyBefore = _entry.History.UCount;

      _phone.MergeIn(roundTripped, PwMergeMethod.Synchronize, null);

      Assert.Equal(historyBefore, _entry.History.UCount);
    }

    [Fact]
    public void SameSecondTieWithOccupiedPreviousSecondUsesEarlierFreeSecond()
    {
      DateTime tieSecond = Start.AddSeconds(10);
      DateTime occupiedSecond = tieSecond.AddSeconds(-1);

      // Existing history entry occupies tieSecond - 1s
      _entry.CreateBackup(null);
      _entry.History.GetAt(_entry.History.UCount - 1).LastModificationTime = occupiedSecond;
      _entry.History.GetAt(_entry.History.UCount - 1).Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Earlier History"));

      PwDatabase phone = Copy(_phone);
      PwDatabase desktop = Copy(_phone);

      PwEntry phoneEntry = Find(phone, _entry);
      phoneEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Phone Tie"));
      phoneEntry.LastModificationTime = tieSecond;

      PwEntry desktopEntry = Find(desktop, _entry);
      desktopEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Desktop Tie"));
      desktopEntry.LastModificationTime = tieSecond;

      phone.MergeIn(desktop, PwMergeMethod.Synchronize, null);

      PwEntry merged = Find(phone, _entry);
      string loserTitle = merged.Strings.ReadSafe(PwDefs.TitleField) == "Phone Tie" ? "Desktop Tie" : "Phone Tie";
      Assert.Contains(merged.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == "Earlier History" && h.LastModificationTime == occupiedSecond);
      Assert.Contains(merged.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == loserTitle && h.LastModificationTime == tieSecond.AddSeconds(-2));
    }

    [Fact]
    public void MultiLineNoteNormalizedForWindowsMatchesSavedCopyAndDoesNotLoop()
    {
      // Matches EntryEditActivity / ModernEntryEditActivity saving multi-line notes in RAM
      _entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "line 1\nline 2\nline 3"));
      KeePassLib.Utility.StrUtil.NormalizeNewLines(_entry.Strings, true);
      _entry.LastModificationTime = Start.AddSeconds(10);

      PwDatabase saved = Copy(_phone);
      PwEntry savedEntry = Find(saved, _entry);
      Assert.Equal("line 1\r\nline 2\r\nline 3", _entry.Strings.ReadSafe(PwDefs.NotesField));
      Assert.Equal("line 1\nline 2\nline 3", savedEntry.Strings.ReadSafe(PwDefs.NotesField));

      Assert.True(DatabaseComparison.ContainsAllChanges(saved, _phone));
      Assert.True(DatabaseComparison.ContainsAllChanges(_phone, saved));
      Assert.True(System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
          PwEntryMergeUtil.ComputeContentDigest(_entry),
          PwEntryMergeUtil.ComputeContentDigest(savedEntry)));

      uint historyBefore = _entry.History.UCount;
      _phone.MergeIn(saved, PwMergeMethod.Synchronize, null);
      Assert.Equal(historyBefore, _entry.History.UCount);

      // Two open devices each edit a different multi-line note in the same second and sync twice
      PwDatabase phone = Copy(_phone);
      PwDatabase desktop = Copy(_phone);
      PwEntry phoneEntry = Find(phone, _entry);
      PwEntry desktopEntry = AddEntry(desktop, desktop.RootGroup, "Desktop MultiLine", 1);
      desktopEntry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "alpha\nbeta"));
      KeePassLib.Utility.StrUtil.NormalizeNewLines(desktopEntry.Strings, true);
      desktopEntry.LastModificationTime = Start.AddSeconds(20);
      phoneEntry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "line 1\nline 2\nupdated"));
      KeePassLib.Utility.StrUtil.NormalizeNewLines(phoneEntry.Strings, true);
      phoneEntry.LastModificationTime = Start.AddSeconds(20);

      phone.MergeIn(Copy(desktop), PwMergeMethod.Synchronize, null);
      desktop.MergeIn(Copy(phone), PwMergeMethod.Synchronize, null);
      PwDatabase serverAfterSync = Copy(desktop);
      Assert.True(DatabaseComparison.ContainsAllChanges(serverAfterSync, phone));
      Assert.True(DatabaseComparison.ContainsAllChanges(serverAfterSync, desktop));
      uint phoneHistAfterSync = Find(phone, _entry).History.UCount;
      phone.MergeIn(serverAfterSync, PwMergeMethod.Synchronize, null);
      Assert.Equal(phoneHistAfterSync, Find(phone, _entry).History.UCount);
    }

    [Fact]
    public void ControlCharsAndProtectedMultiLineStringsCanonicalizeWithoutDemotion()
    {
      _entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "\u0001line 1\rline 2\uFFFE\uFFFF\tline 3"));
      _entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, "\u0002"));
      _entry.OverrideUrl = "https://example.com/\u0003a\r\nb";
      _entry.Tags = new List<string> { "tag\r\none\u0004" };
      _entry.AutoType.DefaultSequence = "{USERNAME}\r\n{PASSWORD}\u0005";

      byte[] secretCrLf = System.Text.Encoding.UTF8.GetBytes("line1\r\nline2");
      byte[] secretLf = System.Text.Encoding.UTF8.GetBytes("line1\nline2");
      var protectedCrLf = new ProtectedString(true, secretCrLf);
      var protectedLf = new ProtectedString(true, secretLf);
      Array.Clear(secretCrLf, 0, secretCrLf.Length);
      Array.Clear(secretLf, 0, secretLf.Length);
      _entry.Strings.Set(PwDefs.PasswordField, protectedCrLf);

      PwDatabase roundTripped = Copy(_phone);
      PwEntry rtEntry = Find(roundTripped, _entry);
      rtEntry.Strings.Set(PwDefs.PasswordField, protectedLf);
      rtEntry.Strings.Remove(PwDefs.UrlField);

      var plainTextField = typeof(ProtectedString).GetField(
          "m_strPlainText",
          System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
      Assert.NotNull(plainTextField);

      Assert.True(PwEntryMergeUtil.EqualsContentAtSecondPrecision(_entry, rtEntry));
      Assert.True(System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
          PwEntryMergeUtil.ComputeContentDigest(_entry),
          PwEntryMergeUtil.ComputeContentDigest(rtEntry)));
      Assert.Null(plainTextField!.GetValue(protectedCrLf));
      Assert.Null(plainTextField.GetValue(protectedLf));
      Assert.True(DatabaseComparison.ContainsAllChanges(roundTripped, _phone));
    }

    [Fact]
    public void RepeatedMergeOfOlderVersionWithOccupiedSecondDoesNotDuplicateHistory()
    {
      DateTime t2 = Start.AddSeconds(2);
      DateTime t4 = Start.AddSeconds(4);

      // Database A has an edit at t+2s (now in History) and a newer edit at t+4s
      PwDatabase dbA = Copy(_phone);
      PwEntry entryA = Find(dbA, _entry);
      entryA.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "A at t2"));
      entryA.LastModificationTime = t2;
      entryA.CreateBackup(null);
      entryA.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "A at t4"));
      entryA.LastModificationTime = t4;

      // Database B has a different edit at the same t+2s
      PwDatabase dbB = Copy(_phone);
      PwEntry entryB = Find(dbB, _entry);
      entryB.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "B at t2"));
      entryB.LastModificationTime = t2;

      // Repeated merges of B into A (modCmpSec < 0) must add B's shifted backup only once
      dbA.MergeIn(Copy(dbB), PwMergeMethod.Synchronize, null);
      Assert.Equal(1, entryA.History.Count(h => h.Strings.ReadSafe(PwDefs.TitleField) == "B at t2"));
      dbA.MergeIn(Copy(dbB), PwMergeMethod.Synchronize, null);
      Assert.Equal(1, entryA.History.Count(h => h.Strings.ReadSafe(PwDefs.TitleField) == "B at t2"));

      // Symmetric modCmpSec > 0 check: merging A (newer) into B (older) twice must not duplicate B's backup
      PwDatabase dbB2 = Copy(dbB);
      PwEntry entryB2 = Find(dbB2, _entry);
      dbB2.MergeIn(Copy(dbA), PwMergeMethod.Synchronize, null);
      Assert.Equal(1, entryB2.History.Count(h => h.Strings.ReadSafe(PwDefs.TitleField) == "B at t2"));
      // Also test when A already holds B shifted to t+1s and another older-B copy is merged in
      PwDatabase dbB3 = Copy(dbB);
      Find(dbB3, _entry).Strings.Set(PwDefs.TitleField, new ProtectedString(false, "B at t2"));
      Find(dbB3, _entry).LastModificationTime = t2;
      dbB3.MergeIn(Copy(dbA), PwMergeMethod.Synchronize, null);
      Assert.Equal(1, Find(dbB3, _entry).History.Count(h => h.Strings.ReadSafe(PwDefs.TitleField) == "B at t2"));
    }

    /// <summary>
    /// Executable specification for <c>kpwm-entry-digest-v1</c> shared with KeePassWM Desktop:
    /// verifies the exact cross-platform SHA-256 golden test vector, UTF-8 byte key sorting,
    /// ProtectedString memory safety (never demoted to plaintext), and invariance under volatile
    /// metadata (_LAST_MODIFIED, KPXC_RANDOM_SLUG, CustomData per-item LastModificationTime,
    /// LastAccessTime, UsageCount, CreationTime, ExpiryTime when Expires=false, Protected flag,
    /// missing empty standard fields, tag ordering/duplicates/ASCII whitespace, and IconId when
    /// CustomIconUuid is set).
    /// </summary>
    [Fact]
    public void Spec_CanonicalDigest_MatchesCrossPlatformGoldenVectorAndIgnoresVolatileCustomData()
    {
      const string ExpectedGoldenSha256Hex =
          "bd688e9cec8de21e2e7ff2466ee3ce920afe50dd936202ff815c45f3ee024246";

      var entry = new PwEntry(false, false)
      {
        Uuid = new PwUuid(Convert.FromHexString("00112233445566778899aabbccddeeff")),
        OverrideUrl = "",
        Expires = false,
        ExpiryTime = new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        IconId = PwIcon.Key, // 0
        CustomIconUuid = PwUuid.Zero,
        ForegroundColor = System.Drawing.ColorTranslator.FromHtml("#AABBCC"),
        BackgroundColor = System.Drawing.Color.Empty,
        Tags = new List<string> { "work", "sync" },
      };

      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Alpha"));
      entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "alice@example.test"));
      byte[] pwUtf8 = System.Text.Encoding.UTF8.GetBytes("pw\r\nline2");
      var protectedPw = new ProtectedString(true, pwUtf8);
      Array.Clear(pwUtf8, 0, pwUtf8.Length);
      entry.Strings.Set(PwDefs.PasswordField, protectedPw);
      entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, "https://example.test"));
      entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, ""));
      entry.Strings.Set("zKey", new ProtectedString(false, "val1"));

      entry.Binaries.Set("note.txt", new ProtectedBinary(false, System.Text.Encoding.ASCII.GetBytes("hello")));

      entry.AutoType.Enabled = true;
      entry.AutoType.ObfuscationOptions = AutoTypeObfuscationOptions.None;
      entry.AutoType.DefaultSequence = "";
      entry.AutoType.Add(new AutoTypeAssociation("Login*", "{USERNAME}{TAB}{PASSWORD}{ENTER}"));

      entry.CustomData.Set("_LAST_MODIFIED", "2026-12-26T00:00:00Z");
      entry.CustomData.Set("KPXC_RANDOM_SLUG", "abc");
      entry.CustomData.Set("kp2a_order", "a,b");

      byte[] goldenDigest = PwEntryMergeUtil.ComputeContentDigest(entry);
      Assert.Equal(ExpectedGoldenSha256Hex, Convert.ToHexString(goldenDigest).ToLowerInvariant());

      // ProtectedString must never be demoted to a managed plaintext string
      var plainTextField = typeof(ProtectedString).GetField(
          "m_strPlainText",
          System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
      Assert.NotNull(plainTextField);
      Assert.Null(plainTextField!.GetValue(protectedPw));

      // Mutating volatile / ignored fields must preserve both the exact digest and canonical equality
      PwEntry mutated = entry.CloneDeep();
      mutated.CustomData.Set("_LAST_MODIFIED", "2099-05-05T12:34:56Z");
      mutated.CustomData.Remove("KPXC_RANDOM_SLUG");
      // Also stamp a different per-item LastModificationTime on a non-volatile CustomData key
      var setWithTime = typeof(StringDictionaryEx).GetMethod(
          "Set",
          System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance,
          null,
          new[] { typeof(string), typeof(string), typeof(DateTime?) },
          null);
      Assert.NotNull(setWithTime);
      setWithTime!.Invoke(mutated.CustomData, new object?[] { "kp2a_order", "a,b", new DateTime(2028, 3, 4, 5, 6, 7, DateTimeKind.Utc) });

      mutated.Touch(false); // LastAccessTime + UsageCount
      mutated.CreationTime = new DateTime(2020, 2, 3, 4, 5, 6, DateTimeKind.Utc);
      mutated.LastModificationTime = new DateTime(2027, 8, 9, 10, 11, 12, DateTimeKind.Utc);
      mutated.ExpiryTime = new DateTime(2040, 6, 7, 8, 9, 10, DateTimeKind.Utc); // ignored while Expires == false
      mutated.Strings.Set(PwDefs.PasswordField, new ProtectedString(false, "pw\nline2")); // flipped Protected flag + LF
      mutated.Strings.Remove(PwDefs.NotesField); // missing standard key == ""
      mutated.Tags = new List<string> { "  work ", "", "   ", "sync", "work\t" };
      mutated.QualityCheck = false;

      Assert.True(PwEntryMergeUtil.EqualsContentAtSecondPrecision(entry, mutated));
      Assert.Equal(ExpectedGoldenSha256Hex, Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(mutated)).ToLowerInvariant());

      // Icon rule: when CustomIconUuid is non-zero, IconId is normalized to 0 to match Desktop
      var customIconEntryA = entry.CloneDeep();
      customIconEntryA.CustomIconUuid = new PwUuid(Convert.FromHexString("11223344556677889900aabbccddeeff"));
      customIconEntryA.IconId = PwIcon.Key;

      var customIconEntryB = customIconEntryA.CloneDeep();
      customIconEntryB.IconId = PwIcon.World;

      Assert.True(PwEntryMergeUtil.EqualsContentAtSecondPrecision(customIconEntryA, customIconEntryB));
      Assert.Equal(
          Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(customIconEntryA)),
          Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(customIconEntryB)));

      // Non-ASCII UTF-8 byte ordering check: U+FF01 (EF BC 81) sorts BEFORE U+1F600 (F0 9F 98 80) in UTF-8,
      // even though UTF-16 StringComparer.Ordinal puts the surrogate lead 0xD83D before 0xFF01.
      var utf8OrderEntry = new PwEntry(false, false)
      {
        Uuid = new PwUuid(Convert.FromHexString("00112233445566778899aabbccddeeff")),
      };
      utf8OrderEntry.Strings.Set("\uD83D\uDE00", new ProtectedString(false, "emoji"));
      utf8OrderEntry.Strings.Set("\uFF01", new ProtectedString(false, "fullwidth"));
      byte[] actualUtf8OrderDigest = PwEntryMergeUtil.ComputeContentDigest(utf8OrderEntry);

      using var refHash = System.Security.Cryptography.IncrementalHash.CreateHash(
          System.Security.Cryptography.HashAlgorithmName.SHA256);
      void AddU32(uint v)
      {
        byte[] b = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(b, v);
        refHash.AppendData(b);
      }
      void AddBytes(byte[] b) { AddU32((uint)b.Length); refHash.AppendData(b); }
      void AddStr(string s) => AddBytes(System.Text.Encoding.UTF8.GetBytes(s));

      refHash.AppendData(System.Text.Encoding.ASCII.GetBytes("kpwm-entry-digest-v1\0"));
      refHash.AppendData(Convert.FromHexString("00112233445566778899aabbccddeeff"));
      // 5 standard fields + 2 custom keys sorted by raw UTF-8 bytes: Notes, Password, Title, URL, UserName, U+FF01, U+1F600
      AddU32(7);
      AddStr("Notes"); AddStr("");
      AddStr("Password"); AddStr("");
      AddStr("Title"); AddStr("");
      AddStr("URL"); AddStr("");
      AddStr("UserName"); AddStr("");
      AddStr("\uFF01"); AddStr("fullwidth");
      AddStr("\uD83D\uDE00"); AddStr("emoji");
      AddU32(0); // Binaries
      AddU32(0); // Tags
      AddStr(""); // OverrideUrl
      refHash.AppendData(new byte[] { 0 }); // Expires = false
      refHash.AppendData(new byte[8]); // ExpiryTime = 0
      AddU32(0); // IconId = 0
      refHash.AppendData(new byte[16]); // CustomIconUuid = Zero
      AddStr(""); AddStr(""); // Colors
      refHash.AppendData(new byte[] { 1 }); AddU32(0); AddStr(""); AddU32(0); // AutoType defaults
      AddU32(0); // CustomData
      Assert.Equal(Convert.ToHexString(refHash.GetHashAndReset()), Convert.ToHexString(actualUtf8OrderDigest));

      // L11 specification: unprotected whitespace-only XML text matches reloaded empty text,
      // whereas a protected whitespace-only password retains its whitespace verbatim.
      var wsEntry = Copy(_phone);
      PwEntry wsItem = Find(wsEntry, _entry);
      wsItem.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "   \r\n\t "));
      wsItem.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, System.Text.Encoding.UTF8.GetBytes("   ")));
      PwDatabase wsSaved = Copy(wsEntry);
      PwEntry wsReloaded = Find(wsSaved, _entry);
      Assert.Equal("", wsReloaded.Strings.ReadSafe(PwDefs.NotesField));
      Assert.Equal("   ", wsReloaded.Strings.ReadSafe(PwDefs.PasswordField));
      Assert.True(PwEntryMergeUtil.EqualsContentAtSecondPrecision(wsItem, wsReloaded));
      Assert.True(DatabaseComparison.ContainsAllChanges(wsSaved, wsEntry));

      PwEntry emptyPasswordCopy = wsReloaded.CloneDeep();
      emptyPasswordCopy.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, Array.Empty<byte>()));
      Assert.False(PwEntryMergeUtil.EqualsContentAtSecondPrecision(wsReloaded, emptyPasswordCopy));
    }

    /// <summary>
    /// Executable specification for Root Cause #1: Desktop (KeePassXC / KeePassWM) stamps fresh
    /// <c>_LAST_MODIFIED</c> and <c>KPXC_RANDOM_SLUG</c> entries into <c>Entry.CustomData</c> on
    /// open/save without modifying user content. Android MUST treat the vault as unchanged
    /// (<c>DatabaseComparison.ContainsAllChanges == true</c>) and perform zero merges/backups/uploads.
    /// </summary>
    [Fact]
    public void Spec_SyncFixedPoint_DesktopLastModifiedRefreshDoesNotTriggerMergeOrUpload()
    {
      _entry.CustomData.Set("kp2a_order", "Title,UserName,Password");
      _entry.CustomData.Set("_LAST_MODIFIED", "2026-12-25T10:00:00Z");
      _entry.LastModificationTime = Start.AddMinutes(5);

      // Simulate Desktop opening the KDBX and refreshing _LAST_MODIFIED + KPXC_RANDOM_SLUG on save
      PwDatabase desktop = Copy(_phone);
      PwEntry desktopEntry = Find(desktop, _entry);
      desktopEntry.CustomData.Set("_LAST_MODIFIED", "2026-12-26T01:45:00Z");
      desktopEntry.CustomData.Set("KPXC_RANDOM_SLUG", "9f86d081884c7d65");
      PwDatabase desktopSaved = Copy(desktop);

      // Both directions must see full containment -> NeedsMergeWith returns false (0 merges, 0 uploads)
      Assert.True(DatabaseComparison.ContainsAllChanges(desktopSaved, _phone));
      Assert.True(DatabaseComparison.ContainsAllChanges(_phone, desktopSaved));
      Assert.True(PwEntryMergeUtil.EqualsContentAtSecondPrecision(_entry, Find(desktopSaved, _entry)));
      Assert.Equal(
          Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(_entry)),
          Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(Find(desktopSaved, _entry))));

      // Even if a merge runs anyway, zero history entries may be added and fixed point holds
      uint historyBefore = _entry.History.UCount;
      _phone.MergeIn(desktopSaved, PwMergeMethod.Synchronize, null);
      Assert.Equal(historyBefore, _entry.History.UCount);
      Assert.True(DatabaseComparison.ContainsAllChanges(Copy(_phone), desktopSaved));
      Assert.True(DatabaseComparison.ContainsAllChanges(desktopSaved, _phone));
    }

    /// <summary>
    /// Executable specification for automatic deadlock recovery without manual intervention:
    /// starts from an already-diverged vault state containing split-brain same-second edits
    /// (D@T vs P@T), stale <c>_LAST_MODIFIED</c> values, an already-created <c>D@(T-1s)</c>
    /// backup plus a stale duplicate <c>D@(T-2s)</c>, a cross-backup <c>P@(T-1s)</c> on Desktop,
    /// and two distinct history items colliding at the same second <c>S</c>. Proves automatic
    /// convergence in a single sync cycle with all unique history preserved, zero duplicates,
    /// and zero subsequent changes across alternating Android/Desktop merges.
    /// </summary>
    [Fact]
    public void Spec_AlreadyDeadlockedVault_RecoversAutomaticallyToFixedPointWithoutDuplicates()
    {
      DateTime baseTime = Start;
      DateTime collidingHistorySecond = Start.AddSeconds(20);
      DateTime tieSecond = Start.AddSeconds(40);

      // Shared base entry
      _entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Base Title"));
      _entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, System.Text.Encoding.UTF8.GetBytes("base-pw")));
      _entry.CustomData.Set("kp2a_order", "a,b");
      _entry.LastModificationTime = baseTime;

      PwDatabase phone = Copy(_phone);
      PwDatabase desktop = Copy(_phone);

      PwEntry phoneEntry = Find(phone, _entry);
      PwEntry desktopEntry = Find(desktop, _entry);

      // Build distinct history items colliding at the exact same second S = collidingHistorySecond
      PwEntry histA = PwEntryMergeUtil.CreateBackupCopyAt(phoneEntry, collidingHistorySecond);
      histA.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Hist A at S"));
      PwEntry histB = PwEntryMergeUtil.CreateBackupCopyAt(desktopEntry, collidingHistorySecond);
      histB.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Hist B at S"));

      // Base backup on both sides
      phoneEntry.CreateBackup(null);
      desktopEntry.CreateBackup(null);

      // Split-brain edits at the exact same second T with different volatile _LAST_MODIFIED values
      phoneEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Phone Edit"));
      phoneEntry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, System.Text.Encoding.UTF8.GetBytes("phone-secret")));
      phoneEntry.CustomData.Set("_LAST_MODIFIED", "2026-12-26T00:00:01Z");
      phoneEntry.LastModificationTime = tieSecond;

      desktopEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Desktop Edit"));
      desktopEntry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, System.Text.Encoding.UTF8.GetBytes("desktop-secret")));
      desktopEntry.CustomData.Set("_LAST_MODIFIED", "2026-12-26T00:05:00Z");
      desktopEntry.CustomData.Set("KPXC_RANDOM_SLUG", "deadbeef");
      desktopEntry.LastModificationTime = tieSecond;

      // Inject pre-existing deadlocked history state:
      // - Phone already holds D@(T-1s), a duplicate D@(T-2s) with older _LAST_MODIFIED, and HistA@S
      PwEntry existingDesktopBackup = PwEntryMergeUtil.CreateBackupCopyAt(desktopEntry, tieSecond.AddSeconds(-1));
      PwEntry duplicateDesktopBackup = PwEntryMergeUtil.CreateBackupCopyAt(desktopEntry, tieSecond.AddSeconds(-2));
      duplicateDesktopBackup.CustomData.Set("_LAST_MODIFIED", "2026-12-25T23:00:00Z");
      phoneEntry.History.Add(histA);
      phoneEntry.History.Add(duplicateDesktopBackup);
      phoneEntry.History.Add(existingDesktopBackup);

      // - Desktop holds P@(T-1s) (cross-backup from broken ping-pong) and HistB@S
      PwEntry existingPhoneBackup = PwEntryMergeUtil.CreateBackupCopyAt(phoneEntry, tieSecond.AddSeconds(-1));
      desktopEntry.History.Add(histB);
      desktopEntry.History.Add(existingPhoneBackup);

      // Expected canonical winner by kpwm-entry-digest-v1 (higher digest wins)
      byte[] phoneDigest = PwEntryMergeUtil.ComputeContentDigest(phoneEntry);
      byte[] desktopDigest = PwEntryMergeUtil.ComputeContentDigest(desktopEntry);
      string expectedWinnerTitle = PwEntryMergeUtil.CompareDigestsUnsigned(desktopDigest, phoneDigest) > 0
          ? "Desktop Edit"
          : "Phone Edit";
      string expectedLoserTitle = expectedWinnerTitle == "Desktop Edit" ? "Phone Edit" : "Desktop Edit";

      // Round 1: Android merges Desktop -> saves; Desktop merges Android (and refreshes _LAST_MODIFIED) -> saves
      phone.MergeIn(Copy(desktop), PwMergeMethod.Synchronize, null);
      PwDatabase serverAfterAndroid = Copy(phone);

      desktop.MergeIn(Copy(serverAfterAndroid), PwMergeMethod.Synchronize, null);
      Find(desktop, _entry).CustomData.Set("_LAST_MODIFIED", "2026-12-26T00:10:00Z");
      PwDatabase serverAfterDesktop = Copy(desktop);

      PwEntry convergedPhone = Find(phone, _entry);
      PwEntry convergedDesktop = Find(serverAfterDesktop, _entry);

      // Both devices converged to the exact same canonical winner in 1 sync
      Assert.Equal(expectedWinnerTitle, convergedPhone.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal(expectedWinnerTitle, convergedDesktop.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal(
          Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(convergedPhone)),
          Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(convergedDesktop)));

      // All unique history versions preserved (Base Title, Hist A, Hist B, loser edit) with zero duplicate digests
      static void AssertHistoryHealthy(PwEntry mergedEntry, string loserTitle)
      {
        var digests = mergedEntry.History.Select(h => Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(h))).ToList();
        var seconds = mergedEntry.History.Select(h => PwEntryMergeUtil.ToUtcSeconds(h.LastModificationTime)).ToList();

        Assert.Equal(digests.Count, digests.Distinct().Count());
        Assert.Equal(seconds.Count, seconds.Distinct().Count());
        Assert.Contains(mergedEntry.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == "Base Title");
        Assert.Contains(mergedEntry.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == "Hist A at S");
        Assert.Contains(mergedEntry.History, h => h.Strings.ReadSafe(PwDefs.TitleField) == "Hist B at S");
        Assert.Equal(1, mergedEntry.History.Count(h => h.Strings.ReadSafe(PwDefs.TitleField) == loserTitle));
        // Duplicate D@(T-2s) and D@(T-1s) must have been collapsed to a single backup
        Assert.Equal(1, mergedEntry.History.Count(h => h.Strings.ReadSafe(PwDefs.TitleField) == "Desktop Edit"));
      }

      AssertHistoryHealthy(convergedPhone, expectedLoserTitle);
      AssertHistoryHealthy(convergedDesktop, expectedLoserTitle);

      // Fixed point check: DatabaseComparison sees full containment in both directions
      Assert.True(DatabaseComparison.ContainsAllChanges(serverAfterDesktop, phone));
      Assert.True(DatabaseComparison.ContainsAllChanges(phone, serverAfterDesktop));

      // Alternating subsequent merges with fresh Desktop _LAST_MODIFIED stamps produce zero changes/duplicates
      uint stableHistoryCount = convergedPhone.History.UCount;
      byte[] stableDigest = PwEntryMergeUtil.ComputeContentDigest(convergedPhone);
      for (int cycle = 0; cycle < 3; ++cycle)
      {
        phone.MergeIn(Copy(serverAfterDesktop), PwMergeMethod.Synchronize, null);
        Assert.Equal(stableHistoryCount, Find(phone, _entry).History.UCount);
        Assert.Equal(Convert.ToHexString(stableDigest), Convert.ToHexString(PwEntryMergeUtil.ComputeContentDigest(Find(phone, _entry))));

        desktop.MergeIn(Copy(phone), PwMergeMethod.Synchronize, null);
        Find(desktop, _entry).CustomData.Set("_LAST_MODIFIED", $"2026-12-26T00:1{cycle + 1}:00Z");
        serverAfterDesktop = Copy(desktop);
        Assert.Equal(stableHistoryCount, Find(serverAfterDesktop, _entry).History.UCount);
        Assert.True(DatabaseComparison.ContainsAllChanges(serverAfterDesktop, phone));
        Assert.True(DatabaseComparison.ContainsAllChanges(phone, serverAfterDesktop));
      }
    }
  }
}
