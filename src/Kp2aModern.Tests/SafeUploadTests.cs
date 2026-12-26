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

using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Android.Content;
using keepass2android;
using keepass2android.Io;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using Xunit;

namespace Kp2aModern.Tests
{
  /// <summary>
  /// Two devices change the same file on a server. No change may get lost.
  /// </summary>
  public sealed class SafeUploadTests : IDisposable
  {
    private readonly string _folder = Directory.CreateTempSubdirectory("kp2a-sync").FullName;
    private readonly Server _server;
    private readonly App _app;

    public SafeUploadTests()
    {
      _server = Server.Create();
      _app = new App(_folder, _server);
      _server.Content = Text("shared");
      // Opening the file fills the cache
      _app.Storage().OpenFileForRead(_app.Database.Ioc).Dispose();
      _app.Database.Lines = new SortedSet<string> { "shared" };
      Java.Lang.Thread.OnSleep = () => { };
    }

    public void Dispose()
    {
      Java.Lang.Thread.OnSleepMs = null;
      Java.Lang.Thread.OnInterruptedCheck = () => { };
      Directory.Delete(_folder, true);
    }

    private static byte[] Text(params string[] lines) => Encoding.UTF8.GetBytes(string.Join('\n', lines));
    private string[] OnServer => Encoding.UTF8.GetString(_server.Content!).Split('\n');

    private void EditOffline(string line)
    {
      _app.Database.Lines.Add(line);
      var storage = _app.Storage();
      storage.IsOffline = true;
      _app.Database.SaveData(storage);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
    }

    private (bool Success, string Message) Sync()
    {
      using var done = new ManualResetEventSlim();
      (bool, string) result = default;
      new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (success, message, _) =>
      {
        result = (success, message);
        done.Set();
      }), new BackgroundDatabaseModificationLocker(_app)).Run();
      Assert.True(done.Wait(TimeSpan.FromSeconds(10)), "The synchronization did not finish");
      return result;
    }

    [Fact]
    public void SaveDoesNotOverwriteChangeOfAnotherDevice()
    {
      _server.Content = Text("shared", "from desktop");
      _app.Database.Lines.Add("from phone");
      var storage = _app.Storage();
      _app.Database.SaveData(storage);

      Assert.True(storage.SourceFileChangedBeforeWrite);
      Assert.True(storage.HasLocalChanges(_app.Database.Ioc));
      Assert.Equal(new[] { "shared", "from desktop" }, OnServer);
      Assert.Equal(0, _app.Warnings);

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
    }

    [Fact]
    public void SaveUploadsWhenServerFileIsUnchanged()
    {
      _app.Database.Lines.Add("from phone");
      var storage = _app.Storage();
      _app.Database.SaveData(storage);

      Assert.False(storage.SourceFileChangedBeforeWrite);
      Assert.Equal(new[] { "from phone", "shared" }, OnServer);
      Assert.False(storage.HasLocalChanges(_app.Database.Ioc));
    }

    [Fact]
    public void UserCanOverwriteTheVersionTheySaw()
    {
      _server.Content = Text("other");
      var storage = _app.Storage();
      storage.SetKnownRemoteVersion(Convert.ToHexString(SHA256.HashData(_server.Content)));
      _app.Database.SaveData(storage);
      Assert.Equal(new[] { "shared" }, OnServer);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SyncKeepsChangeMadeBetweenDownloadAndUpload(bool alreadyChangedBefore)
    {
      EditOffline("from phone");
      if (alreadyChangedBefore)
        _server.Content = Text("shared", "from desktop 1");
      int uploads = 0;
      _server.BeforeReplace = () =>
      {
        if (++uploads == 1)
          _server.Content = Text(OnServer.Append("from desktop 2").ToArray());
      };

      Assert.True(Sync().Success);
      Assert.Equal(2, uploads);
      var expected = new List<string> { "from desktop 2", "from phone", "shared" };
      if (alreadyChangedBefore)
        expected.Insert(0, "from desktop 1");
      Assert.Equal(expected, OnServer);
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.False(_app.Database.SynchronizationRunning);
    }

    [Fact]
    public void SyncGivesUpWithoutOverwritingWhenServerFileKeepsChanging()
    {
      EditOffline("from phone");
      int uploads = 0;
      _server.BeforeReplace = () => _server.Content = Text("shared", "change " + ++uploads);

      var result = Sync();
      Assert.False(result.Success);
      Assert.Equal(nameof(UiStringKey.source_file_keeps_changing), result.Message);
      Assert.Equal(6, uploads);
      Assert.Equal(new[] { "shared", "change 6" }, OnServer);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.False(_app.Database.SynchronizationRunning);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OverwrittenUploadIsMergedBack(bool afterRestart)
    {
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      Assert.Contains("from phone", OnServer);
      // Another device replaces the file without having seen the last version
      _server.Content = Text("shared", "from desktop");

      if (afterRestart)
      {
        var storage = _app.Storage();
        _app.Database.Lines = Database.Parse(storage.OpenFileForRead(_app.Database.Ioc));
        Assert.Contains("from phone", _app.Database.Lines);
        Assert.True(storage.CacheDiffersFromRemoteAfterLastRead);
      }

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
      Assert.Equal(OnServer, _app.Database.Lines);
      Assert.Equal(0, _app.Questions);

      // It can happen again
      _server.Content = Text("shared", "from desktop", "from laptop");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from laptop", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void VersionMadeWithOurChangesIsJustLoaded()
    {
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      _server.Content = Text("shared", "from phone", "from desktop");
      _server.BeforeReplace = () => Assert.Fail("Nothing to upload");

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, _app.Database.Lines);

      // The phone has nothing of its own anymore, so removing a line elsewhere is not undone
      Assert.False(_app.Storage().HasOwnVersion(_app.Database.Ioc));
      _server.Content = Text("shared", "from desktop");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "shared" }, _app.Database.Lines);
    }

    [Fact]
    public void LoadedVersionIsTheBaseForTheNextSave()
    {
      _server.Content = Text("shared", "from desktop");
      Assert.True(Sync().Success);
      _app.Database.Lines.Add("from phone");
      var storage = _app.Storage();
      _app.Database.SaveData(storage);
      Assert.False(storage.SourceFileChangedBeforeWrite);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void SaveIsSafeWithFileTransactionsTurnedOff()
    {
      _app.Database.UseFileTransaction = false;
      SaveDoesNotOverwriteChangeOfAnotherDevice();
    }

    [Fact]
    public void FileMissingForAMomentIsMergedNotOverwritten()
    {
      EditOffline("from phone");
      _server.Content = null;
      Java.Lang.Thread.OnSleep = () => _server.Content = Text("shared", "from desktop");

      Assert.True(Sync().Success);
      Assert.Equal(0, _app.Questions);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MissingFileIsRestoredOnlyIfTheUserAgrees(bool answer)
    {
      _server.Content = null;
      _app.Answer = answer;

      Assert.Equal(answer, Sync().Success);
      Assert.Equal(1, _app.Questions);
      Assert.Equal(answer ? Text("shared") : null, _server.Content);
      Assert.False(_app.Database.SynchronizationRunning);
    }

    [Fact]
    public void FileThatComesBackWhileAskingIsNotOverwritten()
    {
      EditOffline("from phone");
      _server.Content = null;
      _app.Answer = true;
      _app.BeforeAnswer = () => _server.Content = Text("shared", "from desktop");

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
    }

    // Unlocks the app after a restart, as the password screen does
    private (bool Success, Exception? Error, bool RequiresSync) Unlock(string password)
    {
      (bool, Exception?) result = default;
      var load = new LoadDb(_app, _app.Database.Ioc, null!, new CompositeKey(password), "",
        new ActionOnOperationFinished(_app, (success, _, _) => result.Item1 = success), true, true);
      load.Run();
      result.Item2 = load.Exception;
      return (result.Item1, result.Item2, load.RequiresSubsequentSync);
    }

    private void SaveOnPhoneThenChangePasswordOnDesktop(params string[] desktopLines)
    {
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      _server.Content = Text(desktopLines.Prepend("#5new").ToArray());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NewPasswordOpensTheVersionOnTheServer(bool syncInBackground)
    {
      _app.SyncInBackgroundPreference = syncInBackground;
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "from phone", "shared");

      Assert.IsType<InvalidCompositeKeyException>(Unlock("wrong").Error);
      var unlocked = Unlock("new");
      Assert.True(unlocked.Success);
      Assert.True(unlocked.RequiresSync);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, _app.Database.Lines);

      // The own version is always merged, because it may differ only by a deletion
      EnterPasswordAndSync("old?");
      Assert.Equal(UnreadableVersion.UnmergedCopy, _app.Database.OtherVersion.Unreadable);
      EnterPasswordAndSync("");
      Assert.Equal(UnreadableVersion.None, _app.Database.OtherVersion.Unreadable);
      Assert.Empty(_app.Storage().GetUnmergedCopies(_app.Database.Ioc));
      Assert.Equal(new[] { "#5new", "from desktop", "from phone", "shared" }, OnServer);

      // From now on, only the new password works
      Assert.False(Unlock("").Success);
      Assert.True(Unlock("new").Success);
      Assert.True(Sync().Success);
      Assert.Equal(UnreadableVersion.None, _app.Database.OtherVersion.Unreadable);
    }

    // What OtherPasswordDialog does
    private (bool Success, string Message) EnterPasswordAndSync(string password)
    {
      _app.Database.OtherVersion.EnterMasterKey(new CompositeKey(password));
      return Sync();
    }

    [Fact]
    public void ChangesWithTheOldPasswordAreMerged()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "shared");
      Assert.True(Unlock("new").Success);
      Assert.DoesNotContain("from phone", _app.Database.Lines);

      // Without the old password, everything else is synchronized, and the changes stay on the phone
      Assert.True(Sync().Success);
      _app.Database.Lines.Add("later");
      _app.Database.SaveData(_app.Storage());
      _server.Content = Text("#5new", "from desktop", "later", "more", "shared");
      Assert.True(Sync().Success);
      Assert.Contains("more", _app.Database.Lines);
      Assert.Equal(UnreadableVersion.UnmergedCopy, _app.Database.OtherVersion.Unreadable);

      Assert.True(EnterPasswordAndSync("").Success);
      Assert.Equal(new[] { "#5new", "from desktop", "from phone", "later", "more", "shared" }, OnServer);
      Assert.Empty(_app.Storage().GetUnmergedCopies(_app.Database.Ioc));
    }

    [Fact]
    public void AllCopiesWithTheOldPasswordAreMerged()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("shared");
      Assert.True(Unlock("new").Success);
      string copy = _app.Storage().GetUnmergedCopies(_app.Database.Ioc).Single();
      File.WriteAllBytes(copy[..^1] + "1", Text("second copy"));

      int savesBefore = _app.Database.SaveCount;
      Assert.True(EnterPasswordAndSync("").Success);
      Assert.Equal(new[] { "#5new", "from phone", "second copy", "shared" }, OnServer);
      Assert.Empty(_app.Storage().GetUnmergedCopies(_app.Database.Ioc));
      // Both merged copies are saved in a single cache write, then uploaded without another SaveDb.
      Assert.Equal(1, _app.Database.SaveCount - savesBefore);
    }

    [Fact]
    public void SeveralUnmergedCopiesAreMergedWithOneCacheSaveAndUnreadableCopyIsKept()
    {
      _app.Storage().OpenFileForRead(_app.Database.Ioc).Dispose();
      string cacheBase = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      File.WriteAllBytes(cacheBase + ".unmerged0", Text("copy-a", "shared"));
      File.WriteAllBytes(cacheBase + ".unmerged1", Text("copy-b", "shared"));
      File.WriteAllBytes(cacheBase + ".unmerged2", Text("copy-c", "shared"));
      File.WriteAllBytes(cacheBase + ".unmerged3", Text("#9wrong-key", "unreachable"));

      int savesBefore = _app.Database.SaveCount;
      Assert.True(Sync().Success);
      // Only 1 save writes all 3 readable copies; remote matches baseVersion so no second SaveDb runs.
      Assert.Equal(1, _app.Database.SaveCount - savesBefore);
      Assert.Equal(new[] { "copy-a", "copy-b", "copy-c", "shared" }, OnServer);
      Assert.Equal(new[] { cacheBase + ".unmerged3" }, _app.Storage().GetUnmergedCopies(_app.Database.Ioc));
      Assert.Equal(UnreadableVersion.UnmergedCopy, _app.Database.OtherVersion.Unreadable);
    }

    [Fact]
    public void FailedCacheSaveDuringUnmergedCopyMergeKeepsAllCopiesOnDisk()
    {
      _app.Storage().OpenFileForRead(_app.Database.Ioc).Dispose();
      string cacheBase = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      string copy0 = cacheBase + ".unmerged0";
      string copy1 = cacheBase + ".unmerged1";
      File.WriteAllBytes(copy0, Text("copy-0", "shared"));
      File.WriteAllBytes(copy1, Text("copy-1", "shared"));

      _app.Database.UseFileTransaction = false;
      // Lock the cache path by turning the temp writing path into a directory so SaveData throws.
      string writingDir = cacheBase + ".writing";
      Directory.CreateDirectory(writingDir);
      try
      {
        Assert.False(Sync().Success);
        Assert.Equal(new[] { copy0, copy1 }, _app.Storage().GetUnmergedCopies(_app.Database.Ioc));
      }
      finally
      {
        Directory.Delete(writingDir);
      }
    }

    [Fact]
    public void OneCopyDoesNotBlockAnother()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("shared");
      Assert.True(Unlock("new").Success);
      string copy = _app.Storage().GetUnmergedCopies(_app.Database.Ioc).Single();
      foreach (int number in new[] { 1, 2 })
        File.WriteAllBytes(copy[..^1] + number, Text("#1older", "copy " + number));

      // The password opens some copies, so the question for the others is a new one
      _app.Database.OtherVersion.Answered = UnreadableVersion.UnmergedCopy;
      Assert.True(EnterPasswordAndSync("older").Success);
      Assert.Equal(new[] { "#5new", "copy 1", "copy 2", "shared" }, OnServer);
      Assert.Equal(new[] { copy }, _app.Storage().GetUnmergedCopies(_app.Database.Ioc));
      Assert.Equal(UnreadableVersion.UnmergedCopy, _app.Database.OtherVersion.Unreadable);
      Assert.Null(_app.Database.OtherVersion.Answered);

      _app.Database.OtherVersion.Answered = UnreadableVersion.UnmergedCopy;
      Assert.True(EnterPasswordAndSync("wrong").Success);
      Assert.Equal(UnreadableVersion.UnmergedCopy, _app.Database.OtherVersion.Answered);
    }

    [Fact]
    public void CopyWithTheOldPasswordDoesNotBringItBackOnATie()
    {
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      // Another app changed the password, but not the time of the change
      _server.Content = Text("#0new", "shared");
      Assert.True(Unlock("new").Success);

      Assert.True(EnterPasswordAndSync("").Success);
      Assert.Equal("new", _app.Database.MasterKey.Password);
      Assert.Equal(new[] { "#0new", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void AnswerIsForgottenAfterASuccessfulSync()
    {
      _server.Content = Text("#5new", "shared");
      _app.Database.OtherVersion.Answered = UnreadableVersion.SourceFile;
      Assert.False(EnterPasswordAndSync("wrong").Success);
      Assert.Equal(UnreadableVersion.SourceFile, _app.Database.OtherVersion.Answered);
      Assert.True(EnterPasswordAndSync("new").Success);
      Assert.Null(_app.Database.OtherVersion.Answered);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EditKeptWhenLockingIsMergedAfterUnlocking(bool openedBeforeItIsWritten)
    {
      // What SaveDb does if the app is locked while it asks whether to merge
      _server.Content = Text("from desktop", "shared");
      void Keep() => _app.Storage().KeepUnmergedCopy(_app.Database.Ioc, stream => stream.Write(Text("edit", "shared")));

      if (!openedBeforeItIsWritten)
        Keep();
      Assert.Equal(!openedBeforeItIsWritten, Unlock("").RequiresSync);
      if (openedBeforeItIsWritten)
        Keep();

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "edit", "from desktop", "shared" }, OnServer);
      Assert.Empty(_app.Storage().GetUnmergedCopies(_app.Database.Ioc));
    }

    [Fact]
    public void DamagedCopyDoesNotStopTheSync()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("shared");
      Assert.True(Unlock("new").Success);
      string copy = _app.Storage().GetUnmergedCopies(_app.Database.Ioc).Single();
      File.WriteAllBytes(copy, Text("#"));
      _server.Content = Text("#5new", "from desktop", "shared");

      Assert.True(EnterPasswordAndSync("").Success);
      Assert.Equal(UnreadableVersion.UnmergedCopy, _app.Database.OtherVersion.Unreadable);
      Assert.Contains("from desktop", _app.Database.Lines);
      Assert.True(File.Exists(copy));
    }

    [Fact]
    public void OnlyACompleteCopyIsUsed()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("shared");
      string cache = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      File.WriteAllText(cache + ".copying", "from an interrupted attempt, longer than the database");
      Assert.Empty(_app.Storage().GetUnmergedCopies(_app.Database.Ioc));

      byte[] own = File.ReadAllBytes(cache);
      Assert.True(Unlock("new").Success);
      Assert.Equal(own, File.ReadAllBytes(_app.Storage().GetUnmergedCopies(_app.Database.Ioc).Single()));
      Assert.False(File.Exists(cache + ".copying"));
    }

    [Fact]
    public void OldPasswordStillOpensThePhoneAndSyncAsksForTheNewOne()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "shared");
      Assert.True(Unlock("").Success);
      Assert.Contains("from phone", _app.Database.Lines);

      var serverContent = _server.Content;
      foreach (var result in new[] { Sync(), EnterPasswordAndSync("wrong") })
      {
        Assert.False(result.Success);
        Assert.Equal(nameof(UiStringKey.master_password_changed_not_synchronized), result.Message);
        Assert.Equal(UnreadableVersion.SourceFile, _app.Database.OtherVersion.Unreadable);
        Assert.Equal(serverContent, _server.Content);
        Assert.False(_app.Database.SynchronizationRunning);
      }

      Assert.True(EnterPasswordAndSync("new").Success);
      Assert.Equal(new[] { "#5new", "from desktop", "from phone", "shared" }, OnServer);
      Assert.True(Unlock("new").Success);
    }

    [Fact]
    public void SettingTheSameMasterKeyOnThePhoneAlsoHelps()
    {
      // The way out if the key file was changed, because the app only asks for a password
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "shared");
      _app.Database.OtherVersion.RememberMasterKey(_app.Database.MasterKey);
      _app.Database.MasterKey = new CompositeKey("new");
      _app.Database.MasterKeyChanged = 6;
      var storage = _app.Storage();
      storage.IsOffline = true;
      _app.Database.SaveData(storage);

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "#6new", "from desktop", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void NewPasswordIsTakenOverWhenThePhoneHasNoChanges()
    {
      _server.Content = Text("#0new", "from desktop", "shared");
      Assert.False(Sync().Success);
      Assert.True(EnterPasswordAndSync("new").Success);
      Assert.Equal(new[] { "from desktop", "shared" }, _app.Database.Lines);
      Assert.True(Unlock("new").Success);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OldCopyOfAnotherDeviceDoesNotBringBackTheOldPassword(bool afterRestart)
    {
      // The phone takes over the new password and has no changes. Then a third device uploads its old copy.
      _server.Content = Text("#5new", "shared");
      Assert.True(EnterPasswordAndSync("new").Success);
      _server.Content = Text("from third device", "shared");

      if (afterRestart)
      {
        Assert.True(Unlock("new").Success);
        Assert.False(Sync().Success);
        _app.Database.OtherVersion.EnterMasterKey(new CompositeKey(""));
      }
      Assert.True(Sync().Success);
      Assert.Equal("new", _app.Database.MasterKey.Password);
      Assert.Equal(new[] { "#5new", "from third device", "shared" }, OnServer);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PreviousPasswordOnlyComesBackIfItIsEntered(bool sameTime)
    {
      // The user enters the old password for a copy, which stays the older one
      SaveOnPhoneThenChangePasswordOnDesktop("shared");
      Assert.True(Unlock("new").Success);
      Assert.True(EnterPasswordAndSync("older").Success);
      Assert.True(EnterPasswordAndSync("").Success);

      _app.Database.OtherVersion.EnterMasterKey(new CompositeKey("older"));
      Assert.True(Sync().Success);
      _server.Content = Text(sameTime ? "#5older" : "#9older", "shared");
      byte[] content = _server.Content;
      Assert.False(Sync().Success);
      Assert.Equal(UnreadableVersion.SourceFile, _app.Database.OtherVersion.Unreadable);
      Assert.Equal("new", _app.Database.MasterKey.Password);
      Assert.Equal(content, _server.Content);

      Assert.True(EnterPasswordAndSync("older").Success);
      Assert.Equal("older", _app.Database.MasterKey.Password);
      Assert.Equal(new[] { sameTime ? "#5older" : "#9older", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void EditSavedDuringAnUploadIsUploadedLater()
    {
      EditOffline("first");
      _server.BeforeReplace = () =>
      {
        _server.BeforeReplace = () => { };
        EditOffline("second");
      };
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "first", "shared" }, OnServer);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "first", "second", "shared" }, OnServer);
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EditSavedDuringAReloadIsMerged(bool uploaded)
    {
      _server.Content = Text("from desktop", "shared");
      Database open = _app.Database;
      _app.BeforeReplacingDatabase = () =>
      {
        _app.BeforeReplacingDatabase = () => { };
        if (!uploaded)
        {
          EditOffline("from phone");
          return;
        }
        // The user decided to overwrite the version on the server
        open.Lines.Add("from phone");
        var storage = _app.Storage();
        storage.SetKnownRemoteVersion(Convert.ToHexString(SHA256.HashData(_server.Content!)));
        open.SaveData(storage);
      };

      Assert.True(Sync().Success);
      Assert.Same(open, _app.Database);
      Assert.Contains("from phone", _app.Database.Lines);
      Assert.Equal(_app.Database.Lines, OnServer);
      Assert.Equal(!uploaded, OnServer.Contains("from desktop"));
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.False(_app.DatabasesBackgroundModificationLock.IsWriteLockHeld);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InterruptedSyncModifiesNothing(bool hasLocalChanges)
    {
      if (hasLocalChanges)
        EditOffline("from phone");
      _server.Content = Text("from desktop", "shared");
      Database open = _app.Database;
      var lines = open.Lines.ToArray();
      string version = _app.Storage().GetLocalVersionHash(open.Ioc);
      open.OtherVersion.EnterMasterKey(new CompositeKey("other"));

      // Another operation starts, although nothing holds the lock
      Java.Lang.Thread.InterruptCurrent();
      new SynchronizeCachedDatabase(_app, open, new ActionOnOperationFinished(_app, (_, _, _) =>
        Assert.Fail("An interrupted operation does not finish")), new BackgroundDatabaseModificationLocker(_app)).Run();

      Assert.Same(open, _app.Database);
      Assert.Equal(lines, open.Lines);
      Assert.Equal(version, _app.Storage().GetLocalVersionHash(open.Ioc));
      Assert.Equal(new[] { "from desktop", "shared" }, OnServer);
      Assert.False(open.SynchronizationRunning);
      Assert.False(open.OtherVersion.IsMasterKeyEntered);
      Assert.False(_app.DatabasesBackgroundModificationLock.IsWriteLockHeld);

      Assert.True(Sync().Success);
      Assert.Contains("from desktop", _app.Database.Lines);
      Assert.Equal(_app.Database.Lines, OnServer);
    }

    [Fact]
    public void OperationInterruptedWhileItGetsTheLockReleasesIt()
    {
      bool wasLocked = false;
      Java.Lang.Thread.OnInterruptedCheck = () =>
      {
        wasLocked = _app.DatabasesBackgroundModificationLock.IsWriteLockHeld;
        Java.Lang.Thread.InterruptCurrent();
      };
      Assert.Throws<Java.Lang.InterruptedException>(() =>
        new BackgroundDatabaseModificationLocker(_app).BeforeModifyDatabases());
      Assert.True(wasLocked);
      Assert.False(_app.DatabasesBackgroundModificationLock.IsWriteLockHeld);
    }

    [Fact]
    public void RepeatedSyncCanStillBeInterrupted()
    {
      EditOffline("from phone");
      _server.Content = Text("from desktop", "shared");
      int uploads = 0;
      _server.BeforeReplace = () =>
      {
        uploads++;
        _server.Content = Text("from desktop", "more", "shared");
        Java.Lang.Thread.InterruptCurrent();
      };
      new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (_, _, _) =>
        Assert.Fail("An interrupted operation does not finish")), new BackgroundDatabaseModificationLocker(_app)).Run();
      Assert.Equal(1, uploads);
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
    }

    [Fact]
    public void ReloadDoesNotOpenALockedDatabaseAgain()
    {
      _server.Content = Text("from desktop", "shared");
      Database open = _app.Database;
      string version = _app.Storage().GetLocalVersionHash(open.Ioc);
      _app.BeforeReplacingDatabase = () => _app.IsLocked = true;
      Assert.Equal((false, ""), Sync());
      Assert.Same(open, _app.Database);
      Assert.Equal(version, _app.Storage().GetLocalVersionHash(open.Ioc));
      Assert.False(open.SynchronizationRunning);
    }

    [Fact]
    public void PasswordThatCouldNotBeTriedIsNotCalledWrong()
    {
      _server.Content = Text("#5new", "shared");
      _server.BeforeRead = () => throw new IOException("No connection");
      _app.Database.OtherVersion.Answered = UnreadableVersion.SourceFile;
      Assert.False(EnterPasswordAndSync("new").Success);
      Assert.Null(_app.Database.OtherVersion.Answered);
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(1, false)]
    [InlineData(2, true)]
    [InlineData(2, false)]
    public void SaveDuringAnyDownloadIsKeptAfterAnOwnUpload(int download, bool uploaded)
    {
      _app.Database.Lines.Add("first");
      _app.Database.SaveData(_app.Storage());
      int downloads = 0;
      _server.BeforeRead = () =>
      {
        if (++downloads != download)
          return;
        _server.BeforeRead = () => { };
        _app.Database.Lines.Add("second");
        var saving = _app.Storage();
        saving.IsOffline = !uploaded;
        _app.Database.SaveData(saving);
      };
      using (var reader = new StreamReader(_app.Storage().OpenFileForRead(_app.Database.Ioc)))
        Assert.Equal("first\nsecond\nshared", reader.ReadToEnd());

      // The next time, everything is still there, also on the server
      _app.Storage().OpenFileForRead(_app.Database.Ioc).Dispose();
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "first", "second", "shared" }, OnServer);
    }

    [Fact]
    public void SlowDownloadDoesNotReplaceANewerSave()
    {
      _server.Content = Text("from desktop", "shared");
      _server.BeforeRead = () =>
      {
        _server.BeforeRead = () => { };
        EditOffline("from phone");
      };
      var storage = _app.Storage();
      using (var reader = new StreamReader(storage.OpenFileForRead(_app.Database.Ioc)))
        Assert.Equal("from phone\nshared", reader.ReadToEnd());
      Assert.True(storage.CacheDiffersFromRemoteAfterLastRead);

      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void SavesAtTheSameTimeKeepTheCacheAndItsVersionTogether()
    {
      string cache = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      var ioc = _app.Database.Ioc;
      Parallel.For(0, 400, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
      {
        var storage = _app.Storage();
        storage.IsOffline = true;
        byte[] data = Encoding.UTF8.GetBytes(new string((char)('a' + i % 26), 1000 + i * 100));
        if (i % 4 == 0)
        {
          storage.SeedLocalCache(ioc, data);
        }
        else
        {
          using var transaction = storage.OpenWriteTransaction(ioc, true);
          transaction.OpenFile().Write(data);
          transaction.CommitWrite();
        }
        storage.HasLocalChanges(ioc);
      });

      Assert.Equal(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(cache))),
        _app.Storage().GetLocalVersionHash(ioc));
      Assert.False(File.Exists(cache + ".writing"));
    }

    [Fact]
    public void DeletingTheFileAlsoDeletesLeftovers()
    {
      string cache = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      foreach (string suffix in new[] { ".unmerged10", ".unmerged2", ".copying", ".writing" })
        File.WriteAllText(cache + suffix, "x");
      Assert.Equal(new[] { cache + ".unmerged2", cache + ".unmerged10" },
        _app.Storage().GetUnmergedCopies(_app.Database.Ioc));

      File.Delete(cache + ".baseversion");
      _app.Storage().DeleteFile(_app.Database.Ioc);
      Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(cache)!));
      Assert.Null(_server.Content);
    }

    [Fact]
    public void BrokenDownloadLeavesACompleteCache()
    {
      _server.Content = Text("from desktop", "shared");
      _server.BreaksWhileReading = true;
      using (var reader = new StreamReader(_app.Storage().OpenFileForRead(_app.Database.Ioc)))
        Assert.Equal("shared", reader.ReadToEnd());

      _server.BreaksWhileReading = false;
      using (var reader = new StreamReader(_app.Storage().OpenFileForRead(_app.Database.Ioc)))
        Assert.Equal("from desktop\nshared", reader.ReadToEnd());
    }

    [Fact]
    public void InterruptedSaveLeavesACompleteCache()
    {
      string cache = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      // The temporary file cannot be written, as if the app was stopped there
      Directory.CreateDirectory(cache + ".writing");
      _app.Database.Lines.Add("from phone");
      Assert.ThrowsAny<Exception>(() => _app.Database.SaveData(_app.Storage()));
      Assert.Equal(Text("shared"), File.ReadAllBytes(cache));
      Directory.Delete(cache + ".writing");

      _app.Database.Lines.Remove("from phone");
      _server.Content = Text("from desktop", "shared");
      Assert.True(Unlock("").Success);
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "shared" }, OnServer);
    }

    [Fact]
    public void SaveInterruptedBeforeItsVersionIsUsedStillCounts()
    {
      EditOffline("from phone");
      string cache = Directory.GetFiles(_folder, "*.cache", SearchOption.AllDirectories).Single();
      // Stopped between the version and the cache
      File.WriteAllBytes(cache, Text("shared"));
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.True(Unlock("").Success);
      // The version belongs to the cache again
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "shared" }, OnServer);
      _server.Content = Text("from desktop", "shared");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "shared" }, OnServer);
    }

    [Fact]
    public void PasswordChangedOnThePhoneWinsOverAnOlderOne()
    {
      _app.Database.MasterKey = new CompositeKey("phone");
      _app.Database.MasterKeyChanged = 7;
      _app.Database.SaveData(_app.Storage());
      _server.Content = Text("from desktop", "shared");
      Assert.True(EnterPasswordAndSync("").Success);
      Assert.Equal(new[] { "#7phone", "from desktop", "shared" }, OnServer);
    }

    [Fact]
    public void NothingIsAskedAfterTheAppWasLocked()
    {
      _server.Content = null;
      _app.Answer = true;
      _app.IsLocked = true;
      Assert.False(Sync().Success);
      Assert.Equal(0, _app.Questions);
      Assert.Null(_server.Content);
    }

    [Fact]
    public void DamagedServerFileStopsTheSync()
    {
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      _server.Content = Text("#");
      Assert.False(Sync().Success);
      Assert.Equal(Text("#"), _server.Content);
      Assert.Contains("from phone", _app.Database.Lines);
      Assert.True(_app.Storage().HasOwnVersion(_app.Database.Ioc));
    }

    [Fact]
    public void KnownRemoteVersionIsWrittenAsBaseVersionWithCache()
    {
      // PR #38 Follow-up 1: a save based on server version V1 must record V1 as the cache base
      // version even if the cache's base version was already updated to a newer server version V2,
      // so the next sync merges V2 instead of overwriting it.
      byte[] v1 = Text("shared", "v1");
      byte[] v2 = Text("shared", "v1", "from desktop v2");
      string v1Hash = Convert.ToHexString(SHA256.HashData(v1));

      _server.Content = v2;
      _app.Storage().SeedLocalCache(_app.Database.Ioc, v2);
      string v2Hash = Convert.ToHexString(SHA256.HashData(v2));
      Assert.Equal(v2Hash, _app.Storage().GetBaseVersionHash(_app.Database.Ioc));

      // Save content that only merged v1 (not v2) while offline / unable to upload.
      _app.Database.Lines = new SortedSet<string> { "shared", "v1", "from phone" };
      var storage = _app.Storage();
      storage.IsOffline = true;
      storage.SetKnownRemoteVersion(v1Hash);
      _app.Database.SaveData(storage);

      Assert.Equal(v1Hash, _app.Storage().GetBaseVersionHash(_app.Database.Ioc));
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));

      // Subsequent sync must detect v2 != v1 and merge v2 rather than overwriting v2!
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop v2", "from phone", "shared", "v1" }, OnServer);
    }

    [Fact]
    public void FullLockBetweenCacheWriteAndReplacementDoesNotReopenDatabase()
    {
      // PR #38 Follow-up 2: a full lock happening after SeedLocalCacheIfUnchanged (after
      // watcher.BeforeModifyDatabases) and before DB list replacement must never re-add the closed DB.
      _server.Content = Text("from desktop", "shared");
      Database open = _app.Database;
      _app.AfterCacheWriteBeforeReplacingDatabase = () => _app.IsLocked = true;

      Assert.Equal((false, ""), Sync());
      Assert.True(_app.IsLocked);
      Assert.Empty(_app.OpenDatabases);
      Assert.Same(open, _app.Database);
      Assert.False(open.SynchronizationRunning);
    }

    [Fact]
    public void FileReplacedBetweenTwoDownloadsKeepsOwnVersionForMerge()
    {
      // PR #38 Follow-up 3: after our own upload, if another device replaces the file between the
      // initial hash check (download 1) and UpdateCacheFromRemote (download 2), the second download
      // repeats the own-version check, preserves .ownversion and local cache, and flags sync needed.
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      Assert.True(_app.Storage().HasOwnVersion(_app.Database.Ioc));

      int downloads = 0;
      _server.BeforeRead = () =>
      {
        if (++downloads == 1)
        {
          // After download 1 has captured our uploaded bytes, another device replaces the server file
          // with a version that missed our upload before download 2 runs.
          _server.Content = Text("shared", "from desktop");
        }
      };

      var storage = _app.Storage();
      using (var reader = new StreamReader(storage.OpenFileForRead(_app.Database.Ioc)))
      {
        Assert.Equal("from phone\nshared", reader.ReadToEnd());
      }
      Assert.Equal(2, downloads);
      Assert.True(storage.CacheDiffersFromRemoteAfterLastRead);
      Assert.True(_app.Storage().HasOwnVersion(_app.Database.Ioc));

      // Next sync merges our preserved upload back with the other device's change.
      _server.BeforeRead = () => { };
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void ConflictMergeRemoteUploadFailureReportsFailureAndKeepsLocalChanges()
    {
      // Bug 2: when a conflict merge writes to local cache but the remote SFTP upload throws a
      // non-conflict exception, SynchronizeCachedDatabase must fail with that error (not report
      // "Synchronized database successfully") while preserving the merged DB in cache for retry.
      EditOffline("from phone");
      _server.Content = Text("shared", "from desktop");
      _server.BeforeReplace = () => throw new IOException("SFTP connection reset during upload");

      var failedResult = Sync();

      Assert.False(failedResult.Success);
      Assert.Contains("SFTP connection reset during upload", failedResult.Message);
      Assert.DoesNotContain(nameof(UiStringKey.SynchronizedDatabaseSuccessfully), failedResult.Message);
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.Equal(DateTime.MaxValue, _app.Database.LastSyncTime);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.Equal(1, _app.ExternalSaveSucceededCount);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, _app.Database.Lines);
      Assert.Equal(new[] { "shared", "from desktop" }, OnServer);

      // Once connectivity returns, a retry uploads the merged local cache cleanly.
      _server.BeforeReplace = () => { };
      var retryResult = Sync();
      Assert.True(retryResult.Success);
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.NotEqual(DateTime.MaxValue, _app.Database.LastSyncTime);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" }, OnServer);
    }

    [Fact]
    public void ReloadOnlySyncSetsLastSyncTimeOnReloadedDatabase()
    {
      // Bug 4: when remote-only changes reload the database into a fresh Database instance,
      // LastSyncTime must be recorded on the reloaded instance rather than only the discarded one.
      Database original = _app.Database;
      _server.Content = Text("shared", "from desktop");

      var result = Sync();

      Assert.True(result.Success);
      Assert.NotSame(original, _app.Database);
      Assert.NotEqual(DateTime.MaxValue, _app.Database.LastSyncTime);
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.False(original.SynchronizationRunning);
    }

    [Fact]
    public void OverlappingSyncsForSameIocSerializeAndSupersededInterruptDoesNotClearNewerSyncRunning()
    {
      // Bug 4: if CancelAll() interrupts Sync #1 while it is still inside remote I/O and Sync #2
      // starts immediately for the same IOC, Sync #2 must wait for Sync #1 to exit rather than
      // running concurrently, and Sync #1's OnInterrupted() must not clear Sync #2's SynchronizationRunning.
      _server.Content = Text("shared", "from desktop");

      using var sync1InRead = new ManualResetEventSlim(false);
      using var releaseSync1 = new ManualResetEventSlim(false);
      using var sync2EnteredRun = new ManualResetEventSlim(false);
      using var sync2Done = new ManualResetEventSlim(false);

      int activeReads = 0;
      int maxConcurrentReads = 0;
      int readCalls = 0;
      bool sync1FinishedCallbackCalled = false;
      bool sync2Success = false;
      bool syncRunningObservedWhileSync2Waits = false;
      bool syncRunningObservedAfterSync1Interrupted = false;

      _server.BeforeRead = () =>
      {
        int current = Interlocked.Increment(ref activeReads);
        int previousMax;
        do
        {
          previousMax = maxConcurrentReads;
          if (current <= previousMax) break;
        } while (Interlocked.CompareExchange(ref maxConcurrentReads, current, previousMax) != previousMax);

        try
        {
          int call = Interlocked.Increment(ref readCalls);
          if (call == 1)
          {
            sync1InRead.Set();
            Assert.True(releaseSync1.Wait(TimeSpan.FromSeconds(10)));
            // Simulate CancelAll() interrupting Sync #1 while inside remote I/O
            Java.Lang.Thread.InterruptCurrent();
            throw new Java.IO.InterruptedIOException();
          }
          else
          {
            syncRunningObservedAfterSync1Interrupted = _app.Database.SynchronizationRunning;
          }
        }
        finally
        {
          Interlocked.Decrement(ref activeReads);
        }
      };

      var sync1Thread = new System.Threading.Thread(() =>
      {
        new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (_, _, _) =>
        {
          sync1FinishedCallbackCalled = true;
        }), new BackgroundDatabaseModificationLocker(_app)).Run();
      });
      sync1Thread.Start();

      Assert.True(sync1InRead.Wait(TimeSpan.FromSeconds(10)));

      var sync2Thread = new System.Threading.Thread(() =>
      {
        sync2EnteredRun.Set();
        new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (success, _, _) =>
        {
          sync2Success = success;
          sync2Done.Set();
        }), new BackgroundDatabaseModificationLocker(_app)).Run();
      });
      sync2Thread.Start();

      Assert.True(sync2EnteredRun.Wait(TimeSpan.FromSeconds(10)));
      // Give Sync #2 time to call BeginSynchronization() and block on the per-IOC sync gate
      System.Threading.Thread.Sleep(150);
      Assert.Equal(1, Volatile.Read(ref readCalls));
      syncRunningObservedWhileSync2Waits = _app.Database.SynchronizationRunning;

      // Let Sync #1 unwind with InterruptedIOException; Sync #2 must then proceed cleanly
      releaseSync1.Set();
      Assert.True(sync1Thread.Join(TimeSpan.FromSeconds(10)));
      Assert.True(sync2Done.Wait(TimeSpan.FromSeconds(10)));
      Assert.True(sync2Thread.Join(TimeSpan.FromSeconds(10)));

      Assert.Equal(1, maxConcurrentReads);
      Assert.Equal(2, readCalls);
      Assert.False(sync1FinishedCallbackCalled);
      Assert.True(syncRunningObservedWhileSync2Waits);
      Assert.True(syncRunningObservedAfterSync1Interrupted);
      Assert.True(sync2Success);
      Assert.False(_app.Database.SynchronizationRunning);
    }

    [Fact]
    public void SyncMergeInterruptedAfterLockReleaseSkipsRemoteUpload()
    {
      // Bug 4: if a sync merge SaveDb is interrupted right after releasing the modification lock,
      // it must exit without uploading to remote storage or reporting success.
      EditOffline("from phone");
      _server.Content = Text("shared", "from desktop");

      int replaceCalls = 0;
      _server.BeforeReplace = () => Interlocked.Increment(ref replaceCalls);

      bool finishCalled = false;
      var interruptingWatcher = new InterruptAfterMergeWatcher(new BackgroundDatabaseModificationLocker(_app));
      new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (_, _, _) =>
      {
        finishCalled = true;
      }), interruptingWatcher).Run();

      Assert.Equal(0, replaceCalls);
      Assert.False(finishCalled);
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.Equal(new[] { "shared", "from desktop" }, OnServer);
    }

    [Fact]
    public void SyncMergeUploadInterruptedDoesNotReportFailure()
    {
      // L9: InterruptedIOException thrown during conflict-merge remote upload must behave
      // like WasInterrupted (no error Finish callback, no supervisor warning, sync cleared).
      EditOffline("from phone");
      _server.Content = Text("shared", "from desktop");

      int replaceCalls = 0;
      _server.BeforeReplace = () =>
      {
        Interlocked.Increment(ref replaceCalls);
        throw new Java.IO.InterruptedIOException();
      };

      bool finishCalled = false;
      new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (success, msg, _) =>
      {
        finishCalled = true;
      }), new BackgroundDatabaseModificationLocker(_app)).Run();

      Assert.Equal(1, replaceCalls);
      Assert.False(finishCalled);
      Assert.Equal(0, _app.Warnings);
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.Equal(1, _app.ExternalSaveSucceededCount);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.Contains("from phone", _app.Database.Lines);
      Assert.Contains("from desktop", _app.Database.Lines);

      // Next sync uploads the already-merged cache cleanly
      _server.BeforeReplace = () => { };
      Assert.True(Sync().Success);
      Assert.Contains("from phone", OnServer);
      Assert.Contains("from desktop", OnServer);
    }

    /// <summary>
    /// Executable specification for Root Cause #1 at the sync-orchestration layer: after Android
    /// uploads its own version and Desktop re-saves the remote file with refreshed volatile metadata
    /// (changing the remote SHA-256 hash while still containing all Android changes so
    /// <c>NeedsMergeWith</c> returns false), <see cref="SynchronizeCachedDatabase"/> MUST reload
    /// cleanly with zero merges, zero saves, and zero uploads (breaking the ping-pong loop).
    /// </summary>
    [Fact]
    public void Spec_SyncFixedPoint_RemoteRefreshWithContainedChangesPerformsZeroMergesAndZeroUploads()
    {
      _app.Database.Lines.Add("from phone");
      _app.Database.SaveData(_app.Storage());
      Assert.True(_app.Storage().HasOwnVersion(_app.Database.Ioc));
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));

      // Desktop opens and re-saves the vault with a refreshed volatile timestamp (different remote hash,
      // but all phone changes are contained so NeedsMergeWith == false).
      _server.Content = Text("shared", "from phone", "desktop metadata refresh");
      int uploads = 0;
      _server.BeforeReplace = () => uploads++;
      Database originalDb = _app.Database;
      int savesBefore = originalDb.SaveCount;

      var result = Sync();
      Assert.True(result.Success);
      Assert.Equal(0, uploads);
      Assert.Equal(savesBefore, originalDb.SaveCount);
      Assert.Equal(0, _app.Database.SaveCount);
      Assert.NotSame(originalDb, _app.Database);
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.False(_app.Storage().HasOwnVersion(_app.Database.Ioc));
      Assert.False(_app.Database.SynchronizationRunning);
    }

    /// <summary>
    /// Executable specification for Root Cause #5: when Desktop and Android collide on simultaneous
    /// SFTP uploads (producing repeated <see cref="SourceFileChangedException"/>), Android MUST
    /// wait a randomized cryptographic backoff delay in [150, 600) ms before retrying up to 5 times,
    /// re-merging each concurrent remote update and converging cleanly to Synced without manual
    /// intervention or a stuck Error state.
    /// </summary>
    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    public void Spec_SimultaneousUploadRace_RetriesWithBackoffAndConvergesWithoutManualIntervention(int consecutiveCollisions)
    {
      // Verify the production cryptographic backoff generator stays strictly within [150, 600) ms
      for (int i = 0; i < 32; ++i)
      {
        int sample = SynchronizeCachedDatabase.DefaultRetryBackoffDelayMs();
        Assert.InRange(sample, SynchronizeCachedDatabase.RetryBackoffMinMs, SynchronizeCachedDatabase.RetryBackoffMaxExclusiveMs - 1);
      }

      EditOffline("from phone");

      int uploadAttempts = 0;
      _server.BeforeReplace = () =>
      {
        int attempt = ++uploadAttempts;
        if (attempt <= consecutiveCollisions)
        {
          // Simulate Desktop replacing the remote file just before Android's conditional replace
          _server.Content = Text(OnServer.Append("from desktop " + attempt).ToArray());
        }
      };

      var requestedBackoffs = new List<int>();
      var sleptDurations = new List<long>();
      Java.Lang.Thread.OnSleepMs = ms => sleptDurations.Add(ms);

      using var done = new ManualResetEventSlim();
      (bool Success, string Message) result = default;
      var sync = new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (success, message, _) =>
      {
        result = (success, message);
        done.Set();
      }), new BackgroundDatabaseModificationLocker(_app));
      sync.RetryBackoffDelayMsProvider = () =>
      {
        int delay = SynchronizeCachedDatabase.DefaultRetryBackoffDelayMs();
        requestedBackoffs.Add(delay);
        return delay;
      };
      sync.Run();

      Assert.True(done.Wait(TimeSpan.FromSeconds(10)), "Synchronization did not finish");
      Assert.True(result.Success);
      Assert.Equal(consecutiveCollisions + 1, uploadAttempts);
      Assert.Equal(consecutiveCollisions, requestedBackoffs.Count);
      Assert.Equal(requestedBackoffs.Select(d => (long)d), sleptDurations);
      Assert.All(requestedBackoffs, d => Assert.InRange(
          d, SynchronizeCachedDatabase.RetryBackoffMinMs, SynchronizeCachedDatabase.RetryBackoffMaxExclusiveMs - 1));
      Assert.False(_app.Storage().HasLocalChanges(_app.Database.Ioc));
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.Contains("from phone", OnServer);
      Assert.Contains("shared", OnServer);
      for (int i = 1; i <= consecutiveCollisions; ++i)
        Assert.Contains("from desktop " + i, OnServer);
    }

    [Fact]
    public void Spec_SimultaneousUploadRace_BackoffRespectsZeroDelayOverrideAndThreadInterruption()
    {
      // 0ms override skips Thread.Sleep completely (instant unit test mode)
      EditOffline("from phone");
      int attempts = 0;
      _server.BeforeReplace = () =>
      {
        if (++attempts == 1)
          _server.Content = Text("shared", "from desktop 1");
      };

      var sleptDurations = new List<long>();
      Java.Lang.Thread.OnSleepMs = ms => sleptDurations.Add(ms);

      bool success = false;
      var sync = new SynchronizeCachedDatabase(_app, _app.Database, new ActionOnOperationFinished(_app, (ok, _, _) => success = ok),
          new BackgroundDatabaseModificationLocker(_app));
      sync.RetryBackoffDelayMsProvider = () => 0;
      sync.Run();

      Assert.True(success);
      Assert.Empty(sleptDurations);

      // Interruption during backoff exits cleanly without calling Finish() or uploading again
      EditOffline("from phone 2");
      int interruptedAttempts = 0;
      _server.BeforeReplace = () =>
      {
        interruptedAttempts++;
        _server.Content = Text("shared", "from desktop 2");
      };
      Java.Lang.Thread.OnSleepMs = _ => Java.Lang.Thread.InterruptCurrent();

      bool finishCalled = false;
      var interruptedSync = new SynchronizeCachedDatabase(_app, _app.Database,
          new ActionOnOperationFinished(_app, (_, _, _) => finishCalled = true),
          new BackgroundDatabaseModificationLocker(_app));
      interruptedSync.RetryBackoffDelayMsProvider = () => 250;
      interruptedSync.Run();

      Assert.Equal(1, interruptedAttempts);
      Assert.False(finishCalled);
      Assert.False(_app.Database.SynchronizationRunning);
      Assert.True(_app.Storage().HasLocalChanges(_app.Database.Ioc));
    }

    private sealed class InterruptAfterMergeWatcher(IDatabaseModificationWatcher inner) : IDatabaseModificationWatcher
    {
      public void BeforeModifyDatabases() => inner.BeforeModifyDatabases();
      public void AfterModifyDatabases()
      {
        inner.AfterModifyDatabases();
        Java.Lang.Thread.InterruptCurrent();
      }
    }

    private sealed class App : IKp2aApp, ICacheSupervisor
    {
      private readonly Context _context;
      private readonly Server _server;

      public App(string folder, Server server)
      {
        _context = new Context { CacheDir = new Java.IO.File(folder + "/cache"), FilesDir = new Java.IO.File(folder) };
        _server = server;
      }

      public Database Database { get; private set; } =
        new Database { Ioc = new IOConnectionInfo { Path = "sftp://server/db" } };

      public bool IsLocked { get; set; }
      public bool SyncInBackgroundPreference { get; set; }
      public IEnumerable<Database> OpenDatabases => IsLocked ? [] : [Database];

      public void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp)
      {
      }

      public Database LoadDatabase(IOConnectionInfo ioc, MemoryStream data, CompositeKey key, IKp2aStatusLogger logger,
        IDatabaseFormat format, bool makeCurrent, IDatabaseModificationWatcher watcher, bool replaceOnly = false)
      {
        var opened = Database.Open(data, key);
        BeforeReplacingDatabase();
        watcher.BeforeModifyDatabases();
        try
        {
          AfterCacheWriteBeforeReplacingDatabase();
          if (replaceOnly && IsLocked)
            throw new InvalidOperationException("The database was closed while it was loaded again.");
          return Database = new Database
          {
            Ioc = ioc, Lines = opened.Lines, MasterKey = key, MasterKeyChanged = opened.MasterKeyChanged
          };
        }
        finally
        {
          watcher.AfterModifyDatabases();
        }
      }

      public Action BeforeReplacingDatabase { get; set; } = () => { };
      public Action AfterCacheWriteBeforeReplacingDatabase { get; set; } = () => { };
      public ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } =
        new ReaderWriterLockSlim(LockRecursionPolicy.SupportsRecursion);
      public object LiveDatabaseEditLock { get; } = new object();

      public void CloseDatabase(Database database) => IsLocked = true;
      public bool HasPendingOrFailedSave(IOConnectionInfo ioc) => false;
      public void WaitForPendingSaves(IOConnectionInfo? ioc = null, bool interruptible = false) { }
      public int ExternalSaveSucceededCount { get; private set; }
      public void MarkExternalSaveSucceeded(Database db) => ExternalSaveSucceededCount++;

      public int Warnings { get; private set; }
      public int Questions { get; private set; }
      public bool Answer { get; set; }
      public Action BeforeAnswer { get; set; } = () => { };

      // Like the app: a new one for each operation
      public CachingFileStorage Storage() => new CachingFileStorage((IFileStorage)(object)_server, _context, this);
      public IFileStorage GetFileStorage(IOConnectionInfo ioc) => Storage();
      public string GetResourceString(UiStringKey key) => key.ToString();
      public bool GetBooleanPreference(PreferenceKey key) => true;

      public void MarkAllGroupsAsDirty()
      {
      }

      public void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey, UiStringKey yesString,
        UiStringKey noString, EventHandler<DialogClickEventArgs> yesHandler,
        EventHandler<DialogClickEventArgs>? noHandler, EventHandler<DialogClickEventArgs>? cancelHandler,
        string messageSuffix = "")
      {
        Questions++;
        BeforeAnswer();
        (Answer ? yesHandler : noHandler ?? cancelHandler)!(this, new DialogClickEventArgs());
      }

      public void CouldntSaveToRemote(IOConnectionInfo ioc, Exception ex) => Warnings += ex is OfflineModeException ? 0 : 1;
      public void CouldntOpenFromRemote(IOConnectionInfo ioc, Exception ex) => Warnings++;

      public void UpdatedCachedFileOnLoad(IOConnectionInfo ioc)
      {
      }

      public void UpdatedRemoteFileOnLoad(IOConnectionInfo ioc)
      {
      }

      public void NotifyOpenFromLocalDueToConflict(IOConnectionInfo ioc)
      {
      }

      public void LoadedFromRemoteInSync(IOConnectionInfo ioc)
      {
      }
    }

    /// <summary>
    /// A server with one file. Only the members of IFileStorage which the synchronization needs are supported.
    /// </summary>
    public class Server : DispatchProxy
    {
      public byte[]? Content { get; set; }
      public Action BeforeReplace { get; set; } = () => { };
      public bool BreaksWhileReading { get; set; }
      public Action BeforeRead { get; set; } = () => { };

      public static Server Create() => (Server)(object)Create<IServerStorage, Server>();

      protected override object? Invoke(MethodInfo? method, object?[]? args)
      {
        switch (method!.Name)
        {
          case nameof(IFileStorage.OpenFileForRead):
            byte[] data = Content ?? throw new FileNotFoundException();
            BeforeRead();
            return BreaksWhileReading ? new BrokenStream(data[..3]) : new MemoryStream(data);
          case nameof(IFileStorage.Delete):
            Content = null;
            return null;
          case nameof(IFileStorage.GetFileExtension):
            return "kdbx";
          case nameof(IFileStorage.GetDisplayName):
            return "server";
          case "get_" + nameof(IConditionalReplace.SupportsConditionalReplace):
            return true;
          case nameof(IConditionalReplace.ReplaceIfUnchanged):
            BeforeReplace();
            string current = Content == null ? IConditionalReplace.NoFile : Convert.ToHexString(SHA256.HashData(Content));
            if (current != (string)args![2]!)
              return false;
            Content = (byte[])args[1]!;
            return true;
          default:
            throw new NotSupportedException(method.Name);
        }
      }
    }

    private sealed class BrokenStream(byte[] start) : MemoryStream(start)
    {
      public override int Read(byte[] buffer, int offset, int count)
      {
        int read = base.Read(buffer, offset, count);
        return read > 0 ? read : throw new IOException("The connection broke");
      }
    }

    public interface IServerStorage : IFileStorage, IConditionalReplace
    {
    }
  }
}
