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

    public void Dispose() => Directory.Delete(_folder, true);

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
      }), null!).Run();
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
      Assert.Equal(4, uploads);
      Assert.Equal(new[] { "shared", "change 4" }, OnServer);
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

      _app.Passwords.Enqueue("old?");
      _app.Passwords.Enqueue("");
      _server.BeforeReplace = () => Assert.Fail("Nothing to upload");
      Assert.True(Sync().Success);
      Assert.Empty(_app.Passwords);
      Assert.Null(_app.Storage().GetUnmergedCopy(_app.Database.Ioc));

      // From now on, only the new password works, and nobody asks again
      Assert.False(Unlock("").Success);
      Assert.True(Unlock("new").Success);
      Assert.True(Sync().Success);
    }

    [Fact]
    public void ChangesWithTheOldPasswordAreMerged()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "shared");
      Assert.True(Unlock("new").Success);
      Assert.DoesNotContain("from phone", _app.Database.Lines);

      // Not now: everything else is synchronized, and the changes stay on the phone
      _app.Passwords.Enqueue(null);
      Assert.True(Sync().Success);
      _app.Database.Lines.Add("later");
      _app.Database.SaveData(_app.Storage());

      _app.Passwords.Enqueue("");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "#5new", "from desktop", "from phone", "later", "shared" }, OnServer);
      Assert.Null(_app.Storage().GetUnmergedCopy(_app.Database.Ioc));
    }

    [Fact]
    public void ChangesWithTheOldPasswordCanBeDeleted()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "shared");
      Assert.True(Unlock("new").Success);
      _app.Passwords.Enqueue(App.Discard);
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "#5new", "from desktop", "shared" }, OnServer);
      Assert.Null(_app.Storage().GetUnmergedCopy(_app.Database.Ioc));
    }

    [Fact]
    public void OldPasswordStillOpensThePhoneAndSyncAsksForTheNewOne()
    {
      SaveOnPhoneThenChangePasswordOnDesktop("from desktop", "shared");
      Assert.True(Unlock("").Success);
      Assert.Contains("from phone", _app.Database.Lines);

      var serverContent = _server.Content;
      _app.Passwords.Enqueue(null);
      var result = Sync();
      Assert.False(result.Success);
      Assert.Equal(nameof(UiStringKey.master_password_changed_not_synchronized), result.Message);
      Assert.Equal(serverContent, _server.Content);
      Assert.False(_app.Database.SynchronizationRunning);

      _app.Passwords.Enqueue("wrong");
      _app.Passwords.Enqueue("new");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "#5new", "from desktop", "from phone", "shared" }, OnServer);
      Assert.True(Unlock("new").Success);
    }

    [Fact]
    public void NewPasswordIsTakenOverWhenThePhoneHasNoChanges()
    {
      _server.Content = Text("#0new", "from desktop", "shared");
      _app.Passwords.Enqueue("new");
      _server.BeforeReplace = () => Assert.Fail("Nothing to upload");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "from desktop", "shared" }, _app.Database.Lines);
      Assert.True(Unlock("new").Success);
    }

    [Fact]
    public void PasswordChangedOnThePhoneWinsOverAnOlderOne()
    {
      _app.Database.MasterKey = new CompositeKey("phone");
      _app.Database.MasterKeyChanged = 7;
      _app.Database.SaveData(_app.Storage());
      _server.Content = Text("from desktop", "shared");
      _app.Passwords.Enqueue("");
      Assert.True(Sync().Success);
      Assert.Equal(new[] { "#7phone", "from desktop", "shared" }, OnServer);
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

    private sealed class App : IKp2aApp, ICacheSupervisor
    {
      private readonly Context _context;
      private readonly Server _server;

      public App(string folder, Server server)
      {
        _context = new Context { CacheDir = new Java.IO.File(folder + "/cache"), FilesDir = new Java.IO.File(folder) };
        _server = server;
      }

      public const string Discard = "discard";

      public Database Database { get; private set; } =
        new Database { Ioc = new IOConnectionInfo { Path = "sftp://server/db" } };

      /// <summary>Answers to AskPassword. Null is Cancel.</summary>
      public Queue<string?> Passwords { get; } = new();
      public bool SyncInBackgroundPreference { get; set; }
      public IEnumerable<Database> OpenDatabases => new[] { Database };

      public void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp)
      {
      }

      public Database LoadDatabase(IOConnectionInfo ioc, MemoryStream data, CompositeKey key, IKp2aStatusLogger logger,
        IDatabaseFormat format, bool makeCurrent, IDatabaseModificationWatcher watcher)
      {
        var opened = Database.Open(data, key);
        return Database = new Database
        {
          Ioc = ioc, Lines = opened.Lines, MasterKey = key, MasterKeyChanged = opened.MasterKeyChanged
        };
      }

      public void AskPassword(UiStringKey titleKey, string message, Action<string> passwordHandler,
        UiStringKey? discardString, Action? discardHandler, Action cancelHandler)
      {
        string? answer = Passwords.Dequeue();
        if (answer == null)
          cancelHandler();
        else if (answer == Discard)
          discardHandler!();
        else
          passwordHandler(answer);
      }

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
        EventHandler<DialogClickEventArgs> noHandler, EventHandler<DialogClickEventArgs>? cancelHandler,
        string messageSuffix = "")
      {
        Questions++;
        BeforeAnswer();
        (Answer ? yesHandler : noHandler)(this, new DialogClickEventArgs());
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

      public static Server Create() => (Server)(object)Create<IServerStorage, Server>();

      protected override object? Invoke(MethodInfo? method, object?[]? args)
      {
        switch (method!.Name)
        {
          case nameof(IFileStorage.OpenFileForRead):
            return new MemoryStream(Content ?? throw new FileNotFoundException());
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

    public interface IServerStorage : IFileStorage, IConditionalReplace
    {
    }
  }
}
