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

// The Android, KeePassLib and app types that the linked synchronization code needs. SaveDb works on lines of text
// instead of a database, but uses the file storage in the same way as the real one.

using System.Security.Cryptography;
using System.Text;
using keepass2android.Io;
using KeePassLib.Serialization;

namespace Android.App
{
}

namespace Android.Content
{
  public class Intent
  {
  }

  public class DialogClickEventArgs : EventArgs
  {
  }
}

namespace Android.Content.PM
{
  public enum Permission
  {
  }
}

namespace Android.OS
{
  public class Bundle
  {
  }

  public class Looper
  {
    public static Looper MainLooper { get; } = new Looper();
  }

  public class Handler
  {
    public Handler(Looper looper)
    {
    }

    public void Post(Action action) => action();
  }
}

namespace Java.IO
{
  public class File
  {
    public File(string path) => Path = path;
    public static string Separator => System.IO.Path.DirectorySeparatorChar.ToString();
    public string Path { get; }
  }

  public class InterruptedIOException : Exception
  {
  }
}

namespace Java.Lang
{
  public class InterruptedException : Exception
  {
  }

  public class Thread
  {
    private readonly System.Threading.Thread _thread;
    public Thread(Action action) => _thread = new System.Threading.Thread(() => action());
    public void Start() => _thread.Start();

    public static Action OnSleep { get; set; } = () => { };
    public static void Sleep(long milliseconds) => OnSleep();
  }
}

namespace Group.Pals.Android.Lib.UI.Filechooser.Utils
{
}

namespace KeePass.Util
{
  public static class ExceptionUtil
  {
    public static string GetErrorMessage(Exception e) => e.ToString();
  }
}

namespace KeePassLib.Utility
{
  public static class MessageService
  {
    public static void ShowWarning(string message) => throw new InvalidOperationException(message);
  }
}

namespace KeePassLib.Interfaces
{
}

namespace KeePassLib.Serialization
{
  public class IOConnectionInfo
  {
    public string Path { get; set; } = "";
    public IOConnectionInfo CloneDeep() => new IOConnectionInfo { Path = Path };
  }
}

namespace keepass2android.Io
{
  public interface IFileStorageSetupActivity
  {
  }

  public interface IFileStorageSetupInitiatorActivity
  {
    void OnImmediateResult(int requestCode, int result, Android.Content.Intent intent);
    void IocToIntent(Android.Content.Intent intent, IOConnectionInfo ioc);
  }

  public static class SftpFileStorage
  {
    public static Func<bool>? IsVaultUnlockedForSftp { get; set; }
    public static bool IsVaultKeyPath(IOConnectionInfo ioc) => false;
  }

  public static class IoUtil
  {
    public static Java.IO.File GetInternalDirectory(Android.Content.Context context) => context.FilesDir;
    public static bool DeleteDir(Java.IO.File dir, bool contentsOnly = false) => throw new NotSupportedException();
  }
}

namespace keepass2android
{
  public enum PreferenceKey
  {
    UseFileTransactions
  }

  public interface IActiveContextProvider
  {
  }

  public interface IKp2aApp : IActiveContextProvider
  {
    IFileStorage GetFileStorage(IOConnectionInfo ioc);
    string GetResourceString(UiStringKey key);
    bool GetBooleanPreference(PreferenceKey key);
    void MarkAllGroupsAsDirty();

    void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey, UiStringKey yesString, UiStringKey noString,
      EventHandler<Android.Content.DialogClickEventArgs> yesHandler,
      EventHandler<Android.Content.DialogClickEventArgs> noHandler,
      EventHandler<Android.Content.DialogClickEventArgs>? cancelHandler, string messageSuffix = "");
  }

  public interface IDatabaseModificationWatcher
  {
  }

  public interface IKp2aStatusLogger
  {
    void UpdateMessage(UiStringKey key);
    void UpdateSubMessage(string message);
  }

  public class Kp2aNullStatusLogger : IKp2aStatusLogger
  {
    public void UpdateMessage(UiStringKey key)
    {
    }

    public void UpdateSubMessage(string message)
    {
    }
  }

  public class OnOperationFinishedHandler
  {
    protected bool Success;
    protected string Message = "";
    public IKp2aStatusLogger StatusLogger { get; set; } = new Kp2aNullStatusLogger();

    public void SetResult(bool success, string message, bool importantMessage, Exception? exception)
    {
      Success = success;
      Message = message;
    }

    public void SetResult(bool success) => Success = success;

    public virtual void Run()
    {
    }
  }

  public class ActionOnOperationFinished : OnOperationFinishedHandler
  {
    private readonly Action<bool, string, Android.Content.Context?> _action;

    public ActionOnOperationFinished(IKp2aApp app, Action<bool, string, Android.Content.Context?> action) =>
      _action = action;

    public override void Run() => _action(Success, Message, null);
  }

  public class Database
  {
    public IOConnectionInfo Ioc { get; init; } = new IOConnectionInfo();
    public SortedSet<string> Lines { get; set; } = new SortedSet<string>();
    public Database KpDatabase => this;
    public object? MasterKey => null;
    public bool SynchronizationRunning { get; set; }
    public bool UseFileTransaction { get; set; } = true;

    public DateTime LastSyncTime
    {
      set => SynchronizationRunning = false;
    }

    public void UpdateGlobals()
    {
    }

    public bool IsContainedIn(Stream otherVersion) => Parse(otherVersion).IsSupersetOf(Lines);

    public static SortedSet<string> Parse(Stream stream)
    {
      using var reader = new StreamReader(stream, Encoding.UTF8);
      return new SortedSet<string>(reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    public void SaveData(IFileStorage storage)
    {
      using var transaction = storage.OpenWriteTransaction(Ioc, UseFileTransaction);
      transaction.OpenFile().Write(Encoding.UTF8.GetBytes(string.Join('\n', Lines)));
      transaction.CommitWrite();
    }
  }

  public class PreloadedDatabaseData
  {
    public MemoryStream? Data { get; set; }
    public bool RequiresSubsequentSync { get; set; }
  }

  public class SaveDb : OperationWithFinishHandler
  {
    private readonly IKp2aApp _app;
    private readonly Database _db;
    private readonly Stream _original;

    public SaveDb(IKp2aApp app, OnOperationFinishedHandler handler, Database db, bool dontSave, Stream original,
      IDatabaseModificationWatcher? watcher) : base(app, handler)
    {
      _app = app;
      _db = db;
      _original = original;
    }

    public bool DoNotSetStatusLoggerMessage { get; set; }
    public bool SyncInBackground { get; set; }
    public bool OrigFileChangedDuringSave { get; private set; }

    public override void Run()
    {
      var data = new MemoryStream();
      _original.CopyTo(data);
      data.Position = 0;
      string hash = Convert.ToHexString(SHA256.HashData(data.ToArray()));
      _db.Lines.UnionWith(Database.Parse(data));

      var storage = (CachingFileStorage)_app.GetFileStorage(_db.Ioc);
      storage.SetKnownRemoteVersion(hash);
      _db.SaveData(storage);
      OrigFileChangedDuringSave = storage.SourceFileChangedBeforeWrite;
      if (!OrigFileChangedDuringSave)
        _db.LastSyncTime = DateTime.Now;
      Finish(true);
    }
  }

  public class LoadDb : OperationWithFinishHandler
  {
    private readonly Database _db;
    private readonly Task<PreloadedDatabaseData> _data;

    public LoadDb(IKp2aApp app, IOConnectionInfo ioc, Task<PreloadedDatabaseData> data, object? masterKey,
      string? keyFile, OnOperationFinishedHandler handler, bool updateLastUsage, bool makeCurrent,
      IDatabaseModificationWatcher? watcher) : base(app, handler)
    {
      _db = ((ILoadTarget)app).Database;
      _data = data;
    }

    public bool DoNotSetStatusLoggerMessage { get; set; }

    public override void Run()
    {
      _db.Lines = Database.Parse(_data.Result.Data!);
      Finish(true);
    }
  }

  public interface ILoadTarget
  {
    Database Database { get; }
  }
}
