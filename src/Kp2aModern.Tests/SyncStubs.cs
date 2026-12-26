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
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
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
    public static Action<long>? OnSleepMs { get; set; }
    public static void Sleep(long milliseconds)
    {
      OnSleepMs?.Invoke(milliseconds);
      OnSleep();
    }

    [ThreadStatic] private static bool _isInterrupted;
    public static void InterruptCurrent() => _isInterrupted = true;
    public static Action OnInterruptedCheck { get; set; } = () => { };

    public static bool Interrupted()
    {
      OnInterruptedCheck();
      bool result = _isInterrupted;
      _isInterrupted = false;
      return result;
    }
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
  public interface IStatusLogger
  {
  }
}

namespace KeePassLib
{
  public enum KdbxFormat
  {
    Default
  }
}

namespace KeePassLib.Security
{
  public class ProtectedString
  {
    private readonly string _text;
    public ProtectedString(string text) => _text = text;
    public string ReadString() => _text;
  }
}

namespace KeePassLib.Keys
{
  public class KcpPassword
  {
    public KcpPassword(string password) => Password = new Security.ProtectedString(password);
    public Security.ProtectedString Password { get; }
  }

  public class CompositeKey
  {
    private readonly KcpPassword _password;
    public CompositeKey(string password) => _password = new KcpPassword(password);
    public object GetUserKey(Type type) => _password;
    public int UserKeyCount => 1;
    public string Password => _password.Password.ReadString();
    public void RemoveUserKey(KcpPassword key) => throw new NotSupportedException();
  }

  public class InvalidCompositeKeyException : Exception
  {
  }
}

namespace KeePassLib.Serialization
{
  public class OldFormatException : Exception
  {
  }

  public class IOConnectionInfo
  {
    public string Path { get; set; } = "";
    public IOConnectionInfo CloneDeep() => new IOConnectionInfo { Path = Path };
    public bool IsSameFileAs(IOConnectionInfo other) => Path == other.Path;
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
    UseFileTransactions,
    remember_keyfile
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
    bool SyncInBackgroundPreference { get; }
    IEnumerable<Database> OpenDatabases { get; }
    ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; }
    object LiveDatabaseEditLock { get; }
    void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp);

    Database LoadDatabase(IOConnectionInfo ioc, MemoryStream data, CompositeKey key, IKp2aStatusLogger logger,
      IDatabaseFormat format, bool makeCurrent, IDatabaseModificationWatcher watcher, bool replaceOnly = false);

    void CloseDatabase(Database database);

    bool HasPendingOrFailedSave(IOConnectionInfo ioc);
    void WaitForPendingSaves(IOConnectionInfo? ioc = null, bool interruptible = false);
    void MarkExternalSaveSucceeded(Database db);

    void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey, UiStringKey yesString, UiStringKey noString,
      EventHandler<Android.Content.DialogClickEventArgs> yesHandler,
      EventHandler<Android.Content.DialogClickEventArgs> noHandler,
      EventHandler<Android.Content.DialogClickEventArgs>? cancelHandler, string messageSuffix = "");
  }

  public class KeyFileException : Exception
  {
  }

  public class DuplicateUuidsException : Exception
  {
  }

  public interface IDatabaseFormat
  {
    string SuccessMessage { get; }
  }

  public class KdbxDatabaseFormat : IDatabaseFormat
  {
    public KdbxDatabaseFormat(KdbxFormat format)
    {
    }

    public static KdbxFormat GetFormatToUse(string extension) => KdbxFormat.Default;
    public string SuccessMessage => "";
  }

  public class KdbDatabaseFormat : IDatabaseFormat
  {
    public KdbDatabaseFormat(IKp2aApp app)
    {
    }

    public string SuccessMessage => "";
  }

  public interface IKp2aStatusLogger
  {
    void UpdateMessage(UiStringKey key);
    void UpdateSubMessage(string message);
    bool ContinueWork();
  }

  public class Kp2aNullStatusLogger : IKp2aStatusLogger
  {
    public void UpdateMessage(UiStringKey key)
    {
    }

    public void UpdateSubMessage(string message)
    {
    }

    public bool ContinueWork() => true;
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

  /// <summary>
  /// The file is one line for each entry. If the first line starts with "#", it has the time when the master password
  /// was changed and the password itself.
  /// </summary>
  public class Database
  {
    public IOConnectionInfo Ioc { get; init; } = new IOConnectionInfo();
    public SortedSet<string> Lines { get; set; } = new SortedSet<string>();
    public Database KpDatabase => this;
    public CompositeKey MasterKey { get; set; } = new CompositeKey("");
    public OtherVersionState OtherVersion { get; set; } = new OtherVersionState();
    public int MasterKeyChanged { get; set; }
    private readonly object _syncStateLock = new object();
    private long _syncGeneration;
    private long _activeSyncGeneration;
    private DateTime _lastSyncTime = DateTime.MaxValue;

    public bool SynchronizationRunning
    {
      get
      {
        lock (_syncStateLock)
          return _activeSyncGeneration != 0;
      }
      set
      {
        lock (_syncStateLock)
        {
          if (value)
          {
            if (_activeSyncGeneration == 0)
              _activeSyncGeneration = ++_syncGeneration;
          }
          else
          {
            _activeSyncGeneration = 0;
          }
        }
      }
    }

    public bool UseFileTransaction { get; set; } = true;

    public DateTime LastSyncTime
    {
      get
      {
        lock (_syncStateLock)
          return _lastSyncTime;
      }
      set
      {
        lock (_syncStateLock)
        {
          _lastSyncTime = value;
          _activeSyncGeneration = 0;
        }
      }
    }

    public long BeginSynchronization()
    {
      lock (_syncStateLock)
      {
        _activeSyncGeneration = ++_syncGeneration;
        return _activeSyncGeneration;
      }
    }

    public void EndSynchronization(long generation)
    {
      if (generation == 0)
        return;

      lock (_syncStateLock)
      {
        if (_activeSyncGeneration == generation)
          _activeSyncGeneration = 0;
      }
    }

    public void CompleteSynchronization(long generation, DateTime syncTime)
    {
      lock (_syncStateLock)
      {
        _lastSyncTime = syncTime;
        if (_activeSyncGeneration == generation)
          _activeSyncGeneration = 0;
      }
    }

    public void UpdateGlobals()
    {
    }

    public static Database Open(Stream stream, CompositeKey key)
    {
      using var reader = new StreamReader(stream, Encoding.UTF8);
      var lines = reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
      var result = new Database { MasterKey = key };
      string password = "";
      if (lines.Count > 0 && lines[0].StartsWith('#'))
      {
        result.MasterKeyChanged = lines[0][1] - '0';
        password = lines[0][2..];
        lines.RemoveAt(0);
      }
      if (password != key.Password)
        throw new InvalidCompositeKeyException();
      result.Lines = new SortedSet<string>(lines);
      return result;
    }

    public static SortedSet<string> Parse(Stream stream) => Open(stream, new CompositeKey("")).Lines;

    private bool UsesKeyOf(Database other, bool ownKeyWinsTie) => other.MasterKey != MasterKey
      && (other.MasterKeyChanged > MasterKeyChanged || (other.MasterKeyChanged == MasterKeyChanged && !ownKeyWinsTie));

    public Database OpenOtherVersion(Stream stream, bool ownKeyWinsTie = false)
    {
      var data = new MemoryStream();
      stream.CopyTo(data);
      try
      {
        return Open(new MemoryStream(data.ToArray()), MasterKey);
      }
      catch (InvalidCompositeKeyException) when (OtherVersion.MasterKey != null)
      {
        var other = Open(new MemoryStream(data.ToArray()), OtherVersion.MasterKey);
        if (!OtherVersion.IsMasterKeyEntered && UsesKeyOf(other, ownKeyWinsTie))
          throw;
        return other;
      }
    }

    public bool NeedsMergeWith(Stream otherVersion, bool hasOwnVersion)
    {
      var other = OpenOtherVersion(otherVersion);
      return other.MasterKey != MasterKey || (hasOwnVersion && !other.Lines.IsSupersetOf(Lines));
    }

    public void MergeOtherVersion(Stream otherVersion, bool ownKeyWinsTie = false)
    {
      var other = OpenOtherVersion(otherVersion, ownKeyWinsTie);
      Lines.UnionWith(other.Lines);
      if (!UsesKeyOf(other, ownKeyWinsTie))
        return;
      OtherVersion.RememberMasterKey(MasterKey);
      MasterKey = other.MasterKey;
      MasterKeyChanged = other.MasterKeyChanged;
    }

    public int SaveCount { get; private set; }

    public void SaveData(IFileStorage storage)
    {
      SaveCount++;
      using var transaction = storage.OpenWriteTransaction(Ioc, UseFileTransaction);
      string header = MasterKey.Password == "" ? "" : "#" + MasterKeyChanged + MasterKey.Password + "\n";
      transaction.OpenFile().Write(Encoding.UTF8.GetBytes(header + string.Join('\n', Lines)));
      transaction.CommitWrite();
    }
  }

  public class SaveDb : OperationWithFinishHandler
  {
    private readonly IKp2aApp _app;
    private readonly Database _db;
    private readonly Stream _original;
    private readonly IDatabaseModificationWatcher _watcher;

    public SaveDb(IKp2aApp app, OnOperationFinishedHandler handler, Database db, bool dontSave, Stream original,
      IDatabaseModificationWatcher? watcher) : base(app, handler)
    {
      _app = app;
      _db = db;
      _original = original;
      _watcher = watcher ?? new NullDatabaseModificationWatcher();
    }

    public bool DoNotSetStatusLoggerMessage { get; set; }
    public bool SyncInBackground { get; set; }
    public bool OrigFileChangedDuringSave { get; private set; }
    public Exception? RemoteSaveException { get; private set; }
    public bool WasInterrupted { get; private set; }

    public override void Run()
    {
      var data = new MemoryStream();
      _original.CopyTo(data);
      data.Position = 0;
      string hash = Convert.ToHexString(SHA256.HashData(data.ToArray()));
      try
      {
        _watcher.BeforeModifyDatabases();
      }
      catch (Java.Lang.InterruptedException)
      {
        WasInterrupted = true;
        return;
      }
      try
      {
        _db.MergeOtherVersion(data);
      }
      finally
      {
        _watcher.AfterModifyDatabases();
      }

      if (_original != null && Java.Lang.Thread.Interrupted())
      {
        WasInterrupted = true;
        return;
      }

      var storage = (CachingFileStorage)_app.GetFileStorage(_db.Ioc);
      storage.SetKnownRemoteVersion(hash);
      if (_original != null)
        storage.WarnWhenSaveToRemoteFails = false;
      _db.SaveData(storage);
      OrigFileChangedDuringSave = storage.SourceFileChangedBeforeWrite;
      RemoteSaveException = storage.LastRemoteSaveException;
      Finish(true);
    }
  }
}

namespace keepass2android.database.edit
{
}
