/*
This file is part of Keepass2Android, Copyright 2013 Philipp Crocoll. This file is based on Keepassdroid, Copyright Brian Pellin.

  Keepass2Android is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 2 of the License, or
  (at your option) any later version.

  Keepass2Android is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.
  */

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Android.App;
using Android.Content;
using Android.OS;
using Android.Preferences;
using Java.Lang;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using KeePassLib.Utility;
using keepass2android.Io;
using Debug = System.Diagnostics.Debug;
using Exception = System.Exception;
using KeePass.Util;
using Thread = System.Threading.Thread;

namespace keepass2android
{

  /// <summary>
  /// Save the database. If the file has changed, ask the user if he wants to overwrite or sync.
  /// </summary>

  public class SaveDb : OperationWithFinishHandler
  {
    private readonly IKp2aApp _app;
    private readonly Database _db;
    private readonly Database _liveDb;
    private readonly bool _dontSave;
    private readonly IDatabaseModificationWatcher _modificationWatcher;
    private bool requiresSubsequentSync = false; //if true, we need to sync the file after saving.

    public bool DoNotSetStatusLoggerMessage = false;

    /// <summary>
    /// When true, the caller (BackgroundSaveCoordinator) triggers a single background sync after
    /// coalesced saves drain instead of starting one inside FinishWithSuccess.
    /// </summary>
    public bool DeferSubsequentSync { get; set; }

    /// <summary>
    /// True when this save requires a subsequent background synchronization.
    /// </summary>
    public bool RequiresSubsequentSync => requiresSubsequentSync || (OrigFileChangedDuringSave && _streamForOrigFile == null);

    /// <summary>
    /// True when the changes were written via KeepChangesAfterLock because the vault was locked
    /// before or during a conflict resolution.
    /// </summary>
    public bool SavedAfterLock { get; private set; }

    /// <summary>
    /// True when this save merged another/remote version before writing, meaning pre-merge
    /// coalesced snapshots do not yet contain the merged external changes.
    /// </summary>
    public bool MergedOtherVersion { get; private set; }

    /// <summary>
    /// stream for reading the data from the original file. If this is set to a non-null value, we know we need to sync
    /// </summary>
    private readonly Stream _streamForOrigFile;

    /// <summary>
    /// Hash of the original file which is merged or which the user decided to overwrite
    /// </summary>
    private string _origFileHash;

    /// <summary>
    /// True if the changes were only saved to the cache because another device changed the original file
    /// in the meantime. Another synchronization is required then.
    /// </summary>
    public bool OrigFileChangedDuringSave { get; private set; }

    /// <summary>
    /// Non-conflict remote upload exception when the local cache write succeeded but uploading
    /// to remote storage failed.
    /// </summary>
    public Exception RemoteSaveException { get; private set; }

    /// <summary>
    /// True when a cancellable sync merge save was interrupted before writing to storage.
    /// </summary>
    public bool WasInterrupted { get; private set; }

    private Java.Lang.Thread _workerThread;

    public SaveDb(IKp2aApp app, Database db, OnOperationFinishedHandler operationFinishedHandler, bool dontSave, IDatabaseModificationWatcher modificationWatcher)
        : base(app, operationFinishedHandler)
    {
      _db = db;
      _app = app;
      _dontSave = dontSave;
      _modificationWatcher = modificationWatcher ?? new NullDatabaseModificationWatcher();
    }

    /// <summary>
    /// Constructor for sync
    /// </summary>
    /// <param name="app"></param>
    /// <param name="operationFinishedHandler"></param>
    /// <param name="dontSave"></param>
    /// <param name="streamForOrigFile">Stream for reading the data from the (changed) original location</param>
    public SaveDb(IKp2aApp app, OnOperationFinishedHandler operationFinishedHandler, Database db, bool dontSave, Stream streamForOrigFile, IDatabaseModificationWatcher modificationWatcher = null)
        : base(app, operationFinishedHandler)
    {
      _modificationWatcher = modificationWatcher ?? new NullDatabaseModificationWatcher();
      _db = db;
      _app = app;
      _dontSave = dontSave;
      _streamForOrigFile = streamForOrigFile;
      SyncInBackground = _app.SyncInBackgroundPreference;

    }

    public SaveDb(IKp2aApp app, Database db, OnOperationFinishedHandler operationFinishedHandler, IDatabaseModificationWatcher modificationWatcher = null)
        : base(app, operationFinishedHandler)
    {

      _modificationWatcher = modificationWatcher ?? new NullDatabaseModificationWatcher();
      _app = app;
      _db = db;
      _dontSave = false;
      SyncInBackground = _app.SyncInBackgroundPreference;
    }

    /// <summary>
    /// Constructor for saving an isolated snapshot in the background while keeping the live open
    /// database updated with saved file hashes and any merged remote changes.
    /// </summary>
    public SaveDb(IKp2aApp app, Database snapshotDb, Database liveDb, OnOperationFinishedHandler operationFinishedHandler, IDatabaseModificationWatcher modificationWatcher = null)
        : this(app, snapshotDb, operationFinishedHandler, modificationWatcher)
    {
      _liveDb = liveDb;
    }

    public bool ShowDatabaseIocInStatus { get; set; }

    private bool _mergedIntoLiveDb;

    public override IEnumerable<IOConnectionInfo> TargetDatabaseIocs =>
        _db?.Ioc != null ? [_db.Ioc] : Array.Empty<IOConnectionInfo>();

    public override bool RunsSaveInBackground => !_dontSave && _streamForOrigFile == null && _db?.CanSaveInBackground == true;

    public override void RunInBackgroundSave(IKp2aApp app)
    {
      if (_dontSave)
      {
        Finish(true);
        return;
      }

      if (_db == null || !app.OpenDatabases.Contains(_db))
      {
        Finish(false, "Cannot save changes. Database is no longer open.");
        return;
      }

      if (!_db.CanWrite)
      {
        Finish(false, "Cannot save changes. File is read-only!");
        return;
      }

      app.ScheduleBackgroundSave(_db, ShowDatabaseIocInStatus);
      Finish(true);
    }

    public override void Run()
    {

      if (!_dontSave)
      {
        try
        {
          if (_db.CanWrite == false)
          {
            //this should only happen if there is a problem in the UI so that the user sees an edit interface.
            Finish(false, "Cannot save changes. File is read-only!");
            return;
          }

          string message = _app.GetResourceString(UiStringKey.saving_database);

          if (ShowDatabaseIocInStatus)
            message += " (" + _app.GetFileStorage(_db.Ioc).GetDisplayName(_db.Ioc) + ")";

          if (!DoNotSetStatusLoggerMessage)
          {
            StatusLogger.UpdateMessage(message);
          }

          IOConnectionInfo ioc = _db.Ioc;
          IFileStorage fileStorage = _app.GetFileStorage(ioc);

          if (SyncInBackground && fileStorage is IOfflineSwitchable offlineSwitchable)
          {
            offlineSwitchable.IsOffline = true;
            //no warning. We'll trigger a sync later.
            offlineSwitchable.TriggerWarningWhenFallingBackToCache = false;
            offlineSwitchable.WarnWhenSaveToRemoteFails = false;
            requiresSubsequentSync = true;

          }


          if (_streamForOrigFile == null)
          {
            if ((!_app.GetBooleanPreference(PreferenceKey.CheckForFileChangesOnSave))
                || (_db.KpDatabase.HashOfFileOnDisk == null)) //first time saving
            {
              PerformSaveWithoutCheck(fileStorage, ioc);
              FinishWithSuccess();
              return;
            }
          }

          bool hasStreamForOrigFile = (_streamForOrigFile != null);
          bool hasChangeFast = hasStreamForOrigFile ||
                               fileStorage.CheckForFileChangeFast(ioc, _db.LastFileVersion);  //first try to use the fast change detection;
          bool hasHashChanged = !requiresSubsequentSync && (
              hasChangeFast ||
                                (FileHashChanged(ioc, _db.KpDatabase.HashOfFileOnDisk) ==
                                 FileHashChange.Changed)); //if that fails, hash the file and compare:

          if (hasHashChanged)
          {
            Kp2aLog.Log("Conflict. " + hasStreamForOrigFile + " " + hasChangeFast + " " + hasHashChanged);
            if (_streamForOrigFile is MemoryStream origFile)
              _origFileHash = CalculateHash(origFile);

            //A synchronization always merges. It may run in the background, and overwriting would lose the other changes.
            bool alwaysMerge = hasStreamForOrigFile || (PreferenceManager.GetDefaultSharedPreferences(Application.Context)
                .GetBoolean("AlwaysMergeOnConflict", false));

            if (alwaysMerge)
            {
              MergeAndFinish(fileStorage, ioc);
            }
            else if (!_app.OpenDatabases.Any(db => db.Ioc.IsSameFileAs(ioc)))
            {
              // Never show a conflict prompt on the lock screen: preserve changes cleanly after lock.
              KeepChangesAfterLock(fileStorage, ioc);
              SavedAfterLock = true;
              Finish(true);
            }
            else
            {


              //ask user...
              int promptHandled = 0;
              _app.AskYesNoCancel(UiStringKey.TitleSyncQuestion, UiStringKey.MessageSyncQuestion,
                  UiStringKey.YesSynchronize,
                  UiStringKey.NoOverwrite,
                  //yes = sync
                  (sender, args) =>
                  {
                    if (System.Threading.Interlocked.Exchange(ref promptHandled, 1) != 0)
                      return;
                    Action runHandler = () => { MergeAndFinish(fileStorage, ioc); };
                    RunInWorkerThread(runHandler);
                  },
                  //no = overwrite
                  (sender, args) =>
                  {
                    if (System.Threading.Interlocked.Exchange(ref promptHandled, 1) != 0)
                      return;
                    bool isLocked = !_app.OpenDatabases.Any(db => db.Ioc.IsSameFileAs(ioc));
                    RunInWorkerThread(() =>
                                      {
                                        if (isLocked)
                                        {
                                          KeepChangesAfterLock(fileStorage, ioc);
                                          SavedAfterLock = true;
                                          Finish(true);
                                        }
                                        else
                                        {
                                          PerformSaveWithoutCheck(fileStorage, ioc);
                                          FinishWithSuccess();
                                        }
                                      });
                  },
                  //cancel 
                  (sender, args) =>
                  {
                    if (System.Threading.Interlocked.Exchange(ref promptHandled, 1) != 0)
                      return;
                    //also called if the app is locked completely before the user answers
                    bool isLocked = !_app.OpenDatabases.Any(db => db.Ioc.IsSameFileAs(ioc));
                    RunInWorkerThread(() =>
                    {
                      if (isLocked)
                      {
                        KeepChangesAfterLock(fileStorage, ioc);
                        SavedAfterLock = true;
                        Finish(true);
                      }
                      else
                      {
                        Finish(false, _app.GetResourceString(UiStringKey.saving_database_cancelled));
                      }
                    });
                  }
                  );
            }

          }
          else
          {
            PerformSaveWithoutCheck(fileStorage, ioc);
            FinishWithSuccess();
          }

        }
        catch (Exception e)
        {
          /* TODO KPDesktop:
           * catch(Exception exSave)
  {
      MessageService.ShowSaveWarning(pd.IOConnectionInfo, exSave, true);
      bSuccess = false;
  }
*/
          Kp2aLog.LogUnexpectedError(e);
          Finish(false, ExceptionUtil.GetErrorMessage(e));
          return;
        }
      }
      else
      {
        FinishWithSuccess();
      }

    }

    public bool SyncInBackground { get; set; }

    private void FinishWithSuccess()
    {
      //a synchronization which called us repeats itself
      if (RequiresSubsequentSync)
      {
        if (!DeferSubsequentSync)
        {
          Database syncTarget = _liveDb ?? _db;
          var syncTask = new SynchronizeCachedDatabase(_app, syncTarget, new ActionOnOperationFinished(_app,
              (success, message, context) =>
              {
                _app.OnSyncAfterSaveFinished(context, syncTarget, success, message);
              }), new BackgroundDatabaseModificationLocker(_app)
          );
          OperationRunner.Instance.Run(_app, syncTask);
        }
      }
      else if (!OrigFileChangedDuringSave && !SavedAfterLock && RemoteSaveException == null && _streamForOrigFile == null)
      {
        (_liveDb ?? _db).LastSyncTime = DateTime.Now;
      }
      Finish(true);
    }

    private void MergeAndFinish(IFileStorage fileStorage, IOConnectionInfo ioc)
    {
      //note: when synced, the file might be downloaded once again from the server. Caching the data
      //in the hashing function would solve this but increases complexity. I currently assume the files are 
      //small.

      bool isCancellableSync = _streamForOrigFile != null;
      try
      {
        _modificationWatcher.BeforeModifyDatabases();
      }
      catch (Java.Lang.InterruptedException)
      {
        WasInterrupted = true;
        // leave without Finish()
        return;
      }


      try
      {
        MergeIn(fileStorage, ioc);
      }
      catch (InvalidCompositeKeyException) when (_streamForOrigFile == null && fileStorage is CachingFileStorage)
      {
        //Another device changed the master key. Save to the cache only, the synchronization afterwards asks for the key.
        var cachingFileStorage = (CachingFileStorage)fileStorage;
        cachingFileStorage.IsOffline = true;
        cachingFileStorage.WarnWhenSaveToRemoteFails = false;
        _origFileHash = null;
        requiresSubsequentSync = true;
      }
      finally
      {
        _modificationWatcher.AfterModifyDatabases();

      }

      if (isCancellableSync && Java.Lang.Thread.Interrupted())
      {
        WasInterrupted = true;
        if (_liveDb == null || ReferenceEquals(_liveDb, _db))
        {
          new Handler(Looper.MainLooper).Post(() =>
          {
            _db.UpdateGlobals();
          });
        }
        // leave without Finish() or remote upload; local merged state remains in memory
        return;
      }

      PerformSaveWithoutCheck(fileStorage, ioc);
      if (_liveDb == null || ReferenceEquals(_liveDb, _db))
      {
        new Handler(Looper.MainLooper).Post(() =>
        {
          _db.UpdateGlobals();
        });
      }

      FinishWithSuccess();
    }


    private void RunInWorkerThread(Action runHandler)
    {
      try
      {
        _workerThread = new Java.Lang.Thread(() =>
            {
              try
              {
                runHandler();
              }
              catch (Exception e)
              {
                Kp2aLog.LogUnexpectedError(e);
                Kp2aLog.Log("Error in worker thread of SaveDb: " + ExceptionUtil.GetErrorMessage(e));
                Finish(false, ExceptionUtil.GetErrorMessage(e));
              }

            });
        _workerThread.Start();
      }
      catch (Exception e)
      {
        Kp2aLog.LogUnexpectedError(e);
        Kp2aLog.Log("Error starting worker thread of SaveDb: " + e);
        Finish(false, ExceptionUtil.GetErrorMessage(e));
      }

    }

    public void JoinWorkerThread()
    {
      if (_workerThread != null)
        _workerThread.Join();
    }

    private void MergeIn(IFileStorage fileStorage, IOConnectionInfo ioc)
    {
      StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.SynchronizingDatabase));

      var stream = new MemoryStream();
      using (var origFile = GetStreamForBaseFile(fileStorage, ioc))
      {
        origFile.CopyTo(stream);
      }
      byte[] remoteBytes = stream.ToArray();
      _origFileHash = MemUtil.ByteArrayToHexString(SHA256.HashData(remoteBytes));

      _db.MergeOtherVersion(new MemoryStream(remoteBytes));
      MergedOtherVersion = true;

      // When saving a snapshot in the background, also merge the other version's changes into
      // the still-open live database so subsequent edits include them and the UI stays current.
      if (_liveDb != null && !ReferenceEquals(_liveDb, _db) && _app.OpenDatabases.Contains(_liveDb))
      {
        _mergedIntoLiveDb = MergeIntoLiveDatabase(_liveDb, remoteBytes);
      }
    }

    private bool MergeIntoLiveDatabase(Database liveDb, byte[] remoteBytes)
    {
      bool writeLockAcquired = false;
      while (_app.OpenDatabases.Contains(liveDb))
      {
        if (_app.DatabasesBackgroundModificationLock.TryEnterWriteLock(TimeSpan.FromMilliseconds(100)))
        {
          writeLockAcquired = true;
          break;
        }
      }

      if (!writeLockAcquired)
        return false;

      try
      {
        if (!_app.OpenDatabases.Contains(liveDb))
          return false;
        liveDb.MergeOtherVersion(new MemoryStream(remoteBytes));
      }
      finally
      {
        _app.DatabasesBackgroundModificationLock.ExitWriteLock();
      }

      new Handler(Looper.MainLooper).Post(() =>
      {
        if (_app.OpenDatabases.Contains(liveDb))
        {
          liveDb.UpdateGlobals();
          _app.MarkAllGroupsAsDirty();
        }
      });
      return true;
    }

    private Stream GetStreamForBaseFile(IFileStorage fileStorage, IOConnectionInfo ioc)
    {
      //if we have the original file already available: use it
      if (_streamForOrigFile != null)
        return _streamForOrigFile;

      //if the file storage caches, it might return the local data in case of a conflict. This would result in data loss
      // so we need to ensure we get the data from remote (only if the remote file is available. if not, we won't overwrite anything)
      CachingFileStorage cachingFileStorage = fileStorage as CachingFileStorage;
      if (cachingFileStorage != null)
      {
        return cachingFileStorage.OpenRemoteForReadIfAvailable(ioc);
      }
      return fileStorage.OpenFileForRead(ioc);
    }

    /// <summary>
    /// The changes are only in memory, and the database is closed already.
    /// </summary>
    private void KeepChangesAfterLock(IFileStorage fileStorage, IOConnectionInfo ioc)
    {
      if (fileStorage is CachingFileStorage cachingFileStorage)
      {
        //the synchronization after the next unlock merges them
        cachingFileStorage.KeepUnmergedCopy(ioc, stream => _db.DatabaseFormat.Save(_db.KpDatabase, stream));
        return;
      }
      //without a cache, merging is the only answer that loses nothing
      MergeIn(fileStorage, ioc);
      PerformSaveWithoutCheck(fileStorage, ioc);
    }

    private void PerformSaveWithoutCheck(IFileStorage fileStorage, IOConnectionInfo ioc)
    {
      StatusLogger.UpdateSubMessage("");
      CachingFileStorage cachingFileStorage = fileStorage as CachingFileStorage;
      if (_origFileHash != null)
        cachingFileStorage?.SetKnownRemoteVersion(_origFileHash);
      if (_streamForOrigFile != null && cachingFileStorage != null)
        cachingFileStorage.WarnWhenSaveToRemoteFails = false;
      _db.SaveData(fileStorage);
      OrigFileChangedDuringSave = cachingFileStorage?.SourceFileChangedBeforeWrite == true;
      RemoteSaveException = cachingFileStorage?.LastRemoteSaveException;
      _db.LastFileVersion = fileStorage.GetCurrentFileVersionFast(ioc);
      if (_liveDb != null && !ReferenceEquals(_liveDb, _db) && (!MergedOtherVersion || _mergedIntoLiveDb))
      {
        _liveDb.ApplySavedStateFrom(_db);
      }
    }

    private static string CalculateHash(MemoryStream stream)
    {
      return MemUtil.ByteArrayToHexString(SHA256.HashData(stream.ToArray()));
    }

    public byte[] HashOriginalFile(IOConnectionInfo iocFile)
    {
      if (iocFile == null) { Debug.Assert(false); return null; } // Assert only

      Stream sIn;
      try
      {
        IFileStorage fileStorage = _app.GetFileStorage(iocFile);
        CachingFileStorage cachingFileStorage = fileStorage as CachingFileStorage;
        if (cachingFileStorage != null)
        {
          string hash;
          cachingFileStorage.GetRemoteDataAndHash(iocFile, out hash);
          _origFileHash = hash;
          return MemUtil.HexStringToByteArray(hash);
        }
        else
        {
          sIn = fileStorage.OpenFileForRead(iocFile);
        }

        if (sIn == null) throw new FileNotFoundException();
      }
      catch (Exception) { return null; }

      byte[] pbHash;
      try
      {
        SHA256Managed sha256 = new SHA256Managed();
        pbHash = sha256.ComputeHash(sIn);
      }
      catch (Exception) { Debug.Assert(false); sIn.Close(); return null; }

      sIn.Close();
      return pbHash;
    }

    enum FileHashChange
    {
      Equal,
      Changed,
      FileNotAvailable
    }

    private FileHashChange FileHashChanged(IOConnectionInfo ioc, byte[] hashOfFileOnDisk)
    {
      StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.CheckingTargetFileForChanges));
      byte[] fileHash = HashOriginalFile(ioc);
      if (fileHash == null)
        return FileHashChange.FileNotAvailable;
      return MemUtil.ArraysEqual(fileHash, hashOfFileOnDisk) ? FileHashChange.Equal : FileHashChange.Changed;
    }


  }

}

