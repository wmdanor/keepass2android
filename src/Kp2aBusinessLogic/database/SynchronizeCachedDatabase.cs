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
using System.Collections.Generic;
using System.IO;
using System.Text;
using Android.App;
using Android.Content;
using Android.OS;
using KeePassLib.Serialization;
using keepass2android.Io;
using KeePass.Util;
using Group.Pals.Android.Lib.UI.Filechooser.Utils;
using KeePassLib;
using KeePassLib.Keys;

namespace keepass2android
{
  public class SynchronizeCachedDatabase : OperationWithFinishHandler
  {
    private readonly IKp2aApp _app;
    private IDatabaseModificationWatcher _modificationWatcher;
    private readonly Database _database;

    //how often we start again if another device changes the source file while we are synchronizing
    private const int MaxRetries = 3;
    //a device which can't replace the file in one step makes it disappear for a moment
    private static readonly TimeSpan MissingFileRetryDelay = TimeSpan.FromSeconds(3);

    //the user does not want to enter the old password now
    private bool _keepUnmergedCopy;

    public SynchronizeCachedDatabase(IKp2aApp app, Database database, OnOperationFinishedHandler operationFinishedHandler, IDatabaseModificationWatcher modificationWatcher)
        : base(app, operationFinishedHandler)
    {
      _app = app;
      _database = database;
      _modificationWatcher = modificationWatcher;
    }

    public override void Run()
    {
      Run(MaxRetries);
    }

    private void Run(int retriesLeft)
    {
      try
      {
        _database.SynchronizationRunning = true;
        IOConnectionInfo ioc = _database.Ioc;
        IFileStorage fileStorage = _app.GetFileStorage(ioc);
        if (!(fileStorage is CachingFileStorage))
        {
          throw new Exception("Cannot sync a non-cached database!");
        }

        StatusLogger.UpdateMessage(UiStringKey.SynchronizingCachedDatabase);
        CachingFileStorage cachingFileStorage = (CachingFileStorage)fileStorage;

        string unmergedCopy = _keepUnmergedCopy ? null : cachingFileStorage.GetUnmergedCopy(ioc);
        if (unmergedCopy != null && !MergeUnmergedCopy(unmergedCopy, ioc, retriesLeft))
          return;

        //download file from remote location and calculate hash:
        StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.DownloadingRemoteFile));
        string hash;

        MemoryStream remoteData;
        try
        {
          remoteData = GetRemoteDataAndHash(cachingFileStorage, ioc, out hash);
          Kp2aLog.Log("Checking for file change. Current hash = " + hash);
        }
        catch (FileNotFoundException)
        {
          Kp2aLog.Log("Checking for file change: file not found");
          AskToRestoreRemoteFile(cachingFileStorage, ioc, retriesLeft);
          return;
        }

        //check if remote file was modified:
        var baseVersionHash = cachingFileStorage.GetBaseVersionHash(ioc);
        Kp2aLog.Log("Checking for file change. baseVersionHash = " + baseVersionHash);
        if (baseVersionHash != hash)
        {
          //remote file is modified
          bool hasOwnChanges = cachingFileStorage.HasLocalChanges(ioc) || cachingFileStorage.HasOwnVersion(ioc);
          bool containsOwnVersion;
          try
          {
            containsOwnVersion = _database.IsContainedIn(new MemoryStream(remoteData.ToArray()));
            Kp2aLog.Log("Source file contains the version of this device: " + containsOwnVersion);
          }
          catch (InvalidCompositeKeyException)
          {
            //only this device could have changed the master password later, and then it has its own version
            AskForChangedMasterPassword(remoteData.ToArray(),
                hasOwnChanges ? AdoptMasterKey.UnlessOlder : AdoptMasterKey.Always, retriesLeft, "");
            return;
          }

          if (cachingFileStorage.HasLocalChanges(ioc)
              || (cachingFileStorage.HasOwnVersion(ioc) && !containsOwnVersion))
          {
            //conflict! need to merge
            //This includes that another device replaced our last upload without having seen it.
            SaveDb _saveDb = null;
            _saveDb = new SaveDb(_app, new ActionOnOperationFinished(_app,
                (success, result, activity) =>
                {
                  if (!success)
                  {
                    _database.SynchronizationRunning = false;
                    Finish(false, result);
                  }
                  else if (_saveDb.OrigFileChangedDuringSave)
                  {
                    RunInWorkerThread(() => Retry(retriesLeft));
                  }
                  else
                  {
                    Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
                  }
                }), _database, false, remoteData, _modificationWatcher);
            _saveDb.SetStatusLogger(StatusLogger);
            _saveDb.DoNotSetStatusLoggerMessage = true; //Keep "sync db" as main message
            _saveDb.SyncInBackground = false;
            _saveDb.Run();

            _database.UpdateGlobals();

            _app.MarkAllGroupsAsDirty();
          }
          else
          {
            //only the remote file was modified -> reload database.
            byte[] remoteBytes = remoteData.ToArray();
            string localHash = cachingFileStorage.GetLocalVersionHash(ioc);
            var onFinished = new ActionOnOperationFinished(_app, (success, result, activity) =>
            {
              if (!success)
              {
                _database.SynchronizationRunning = false;
                Finish(false, result);
              }
              else
              {
                //keep the cache if something was saved in the meantime. The next synchronization merges it.
                if (cachingFileStorage.GetLocalVersionHash(ioc) == localHash)
                  cachingFileStorage.SeedLocalCache(ioc, remoteBytes);
                new Handler(Looper.MainLooper).Post(() =>
                            {
                              _database.UpdateGlobals();

                              _app.MarkAllGroupsAsDirty();
                              Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
                            });
                _database.LastSyncTime = DateTime.Now;

              }
            });
            //remoteData comes from the source file, so no further sync is required afterwards
            var _loadDb = new LoadDb(_app, ioc,
                Task.FromResult(new PreloadedDatabaseData { Data = remoteData, RequiresSubsequentSync = false }),
                _database.KpDatabase.MasterKey, null, onFinished, true, false, _modificationWatcher);
            _loadDb.SetStatusLogger(StatusLogger);
            _loadDb.DoNotSetStatusLoggerMessage = true; //Keep "sync db" as main message
            _loadDb.Run();

          }
        }
        else
        {
          //remote file is unmodified

          if (cachingFileStorage.HasLocalChanges(ioc))
          {
            //but we have local changes -> upload:
            StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.UploadingFile));
            try
            {
              cachingFileStorage.UpdateRemoteFile(ioc,
                  _app.GetBooleanPreference(PreferenceKey.UseFileTransactions), hash);
            }
            catch (SourceFileChangedException)
            {
              Retry(retriesLeft);
              return;
            }
            StatusLogger.UpdateSubMessage("");
            _database.LastSyncTime = DateTime.Now;
            Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
          }
          else
          {
            _database.LastSyncTime = DateTime.Now;
            //files are in sync: just set the result
            Finish(true, _app.GetResourceString(UiStringKey.FilesInSync));
          }
        }
      }
      catch (Java.Lang.InterruptedException e)
      {
        _database.SynchronizationRunning = false;
        Kp2aLog.LogUnexpectedError(e);
        //no Finish()
      }
      catch (Java.IO.InterruptedIOException e)
      {
        _database.SynchronizationRunning = false;
        Kp2aLog.LogUnexpectedError(e);
        //no Finish()
      }
      catch (Exception e)
      {
        _database.SynchronizationRunning = false;
        Kp2aLog.LogUnexpectedError(e);
        Finish(false, ExceptionUtil.GetErrorMessage(e));
      }

    }

    /// <summary>
    /// Adds the changes of this device which were set aside when the database was opened with a master password that
    /// was changed on another device.
    /// </summary>
    /// <returns>false if the user has to enter the old password. The synchronization continues afterwards.</returns>
    private bool MergeUnmergedCopy(string path, IOConnectionInfo ioc, int retriesLeft)
    {
      byte[] copy = File.ReadAllBytes(path);
      bool changed;
      _modificationWatcher?.BeforeModifyDatabases();
      try
      {
        changed = _database.MergeOtherVersion(new MemoryStream(copy));
      }
      catch (InvalidCompositeKeyException)
      {
        AskForOldMasterPassword(path, copy, retriesLeft, "");
        return false;
      }
      finally
      {
        _modificationWatcher?.AfterModifyDatabases();
      }

      if (changed)
      {
        //only to the cache, like a change which was made offline. The synchronization uploads or merges it.
        var offlineStorage = (CachingFileStorage)_app.GetFileStorage(ioc);
        offlineStorage.IsOffline = true;
        offlineStorage.WarnWhenSaveToRemoteFails = false;
        _database.SaveData(offlineStorage);
        new Handler(Looper.MainLooper).Post(() =>
        {
          _database.UpdateGlobals();
          _app.MarkAllGroupsAsDirty();
        });
      }
      File.Delete(path);
      return true;
    }

    private void AskForOldMasterPassword(string path, byte[] copy, int retriesLeft, string hint)
    {
      _app.AskPassword(UiStringKey.old_master_password_title,
          hint + _app.GetResourceString(UiStringKey.old_master_password_message),
          password => ContinueInWorkerThread(() =>
          {
            if (_database.TryPasswordOfOtherVersion(password, copy, AdoptMasterKey.Never))
              Run(retriesLeft);
            else
              AskForOldMasterPassword(path, copy, retriesLeft, WrongPasswordHint);
          }),
          UiStringKey.old_master_password_discard,
          () => ContinueInWorkerThread(() =>
          {
            File.Delete(path);
            Run(retriesLeft);
          }),
          () => ContinueInWorkerThread(() =>
          {
            //asks again the next time
            _keepUnmergedCopy = true;
            Run(retriesLeft);
          }));
    }

    private void AskForChangedMasterPassword(byte[] remoteData, AdoptMasterKey adopt, int retriesLeft, string hint)
    {
      _app.AskPassword(UiStringKey.master_password_changed_title,
          hint + _app.GetResourceString(UiStringKey.master_password_changed_message),
          password => ContinueInWorkerThread(() =>
          {
            if (_database.TryPasswordOfOtherVersion(password, remoteData, adopt))
              Run(retriesLeft);
            else
              AskForChangedMasterPassword(remoteData, adopt, retriesLeft, WrongPasswordHint);
          }),
          null, null,
          () => ContinueInWorkerThread(() =>
          {
            _database.SynchronizationRunning = false;
            Finish(false, _app.GetResourceString(UiStringKey.master_password_changed_not_synchronized));
          }));
    }

    private string WrongPasswordHint => _app.GetResourceString(UiStringKey.other_master_password_wrong) + "\n\n";

    /// <summary>
    /// Continues after the user answered. The database may have been closed in the meantime.
    /// </summary>
    private void ContinueInWorkerThread(Action action)
    {
      RunInWorkerThread(() =>
      {
        if (_app.OpenDatabases.Contains(_database))
        {
          action();
          return;
        }
        _database.SynchronizationRunning = false;
        Finish(false);
      });
    }

    private static MemoryStream GetRemoteDataAndHash(CachingFileStorage cachingFileStorage, IOConnectionInfo ioc, out string hash)
    {
      try
      {
        return cachingFileStorage.GetRemoteDataAndHash(ioc, out hash);
      }
      catch (FileNotFoundException)
      {
        Kp2aLog.Log("Source file not found, checking again.");
        Java.Lang.Thread.Sleep((long)MissingFileRetryDelay.TotalMilliseconds);
        return cachingFileStorage.GetRemoteDataAndHash(ioc, out hash);
      }
    }

    /// <summary>
    /// Starts again after another device changed the source file. Nothing was uploaded then.
    /// </summary>
    private void Retry(int retriesLeft)
    {
      Kp2aLog.Log("Source file changed during synchronization. Retries left: " + retriesLeft);
      if (retriesLeft > 0)
      {
        Run(retriesLeft - 1);
        return;
      }
      _database.SynchronizationRunning = false;
      Finish(false, _app.GetResourceString(UiStringKey.source_file_keeps_changing));
    }

    private void AskToRestoreRemoteFile(CachingFileStorage cachingFileStorage, IOConnectionInfo ioc, int retriesLeft)
    {
      _app.AskYesNoCancel(UiStringKey.source_file_missing_title, UiStringKey.source_file_missing_message,
          UiStringKey.source_file_missing_restore,
          UiStringKey.no,
          (sender, args) => RunInWorkerThread(() =>
          {
            StatusLogger.UpdateSubMessage(_app.GetResourceString(UiStringKey.RestoringRemoteFile));
            try
            {
              cachingFileStorage.UpdateRemoteFile(ioc,
                  _app.GetBooleanPreference(PreferenceKey.UseFileTransactions), IConditionalReplace.NoFile);
            }
            catch (SourceFileChangedException)
            {
              //the file is back
              Retry(retriesLeft);
              return;
            }
            _database.LastSyncTime = DateTime.Now;
            Finish(true, _app.GetResourceString(UiStringKey.SynchronizedDatabaseSuccessfully));
          }),
          (sender, args) =>
          {
            _database.SynchronizationRunning = false;
            Finish(false, _app.GetResourceString(UiStringKey.source_file_missing_not_restored));
          },
          null);
    }

    private void RunInWorkerThread(Action action)
    {
      new Java.Lang.Thread(() =>
      {
        try
        {
          action();
        }
        catch (Exception e)
        {
          _database.SynchronizationRunning = false;
          Kp2aLog.LogUnexpectedError(e);
          Finish(false, ExceptionUtil.GetErrorMessage(e));
        }
      }).Start();
    }

  }
}
