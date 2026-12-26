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
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Android.App;
using Android.OS;
using KeePass.Util;
using keepass2android.database.edit;
using keepass2android.Io;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Serialization;

namespace keepass2android
{
  /// <summary>
  /// Database contents which were loaded before the password was entered, together with the
  /// information whether they actually came from the source file. If the source file could not be
  /// reached, the preloaded data is cache content and a synchronization is still pending - which
  /// the preloading itself cannot do because the database is not open yet.
  /// </summary>
  public class PreloadedDatabaseData
  {
    public MemoryStream Data { get; set; }
    public bool RequiresSubsequentSync { get; set; }
  }

  public class LoadDb : OperationWithFinishHandler
  {
    private readonly IOConnectionInfo _ioc;
    private readonly Task<PreloadedDatabaseData> _databaseData;
    private readonly CompositeKey _compositeKey;
    private readonly string? _keyfileOrProvider;
    private readonly IKp2aApp _app;
    private readonly bool _rememberKeyfile;
    IDatabaseFormat _format;

    public bool DoNotSetStatusLoggerMessage = false;


    public LoadDb(IKp2aApp app, IOConnectionInfo ioc, Task<PreloadedDatabaseData> databaseData, CompositeKey compositeKey,
        string keyfileOrProvider, OnOperationFinishedHandler operationFinishedHandler,
        bool updateLastUsageTimestamp, bool makeCurrent, IDatabaseModificationWatcher modificationWatcher = null) : base(app, operationFinishedHandler)
    {
      _modificationWatcher = modificationWatcher ?? new NullDatabaseModificationWatcher();
      _app = app;
      _ioc = ioc;
      _databaseData = databaseData;
      _compositeKey = compositeKey;
      _keyfileOrProvider = keyfileOrProvider;
      _updateLastUsageTimestamp = updateLastUsageTimestamp;
      _makeCurrent = makeCurrent;
      _rememberKeyfile = app.GetBooleanPreference(PreferenceKey.remember_keyfile);
    }

    protected bool success = false;
    private bool _updateLastUsageTimestamp;
    private readonly bool _makeCurrent;
    private readonly IDatabaseModificationWatcher _modificationWatcher;

    public override void Run()
    {
      try
      {
        try
        {
          //make sure the file data is stored in the recent files list even if loading fails
          SaveFileData(_ioc, _keyfileOrProvider);

          // If a non-blocking save was still writing to storage when the user locked and
          // immediately unlocked again, wait for it to finish before reading the file/cache.
          if (!ReplaceOpenDatabaseOnly)
          {
            _app.WaitForPendingSaves(_ioc);
          }


          var fileStorage = _app.GetFileStorage(_ioc);

          RequiresSubsequentSync = false;


          if (!DoNotSetStatusLoggerMessage)
          {
            StatusLogger.UpdateMessage(UiStringKey.loading_database);
          }

          //get the stream data into a single stream variable (databaseStream) regardless whether its preloaded or not:
          PreloadedDatabaseData? preloadedData = _databaseData?.Result;
          MemoryStream databaseStream;
          if (preloadedData?.Data != null)
          {
            //The stream has been loaded already. That doesn't mean we're in sync: if the source file
            //couldn't be reached, the preloading fell back to the cache, and then we still have to
            //trigger a sync later on - nothing else would, until the user modifies an entry.
            RequiresSubsequentSync = preloadedData.RequiresSubsequentSync;
            databaseStream = preloadedData.Data;
          }
          else
          {
            if (_app.SyncInBackgroundPreference && fileStorage is CachingFileStorage cachingFileStorage &&
                cachingFileStorage.IsCached(_ioc))
            {
              cachingFileStorage.IsOffline = true;
              //no warning. We'll trigger a sync later.
              cachingFileStorage.TriggerWarningWhenFallingBackToCache = false;
              RequiresSubsequentSync = true;

            }
            using (Stream s = fileStorage.OpenFileForRead(_ioc))
            {
              databaseStream = new MemoryStream();
              s.CopyTo(databaseStream);
              databaseStream.Seek(0, SeekOrigin.Begin);
            }
            if (fileStorage is CachingFileStorage { CacheDiffersFromRemoteAfterLastRead: true })
              RequiresSubsequentSync = true;
          }

          if (!StatusLogger.ContinueWork())
          {
            return;
          }

          //ok, try to load the database. Let's start with Kdbx format and retry later if that is the wrong guess:
          _format = new KdbxDatabaseFormat(KdbxDatabaseFormat.GetFormatToUse(fileStorage.GetFileExtension(_ioc)));
          try
          {
            TryLoad(databaseStream);
          }
          catch (InvalidCompositeKeyException) when (RequiresSubsequentSync)
          {
            //the cached version may have an old master key because the key was changed on another device
            if (!TryLoadSourceFile(databaseStream.ToArray()))
              throw;
          }

          success = true;
        }
        catch (Exception e)
        {
          this.Exception = e;
          throw;
        }
      }
      catch (KeyFileException)
      {
        Kp2aLog.Log("KeyFileException");
        Finish(false, /*TODO Localize: use Keepass error text KPRes.KeyFileError (including "or invalid format")*/
               _app.GetResourceString(UiStringKey.keyfile_does_not_exist), false, Exception);
      }
      catch (AggregateException e)
      {
        string message = ExceptionUtil.GetErrorMessage(e);
        foreach (var innerException in e.InnerExceptions)
        {
          message = ExceptionUtil.GetErrorMessage(innerException);
          // Override the message shown with the last (hopefully most recent) inner exception
          Kp2aLog.LogUnexpectedError(innerException);
        }
        Finish(false, _app.GetResourceString(UiStringKey.ErrorOcurred) + " " + message, false, Exception);
        return;
      }
      catch (DuplicateUuidsException e)
      {
        Kp2aLog.Log(e.ToString());
        Finish(false, _app.GetResourceString(UiStringKey.DuplicateUuidsError) + " " + ExceptionUtil.GetErrorMessage(e) + _app.GetResourceString(UiStringKey.DuplicateUuidsErrorAdditional), false, Exception);
        return;
      }
      catch (Java.Lang.InterruptedException)
      {
        Kp2aLog.Log("Load interrupted");
        //close without Finish()
        return;
      }
      catch (Exception e)
      {
        if (!(e is InvalidCompositeKeyException))
          Kp2aLog.LogUnexpectedError(e);
        Finish(false, _app.GetResourceString(UiStringKey.ErrorOcurred) + " " + (ExceptionUtil.GetErrorMessage(e) ?? (e is FileNotFoundException ? _app.GetResourceString(UiStringKey.FileNotFound) : "")), false, Exception);
        return;
      }


    }

    public bool RequiresSubsequentSync { get; set; } = false;

    /// <summary>
    /// When true (used by background sync reload), LoadDatabase only replaces an already-open
    /// database and refuses to re-open a database that was closed/locked concurrently.
    /// </summary>
    public bool ReplaceOpenDatabaseOnly { get; set; } = false;

    /// <summary>
    /// Holds the exception which was thrown during execution (if any)
    /// </summary>
    public Exception Exception { get; set; }

    /// <summary>
    /// Preloads database bytes before password entry, waiting for any pending background save
    /// so a quick lock-and-unlock never reads a stale cache/file version.
    /// </summary>
    public static PreloadedDatabaseData PreloadDatabaseFile(IKp2aApp app, IOConnectionInfo ioc)
    {
      app.WaitForPendingSaves(ioc);

      var fileStorage = app.GetFileStorage(ioc);

      //Preloading happens before the user even entered their password, so don't report problems with
      //the source file here: if it couldn't be read or written, we report RequiresSubsequentSync
      //below and the synchronization which is then started reports the error with proper context.
      if (fileStorage is IOfflineSwitchable switchable)
      {
        switchable.TriggerWarningWhenFallingBackToCache = false;
        switchable.WarnWhenSaveToRemoteFails = false;
      }

      //With "synchronize offline cache in background", the database should open immediately from the
      //cache instead of waiting for the source file.
      if (app.SyncInBackgroundPreference
          && fileStorage is CachingFileStorage cachingFileStorageForPreload
          && cachingFileStorageForPreload.IsCached(ioc))
      {
        cachingFileStorageForPreload.IsOffline = true;
      }

      MemoryStream memoryStream;
      using (Stream stream = fileStorage.OpenFileForRead(ioc))
      {
        memoryStream = new MemoryStream();
        stream.CopyTo(memoryStream);
        memoryStream.Seek(0, SeekOrigin.Begin);
      }

      //If cache and source file may differ, we need to synchronize. Nothing else would notice that,
      //so remember it and let LoadDb trigger a sync once the database is open.
      bool requiresSubsequentSync = (fileStorage as CachingFileStorage)?.CacheDiffersFromRemoteAfterLastRead == true;

      return new PreloadedDatabaseData { Data = memoryStream, RequiresSubsequentSync = requiresSubsequentSync };
    }

    /// <summary>
    /// Loads the source file instead of the cached version, which could not be opened with the entered key.
    /// </summary>
    /// <returns>false if the source file cannot be read or does not differ</returns>
    private bool TryLoadSourceFile(byte[] cachedData)
    {
      //a new object, because the one which read the cache may be switched to offline
      if (!(_app.GetFileStorage(_ioc) is CachingFileStorage storage) || !storage.IsCached(_ioc))
        return false;

      byte[] sourceData;
      try
      {
        sourceData = storage.GetRemoteDataAndHash(_ioc, out _).ToArray();
      }
      catch (Exception e)
      {
        Kp2aLog.Log("Could not read the source file: " + e.Message);
        return false;
      }
      if (sourceData.AsSpan().SequenceEqual(cachedData))
        return false;

      Kp2aLog.Log("Trying the entered key with the source file");
      _format = new KdbxDatabaseFormat(KdbxDatabaseFormat.GetFormatToUse(storage.GetFileExtension(_ioc)));
      TryLoad(new MemoryStream(sourceData), () => storage.ReplaceCacheAndKeepOwnVersion(_ioc, sourceData));
      return true;
    }

    Database TryLoad(MemoryStream databaseStream, Action beforeFinish = null)
    {
      Kp2aLog.Log("LoadDb: Copying database in memory");
      //create a copy of the stream so we can try again if we get an exception which indicates we should change parameters
      //This is not optimal in terms of (short-time) memory usage but is hard to avoid because the Keepass library closes streams also in case of errors.
      //Alternatives would involve increased traffic (if file is on remote) and slower loading times, so this seems to be the best choice.
      MemoryStream workingCopy = new MemoryStream();
      databaseStream.CopyTo(workingCopy);
      workingCopy.Seek(0, SeekOrigin.Begin);
      //reset stream if we need to reuse it later:
      databaseStream.Seek(0, SeekOrigin.Begin);
      if (!StatusLogger.ContinueWork())
      {
        throw new Java.Lang.InterruptedException();
      }

      //now let's go:
      try
      {
        Database newDb =
            _app.LoadDatabase(_ioc, workingCopy, _compositeKey, StatusLogger, _format, _makeCurrent, _modificationWatcher, ReplaceOpenDatabaseOnly);
        Kp2aLog.Log("LoadDB OK");
        try
        {
          beforeFinish?.Invoke();
        }
        catch (Exception)
        {
          _app.CloseDatabase(newDb);
          throw;
        }

        //nothing else would merge them until the next synchronization
        if ((_app.GetFileStorage(_ioc) as CachingFileStorage)?.GetUnmergedCopies(_ioc).Length > 0)
          RequiresSubsequentSync = true;

        Finish(true, _format.SuccessMessage);
        return newDb;
      }
      catch (OldFormatException)
      {
        _format = new KdbDatabaseFormat(_app);
        return TryLoad(databaseStream, beforeFinish);
      }
      catch (InvalidCompositeKeyException)
      {
        KcpPassword passwordKey = (KcpPassword)_compositeKey.GetUserKey(typeof(KcpPassword));

        if ((passwordKey != null) && (passwordKey.Password.ReadString() == "") && (_compositeKey.UserKeyCount > 1))
        {
          //if we don't get a password, we don't know whether this means "empty password" or "no password"
          //retry without password:
          _compositeKey.RemoveUserKey(passwordKey);
          //retry:
          return TryLoad(databaseStream, beforeFinish);
        }
        else throw;
      }

    }

    private void SaveFileData(IOConnectionInfo ioc, String keyfileOrProvider)
    {

      if (!_rememberKeyfile)
      {
        keyfileOrProvider = "";
      }
      _app.StoreOpenedFileAsRecent(ioc, keyfileOrProvider, _updateLastUsageTimestamp);
    }



  }

}

