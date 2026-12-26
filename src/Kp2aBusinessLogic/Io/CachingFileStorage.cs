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
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using KeePassLib.Cryptography;
using KeePassLib.Serialization;
using KeePassLib.Utility;

namespace keepass2android.Io
{
  /// <summary>
  /// Interface for classes which can handle certain Cache events on a higher level (e.g. by user interaction)
  /// </summary>
  public interface ICacheSupervisor
  {
    /// <summary>
    /// called when a save operation only updated the cache but not the remote file
    /// </summary>
    /// <param name="ioc">The file which we tried to write</param>
    /// <param name="ex">The exception why the remote file couldn't be updated</param>
    void CouldntSaveToRemote(IOConnectionInfo ioc, Exception ex);

    /// <summary>
    /// Called when only the local file could be opened during an open operation.
    /// </summary>
    void CouldntOpenFromRemote(IOConnectionInfo ioc, Exception ex);

    /// <summary>
    /// Called when the local file either didn't exist or was unmodified, so the remote file
    /// was loaded and the cache was updated during the load operation.
    /// </summary>
    void UpdatedCachedFileOnLoad(IOConnectionInfo ioc);

    /// <summary>
    /// Called when the remote file either didn't exist or was unmodified, so the local file
    /// was loaded and the remote file was updated during the load operation.
    /// </summary>
    void UpdatedRemoteFileOnLoad(IOConnectionInfo ioc);

    /// <summary>
    /// Called to notify the supervisor that the file described by ioc is opened from the cache because there's a conflict
    /// with local and remote changes
    /// </summary>
    /// <param name="ioc"></param>
    void NotifyOpenFromLocalDueToConflict(IOConnectionInfo ioc);

    /// <summary>
    /// Called when the load operation was performed and the remote file was identical with the local file
    /// </summary>
    void LoadedFromRemoteInSync(IOConnectionInfo ioc);
  }


  /// <summary>
  /// Implements the IFileStorage interface as a proxy: A base storage is used as a remote storage. Local files are used to cache the
  /// files on remote.
  /// </summary>
  public class CachingFileStorage : IFileStorage, IOfflineSwitchable, IPermissionRequestingFileStorage
  {

    protected readonly OfflineSwitchableFileStorage _cachedStorage;
    private readonly ICacheSupervisor _cacheSupervisor;
    private readonly string _legacyCacheDir;
    private readonly string _cacheDir;
    private string _knownRemoteVersion;

    /// <summary>
    /// Protects the cached files and their versions, which belong together. Each operation has its own storage object,
    /// so the lock is shared by all of them. Never hold it while accessing the source file.
    /// </summary>
    private static readonly object CacheLock = new object();

    public CachingFileStorage(IFileStorage cachedStorage, Context cacheDirContext, ICacheSupervisor cacheSupervisor)
    {
      _cachedStorage = new OfflineSwitchableFileStorage(cachedStorage);
      _cacheSupervisor = cacheSupervisor;
      _legacyCacheDir = cacheDirContext.CacheDir.Path + Java.IO.File.Separator + "OfflineCache" + Java.IO.File.Separator;
      if (!Directory.Exists(_legacyCacheDir))
        Directory.CreateDirectory(_legacyCacheDir);

      _cacheDir = IoUtil.GetInternalDirectory(cacheDirContext).Path + Java.IO.File.Separator + "OfflineCache" + Java.IO.File.Separator;
      if (!Directory.Exists(_cacheDir))
        Directory.CreateDirectory(_cacheDir);

    }

    public void ClearCache()
    {
      IoUtil.DeleteDir(new Java.IO.File(_legacyCacheDir), true);
      IoUtil.DeleteDir(new Java.IO.File(_cacheDir), true);
    }

    public IEnumerable<string> SupportedProtocols { get { return _cachedStorage.SupportedProtocols; } }

    public bool UserShouldBackup
    {
      get { return _cachedStorage.UserShouldBackup; }
    }

    public void DeleteFile(IOConnectionInfo ioc)
    {
      lock (CacheLock)
      {
        foreach (string unmergedCopy in GetUnmergedCopies(ioc))
          File.Delete(unmergedCopy);
        File.Delete(TemporaryCopyFilePath(ioc));
        File.Delete(TemporaryCacheFilePath(ioc));
        File.Delete(VersionFilePath(ioc));
        File.Delete(BaseVersionFilePath(ioc));
        File.Delete(OwnVersionFilePath(ioc));
        //the paths of the others depend on it
        File.Delete(CachedFilePath(ioc));
      }

      _cachedStorage.Delete(ioc);
    }

    private string CachedFilePath(IOConnectionInfo ioc)
    {
      SHA256Managed sha256 = new SHA256Managed();
      string iocAsHexString = MemUtil.ByteArrayToHexString(sha256.ComputeHash(Encoding.Unicode.GetBytes(ioc.Path.ToCharArray()))) + ".cache";
      if (File.Exists(_legacyCacheDir + iocAsHexString))
        return _legacyCacheDir + iocAsHexString;

      return _cacheDir + iocAsHexString;

    }

    /// <summary>
    /// Renames cached database files and sidecars (.cache, .version, .baseversion, .ownversion,
    /// .unmerged*, etc.) when a saved remote path is migrated (e.g. legacy unencoded SFTP URI
    /// to RFC 3986 percent-encoded form). Preserves offline edits and sync state.
    /// </summary>
    public static void MigrateCacheFilesForPathChange(
        string cacheDir,
        string legacyCacheDir,
        string oldPath,
        string newPath)
    {
      if (string.IsNullOrEmpty(oldPath) || string.IsNullOrEmpty(newPath)
          || string.Equals(oldPath, newPath, StringComparison.Ordinal))
      {
        return;
      }

      string oldPrefix = Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(oldPath))) + ".cache";
      string newPrefix = Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(newPath))) + ".cache";
      if (string.Equals(oldPrefix, newPrefix, StringComparison.Ordinal))
        return;

      lock (CacheLock)
      {
        foreach (string dir in new[] { cacheDir, legacyCacheDir })
        {
          if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir))
            continue;

          foreach (string file in Directory.EnumerateFiles(dir, oldPrefix + "*"))
          {
            string name = Path.GetFileName(file);
            if (!name.StartsWith(oldPrefix, StringComparison.Ordinal))
              continue;
            if (name.Length > oldPrefix.Length && name[oldPrefix.Length] != '.')
              continue;

            string dest = Path.Combine(dir, newPrefix + name.Substring(oldPrefix.Length));
            if (!File.Exists(dest))
              File.Move(file, dest);
          }
        }
      }
    }

    public bool IsCached(IOConnectionInfo ioc)
    {
      bool result;
      lock (CacheLock)
      {
        result = File.Exists(CachedFilePath(ioc))
            && File.Exists(VersionFilePath(ioc))
            && File.Exists(BaseVersionFilePath(ioc));
      }

      Kp2aLog.Log(GetDisplayName(ioc) + " isCached = " + result);

      return result;
    }

    public void Delete(IOConnectionInfo ioc)
    {
      _cachedStorage.Delete(ioc);
    }

    public bool CheckForFileChangeFast(IOConnectionInfo ioc, string previousFileVersion)
    {
      //see comment in GetCurrentFileVersionFast
      return false;
    }

    public string GetCurrentFileVersionFast(IOConnectionInfo ioc)
    {
      //fast file version checking is not supported by CachingFileStorage:
      //it's hard to return good versions in cases that the base source is offline
      //or after modifying the cache.
      //It's probably not relevant because fast file version checking is meant for local storage
      //which is not cached.
      return String.Empty;
    }

    private string VersionFilePath(IOConnectionInfo ioc)
    {
      return CachedFilePath(ioc) + ".version";
    }

    private string BaseVersionFilePath(IOConnectionInfo ioc)
    {
      return CachedFilePath(ioc) + ".baseversion";
    }

    /// <summary>
    /// Exists while the cache holds a version which was written by this device, even if it was uploaded: another
    /// device may have replaced it on the server without having seen it. It disappears as soon as the cache is
    /// filled from the source file again.
    /// </summary>
    private string OwnVersionFilePath(IOConnectionInfo ioc)
    {
      return CachedFilePath(ioc) + ".ownversion";
    }

    /// <summary>
    /// True if the cache holds changes of this device which a changed source file does not necessarily contain
    /// </summary>
    public bool HasOwnVersion(IOConnectionInfo ioc)
    {
      return IsCached(ioc) && File.Exists(OwnVersionFilePath(ioc));
    }

    private string UnmergedCopyFilePath(IOConnectionInfo ioc, int number)
    {
      return CachedFilePath(ioc) + ".unmerged" + number;
    }

    private string TemporaryCopyFilePath(IOConnectionInfo ioc)
    {
      return CachedFilePath(ioc) + ".copying";
    }

    private string TemporaryCacheFilePath(IOConnectionInfo ioc)
    {
      return CachedFilePath(ioc) + ".writing";
    }

    /// <summary>
    /// Paths of versions of this device which still have to be merged, the oldest one first. See KeepUnmergedCopy.
    /// The files have to be deleted after merging them.
    /// </summary>
    public string[] GetUnmergedCopies(IOConnectionInfo ioc)
    {
      string prefix = Path.GetFileName(UnmergedCopyFilePath(ioc, 0)).TrimEnd('0');
      return Directory.EnumerateFiles(Path.GetDirectoryName(CachedFilePath(ioc)), prefix + "*")
        .OrderBy(path => path.Length).ThenBy(path => path, StringComparer.Ordinal).ToArray();
    }

    /// <summary>
    /// Keeps a version of this device next to the cache until a synchronization has merged it. Unlike a change in the
    /// cache, it is also merged if the database is opened from the source file in the meantime.
    /// </summary>
    public void KeepUnmergedCopy(IOConnectionInfo ioc, Action<Stream> write)
    {
      //encrypting a database takes a moment, so do that before taking the lock
      MemoryStream data = new MemoryStream();
      write(data);
      lock (CacheLock)
      {
        int number = 0;
        while (File.Exists(UnmergedCopyFilePath(ioc, number)))
          number++;
        //rename at the end, so that there is never an incomplete copy
        string temporaryPath = TemporaryCopyFilePath(ioc);
        File.WriteAllBytes(temporaryPath, data.ToArray());
        File.Move(temporaryPath, UnmergedCopyFilePath(ioc, number));
      }
    }

    /// <summary>
    /// Fills the cache from the source file although the cache could not be opened to merge it, because its master
    /// key is another one. If it may contain changes of this device, it is kept as an unmerged copy.
    /// </summary>
    public void ReplaceCacheAndKeepOwnVersion(IOConnectionInfo ioc, byte[] kdbxBytes)
    {
      lock (CacheLock)
      {
        if (HasLocalChanges(ioc) || HasOwnVersion(ioc))
        {
          KeepUnmergedCopy(ioc, stream =>
          {
            using (Stream cache = File.OpenRead(CachedFilePath(ioc)))
              cache.CopyTo(stream);
          });
        }
        SeedLocalCache(ioc, kdbxBytes);
      }
    }

    /// <summary>
    /// If true, a source file which was replaced by another device does not simply replace a version written by this
    /// device when reading. The caller has to synchronize, see CacheDiffersFromRemoteAfterLastRead.
    /// </summary>
    protected virtual bool KeepOwnVersionUntilSynchronized => true;

    /// <summary>
    /// Writes the cache and its version, and returns the new version. The cache is never incomplete, and it always
    /// counts as changed if the app is stopped in between. Only call this while holding CacheLock, because the
    /// temporary file has a fixed name, so that the next call replaces a leftover.
    /// </summary>
    private string ReplaceCache(IOConnectionInfo ioc, byte[] data)
    {
      string temporaryPath = TemporaryCacheFilePath(ioc);
      File.WriteAllBytes(temporaryPath, data);
      string hash = MemUtil.ByteArrayToHexString(SHA256.HashData(data));
      File.WriteAllText(VersionFilePath(ioc), hash);
      File.Move(temporaryPath, CachedFilePath(ioc), true);
      return hash;
    }

    /// <summary>
    /// Fills the cache with data which was read from the source file
    /// </summary>
    public void SeedLocalCache(IOConnectionInfo ioc, byte[] kdbxBytes)
    {
      if (ioc == null)
        throw new ArgumentNullException(nameof(ioc));
      if (kdbxBytes == null || kdbxBytes.Length == 0)
        throw new ArgumentException("Seed database bytes cannot be empty.", nameof(kdbxBytes));

      FillCacheFromRemote(ioc, kdbxBytes);
    }

    /// <summary>
    /// Like SeedLocalCache, but keeps the cache if it is not the expected version anymore, because another operation
    /// saved something in the meantime.
    /// </summary>
    /// <returns>false if the cache was kept</returns>
    public bool SeedLocalCacheIfUnchanged(IOConnectionInfo ioc, byte[] kdbxBytes, string expectedLocalHash)
    {
      lock (CacheLock)
      {
        if (GetLocalVersionHash(ioc) != expectedLocalHash)
          return false;
        SeedLocalCache(ioc, kdbxBytes);
        return true;
      }
    }

    private string FillCacheFromRemote(IOConnectionInfo ioc, byte[] data)
    {
      lock (CacheLock)
      {
        string hash = ReplaceCache(ioc, data);
        File.WriteAllText(BaseVersionFilePath(ioc), hash);
        File.Delete(OwnVersionFilePath(ioc));
        return hash;
      }
    }

    /// <summary>
    /// Returns the cached data and its hash
    /// </summary>
    private byte[] ReadCache(IOConnectionInfo ioc, out string hash)
    {
      lock (CacheLock)
      {
        byte[] data = File.ReadAllBytes(CachedFilePath(ioc));
        hash = MemUtil.ByteArrayToHexString(SHA256.HashData(data));
        //The app was stopped after writing the version of data which never got into the cache, see ReplaceCache
        if (GetLocalVersionHash(ioc) != hash)
          File.WriteAllText(VersionFilePath(ioc), hash);
        return data;
      }
    }

    public Stream OpenFileForRead(IOConnectionInfo ioc)
    {
      string cachedFilePath = CachedFilePath(ioc);
      CacheDiffersFromRemoteAfterLastRead = false;
#if !EXCLUDE_JAVAFILESTORAGE
      if (IsCached(ioc)
          && SftpFileStorage.IsVaultKeyPath(ioc)
          && SftpFileStorage.IsVaultUnlockedForSftp?.Invoke() != true)
      {
        // Vault-backed SFTP keys are only available after decrypting the local cached database.
        // Open from local cache first and defer SFTP synchronization until immediately after unlock.
        Kp2aLog.Log("CFS: Unlock-first cache open for vault-key SFTP");
        CacheDiffersFromRemoteAfterLastRead = true;
        return File.OpenRead(cachedFilePath);
      }
#endif
      try
      {
        //read this before comparing or downloading anything, so that every later save is noticed
        string localVersion = GetLocalVersionHashOrNull(ioc);
        if (!HasLocalChanges(ioc))
        {
          Kp2aLog.Log("CFS: OpenWhenNoLocalChanges");
          //reads the source file and updates the cache from it, so cache and source are in sync
          return OpenFileForReadWhenNoLocalChanges(ioc, cachedFilePath, localVersion);
        }
        else
        {
          Kp2aLog.Log("CFS: OpenWhenLocalChanges");
          return OpenFileForReadWhenLocalChanges(ioc, cachedFilePath);
        }
      }
      catch (Exception ex)
      {
        if (!IsCached(ioc))
          throw;

#if DEBUG
        Kp2aLog.Log("couldn't open from remote " + GetDisplayName(ioc));
#endif
        Kp2aLog.Log(ex.ToString());
        if (TriggerWarningWhenFallingBackToCache)
        {
          _cacheSupervisor.CouldntOpenFromRemote(ioc, ex);
        }

        //we're serving the cache without having seen the source file, so a sync is still pending
        CacheDiffersFromRemoteAfterLastRead = true;
        return File.OpenRead(cachedFilePath);
      }
    }

    private Stream OpenFileForReadWhenLocalChanges(IOConnectionInfo ioc, string cachedFilePath)
    {
      //file is cached but has local modifications
      //try to upload the changes if remote file doesn't have changes as well:
      var hash = CalculateHash(ioc);

      if (File.ReadAllText(BaseVersionFilePath(ioc)) == hash)
      {
        Kp2aLog.Log("CFS: No changes in remote");
        //no changes in remote file -> upload
        using (Stream localData = new MemoryStream(ReadCache(ioc, out string localHash)))
        {
          if (TryUpdateRemoteFile(localData, ioc, true, localHash, hash))
          {
            _cacheSupervisor.UpdatedRemoteFileOnLoad(ioc);
            Kp2aLog.Log("CFS: Updated remote file");
          }
          else
          {
            //the local changes are still only in the cache, so a sync is still pending
            CacheDiffersFromRemoteAfterLastRead = true;
          }
          return File.OpenRead(cachedFilePath);
        }
      }
      else
      {
        Kp2aLog.Log("CFS: Files in conflict");
        //conflict: both files changed, merging them is up to a subsequent synchronization
        CacheDiffersFromRemoteAfterLastRead = true;
        return OpenFileForReadWithConflict(ioc, cachedFilePath);
      }

    }

    protected virtual Stream OpenFileForReadWithConflict(IOConnectionInfo ioc, string cachedFilePath)
    {
      //signal that we're loading from local
      _cacheSupervisor.NotifyOpenFromLocalDueToConflict(ioc);
      return File.OpenRead(cachedFilePath);
    }

    public MemoryStream GetRemoteDataAndHash(IOConnectionInfo ioc, out string hash)
    {
      MemoryStream remoteData = new MemoryStream();

      using (var remoteStream = _cachedStorage.OpenFileForRead(ioc))
      {
        //note: directly copying to remoteData and hashing causes NullReferenceExceptions in FTP and with Digest auth
        // -> use the temp data approach:
        MemoryStream tempData = new MemoryStream();
        remoteStream.CopyTo(tempData);
        tempData.Position = 0;
        HashingStreamEx hashingRemoteStream = new HashingStreamEx(tempData, false, new SHA256Managed());

        hashingRemoteStream.CopyTo(remoteData);
        hashingRemoteStream.Close();
        hash = MemUtil.ByteArrayToHexString(hashingRemoteStream.Hash);
      }
      remoteData.Position = 0;
      return remoteData;
    }

    private string CalculateHash(IOConnectionInfo ioc)
    {
      string hash;
      GetRemoteDataAndHash(ioc, out hash);
      return hash;
    }

    private Stream OpenFileForReadWhenNoLocalChanges(IOConnectionInfo ioc, string cachedFilePath, string localVersion)
    {
      if (KeepOwnVersionUntilSynchronized && HasOwnVersion(ioc) && CalculateHash(ioc) != GetBaseVersionHash(ioc))
      {
        Kp2aLog.Log("CFS: Source file changed after own upload");
        CacheDiffersFromRemoteAfterLastRead = true;
        return File.OpenRead(cachedFilePath);
      }

      //remember current hash
      string previousHash = null;
      string baseVersionFilePath = BaseVersionFilePath(ioc);
      if (File.Exists(baseVersionFilePath))
      {
        Kp2aLog.Log("CFS: hashing cached version");
        previousHash = File.ReadAllText(baseVersionFilePath);
      }

      //copy to cache: 
      var fileHash = UpdateCacheFromRemote(ioc, localVersion);

      if (CacheDiffersFromRemoteAfterLastRead)
      {
        return File.OpenRead(cachedFilePath);
      }

      //notify supervisor what we did:
      if (previousHash != fileHash)
      {
        Kp2aLog.Log("CFS: Updated Cache");
        _cacheSupervisor.UpdatedCachedFileOnLoad(ioc);
      }
      else
      {
        Kp2aLog.Log("CFS: Files in Sync");
        _cacheSupervisor.LoadedFromRemoteInSync(ioc);
      }

      return File.OpenRead(cachedFilePath);


    }

    /// <summary>
    /// copies the file in ioc to the local cache. Updates the cache version files and returns the new file hash.
    /// </summary>
    /// <param name="expectedLocalVersion">The version of the cache before the caller looked at any file. If something
    /// was saved to the cache since then, the cache is kept.</param>
    protected string UpdateCacheFromRemote(IOConnectionInfo ioc, string expectedLocalVersion)
    {
      //note: we might use the file version to check if it's already in the cache and if copying is required. 
      //However, this is safer.

      //read everything first, so that a broken connection does not damage the cache
      MemoryStream data = new MemoryStream();
      using (Stream remoteFile = _cachedStorage.OpenFileForRead(ioc))
      {
        MemUtil.CopyStream(remoteFile, data);
      }

      byte[] remoteBytes = data.ToArray();
      string remoteHash = MemUtil.ByteArrayToHexString(SHA256.HashData(remoteBytes));

      lock (CacheLock)
      {
        if (GetLocalVersionHashOrNull(ioc) != expectedLocalVersion)
        {
          Kp2aLog.Log("CFS: Cache was changed during the download");
          CacheDiffersFromRemoteAfterLastRead = true;
          return remoteHash;
        }
        // Repeat the own-version check on the downloaded bytes in case another device replaced
        // the source file between the hash check and this download.
        if (KeepOwnVersionUntilSynchronized && HasOwnVersion(ioc) && remoteHash != GetBaseVersionHash(ioc))
        {
          Kp2aLog.Log("CFS: Source file changed during download after own upload");
          CacheDiffersFromRemoteAfterLastRead = true;
          return remoteHash;
        }
        return FillCacheFromRemote(ioc, remoteBytes);
      }
    }

    /// <summary>
    /// Tells that the data which will be written next takes this version of the source file into account, e.g.
    /// because it was merged. By default, that is the version which was last in sync with the cache.
    /// </summary>
    public void SetKnownRemoteVersion(string hash)
    {
      _knownRemoteVersion = hash;
    }

    /// <summary>
    /// True if the last write went only to the cache because another device had changed the source file.
    /// A synchronization merges both.
    /// </summary>
    public bool SourceFileChangedBeforeWrite { get; private set; }

    /// <summary>
    /// Non-conflict exception from the last remote write attempt in <see cref="TryUpdateRemoteFile"/>,
    /// or null if the remote write succeeded or failed due to a version conflict.
    /// </summary>
    public Exception LastRemoteSaveException { get; private set; }

    private string GetKnownRemoteVersion(IOConnectionInfo ioc)
    {
      if (_knownRemoteVersion != null)
        return _knownRemoteVersion;
      lock (CacheLock)
        return File.Exists(BaseVersionFilePath(ioc)) ? GetBaseVersionHash(ioc) : null;
    }

    private bool TryUpdateRemoteFile(Stream cachedData, IOConnectionInfo ioc, bool useFileTransaction, string hash, string expectedRemoteHash)
    {
      LastRemoteSaveException = null;
      try
      {
        UpdateRemoteFile(cachedData, ioc, useFileTransaction, hash, expectedRemoteHash);
        return true;
      }
      catch (SourceFileChangedException e)
      {
        //no warning: nothing went wrong, the changes just need to be merged by a synchronization
        Kp2aLog.Log("not saved to remote " + GetDisplayName(ioc) + ": " + e.Message);
        return false;
      }
      catch (Exception e)
      {
        LastRemoteSaveException = e;
        if (e is Java.Lang.InterruptedException || e is Java.IO.InterruptedIOException)
        {
          Kp2aLog.Log("interrupted while saving to remote " + GetDisplayName(ioc));
          return false;
        }
        Kp2aLog.Log("couldn't save to remote " + GetDisplayName(ioc));
        Kp2aLog.Log(e.ToString());
        //notify the supervisor so it might display a warning or schedule a retry
        if (WarnWhenSaveToRemoteFails)
        {
          _cacheSupervisor.CouldntSaveToRemote(ioc, e);
        }

        return false;
      }
    }

    /// <summary>
    /// Writes the data to the source file.
    /// </summary>
    /// <param name="hash">The hash of the data</param>
    /// <param name="expectedRemoteHash">If not null and if the storage supports it, the source file is only replaced
    /// if it still has this hash. Otherwise a SourceFileChangedException is thrown.</param>
    protected void UpdateRemoteFile(Stream cachedData, IOConnectionInfo ioc, bool useFileTransaction, string hash, string expectedRemoteHash = null)
    {
      SourceFileChangedBeforeWrite = false;
      LastRemoteSaveException = null;
      if (expectedRemoteHash != null && _cachedStorage.SupportsConditionalReplace)
      {
        MemoryStream data = new MemoryStream();
        cachedData.CopyTo(data);
        if (!_cachedStorage.ReplaceIfUnchanged(ioc, data.ToArray(), expectedRemoteHash))
        {
          SourceFileChangedBeforeWrite = true;
          throw new SourceFileChangedException();
        }
      }
      else
      {
        //try to write to remote:
        using IWriteTransaction remoteTrans = _cachedStorage.OpenWriteTransaction(ioc, useFileTransaction);
        Stream remoteStream = remoteTrans.OpenFile();
        MemUtil.CopyStream(cachedData, remoteStream);
        remoteStream.Close();
        remoteTrans.CommitWrite();
      }
      //success. Update base-version of cache. The local version may be a newer one which was saved in the meantime.
      lock (CacheLock)
        File.WriteAllText(BaseVersionFilePath(ioc), hash);
    }

    /// <param name="expectedRemoteHash">see above</param>
    public void UpdateRemoteFile(IOConnectionInfo ioc, bool useFileTransaction, string expectedRemoteHash)
    {
      using (Stream cachedData = new MemoryStream(ReadCache(ioc, out string hash)))
      {
        UpdateRemoteFile(cachedData, ioc, useFileTransaction, hash, expectedRemoteHash);
      }

    }



    private class CachedWriteTransaction : IWriteTransaction
    {


      private readonly IOConnectionInfo _ioc;
      private readonly bool _useFileTransaction;
      private readonly CachingFileStorage _cachingFileStorage;
      private MemoryStream _memoryStream;
      private bool _committed;

      public CachedWriteTransaction(IOConnectionInfo ioc, bool useFileTransaction, CachingFileStorage cachingFileStorage)
      {
        _ioc = ioc;
        _useFileTransaction = useFileTransaction;
        _cachingFileStorage = cachingFileStorage;
      }

      public void Dispose()
      {
        if (!_committed)
        {
          try
          {
            _memoryStream.Dispose();
          }
          catch (ObjectDisposedException e)
          {
            Kp2aLog.Log("Ignoring exception in Dispose: " + e);
          }

        }

      }

      public Stream OpenFile()
      {
        _memoryStream = new MemoryStream();
        return _memoryStream;
      }

      public void CommitWrite()
      {
        _committed = true;
        _memoryStream.Close();

        //write file to cache:
        //(note: this might overwrite local changes. It's assumed that a sync operation or check was performed before

        byte[] output = _memoryStream.ToArray();

        bool wasCached;
        string hash;
        string expectedRemoteHash;
        lock (CacheLock)
        {
          wasCached = _cachingFileStorage.IsCached(_ioc);
          File.WriteAllText(_cachingFileStorage.OwnVersionFilePath(_ioc), "");
          hash = _cachingFileStorage.ReplaceCache(_ioc, output);
          if (_cachingFileStorage._knownRemoteVersion != null)
          {
            // Write the server version this save is based on together with the cache so
            // a save cannot be recorded against a newer base version than it actually includes.
            File.WriteAllText(_cachingFileStorage.BaseVersionFilePath(_ioc), _cachingFileStorage._knownRemoteVersion);
          }
          expectedRemoteHash = _cachingFileStorage.GetKnownRemoteVersion(_ioc);
        }
        //create another memory stream which is open for reading again
        MemoryStream openMemStream = new MemoryStream(output);
        //update file on remote. Where the storage supports it, this does not overwrite changes there.
        if (wasCached)
        {
          //if the file already is in the cache, it's ok if writing to remote fails.
          _cachingFileStorage.TryUpdateRemoteFile(openMemStream, _ioc, _useFileTransaction, hash,
              expectedRemoteHash);
        }
        else
        {
          //if not, we don't accept a failure (e.g. invalid credentials would always remain a problem)
          _cachingFileStorage.UpdateRemoteFile(openMemStream, _ioc, _useFileTransaction, hash);
        }

        openMemStream.Dispose();
      }

    }


    public IWriteTransaction OpenWriteTransaction(IOConnectionInfo ioc, bool useFileTransaction)
    {
      //create a transaction which writes to memory stream
      //on close: write to cache. If possible, write to online 
      //update versions
      return new CachedWriteTransaction(ioc, useFileTransaction, this);
    }

    public string GetFilenameWithoutPathAndExt(IOConnectionInfo ioc)
    {
      return _cachedStorage.GetFilenameWithoutPathAndExt(ioc);
    }

    public string GetFileExtension(IOConnectionInfo ioc)
    {
      return _cachedStorage.GetFileExtension(ioc);
    }

    public bool RequiresCredentials(IOConnectionInfo ioc)
    {
      return _cachedStorage.RequiresCredentials(ioc);
    }

    public void CreateDirectory(IOConnectionInfo ioc, string newDirName)
    {
      _cachedStorage.CreateDirectory(ioc, newDirName);
    }

    public IEnumerable<FileDescription> ListContents(IOConnectionInfo ioc)
    {
      return _cachedStorage.ListContents(ioc);
    }

    public FileDescription GetFileDescription(IOConnectionInfo ioc)
    {
      return _cachedStorage.GetFileDescription(ioc);
    }

    public bool RequiresSetup(IOConnectionInfo ioConnection)
    {
      return _cachedStorage.RequiresSetup(ioConnection);
    }

    public string IocToPath(IOConnectionInfo ioc)
    {
      return _cachedStorage.IocToPath(ioc);
    }

    public void StartSelectFile(IFileStorageSetupInitiatorActivity activity, bool isForSave, int requestCode, string protocolId)
    {
      _cachedStorage.StartSelectFile(activity, isForSave, requestCode, protocolId);
    }

    public void PrepareFileUsage(IFileStorageSetupInitiatorActivity activity, IOConnectionInfo ioc, int requestCode, bool alwaysReturnSuccess)
    {
      //we try to prepare the file usage by the underlying file storage but if the ioc is cached, set the flag to ignore errors 
      _cachedStorage.PrepareFileUsage(activity, ioc, requestCode, alwaysReturnSuccess || IsCached(ioc));
    }

    public void PrepareFileUsage(Context ctx, IOConnectionInfo ioc)
    {
      _cachedStorage.PrepareFileUsage(ctx, ioc);
    }

    public void OnCreate(IFileStorageSetupActivity activity, Bundle savedInstanceState)
    {
      _cachedStorage.OnCreate(activity, savedInstanceState);
    }

    public void OnResume(IFileStorageSetupActivity activity)
    {
      _cachedStorage.OnResume(activity);
    }

    public void OnStart(IFileStorageSetupActivity activity)
    {
      _cachedStorage.OnStart(activity);
    }

    public void OnActivityResult(IFileStorageSetupActivity activity, int requestCode, int resultCode, Intent data)
    {
      _cachedStorage.OnActivityResult(activity, requestCode, resultCode, data);
    }

    public string GetDisplayName(IOConnectionInfo ioc)
    {
      return _cachedStorage.GetDisplayName(ioc);
    }

    public string CreateFilePath(string parent, string newFilename)
    {
      return _cachedStorage.CreateFilePath(parent, newFilename);
    }

    public IOConnectionInfo GetParentPath(IOConnectionInfo ioc)
    {
      return _cachedStorage.GetParentPath(ioc);
    }

    public IOConnectionInfo GetFilePath(IOConnectionInfo folderPath, string filename)
    {
      try
      {
        IOConnectionInfo res = _cachedStorage.GetFilePath(folderPath, filename);
        //some file storage implementations require accessing the network to determine the file path (e.g. because
        //they might contain file ids). In this case, we need to cache the result to enable cached access to such files
        StoreFilePath(folderPath, filename, res);
        return res;
      }
      catch (Exception)
      {
        IOConnectionInfo res;
        if (!TryGetCachedFilePath(folderPath, filename, out res)) throw;
        return res;
      }

    }

    public bool IsPermanentLocation(IOConnectionInfo ioc)
    {
      //even though the cache would be permanent, it's not a good idea to cache a temporary file, so return false in that case:
      return _cachedStorage.IsPermanentLocation(ioc);
    }

    public bool IsReadOnly(IOConnectionInfo ioc, OptionalOut<UiStringKey> reason = null)
    {
      //even though the cache can always be written, the changes made in the cache could not be transferred to the cached file
      //so we better treat the cache as read-only as well.
      return _cachedStorage.IsReadOnly(ioc, reason);
    }

    private void StoreFilePath(IOConnectionInfo folderPath, string filename, IOConnectionInfo res)
    {
      File.WriteAllText(CachedFilePath(GetPseudoIoc(folderPath, filename)) + ".filepath", res.Path);
    }

    private IOConnectionInfo GetPseudoIoc(IOConnectionInfo folderPath, string filename)
    {
      IOConnectionInfo res = folderPath.CloneDeep();
      if (!res.Path.EndsWith("/"))
        res.Path += "/";
      res.Path += filename;
      return res;
    }

    private bool TryGetCachedFilePath(IOConnectionInfo folderPath, string filename, out IOConnectionInfo res)
    {
      res = folderPath.CloneDeep();
      string filePathCache = CachedFilePath(GetPseudoIoc(folderPath, filename)) + ".filepath";
      if (!File.Exists(filePathCache))
        return false;
      res.Path = File.ReadAllText(filePathCache);
      return true;
    }


    public string GetBaseVersionHash(IOConnectionInfo ioc)
    {
      string hash;
      lock (CacheLock)
        hash = File.ReadAllText(BaseVersionFilePath(ioc));
      Kp2aLog.Log(GetDisplayName(ioc) + " baseVersionHash = " + hash);
      return hash;
    }
    public string GetLocalVersionHash(IOConnectionInfo ioc)
    {
      string hash;
      lock (CacheLock)
        hash = File.ReadAllText(VersionFilePath(ioc));

      Kp2aLog.Log(GetDisplayName(ioc) + " localVersionHash = " + hash);
      return hash;
    }

    private string GetLocalVersionHashOrNull(IOConnectionInfo ioc)
    {
      lock (CacheLock)
        return File.Exists(VersionFilePath(ioc)) ? GetLocalVersionHash(ioc) : null;
    }

    public bool HasLocalChanges(IOConnectionInfo ioc)
    {
      lock (CacheLock)
      {
        return IsCached(ioc)
               && GetLocalVersionHash(ioc) != GetBaseVersionHash(ioc);
      }
    }

    public Stream OpenRemoteForReadIfAvailable(IOConnectionInfo ioc)
    {
      try
      {
        return _cachedStorage.OpenFileForRead(ioc);
      }
      catch (Exception)
      {
        return File.OpenRead(CachedFilePath(ioc));
      }
    }

    public bool IsOffline
    {
      get { return _cachedStorage.IsOffline; }
      set { _cachedStorage.IsOffline = value; }
    }

    public bool TriggerWarningWhenFallingBackToCache { get; set; }

    //Default to true: a failed write to the source file means the user was told the database was
    //saved while only the cache was updated, which they need to know about. Operations which
    //deliberately postpone the upload (SaveDb/LoadDb with "sync in background") set this to false.
    public bool WarnWhenSaveToRemoteFails { get; set; } = true;

    /// <summary>
    /// After the last OpenFileForRead call: true if the cache is not known to be identical to the
    /// source file, because the source file couldn't be read, local changes couldn't be uploaded to
    /// it, or both sides changed. Note that the returned stream always reads the cached file, also
    /// when it was just updated from the source; this says whether the two are known to match.
    /// It is up to the caller to decide what to do about it.
    /// </summary>
    public bool CacheDiffersFromRemoteAfterLastRead { get; private set; }

    public void OnRequestPermissionsResult(IFileStorageSetupActivity fileStorageSetupActivity, int requestCode,
        string[] permissions, Permission[] grantResults)
    {
      _cachedStorage.OnRequestPermissionsResult(fileStorageSetupActivity, requestCode, permissions, grantResults);
    }
  }
}
