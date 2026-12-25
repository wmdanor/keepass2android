// This file is part of Keepass2Android, Copyright 2026 Keepass2Android Modern UI Contributors.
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

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using KeePassLib.Serialization;

namespace keepass2android
{
  public enum BackgroundSaveState
  {
    Idle = 0,
    Saving = 1,
    Failed = 2
  }

  public sealed class DatabaseSaveStatus
  {
    public BackgroundSaveState State { get; init; }
    public bool IsSaving { get; init; }
    public bool HasFailedSave { get; init; }
    public string? ErrorMessage { get; init; }
    public long LatestRevision { get; init; }
    public long LastPersistedRevision { get; init; }
  }

  public sealed class BackgroundSaveRequest
  {
    public Database LiveDatabase { get; init; } = null!;
    public Database Snapshot { get; init; } = null!;
    public IOConnectionInfo Ioc { get; init; } = null!;
    public long Revision { get; init; }
    public bool ShowDatabaseIocInStatus { get; init; }
    public bool WasClosedWhenDequeued { get; init; }
  }

  public sealed class BackgroundSaveResult
  {
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }
    public bool RequiresSubsequentSync { get; init; }
    public bool SavedAfterLock { get; init; }
    public byte[]? WrittenHashOfFileOnDisk { get; init; }
    public string? WrittenFileVersion { get; init; }
  }

  /// <summary>
  /// Serializes and coalesces non-blocking database saves per database path on a dedicated
  /// non-cancellable worker thread so UI screens can close immediately without dropping edits,
  /// corrupting files, or losing changes on lock or background sync cancellation.
  /// </summary>
  public sealed class BackgroundSaveCoordinator
  {
    private sealed class DbSaveSlot
    {
      public string Key { get; init; } = string.Empty;
      public IOConnectionInfo Ioc { get; set; } = null!;
      public Database LiveDb { get; set; } = null!;
      public Database? PendingSnapshot { get; set; }
      public Database? PendingSourceLiveDb { get; set; }
      public long LatestRevision { get; set; }
      public long LastPersistedRevision { get; set; }
      public bool IsRunning { get; set; }
      public bool IsQueued { get; set; }
      public bool NeedsSubsequentSync { get; set; }
      public bool HasFailedSave { get; set; }
      public string? LastError { get; set; }
      public Database? FailedSnapshot { get; set; }
      public Database? FailedSourceLiveDb { get; set; }
      public long FailedRevision { get; set; }
      public bool WasClosed { get; set; }
      public bool ShowDatabaseIocInStatus { get; set; }
      public byte[]? LastWrittenHashOfFileOnDisk { get; set; }
      public string? LastWrittenFileVersion { get; set; }
    }

    private readonly object _lock = new object();
    private readonly Dictionary<string, DbSaveSlot> _slots = new Dictionary<string, DbSaveSlot>(StringComparer.Ordinal);
    private readonly Queue<DbSaveSlot> _readyQueue = new Queue<DbSaveSlot>();
    private readonly Func<BackgroundSaveRequest, BackgroundSaveResult> _saveExecutor;
    private readonly Action<Database>? _closeSnapshot;
    private readonly Action<Database, byte[]?, string?>? _applyLastWrittenFileState;
    private Thread? _workerThread;

    public BackgroundSaveCoordinator(
        Func<BackgroundSaveRequest, BackgroundSaveResult> saveExecutor,
        Action<Database>? closeSnapshot = null,
        Action<Database, byte[]?, string?>? applyLastWrittenFileState = null)
    {
      _saveExecutor = saveExecutor ?? throw new ArgumentNullException(nameof(saveExecutor));
      _closeSnapshot = closeSnapshot;
      _applyLastWrittenFileState = applyLastWrittenFileState;
    }

    public event EventHandler<IOConnectionInfo>? StatusChanged;
    public event Action<Database, string>? SaveFailed;
    public event Action<Database>? SubsequentSyncRequested;
    public event Action<bool>? ActiveSavesChanged;

    private static string GetKey(IOConnectionInfo? ioc) => ioc?.Path ?? string.Empty;

    public bool HasActiveSaves
    {
      get
      {
        lock (_lock)
        {
          return _slots.Values.Any(s => s.IsRunning || s.PendingSnapshot != null);
        }
      }
    }

    public bool HasPendingSave(IOConnectionInfo? ioc)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return false;

      lock (_lock)
      {
        return _slots.TryGetValue(key, out var slot)
            && (slot.IsRunning || slot.PendingSnapshot != null);
      }
    }

    public bool HasFailedSave(IOConnectionInfo? ioc)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return false;

      lock (_lock)
      {
        return _slots.TryGetValue(key, out var slot) && slot.HasFailedSave;
      }
    }

    public bool HasPendingOrFailedSave(IOConnectionInfo? ioc)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return false;

      lock (_lock)
      {
        return _slots.TryGetValue(key, out var slot)
            && (slot.IsRunning || slot.PendingSnapshot != null || slot.HasFailedSave);
      }
    }

    public DatabaseSaveStatus GetStatus(IOConnectionInfo? ioc)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return new DatabaseSaveStatus { State = BackgroundSaveState.Idle };

      lock (_lock)
      {
        if (!_slots.TryGetValue(key, out var slot))
          return new DatabaseSaveStatus { State = BackgroundSaveState.Idle };

        bool isSaving = slot.IsRunning || slot.PendingSnapshot != null;
        BackgroundSaveState state = slot.HasFailedSave
            ? BackgroundSaveState.Failed
            : (isSaving ? BackgroundSaveState.Saving : BackgroundSaveState.Idle);

        return new DatabaseSaveStatus
        {
          State = state,
          IsSaving = isSaving,
          HasFailedSave = slot.HasFailedSave,
          ErrorMessage = slot.LastError,
          LatestRevision = slot.LatestRevision,
          LastPersistedRevision = slot.LastPersistedRevision
        };
      }
    }

    /// <summary>
    /// Enqueues an isolated snapshot for background saving. Multiple waiting saves for the same
    /// database are coalesced into the latest snapshot. Enqueuing never clears an unresolved prior
    /// save failure.
    /// </summary>
    public long EnqueueSave(Database liveDb, Database snapshot, bool showDatabaseIocInStatus = false)
    {
      if (liveDb == null)
        throw new ArgumentNullException(nameof(liveDb));
      if (snapshot == null)
        throw new ArgumentNullException(nameof(snapshot));
      if (liveDb.Ioc == null || string.IsNullOrEmpty(liveDb.Ioc.Path))
        throw new ArgumentException("Database IOC must have a non-empty path.", nameof(liveDb));

      string key = GetKey(liveDb.Ioc);
      Database? supersededSnapshot = null;
      bool becameActive;
      long revision;

      lock (_lock)
      {
        bool hadActiveBefore = _slots.Values.Any(s => s.IsRunning || s.PendingSnapshot != null);

        if (!_slots.TryGetValue(key, out var slot))
        {
          slot = new DbSaveSlot
          {
            Key = key,
            Ioc = liveDb.Ioc,
            LiveDb = liveDb
          };
          _slots[key] = slot;
        }
        else if (!ReferenceEquals(slot.LiveDb, liveDb))
        {
          // Newly reopened database instance: reset session-scoped file hash tracking while
          // keeping any unresolved failure from a previously closed instance visible.
          slot.LiveDb = liveDb;
          slot.Ioc = liveDb.Ioc;
          slot.WasClosed = false;
          slot.LastWrittenHashOfFileOnDisk = null;
          slot.LastWrittenFileVersion = null;
        }
        else
        {
          slot.Ioc = liveDb.Ioc;
          slot.WasClosed = false;
        }

        slot.ShowDatabaseIocInStatus |= showDatabaseIocInStatus;
        revision = ++slot.LatestRevision;

        // Coalesce waiting saves: supersede any unstarted pending snapshot.
        supersededSnapshot = slot.PendingSnapshot;
        slot.PendingSnapshot = snapshot;
        slot.PendingSourceLiveDb = liveDb;

        EnqueueSlotLocked(slot);
        EnsureWorkerRunningLocked();

        becameActive = !hadActiveBefore;
      }

      if (supersededSnapshot != null)
        CloseSnapshotSafe(supersededSnapshot);

      if (becameActive)
        InvokeSafe(() => ActiveSavesChanged?.Invoke(true));
      InvokeSafe(() => StatusChanged?.Invoke(this, liveDb.Ioc));
      return revision;
    }

    /// <summary>
    /// Retries a failed save using a fresh snapshot of the live database (or the preserved failed
    /// snapshot if the database was closed).
    /// </summary>
    public bool RetrySave(Database liveDb, Func<Database, Database> createSnapshot)
    {
      if (liveDb == null)
        throw new ArgumentNullException(nameof(liveDb));
      if (createSnapshot == null)
        throw new ArgumentNullException(nameof(createSnapshot));

      Database? snapshotToUse = null;
      string key = GetKey(liveDb.Ioc);

      lock (_lock)
      {
        if (_slots.TryGetValue(key, out var slot)
            && slot.HasFailedSave
            && slot.FailedSnapshot != null
            && !ReferenceEquals(slot.FailedSourceLiveDb, liveDb))
        {
          // If the failed snapshot belongs to an earlier closed instance, retry that preserved
          // snapshot first instead of overwriting it.
          snapshotToUse = slot.FailedSnapshot;
          slot.FailedSnapshot = null;
          EnqueueRetrySnapshotLocked(slot, snapshotToUse, slot.FailedSourceLiveDb ?? liveDb);
          EnsureWorkerRunningLocked();
        }
      }

      if (snapshotToUse != null)
      {
        InvokeSafe(() => ActiveSavesChanged?.Invoke(true));
        InvokeSafe(() => StatusChanged?.Invoke(this, liveDb.Ioc));
        return true;
      }

      Database freshSnapshot = createSnapshot(liveDb);
      EnqueueSave(liveDb, freshSnapshot);
      return true;
    }

    /// <summary>
    /// Notifies the coordinator that a database is being closed/locked. Never drops or cancels
    /// pending or in-flight saves; if a prior save failed and left an unpersisted snapshot,
    /// schedules one final rescue save before returning immediately.
    /// </summary>
    public void OnDatabaseClosed(IOConnectionInfo? ioc)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return;

      bool becameActive = false;
      lock (_lock)
      {
        if (!_slots.TryGetValue(key, out var slot))
          return;

        bool hadActiveBefore = _slots.Values.Any(s => s.IsRunning || s.PendingSnapshot != null);
        slot.WasClosed = true;
        slot.NeedsSubsequentSync = false;

        if (slot.HasFailedSave && !slot.IsRunning && slot.PendingSnapshot == null && slot.FailedSnapshot != null)
        {
          Database rescue = slot.FailedSnapshot;
          slot.FailedSnapshot = null;
          EnqueueRetrySnapshotLocked(slot, rescue, slot.FailedSourceLiveDb ?? slot.LiveDb);
          EnsureWorkerRunningLocked();
          becameActive = !hadActiveBefore;
        }
      }

      if (becameActive)
        InvokeSafe(() => ActiveSavesChanged?.Invoke(true));
      if (ioc != null)
        InvokeSafe(() => StatusChanged?.Invoke(this, ioc));
    }

    /// <summary>
    /// Reconciles coordinator state after a blocking operation (such as SetPassword) writes the
    /// live database directly.
    /// </summary>
    public void MarkExternalSaveSucceeded(Database liveDb, byte[]? hashOfFileOnDisk = null, string? lastFileVersion = null)
    {
      if (liveDb?.Ioc == null)
        return;

      string key = GetKey(liveDb.Ioc);
      Database? obsoleteFailedSnapshot = null;
      bool changed = false;

      lock (_lock)
      {
        if (!_slots.TryGetValue(key, out var slot))
          return;

        if (ReferenceEquals(slot.LiveDb, liveDb) && !slot.IsRunning && slot.PendingSnapshot == null)
        {
          slot.LastPersistedRevision = slot.LatestRevision;
          if (hashOfFileOnDisk != null)
            slot.LastWrittenHashOfFileOnDisk = (byte[])hashOfFileOnDisk.Clone();
          if (lastFileVersion != null)
            slot.LastWrittenFileVersion = lastFileVersion;

          if (slot.HasFailedSave && ReferenceEquals(slot.FailedSourceLiveDb, liveDb))
          {
            slot.HasFailedSave = false;
            slot.LastError = null;
            obsoleteFailedSnapshot = slot.FailedSnapshot;
            slot.FailedSnapshot = null;
            slot.FailedSourceLiveDb = null;
            changed = true;
          }
        }
      }

      if (obsoleteFailedSnapshot != null)
        CloseSnapshotSafe(obsoleteFailedSnapshot);
      if (changed)
        InvokeSafe(() => StatusChanged?.Invoke(this, liveDb.Ioc));
    }

    /// <summary>
    /// Waits until pending and in-flight saves complete (for one database or all databases).
    /// Returns <c>true</c> if idle before timeout, <c>false</c> on timeout.
    /// When <paramref name="isInterrupted"/> returns <c>true</c>, throws
    /// <see cref="OperationCanceledException"/> (or caller-supplied interrupt callback).
    /// </summary>
    public bool WaitForPendingSaves(
        IOConnectionInfo? ioc = null,
        TimeSpan? timeout = null,
        Func<bool>? isInterrupted = null,
        Action? onInterrupted = null)
    {
      string? targetKey = ioc != null ? GetKey(ioc) : null;
      DateTime? deadlineUtc = timeout.HasValue ? DateTime.UtcNow + timeout.Value : null;

      lock (_lock)
      {
        while (HasActiveWorkLocked(targetKey))
        {
          if (isInterrupted?.Invoke() == true)
          {
            onInterrupted?.Invoke();
            return false;
          }

          int waitMs = 100;
          if (deadlineUtc.HasValue)
          {
            double remainingMs = (deadlineUtc.Value - DateTime.UtcNow).TotalMilliseconds;
            if (remainingMs <= 0)
              return false;
            waitMs = (int)Math.Min(waitMs, Math.Ceiling(remainingMs));
          }

          Monitor.Wait(_lock, Math.Max(1, waitMs));
        }

        return true;
      }
    }

    private bool HasActiveWorkLocked(string? targetKey)
    {
      if (!string.IsNullOrEmpty(targetKey))
      {
        return _slots.TryGetValue(targetKey!, out var slot)
            && (slot.IsRunning || slot.PendingSnapshot != null);
      }

      return _slots.Values.Any(s => s.IsRunning || s.PendingSnapshot != null);
    }

    private void EnqueueRetrySnapshotLocked(DbSaveSlot slot, Database snapshot, Database sourceLiveDb)
    {
      slot.LatestRevision++;
      slot.PendingSnapshot = snapshot;
      slot.PendingSourceLiveDb = sourceLiveDb;
      EnqueueSlotLocked(slot);
    }

    private void EnqueueSlotLocked(DbSaveSlot slot)
    {
      if (!slot.IsQueued && !slot.IsRunning && slot.PendingSnapshot != null)
      {
        slot.IsQueued = true;
        _readyQueue.Enqueue(slot);
      }
      Monitor.PulseAll(_lock);
    }

    private void EnsureWorkerRunningLocked()
    {
      if (_workerThread != null)
        return;

      _workerThread = new Thread(WorkerLoop)
      {
        IsBackground = true,
        Name = "Kp2aBackgroundSaveWorker"
      };
      _workerThread.Start();
    }

    private void WorkerLoop()
    {
      while (true)
      {
        DbSaveSlot? slot;
        Database? snapshot;
        Database? sourceLiveDb;
        long revision;
        bool showIoc;
        bool wasClosed;
        byte[]? lastWrittenHash;
        string? lastWrittenFileVersion;

        lock (_lock)
        {
          if (_readyQueue.Count == 0)
          {
            // Scan in case a slot had a coalesced pending snapshot added right as it finished
            foreach (var candidate in _slots.Values)
            {
              if (!candidate.IsRunning && !candidate.IsQueued && candidate.PendingSnapshot != null)
              {
                candidate.IsQueued = true;
                _readyQueue.Enqueue(candidate);
              }
            }
          }

          if (_readyQueue.Count == 0)
          {
            _workerThread = null;
            Monitor.PulseAll(_lock);
            break;
          }

          slot = _readyQueue.Dequeue();
          slot.IsQueued = false;

          if (slot.PendingSnapshot == null)
            continue;

          snapshot = slot.PendingSnapshot;
          sourceLiveDb = slot.PendingSourceLiveDb ?? slot.LiveDb;
          revision = slot.LatestRevision;
          showIoc = slot.ShowDatabaseIocInStatus;
          wasClosed = slot.WasClosed;
          lastWrittenHash = ReferenceEquals(sourceLiveDb, slot.LiveDb) ? slot.LastWrittenHashOfFileOnDisk : null;
          lastWrittenFileVersion = ReferenceEquals(sourceLiveDb, slot.LiveDb) ? slot.LastWrittenFileVersion : null;

          slot.PendingSnapshot = null;
          slot.PendingSourceLiveDb = null;
          slot.ShowDatabaseIocInStatus = false;
          slot.IsRunning = true;
        }

        // Keep coalesced follow-up snapshots in sync with our own previous write so non-cached
        // saves do not raise false conflict prompts against a file we just wrote ourselves.
        if (lastWrittenHash != null || lastWrittenFileVersion != null)
        {
          _applyLastWrittenFileState?.Invoke(snapshot!, lastWrittenHash, lastWrittenFileVersion);
        }

        BackgroundSaveResult result;
        try
        {
          result = _saveExecutor(new BackgroundSaveRequest
          {
            LiveDatabase = sourceLiveDb!,
            Snapshot = snapshot!,
            Ioc = slot!.Ioc,
            Revision = revision,
            ShowDatabaseIocInStatus = showIoc,
            WasClosedWhenDequeued = wasClosed
          });
        }
        catch (Exception ex)
        {
          result = new BackgroundSaveResult
          {
            Success = false,
            ErrorMessage = ex.Message
          };
        }

        Database? snapshotToClose = null;
        Database? extraSnapshotToClose = null;
        Database? syncDb = null;
        Database? failedDb = null;
        string? failedError = null;
        IOConnectionInfo notifyIoc = slot!.Ioc;
        bool becameIdle;

        lock (_lock)
        {
          slot.IsRunning = false;

          if (result.Success)
          {
            slot.LastPersistedRevision = Math.Max(slot.LastPersistedRevision, revision);
            if (ReferenceEquals(sourceLiveDb, slot.LiveDb))
            {
              if (result.WrittenHashOfFileOnDisk != null)
                slot.LastWrittenHashOfFileOnDisk = (byte[])result.WrittenHashOfFileOnDisk.Clone();
              if (result.WrittenFileVersion != null)
                slot.LastWrittenFileVersion = result.WrittenFileVersion;
            }

            if (result.RequiresSubsequentSync && !result.SavedAfterLock)
              slot.NeedsSubsequentSync = true;

            // Only clear an unresolved failure when this save covers the failed revision from the
            // same live database instance (which retained the failed edit in memory), or when a
            // preserved failed snapshot itself succeeded.
            bool resolvesPriorFailure = !slot.HasFailedSave
                || (revision >= slot.FailedRevision && ReferenceEquals(sourceLiveDb, slot.FailedSourceLiveDb));

            if (resolvesPriorFailure && slot.HasFailedSave)
            {
              slot.HasFailedSave = false;
              slot.LastError = null;
              if (slot.FailedSnapshot != null && !ReferenceEquals(slot.FailedSnapshot, snapshot))
                extraSnapshotToClose = slot.FailedSnapshot;
              slot.FailedSnapshot = null;
              slot.FailedSourceLiveDb = null;
            }

            // Always close the completed snapshot now that its bytes are persisted.
            snapshotToClose = snapshot;

            if (slot.PendingSnapshot != null)
            {
              EnqueueSlotLocked(slot);
            }
            else if (slot.NeedsSubsequentSync && !slot.WasClosed && !result.SavedAfterLock)
            {
              slot.NeedsSubsequentSync = false;
              syncDb = slot.LiveDb;
            }
            else if (slot.WasClosed || result.SavedAfterLock)
            {
              slot.NeedsSubsequentSync = false;
            }
          }
          else
          {
            slot.HasFailedSave = true;
            slot.FailedRevision = Math.Max(slot.FailedRevision, revision);
            slot.LastError = string.IsNullOrWhiteSpace(result.ErrorMessage)
                ? "Failed to save database."
                : result.ErrorMessage;
            slot.FailedSourceLiveDb = sourceLiveDb;

            if (slot.PendingSnapshot != null)
            {
              // A newer snapshot is already queued; close this one and proceed to try the newer
              // snapshot while keeping HasFailedSave=true until a save actually succeeds.
              snapshotToClose = snapshot;
              EnqueueSlotLocked(slot);
            }
            else
            {
              // Preserve the failed snapshot in case the user closes the database before retrying.
              if (slot.FailedSnapshot != null && !ReferenceEquals(slot.FailedSnapshot, snapshot))
                extraSnapshotToClose = slot.FailedSnapshot;
              slot.FailedSnapshot = snapshot;
            }

            if (!slot.WasClosed)
            {
              failedDb = sourceLiveDb;
              failedError = slot.LastError;
            }
          }

          becameIdle = !_slots.Values.Any(s => s.IsRunning || s.PendingSnapshot != null);
          Monitor.PulseAll(_lock);
        }

        if (extraSnapshotToClose != null)
          CloseSnapshotSafe(extraSnapshotToClose);
        if (snapshotToClose != null)
          CloseSnapshotSafe(snapshotToClose);

        InvokeSafe(() => StatusChanged?.Invoke(this, notifyIoc));

        if (failedDb != null && failedError != null)
          InvokeSafe(() => SaveFailed?.Invoke(failedDb, failedError));

        if (syncDb != null)
          InvokeSafe(() => SubsequentSyncRequested?.Invoke(syncDb));

        if (becameIdle)
          InvokeSafe(() => ActiveSavesChanged?.Invoke(false));
      }
    }

    private void CloseSnapshotSafe(Database snapshot)
    {
      try
      {
        _closeSnapshot?.Invoke(snapshot);
      }
      catch
      {
        // Best-effort cleanup of snapshot graphs.
      }
    }

    private static void InvokeSafe(Action action)
    {
      try
      {
        action();
      }
      catch
      {
        // Keep worker loop resilient against listener exceptions.
      }
    }
  }
}
