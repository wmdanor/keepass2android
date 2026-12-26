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
using System.Runtime.CompilerServices;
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
    public bool ChangesLost { get; init; }
    public string? ErrorMessage { get; init; }
    public string? LostChangesError { get; init; }
    public long LatestRevision { get; init; }
    public long LastPersistedRevision { get; init; }
  }

  public sealed class BackgroundSaveRequest
  {
    public Database? LiveDatabase { get; init; }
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
    public bool MergedOtherVersion { get; init; }
    public byte[]? WrittenHashOfFileOnDisk { get; init; }
    public string? WrittenFileVersion { get; init; }
  }

  /// <summary>
  /// Serializes and coalesces non-blocking database saves per database path on a dedicated
  /// non-cancellable worker thread per active database so:
  /// - UI screens close immediately without dropping edits or stalling other databases.
  /// - Rapid edits only mark the database dirty; the worker snapshots when starting the write,
  ///   so waiting edits merge into one snapshot containing any completed remote merge.
  /// - Locking snapshots any pending dirty edit before closing and preserves failed post-lock
  ///   snapshots via an encrypted internal copy (or reports truthful loss if that fails too).
  /// </summary>
  public sealed class BackgroundSaveCoordinator
  {
    private sealed class SessionToken
    {
      public long Id { get; init; }
      public bool IsClosed { get; set; }
    }

    private sealed class DbSaveSlot
    {
      public string Key { get; init; } = string.Empty;
      public IOConnectionInfo Ioc { get; set; } = null!;
      public Database? LiveDb { get; set; }
      public long LiveSessionId { get; set; }
      public bool HasPendingEdit { get; set; }
      public Database? PendingSnapshot { get; set; }
      public bool PendingSnapshotIsPreMade { get; set; }
      public Database? PendingSourceLiveDb { get; set; }
      public long PendingSourceSessionId { get; set; }
      public long LatestRevision { get; set; }
      public long LastPersistedRevision { get; set; }
      public bool IsRunning { get; set; }
      public bool IsCapturingLockSnapshot { get; set; }
      public Thread? WorkerThread { get; set; }
      public bool NeedsSubsequentSync { get; set; }
      public bool HasFailedSave { get; set; }
      public bool ChangesLost { get; set; }
      public string? LostChangesError { get; set; }
      public string? LastError { get; set; }
      public Database? FailedSnapshot { get; set; }
      public long FailedSourceSessionId { get; set; }
      public long FailedRevision { get; set; }
      public bool WasClosed { get; set; }
      public bool ShowDatabaseIocInStatus { get; set; }
      public byte[]? LastWrittenHashOfFileOnDisk { get; set; }
      public string? LastWrittenFileVersion { get; set; }
    }

    private readonly object _lock = new object();
    private readonly Dictionary<string, DbSaveSlot> _slots = new Dictionary<string, DbSaveSlot>(StringComparer.Ordinal);
    private bool _lastReportedActive;
    private readonly ConditionalWeakTable<Database, SessionToken> _sessionIds = new ConditionalWeakTable<Database, SessionToken>();
    private long _nextSessionId;
    private readonly Func<BackgroundSaveRequest, BackgroundSaveResult> _saveExecutor;
    private readonly Action<Database>? _closeSnapshot;
    private readonly Action<Database, byte[]?, string?>? _applyLastWrittenFileState;
    private readonly Func<Database, Database>? _createSnapshot;
    private readonly Func<Database, bool>? _preserveSnapshotOnLockFailure;

    private SessionToken GetSessionToken(Database db)
    {
      return _sessionIds.GetValue(db, _ => new SessionToken { Id = Interlocked.Increment(ref _nextSessionId) });
    }

    private long GetSessionId(Database db) => GetSessionToken(db).Id;

    public BackgroundSaveCoordinator(
        Func<BackgroundSaveRequest, BackgroundSaveResult> saveExecutor,
        Action<Database>? closeSnapshot = null,
        Action<Database, byte[]?, string?>? applyLastWrittenFileState = null,
        Func<Database, Database>? createSnapshot = null,
        Func<Database, bool>? preserveSnapshotOnLockFailure = null)
    {
      _saveExecutor = saveExecutor ?? throw new ArgumentNullException(nameof(saveExecutor));
      _closeSnapshot = closeSnapshot;
      _applyLastWrittenFileState = applyLastWrittenFileState;
      _createSnapshot = createSnapshot;
      _preserveSnapshotOnLockFailure = preserveSnapshotOnLockFailure;
    }

    public event EventHandler<IOConnectionInfo>? StatusChanged;
    public event Action<Database, string>? SaveFailed;
    public event Action<Database>? SubsequentSyncRequested;
    public event Action<bool>? ActiveSavesChanged;

    private static string GetKey(IOConnectionInfo? ioc) => ioc?.Path ?? string.Empty;

    private static bool IsSlotActiveLocked(DbSaveSlot slot) =>
        slot.IsRunning || slot.IsCapturingLockSnapshot || slot.HasPendingEdit || slot.PendingSnapshot != null;

    private bool? ConsumeActiveTransitionLocked()
    {
      bool isActive = _slots.Values.Any(IsSlotActiveLocked);
      if (isActive == _lastReportedActive)
        return null;
      _lastReportedActive = isActive;
      return isActive;
    }

    public bool HasActiveSaves
    {
      get
      {
        lock (_lock)
        {
          return _slots.Values.Any(IsSlotActiveLocked);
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
        return _slots.TryGetValue(key, out var slot) && IsSlotActiveLocked(slot);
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
        return _slots.TryGetValue(key, out var slot) && (IsSlotActiveLocked(slot) || slot.HasFailedSave);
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

        bool isSaving = IsSlotActiveLocked(slot);
        BackgroundSaveState state = (slot.HasFailedSave || slot.ChangesLost)
            ? BackgroundSaveState.Failed
            : (isSaving ? BackgroundSaveState.Saving : BackgroundSaveState.Idle);

        return new DatabaseSaveStatus
        {
          State = state,
          IsSaving = isSaving,
          HasFailedSave = slot.HasFailedSave,
          ChangesLost = slot.ChangesLost,
          ErrorMessage = slot.HasFailedSave ? slot.LastError : slot.LostChangesError,
          LostChangesError = slot.LostChangesError,
          LatestRevision = slot.LatestRevision,
          LastPersistedRevision = slot.LastPersistedRevision
        };
      }
    }

    /// <summary>
    /// Marks the database as having unsaved edits without eagerly cloning it. The database's
    /// worker thread snapshots the live database right when it starts writing, combining all edits
    /// made up to that moment (and any completed remote merge) into a single snapshot.
    /// </summary>
    public long EnqueueSave(Database liveDb, bool showDatabaseIocInStatus = false)
    {
      if (liveDb == null)
        throw new ArgumentNullException(nameof(liveDb));
      if (_createSnapshot == null)
        throw new InvalidOperationException("Cannot enqueue a deferred save without a createSnapshot callback.");

      return EnqueueInternal(liveDb, snapshot: null, showDatabaseIocInStatus);
    }

    /// <summary>
    /// Enqueues an already-captured isolated snapshot for background saving. Multiple waiting
    /// saves for the same database are coalesced into the latest snapshot. Enqueuing never clears
    /// an unresolved prior save failure.
    /// </summary>
    public long EnqueueSave(Database liveDb, Database snapshot, bool showDatabaseIocInStatus = false)
    {
      if (liveDb == null)
        throw new ArgumentNullException(nameof(liveDb));
      if (snapshot == null)
        throw new ArgumentNullException(nameof(snapshot));

      return EnqueueInternal(liveDb, snapshot, showDatabaseIocInStatus);
    }

    private long EnqueueInternal(Database liveDb, Database? snapshot, bool showDatabaseIocInStatus)
    {
      if (liveDb.Ioc == null || string.IsNullOrEmpty(liveDb.Ioc.Path))
        throw new ArgumentException("Database IOC must have a non-empty path.", nameof(liveDb));

      string key = GetKey(liveDb.Ioc);
      SessionToken sessionToken = GetSessionToken(liveDb);
      long sessionId = sessionToken.Id;

      bool sessionAlreadyClosed;
      lock (_lock)
      {
        sessionAlreadyClosed = sessionToken.IsClosed;
      }

      if (sessionAlreadyClosed)
      {
        // A concurrent Full Lock/CloseDatabase already closed this Database instance before
        // EnqueueSave reached the coordinator. Capture synchronously without pinning liveDb,
        // keep WasClosed = true, and let the worker persist or preserve encrypted on failure.
        Database? closedSnapshot = snapshot;
        string? snapError = null;
        if (closedSnapshot == null && _createSnapshot != null)
        {
          try
          {
            closedSnapshot = _createSnapshot(liveDb);
          }
          catch (Exception ex)
          {
            snapError = string.IsNullOrWhiteSpace(ex.Message)
                ? "Unsaved changes could not be captured before locking."
                : ex.Message;
          }
        }

        Database? supersededClosed = null;
        bool? closedTransition;
        long closedRevision;
        lock (_lock)
        {
          if (!_slots.TryGetValue(key, out var closedSlot))
          {
            closedSlot = new DbSaveSlot
            {
              Key = key,
              Ioc = liveDb.Ioc,
              WasClosed = true
            };
            _slots[key] = closedSlot;
          }

          closedSlot.WasClosed = true;
          closedSlot.NeedsSubsequentSync = false;
          closedSlot.LiveDb = null;
          closedSlot.PendingSourceLiveDb = null;
          closedSlot.ShowDatabaseIocInStatus |= showDatabaseIocInStatus;
          closedRevision = ++closedSlot.LatestRevision;

          if (closedSnapshot != null)
          {
            supersededClosed = closedSlot.PendingSnapshot;
            closedSlot.PendingSnapshot = closedSnapshot;
            closedSlot.PendingSnapshotIsPreMade = true;
            closedSlot.PendingSourceSessionId = sessionId;
            closedSlot.HasPendingEdit = false;
            EnsureSlotWorkerRunningLocked(closedSlot);
          }
          else
          {
            closedSlot.ChangesLost = true;
            closedSlot.LostChangesError = snapError ?? "Unsaved changes could not be captured before locking.";
          }

          Monitor.PulseAll(_lock);
          closedTransition = ConsumeActiveTransitionLocked();
        }

        if (supersededClosed != null)
          CloseSnapshotSafe(supersededClosed);
        if (closedTransition.HasValue)
          InvokeSafe(() => ActiveSavesChanged?.Invoke(closedTransition.Value));
        InvokeSafe(() => StatusChanged?.Invoke(this, liveDb.Ioc));
        return closedRevision;
      }

      Database? supersededSnapshot;
      bool? activeTransition;
      long revision;

      lock (_lock)
      {
        if (sessionToken.IsClosed)
        {
          // Lost the race after the initial check; delegate to the closed-session path.
          Monitor.PulseAll(_lock);
        }
        else
        {
          DbSaveSlot slot = GetOrUpdateSlotLocked(key, liveDb, sessionId);

          slot.ShowDatabaseIocInStatus |= showDatabaseIocInStatus;
          revision = ++slot.LatestRevision;

          supersededSnapshot = slot.PendingSnapshot;
          if (snapshot != null)
          {
            slot.PendingSnapshot = snapshot;
            slot.PendingSnapshotIsPreMade = true;
            slot.HasPendingEdit = false;
          }
          else
          {
            slot.PendingSnapshot = null;
            slot.PendingSnapshotIsPreMade = false;
            slot.HasPendingEdit = true;
          }
          slot.PendingSourceLiveDb = liveDb;
          slot.PendingSourceSessionId = sessionId;

          EnsureSlotWorkerRunningLocked(slot);
          Monitor.PulseAll(_lock);
          activeTransition = ConsumeActiveTransitionLocked();
          goto NotifyEnqueued;
        }
      }

      return EnqueueInternal(liveDb, snapshot, showDatabaseIocInStatus);

    NotifyEnqueued:
      if (supersededSnapshot != null)
        CloseSnapshotSafe(supersededSnapshot);

      if (activeTransition.HasValue)
        InvokeSafe(() => ActiveSavesChanged?.Invoke(activeTransition.Value));
      InvokeSafe(() => StatusChanged?.Invoke(this, liveDb.Ioc));
      return revision;
    }

    private DbSaveSlot GetOrUpdateSlotLocked(string key, Database liveDb, long sessionId)
    {
      if (!_slots.TryGetValue(key, out var slot))
      {
        slot = new DbSaveSlot
        {
          Key = key,
          Ioc = liveDb.Ioc,
          LiveDb = liveDb,
          LiveSessionId = sessionId
        };
        _slots[key] = slot;
      }
      else if (slot.LiveSessionId != sessionId)
      {
        // Newly reopened database instance: reset session-scoped file hash tracking while
        // keeping any unresolved failure/loss metadata from a previously closed instance visible.
        slot.LiveDb = liveDb;
        slot.LiveSessionId = sessionId;
        slot.Ioc = liveDb.Ioc;
        slot.WasClosed = false;
        slot.LastWrittenHashOfFileOnDisk = null;
        slot.LastWrittenFileVersion = null;
      }
      else
      {
        slot.LiveDb = liveDb;
        slot.Ioc = liveDb.Ioc;
        slot.WasClosed = false;
      }

      return slot;
    }

    /// <summary>
    /// Retries a failed save using a fresh snapshot of the live database (or a still-preserved
    /// failed snapshot from a prior session). Returns <c>false</c> when changes were already lost
    /// after locking or the database session is already closed.
    /// </summary>
    public bool RetrySave(Database liveDb, Func<Database, Database> createSnapshot)
    {
      if (liveDb == null)
        throw new ArgumentNullException(nameof(liveDb));
      if (createSnapshot == null)
        throw new ArgumentNullException(nameof(createSnapshot));

      Database? snapshotToUse = null;
      Database? supersededSnapshot = null;
      bool? activeTransition = null;
      string key = GetKey(liveDb.Ioc);
      SessionToken sessionToken = GetSessionToken(liveDb);
      long sessionId = sessionToken.Id;

      lock (_lock)
      {
        if (sessionToken.IsClosed)
          return false;

        if (_slots.TryGetValue(key, out var slot))
        {
          if (slot.HasFailedSave)
          {
            if (slot.FailedSnapshot != null && slot.FailedSourceSessionId != sessionId)
            {
              snapshotToUse = slot.FailedSnapshot;
              slot.FailedSnapshot = null;
              supersededSnapshot = slot.PendingSnapshot;
              slot.LatestRevision++;
              slot.PendingSnapshot = snapshotToUse;
              slot.PendingSnapshotIsPreMade = true;
              slot.HasPendingEdit = false;
              slot.PendingSourceLiveDb = null;
              slot.PendingSourceSessionId = slot.FailedSourceSessionId;
              EnsureSlotWorkerRunningLocked(slot);
              Monitor.PulseAll(_lock);
              activeTransition = ConsumeActiveTransitionLocked();
            }
            else
            {
              // Explicit user Retry on the currently open database authorizes this session's retry
              // to resolve the unresolved failure once it succeeds.
              slot.FailedSourceSessionId = sessionId;
            }
          }
          else if (slot.ChangesLost)
          {
            // Only a lost-changes notice remains from a closed session; nothing failed to retry.
            return false;
          }
        }
      }

      if (supersededSnapshot != null)
        CloseSnapshotSafe(supersededSnapshot);

      if (snapshotToUse != null)
      {
        if (activeTransition.HasValue)
          InvokeSafe(() => ActiveSavesChanged?.Invoke(activeTransition.Value));
        InvokeSafe(() => StatusChanged?.Invoke(this, liveDb.Ioc));
        return true;
      }

      Database freshSnapshot = createSnapshot(liveDb);
      EnqueueSave(liveDb, freshSnapshot);
      return true;
    }

    /// <summary>
    /// Clears a post-lock lost-changes notice once the user has dismissed it without touching any
    /// active failed save or failed snapshot from the open session.
    /// </summary>
    public void AcknowledgeLostChanges(IOConnectionInfo? ioc)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return;

      bool changed = false;
      lock (_lock)
      {
        if (_slots.TryGetValue(key, out var slot) && slot.ChangesLost)
        {
          slot.ChangesLost = false;
          slot.LostChangesError = null;
          changed = true;
        }
      }

      if (changed && ioc != null)
        InvokeSafe(() => StatusChanged?.Invoke(this, ioc));
    }

    /// <summary>
    /// Notifies the coordinator that a database is being closed/locked. Marks the closing session
    /// token closed even if no save slot exists yet so racing enqueues cannot resurrect WasClosed
    /// or pin the closed database in memory.
    /// </summary>
    public void OnDatabaseClosed(
        IOConnectionInfo? ioc,
        Func<Database, Database>? createSnapshot = null,
        Database? closingDb = null)
    {
      string key = GetKey(ioc);
      if (string.IsNullOrEmpty(key))
        return;

      Database? dbToSnapshot = null;
      long snapSessionId = 0;
      Func<Database, Database>? snapFactory = createSnapshot ?? _createSnapshot;
      Database? snapshotToClose = null;
      bool? activeTransition = null;

      lock (_lock)
      {
        if (closingDb != null)
          GetSessionToken(closingDb).IsClosed = true;

        if (!_slots.TryGetValue(key, out var slot))
          return;

        if (slot.LiveDb != null)
          GetSessionToken(slot.LiveDb).IsClosed = true;
        if (slot.PendingSourceLiveDb != null)
          GetSessionToken(slot.PendingSourceLiveDb).IsClosed = true;

        slot.WasClosed = true;
        slot.NeedsSubsequentSync = false;

        bool needLockSnapshot = (slot.HasPendingEdit && slot.PendingSnapshot == null)
            || (slot.HasFailedSave && !slot.IsRunning && !slot.IsCapturingLockSnapshot
                && slot.PendingSnapshot == null && slot.FailedSnapshot == null && slot.LiveDb != null);

        if (needLockSnapshot)
        {
          dbToSnapshot = slot.PendingSourceLiveDb ?? slot.LiveDb;
          snapSessionId = slot.HasPendingEdit ? slot.PendingSourceSessionId : slot.FailedSourceSessionId;
          if (dbToSnapshot != null && snapFactory != null)
          {
            slot.IsCapturingLockSnapshot = true;
            slot.HasPendingEdit = false;
          }
          else
          {
            slot.HasPendingEdit = false;
            slot.HasFailedSave = false;
            slot.LastError = null;
            slot.FailedSourceSessionId = 0;
            slot.ChangesLost = true;
            slot.LostChangesError = "Unsaved changes could not be captured before locking.";
            slot.LiveDb = null;
            slot.PendingSourceLiveDb = null;
            snapshotToClose = slot.FailedSnapshot;
            slot.FailedSnapshot = null;
            activeTransition = ConsumeActiveTransitionLocked();
            Monitor.PulseAll(_lock);
          }
        }
        else
        {
          // Release strong references to the closed Database/MasterKey immediately so Full Lock
          // never keeps the unlocked database graph pinned in heap memory.
          slot.LiveDb = null;
          slot.PendingSourceLiveDb = null;

          if (slot.HasFailedSave
              && !slot.IsRunning
              && !slot.IsCapturingLockSnapshot
              && slot.PendingSnapshot == null
              && slot.FailedSnapshot != null)
          {
            Database rescue = slot.FailedSnapshot;
            slot.FailedSnapshot = null;
            slot.LatestRevision++;
            slot.PendingSnapshot = rescue;
            slot.PendingSnapshotIsPreMade = true;
            slot.PendingSourceLiveDb = null;
            slot.PendingSourceSessionId = slot.FailedSourceSessionId;
            EnsureSlotWorkerRunningLocked(slot);
            Monitor.PulseAll(_lock);
            activeTransition = ConsumeActiveTransitionLocked();
          }
          else if (slot.FailedSnapshot != null)
          {
            snapshotToClose = slot.FailedSnapshot;
            slot.FailedSnapshot = null;
          }
        }
      }

      if (dbToSnapshot != null && snapFactory != null)
      {
        Database? lockSnapshot = null;
        string? snapshotError = null;
        try
        {
          lockSnapshot = snapFactory(dbToSnapshot);
        }
        catch (Exception ex)
        {
          snapshotError = string.IsNullOrWhiteSpace(ex.Message)
              ? "Unsaved changes could not be captured before locking."
              : ex.Message;
        }

        // Release local reference before re-locking to avoid extending closed DB lifetime.
        dbToSnapshot = null;
        Database? supersededPending = null;

        lock (_lock)
        {
          if (_slots.TryGetValue(key, out var slot))
          {
            slot.IsCapturingLockSnapshot = false;
            slot.LiveDb = null;
            slot.PendingSourceLiveDb = null;

            if (lockSnapshot != null)
            {
              supersededPending = slot.PendingSnapshot;
              slot.PendingSnapshot = lockSnapshot;
              slot.PendingSnapshotIsPreMade = true;
              slot.PendingSourceSessionId = snapSessionId;
              snapshotToClose = slot.FailedSnapshot;
              slot.FailedSnapshot = null;
              EnsureSlotWorkerRunningLocked(slot);
            }
            else
            {
              slot.HasFailedSave = false;
              slot.LastError = null;
              slot.FailedSourceSessionId = 0;
              slot.ChangesLost = true;
              slot.LostChangesError = snapshotError ?? "Unsaved changes could not be captured before locking.";
              snapshotToClose = slot.FailedSnapshot;
              slot.FailedSnapshot = null;
            }

            activeTransition = ConsumeActiveTransitionLocked();
            Monitor.PulseAll(_lock);
          }
          else if (lockSnapshot != null)
          {
            snapshotToClose = lockSnapshot;
          }
        }

        if (supersededPending != null)
          CloseSnapshotSafe(supersededPending);
      }

      if (snapshotToClose != null)
        CloseSnapshotSafe(snapshotToClose);
      if (activeTransition.HasValue)
        InvokeSafe(() => ActiveSavesChanged?.Invoke(activeTransition.Value));
      if (ioc != null)
        InvokeSafe(() => StatusChanged?.Invoke(this, ioc));
    }

    /// <summary>
    /// Reconciles coordinator state after an external save (such as SetPassword or
    /// SynchronizeCachedDatabase) writes the live database directly.
    /// </summary>
    public void MarkExternalSaveSucceeded(Database liveDb, byte[]? hashOfFileOnDisk = null, string? lastFileVersion = null)
    {
      if (liveDb?.Ioc == null)
        return;

      string key = GetKey(liveDb.Ioc);
      long sessionId = GetSessionId(liveDb);
      Database? obsoleteFailedSnapshot = null;
      bool changed = false;

      lock (_lock)
      {
        if (!_slots.TryGetValue(key, out var slot))
          return;

        if (slot.LiveSessionId == sessionId && !IsSlotActiveLocked(slot))
        {
          slot.LastPersistedRevision = slot.LatestRevision;
          if (hashOfFileOnDisk != null)
            slot.LastWrittenHashOfFileOnDisk = (byte[])hashOfFileOnDisk.Clone();
          if (lastFileVersion != null)
            slot.LastWrittenFileVersion = lastFileVersion;

          if (slot.HasFailedSave && slot.FailedSourceSessionId == sessionId)
          {
            slot.HasFailedSave = false;
            slot.LastError = null;
            obsoleteFailedSnapshot = slot.FailedSnapshot;
            slot.FailedSnapshot = null;
            slot.FailedSourceSessionId = 0;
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
        return _slots.TryGetValue(targetKey!, out var slot) && IsSlotActiveLocked(slot);
      }

      return _slots.Values.Any(IsSlotActiveLocked);
    }

    private void EnsureSlotWorkerRunningLocked(DbSaveSlot slot)
    {
      if (slot.WorkerThread != null)
        return;

      var thread = new Thread(() => WorkerLoop(slot))
      {
        IsBackground = true,
        Name = "Kp2aBackgroundSaveWorker"
      };
      slot.WorkerThread = thread;
      thread.Start();
    }

    private void WorkerLoop(DbSaveSlot slot)
    {
      while (ExecuteOneIteration(slot))
      {
      }
    }

    private bool ExecuteOneIteration(DbSaveSlot slot)
    {
      Database? snapshot;
      bool isPreMade;
      Database? liveToSnapshot = null;
      Database? sourceLiveDb;
      long sourceSessionId;
      long revision;
      bool showIoc;
      bool wasClosed;
      byte[]? lastWrittenHash = null;
      string? lastWrittenFileVersion = null;
      IOConnectionInfo notifyIoc;

      lock (_lock)
      {
        if (slot.PendingSnapshot != null)
        {
          snapshot = slot.PendingSnapshot;
          isPreMade = slot.PendingSnapshotIsPreMade;
          sourceLiveDb = slot.WasClosed ? null : (slot.PendingSourceLiveDb ?? slot.LiveDb);
          sourceSessionId = slot.PendingSourceSessionId;
          revision = slot.LatestRevision;
          showIoc = slot.ShowDatabaseIocInStatus;
          wasClosed = slot.WasClosed;
          if (isPreMade && sourceSessionId == slot.LiveSessionId)
          {
            lastWrittenHash = slot.LastWrittenHashOfFileOnDisk;
            lastWrittenFileVersion = slot.LastWrittenFileVersion;
          }
          slot.PendingSnapshot = null;
          slot.PendingSnapshotIsPreMade = false;
          slot.PendingSourceLiveDb = null;
          slot.ShowDatabaseIocInStatus = false;
          slot.IsRunning = true;
          notifyIoc = slot.Ioc;
        }
        else if (slot.HasPendingEdit && !slot.WasClosed && (slot.PendingSourceLiveDb ?? slot.LiveDb) is { } live && _createSnapshot != null)
        {
          snapshot = null;
          isPreMade = false;
          liveToSnapshot = live;
          sourceLiveDb = live;
          sourceSessionId = slot.PendingSourceSessionId;
          revision = slot.LatestRevision;
          showIoc = slot.ShowDatabaseIocInStatus;
          wasClosed = false;
          slot.HasPendingEdit = false;
          slot.PendingSourceLiveDb = null;
          slot.ShowDatabaseIocInStatus = false;
          slot.IsRunning = true;
          notifyIoc = slot.Ioc;
        }
        else
        {
          slot.WorkerThread = null;
          Monitor.PulseAll(_lock);
          return false;
        }
      }

      BackgroundSaveResult result;
      if (snapshot == null && liveToSnapshot != null)
      {
        try
        {
          snapshot = _createSnapshot!(liveToSnapshot);
          result = null!;
        }
        catch (Exception ex)
        {
          snapshot = null;
          result = new BackgroundSaveResult
          {
            Success = false,
            ErrorMessage = string.IsNullOrWhiteSpace(ex.Message) ? "Failed to snapshot database." : ex.Message
          };
        }
      }
      else
      {
        result = null!;
      }

      if (snapshot != null)
      {
        // Only apply stored file state to pre-made snapshots that were captured before the
        // previous save finished. Fresh lazy snapshots already come from the live database.
        if (isPreMade && (lastWrittenHash != null || lastWrittenFileVersion != null))
        {
          _applyLastWrittenFileState?.Invoke(snapshot, lastWrittenHash, lastWrittenFileVersion);
        }

        try
        {
          result = _saveExecutor(new BackgroundSaveRequest
          {
            LiveDatabase = sourceLiveDb,
            Snapshot = snapshot,
            Ioc = notifyIoc,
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
      }

      // Drop local reference to live database as soon as the save returns so Full Lock can GC it.
      liveToSnapshot = null;

      bool preservedAfterLock = false;
      bool preserveAttempted = false;
      Database? snapshotToClose = null;
      Database? extraSnapshotToClose = null;
      Database? syncDb = null;
      Database? failedDb = null;
      string? failedError = null;
      bool? activeTransition;

      while (true)
      {
        bool needPreserveOnLockFailure = false;
        lock (_lock)
        {
          if (!result.Success
              && !preserveAttempted
              && slot.PendingSnapshot == null
              && !slot.HasPendingEdit
              && slot.WasClosed
              && snapshot != null
              && _preserveSnapshotOnLockFailure != null)
          {
            // Keep slot.IsRunning = true while writing the encrypted unmerged copy so any
            // subsequent LoadDb WaitForPendingSaves(ioc) sees the copy once it finishes.
            needPreserveOnLockFailure = true;
          }
          else
          {
            slot.IsRunning = false;

            if (result.Success)
            {
              slot.LastPersistedRevision = Math.Max(slot.LastPersistedRevision, revision);
              if (!slot.WasClosed && sourceSessionId == slot.LiveSessionId)
              {
                if (result.MergedOtherVersion)
                {
                  // This save merged external/remote changes that any already-captured pre-merge
                  // snapshot does not contain. Clear stored hash/version so pre-merge snapshots
                  // detect the conflict and merge rather than silently overwriting remote changes.
                  slot.LastWrittenHashOfFileOnDisk = null;
                  slot.LastWrittenFileVersion = null;
                }
                else
                {
                  if (result.WrittenHashOfFileOnDisk != null)
                    slot.LastWrittenHashOfFileOnDisk = (byte[])result.WrittenHashOfFileOnDisk.Clone();
                  if (result.WrittenFileVersion != null)
                    slot.LastWrittenFileVersion = result.WrittenFileVersion;
                }
              }

              if (result.RequiresSubsequentSync && !result.SavedAfterLock)
                slot.NeedsSubsequentSync = true;

              // Only clear an unresolved failure when this save covers the failed revision from the
              // same database session (never hide lost post-lock changes).
              bool resolvesPriorFailure = slot.HasFailedSave
                  && revision >= slot.FailedRevision
                  && sourceSessionId == slot.FailedSourceSessionId;

              if (resolvesPriorFailure)
              {
                slot.HasFailedSave = false;
                slot.LastError = null;
                if (slot.FailedSnapshot != null && !ReferenceEquals(slot.FailedSnapshot, snapshot))
                  extraSnapshotToClose = slot.FailedSnapshot;
                slot.FailedSnapshot = null;
                slot.FailedSourceSessionId = 0;
              }

              snapshotToClose = snapshot;

              if (slot.PendingSnapshot == null && !slot.HasPendingEdit)
              {
                if (slot.NeedsSubsequentSync && !slot.WasClosed && !result.SavedAfterLock && slot.LiveDb != null)
                {
                  slot.NeedsSubsequentSync = false;
                  syncDb = slot.LiveDb;
                }
                else if (slot.WasClosed || result.SavedAfterLock)
                {
                  slot.NeedsSubsequentSync = false;
                  slot.LiveDb = null;
                  if (slot.FailedSnapshot != null && !ReferenceEquals(slot.FailedSnapshot, snapshot))
                  {
                    extraSnapshotToClose = slot.FailedSnapshot;
                    slot.FailedSnapshot = null;
                  }
                }
              }
            }
            else
            {
              string errorMsg = string.IsNullOrWhiteSpace(result.ErrorMessage)
                  ? "Failed to save database."
                  : result.ErrorMessage;

              if (slot.PendingSnapshot != null || slot.HasPendingEdit)
              {
                slot.HasFailedSave = true;
                slot.FailedRevision = Math.Max(slot.FailedRevision, revision);
                slot.LastError = errorMsg;
                slot.FailedSourceSessionId = sourceSessionId;
                snapshotToClose = snapshot;
              }
              else if (slot.WasClosed)
              {
                // Never retain a decrypted PwDatabase snapshot or MasterKey in RAM across Full Lock.
                snapshotToClose = snapshot;
                if (slot.FailedSnapshot != null && !ReferenceEquals(slot.FailedSnapshot, snapshot))
                  extraSnapshotToClose = slot.FailedSnapshot;
                slot.FailedSnapshot = null;
                slot.LiveDb = null;

                if (preservedAfterLock)
                {
                  // Safely written as an encrypted unmerged copy in internal storage; next unlock merges it.
                  slot.HasFailedSave = false;
                  slot.LastError = null;
                  slot.FailedSourceSessionId = 0;
                }
                else
                {
                  slot.HasFailedSave = false;
                  slot.LastError = null;
                  slot.FailedSourceSessionId = 0;
                  slot.ChangesLost = true;
                  slot.LostChangesError = errorMsg;
                }
              }
              else
              {
                slot.HasFailedSave = true;
                slot.FailedRevision = Math.Max(slot.FailedRevision, revision);
                slot.LastError = errorMsg;
                slot.FailedSourceSessionId = sourceSessionId;
                // Preserve the failed snapshot while unlocked so locking can attempt one rescue save.
                if (slot.FailedSnapshot != null && !ReferenceEquals(slot.FailedSnapshot, snapshot))
                  extraSnapshotToClose = slot.FailedSnapshot;
                slot.FailedSnapshot = snapshot;
              }

              if (!slot.WasClosed && sourceLiveDb != null)
              {
                failedDb = sourceLiveDb;
                failedError = slot.LastError;
              }
            }

            activeTransition = ConsumeActiveTransitionLocked();
            Monitor.PulseAll(_lock);
            break;
          }
        }

        if (needPreserveOnLockFailure)
        {
          preserveAttempted = true;
          preservedAfterLock = PreserveSnapshotSafe(snapshot!);
        }
      }

      // Release local reference before notifications.
      sourceLiveDb = null;

      if (extraSnapshotToClose != null)
        CloseSnapshotSafe(extraSnapshotToClose);
      if (snapshotToClose != null)
        CloseSnapshotSafe(snapshotToClose);

      InvokeSafe(() => StatusChanged?.Invoke(this, notifyIoc));

      if (failedDb != null && failedError != null)
        InvokeSafe(() => SaveFailed?.Invoke(failedDb, failedError));

      if (syncDb != null)
        InvokeSafe(() => SubsequentSyncRequested?.Invoke(syncDb));

      if (activeTransition.HasValue)
        InvokeSafe(() => ActiveSavesChanged?.Invoke(activeTransition.Value));

      return true;
    }

    private bool PreserveSnapshotSafe(Database snapshot)
    {
      try
      {
        return _preserveSnapshotOnLockFailure?.Invoke(snapshot) == true;
      }
      catch
      {
        return false;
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
