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

using System.Collections.Concurrent;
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
  public sealed class BackgroundSaveTests : IDisposable
  {
    private readonly string _folder = Directory.CreateTempSubdirectory("kp2a-bgsave").FullName;

    public void Dispose()
    {
      Java.Lang.Thread.OnSleep = () => { };
      Java.Lang.Thread.OnInterruptedCheck = () => { };
      if (Directory.Exists(_folder))
        Directory.Delete(_folder, true);
    }

    private static Database CloneStubDb(Database db) => new Database
    {
      Ioc = db.Ioc.CloneDeep(),
      Lines = new SortedSet<string>(db.Lines),
      MasterKey = db.MasterKey,
      MasterKeyChanged = db.MasterKeyChanged,
      OtherVersion = db.OtherVersion,
      UseFileTransaction = db.UseFileTransaction
    };

    private static byte[] Text(params string[] lines) => Encoding.UTF8.GetBytes(string.Join('\n', lines));

    // ------------------------------------------------------------------
    // Part 1: Default-on SyncInBackgroundPreference
    // ------------------------------------------------------------------

    [Fact]
    public void SyncInBackgroundDefaultsToTrueAndPreservesExplicitUserChoice()
    {
      Assert.True(SyncPreferencesPolicy.DefaultSyncInBackground);
      Assert.True(SyncPreferencesPolicy.ResolveSyncInBackground(null));
      Assert.False(SyncPreferencesPolicy.ResolveSyncInBackground(false));
      Assert.True(SyncPreferencesPolicy.ResolveSyncInBackground(true));

      var prefs = new Dictionary<string, bool>(StringComparer.Ordinal);
      bool Read(string key, bool def) => prefs.TryGetValue(key, out bool val) ? val : def;

      // Unset -> defaults to true
      Assert.True(SyncPreferencesPolicy.ReadSyncInBackground(Read, "SyncOfflineCacheInBackground_key"));

      // Explicit false -> preserved
      prefs["SyncOfflineCacheInBackground_key"] = false;
      Assert.False(SyncPreferencesPolicy.ReadSyncInBackground(Read, "SyncOfflineCacheInBackground_key"));

      // Explicit true -> preserved
      prefs["SyncOfflineCacheInBackground_key"] = true;
      Assert.True(SyncPreferencesPolicy.ReadSyncInBackground(Read, "SyncOfflineCacheInBackground_key"));
    }

    // ------------------------------------------------------------------
    // Invariant 1: Edit during an in-flight save + coalescing
    // ------------------------------------------------------------------

    [Fact]
    public void EditDuringInFlightSaveDoesNotCorruptAndSavesAgain()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      var writtenSnapshots = new ConcurrentQueue<string[]>();
      int saveCount = 0;

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        int n = Interlocked.Increment(ref saveCount);
        if (n == 1)
        {
          firstSaveStarted.Set();
          Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
        }
        writtenSnapshots.Enqueue(req.Snapshot.Lines.ToArray());
        return new BackgroundSaveResult { Success = true, RequiresSubsequentSync = true };
      });

      using var syncRequested = new ManualResetEventSlim(false);
      int syncRequests = 0;
      coordinator.SubsequentSyncRequested += _ =>
      {
        Interlocked.Increment(ref syncRequests);
        syncRequested.Set();
      };

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "sftp://server/vault.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.HasActiveSaves);
      Assert.Equal(BackgroundSaveState.Saving, coordinator.GetStatus(db.Ioc).State);

      // Edit live DB while Save 1 is in flight; snapshot 1 must stay untouched.
      db.Lines.Add("edit-2");
      coordinator.EnqueueSave(db, CloneStubDb(db));

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));
      Assert.True(syncRequested.Wait(TimeSpan.FromSeconds(5)));

      Assert.Equal(2, saveCount);
      Assert.Equal(1, syncRequests);
      Assert.False(coordinator.HasActiveSaves);
      Assert.Equal(BackgroundSaveState.Idle, coordinator.GetStatus(db.Ioc).State);

      Assert.True(writtenSnapshots.TryDequeue(out var first));
      Assert.True(writtenSnapshots.TryDequeue(out var second));
      Assert.Equal(new[] { "edit-1", "shared" }, first);
      Assert.Equal(new[] { "edit-1", "edit-2", "shared" }, second);
    }

    [Fact]
    public void MultipleWaitingSavesCoalesceIntoOneWriteAndOneSync()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      var writtenSnapshots = new ConcurrentQueue<string[]>();
      int closedSnapshots = 0;
      int saveCount = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            if (Interlocked.Increment(ref saveCount) == 1)
            {
              firstSaveStarted.Set();
              Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
            }
            writtenSnapshots.Enqueue(req.Snapshot.Lines.ToArray());
            return new BackgroundSaveResult { Success = true, RequiresSubsequentSync = true };
          },
          closeSnapshot: _ => Interlocked.Increment(ref closedSnapshots));

      using var syncRequested = new ManualResetEventSlim(false);
      using var becameIdle = new ManualResetEventSlim(false);
      int syncRequests = 0;
      coordinator.SubsequentSyncRequested += _ =>
      {
        Interlocked.Increment(ref syncRequests);
        syncRequested.Set();
      };
      coordinator.ActiveSavesChanged += active =>
      {
        if (!active)
          becameIdle.Set();
      };

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "sftp://server/vault.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      // Four rapid edits arrive while Save 1 is still encrypting -> must coalesce into ONE follow-up save!
      for (int i = 2; i <= 5; i++)
      {
        db.Lines.Add($"edit-{i}");
        coordinator.EnqueueSave(db, CloneStubDb(db));
      }

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));
      Assert.True(syncRequested.Wait(TimeSpan.FromSeconds(5)));
      Assert.True(becameIdle.Wait(TimeSpan.FromSeconds(5)));

      Assert.Equal(2, saveCount);
      Assert.Equal(1, syncRequests);
      Assert.Equal(5, closedSnapshots); // 3 superseded + 2 written

      Assert.True(writtenSnapshots.TryDequeue(out var first));
      Assert.True(writtenSnapshots.TryDequeue(out var coalesced));
      Assert.Equal(new[] { "edit-1", "shared" }, first);
      Assert.Equal(new[] { "edit-1", "edit-2", "edit-3", "edit-4", "edit-5", "shared" }, coalesced);
    }

    // ------------------------------------------------------------------
    // Invariant 2: Cancelling background sync never drops a waiting save
    // ------------------------------------------------------------------

    [Fact]
    public void CancellingBackgroundSyncNeverDropsQueuedOrRunningSave()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      var written = new ConcurrentQueue<string[]>();

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        if (req.Revision == 1)
        {
          firstSaveStarted.Set();
          Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
        }
        written.Enqueue(req.Snapshot.Lines.ToArray());
        return new BackgroundSaveResult { Success = true };
      });

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "sftp://server/vault.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      db.Lines.Add("edit-2");
      coordinator.EnqueueSave(db, CloneStubDb(db));

      // Simulate interrupting a sync thread / CancelBackgroundOperations: coordinator has no
      // cancel API and continues undisturbed.
      Java.Lang.Thread.InterruptCurrent();
      Assert.True(Java.Lang.Thread.Interrupted());

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));

      Assert.Equal(2, written.Count);
      var all = written.ToArray();
      Assert.Contains("edit-2", all[^1]);
    }

    // ------------------------------------------------------------------
    // Invariant 3: Locking while a save runs still persists to storage
    // ------------------------------------------------------------------

    [Fact]
    public async Task LockingWhileSaveRunsStillPersistsToCacheAndSurvivesUnlock()
    {
      var server = SafeUploadTests.Server.Create();
      server.Content = Text("shared");
      var app = new CoordinatorTestApp(_folder, server);
      app.Storage().OpenFileForRead(app.Database.Ioc).Dispose();
      app.Database.Lines = new SortedSet<string> { "shared" };

      using var saveStarted = new ManualResetEventSlim(false);
      using var allowWrite = new ManualResetEventSlim(false);
      int syncRequestsAfterLock = 0;

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        saveStarted.Set();
        Assert.True(allowWrite.Wait(TimeSpan.FromSeconds(5)));

        // Write offline to cache (identical to SaveDb with SyncInBackground = true)
        var storage = app.Storage();
        storage.IsOffline = true;
        storage.WarnWhenSaveToRemoteFails = false;
        req.Snapshot.SaveData(storage);
        return new BackgroundSaveResult { Success = true, RequiresSubsequentSync = true };
      });
      coordinator.SubsequentSyncRequested += _ => Interlocked.Increment(ref syncRequestsAfterLock);
      app.Coordinator = coordinator;

      // User makes an edit, screen closes immediately
      app.Database.Lines.Add("saved-before-lock");
      coordinator.EnqueueSave(app.Database, CloneStubDb(app.Database));
      Assert.True(saveStarted.Wait(TimeSpan.FromSeconds(5)));

      // User locks the vault immediately (full lock) while the save is still encrypting/writing!
      app.IsLocked = true;
      coordinator.OnDatabaseClosed(app.Database.Ioc);

      // Unblock the in-flight save and immediately trigger LoadDb (re-unlock)!
      var unlockTask = Task.Run(() =>
      {
        app.IsLocked = false;
        bool loadedOk = false;
        var load = new LoadDb(app, app.Database.Ioc, null!, new CompositeKey(""), "",
            new ActionOnOperationFinished(app, (ok, _, _) => loadedOk = ok), true, true);
        load.Run();
        return (loadedOk, load.RequiresSubsequentSync);
      });

      await Task.Delay(50);
      Assert.False(unlockTask.IsCompleted); // LoadDb must wait for pending pre-lock save!

      allowWrite.Set();
      var (ok, requiresSync) = await unlockTask;

      Assert.True(ok);
      Assert.True(requiresSync);
      Assert.Equal(0, syncRequestsAfterLock); // Closed DB must not fire background sync while locked
      Assert.Equal(0, app.Questions);         // No conflict prompt on lock screen
      Assert.Contains("saved-before-lock", app.Database.Lines);
    }

    // ------------------------------------------------------------------
    // Invariant 4: Failed save keeps edit in memory, supports retry, not hidden
    // ------------------------------------------------------------------

    [Fact]
    public void FailedSaveKeepsEditInMemoryNotifiesAndCanBeRetried()
    {
      bool shouldFail = true;
      using var failedNotified = new ManualResetEventSlim(false);
      var failedEvents = new ConcurrentQueue<(Database Db, string Error)>();
      var written = new List<string[]>();

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        if (shouldFail)
          return new BackgroundSaveResult { Success = false, ErrorMessage = "Disk full" };
        written.Add(req.Snapshot.Lines.ToArray());
        return new BackgroundSaveResult { Success = true };
      });
      coordinator.SaveFailed += (db, err) =>
      {
        failedEvents.Enqueue((db, err));
        failedNotified.Set();
      };

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/vault.kdbx" },
        Lines = new SortedSet<string> { "shared", "important-edit" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));
      Assert.True(failedNotified.Wait(TimeSpan.FromSeconds(5)));

      // Edit stays in memory; failure is recorded and reported
      Assert.Contains("important-edit", db.Lines);
      Assert.Single(failedEvents);
      Assert.True(failedEvents.TryDequeue(out var failed));
      Assert.Equal("Disk full", failed.Error);
      var status = coordinator.GetStatus(db.Ioc);
      Assert.Equal(BackgroundSaveState.Failed, status.State);
      Assert.True(status.HasFailedSave);
      Assert.Equal("Disk full", status.ErrorMessage);
      Assert.True(coordinator.HasPendingOrFailedSave(db.Ioc));

      // Retry succeeds and clears failure
      shouldFail = false;
      coordinator.RetrySave(db, CloneStubDb);
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));

      Assert.Single(written);
      Assert.Contains("important-edit", written[0]);
      Assert.False(coordinator.HasFailedSave(db.Ioc));
      Assert.Equal(BackgroundSaveState.Idle, coordinator.GetStatus(db.Ioc).State);
    }

    [Fact]
    public void LaterSaveStartingOrDifferentDbOrReopenedDbDoesNotHidePriorFailure()
    {
      using var secondSaveBlocked = new ManualResetEventSlim(false);
      using var allowSecondSave = new ManualResetEventSlim(false);
      int dbACalls = 0;

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        if (req.Ioc.Path.EndsWith("a.kdbx", StringComparison.Ordinal))
        {
          int call = Interlocked.Increment(ref dbACalls);
          if (call == 1)
            return new BackgroundSaveResult { Success = false, ErrorMessage = "Storage error" };
          if (call == 2)
          {
            secondSaveBlocked.Set();
            Assert.True(allowSecondSave.Wait(TimeSpan.FromSeconds(5)));
            return new BackgroundSaveResult { Success = false, ErrorMessage = "Still failing" };
          }
          return new BackgroundSaveResult { Success = true };
        }
        return new BackgroundSaveResult { Success = true };
      });

      var dbA = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/a.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-a1" }
      };
      var dbB = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/b.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-b1" }
      };

      // 1. Save on DB A fails
      coordinator.EnqueueSave(dbA, CloneStubDb(dbA));
      Assert.True(coordinator.WaitForPendingSaves(dbA.Ioc, TimeSpan.FromSeconds(5)));
      Assert.Equal(BackgroundSaveState.Failed, coordinator.GetStatus(dbA.Ioc).State);

      // 2. Later save on DB B succeeds -> MUST NOT hide DB A's failure!
      coordinator.EnqueueSave(dbB, CloneStubDb(dbB));
      Assert.True(coordinator.WaitForPendingSaves(dbB.Ioc, TimeSpan.FromSeconds(5)));
      Assert.Equal(BackgroundSaveState.Idle, coordinator.GetStatus(dbB.Ioc).State);
      Assert.Equal(BackgroundSaveState.Failed, coordinator.GetStatus(dbA.Ioc).State);

      // 3. Later save starts on DB A -> while running, failure MUST stay visible!
      dbA.Lines.Add("edit-a2");
      coordinator.EnqueueSave(dbA, CloneStubDb(dbA));
      Assert.True(secondSaveBlocked.Wait(TimeSpan.FromSeconds(5)));
      var duringSecond = coordinator.GetStatus(dbA.Ioc);
      Assert.Equal(BackgroundSaveState.Failed, duringSecond.State);
      Assert.True(duringSecond.HasFailedSave);
      Assert.True(duringSecond.IsSaving);

      allowSecondSave.Set();
      Assert.True(coordinator.WaitForPendingSaves(dbA.Ioc, TimeSpan.FromSeconds(5)));
      Assert.Equal(BackgroundSaveState.Failed, coordinator.GetStatus(dbA.Ioc).State);

      // 4. If DB A is reopened as a brand new Database instance (without the failed in-memory edits)
      //    and a new edit is saved on that new instance, it MUST NOT hide the prior instance's failure!
      var reopenedDbA = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/a.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-new-session" }
      };
      coordinator.EnqueueSave(reopenedDbA, CloneStubDb(reopenedDbA));
      Assert.True(coordinator.WaitForPendingSaves(reopenedDbA.Ioc, TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.HasFailedSave(reopenedDbA.Ioc));
      Assert.Equal(BackgroundSaveState.Failed, coordinator.GetStatus(reopenedDbA.Ioc).State);
    }

    // ------------------------------------------------------------------
    // Save during sync + sync waiting for pending save
    // ------------------------------------------------------------------

    [Fact]
    public async Task SaveDuringSyncPreventsReloadFromWipingPendingEditAndSyncWaitsForSave()
    {
      var server = SafeUploadTests.Server.Create();
      server.Content = Text("shared");
      var app = new CoordinatorTestApp(_folder, server);
      app.Storage().OpenFileForRead(app.Database.Ioc).Dispose();
      app.Database.Lines = new SortedSet<string> { "shared" };

      // Another device updates the server
      server.Content = Text("shared", "from desktop");

      using var saveStarted = new ManualResetEventSlim(false);
      using var allowSaveFinish = new ManualResetEventSlim(false);

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        saveStarted.Set();
        Assert.True(allowSaveFinish.Wait(TimeSpan.FromSeconds(5)));
        var storage = app.Storage();
        storage.IsOffline = true;
        req.Snapshot.SaveData(storage);
        return new BackgroundSaveResult { Success = true, RequiresSubsequentSync = true };
      });
      app.Coordinator = coordinator;

      // User saves an edit; local cache write is in-flight
      app.Database.Lines.Add("from phone");
      coordinator.EnqueueSave(app.Database, CloneStubDb(app.Database));
      Assert.True(saveStarted.Wait(TimeSpan.FromSeconds(5)));

      // A sync starts while the local save is still running: it must wait for the local save,
      // then merge BOTH "from desktop" and "from phone" rather than reloading and losing "from phone"!
      using var syncDone = new ManualResetEventSlim(false);
      bool syncSuccess = false;
      var syncTask = Task.Run(() =>
      {
        new SynchronizeCachedDatabase(app, app.Database, new ActionOnOperationFinished(app, (ok, _, _) =>
        {
          syncSuccess = ok;
          syncDone.Set();
        }), new BackgroundDatabaseModificationLocker(app)).Run();
      });

      await Task.Delay(50);
      Assert.False(syncDone.IsSet); // Sync is waiting for pending local save

      allowSaveFinish.Set();
      Assert.True(syncDone.Wait(TimeSpan.FromSeconds(10)));
      await syncTask;

      Assert.True(syncSuccess);
      Assert.Equal(new[] { "from desktop", "from phone", "shared" },
          Encoding.UTF8.GetString(server.Content!).Split('\n'));
      Assert.Contains("from phone", app.Database.Lines);
      Assert.Contains("from desktop", app.Database.Lines);
    }

    [Fact]
    public void CoalescedSavesPropagateWrittenFileHashToAvoidFalseConflict()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      byte[]? observedHashOnSecondSave = null;
      string? observedVersionOnSecondSave = null;

      byte[] hash1 = SHA256.HashData(Text("v1"));

      var appliedHashes = new Dictionary<Database, (byte[]? Hash, string? Version)>();
      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            if (req.Revision == 1)
            {
              firstSaveStarted.Set();
              Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
              return new BackgroundSaveResult
              {
                Success = true,
                WrittenHashOfFileOnDisk = hash1,
                WrittenFileVersion = "v1-etag"
              };
            }

            if (appliedHashes.TryGetValue(req.Snapshot, out var state))
            {
              observedHashOnSecondSave = state.Hash;
              observedVersionOnSecondSave = state.Version;
            }
            return new BackgroundSaveResult { Success = true };
          },
          applyLastWrittenFileState: (snap, hash, ver) => appliedHashes[snap] = (hash, ver));

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///local/vault.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      db.Lines.Add("edit-2");
      coordinator.EnqueueSave(db, CloneStubDb(db));

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));

      Assert.Equal(hash1, observedHashOnSecondSave);
      Assert.Equal("v1-etag", observedVersionOnSecondSave);
    }

    [Fact]
    public void MergedSaveDoesNotPropagateMergedHashToPreMergeCoalescedSnapshot()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      byte[]? observedHashOnSecondSave = null;
      string? observedVersionOnSecondSave = null;

      byte[] mergedHash = SHA256.HashData(Text("v1-plus-remote"));
      var appliedHashes = new ConcurrentDictionary<Database, (byte[]? Hash, string? Version)>();
      int call = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            if (Interlocked.Increment(ref call) == 1)
            {
              firstSaveStarted.Set();
              Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
              return new BackgroundSaveResult
              {
                Success = true,
                MergedOtherVersion = true,
                WrittenHashOfFileOnDisk = mergedHash,
                WrittenFileVersion = "v1-merged-etag"
              };
            }

            if (appliedHashes.TryGetValue(req.Snapshot, out var state))
            {
              observedHashOnSecondSave = state.Hash;
              observedVersionOnSecondSave = state.Version;
            }
            return new BackgroundSaveResult { Success = true };
          },
          applyLastWrittenFileState: (snap, hash, ver) => appliedHashes[snap] = (hash, ver));

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///local/merged-vault.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      // Edit 2 snapshot is taken BEFORE Save 1 merged remote changes -> must NOT receive mergedHash!
      db.Lines.Add("edit-2");
      coordinator.EnqueueSave(db, CloneStubDb(db));

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));

      Assert.Null(observedHashOnSecondSave);
      Assert.Null(observedVersionOnSecondSave);
    }

    [Fact]
    public void FullLockReleasesClosedDatabaseAndFailedSnapshotReferences()
    {
      int closedSnapshots = 0;
      using var rescueIdle = new ManualResetEventSlim(false);
      int attempts = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            Interlocked.Increment(ref attempts);
            return new BackgroundSaveResult { Success = false, ErrorMessage = "Read-only media" };
          },
          closeSnapshot: _ => Interlocked.Increment(ref closedSnapshots));
      coordinator.ActiveSavesChanged += active =>
      {
        if (!active && Volatile.Read(ref attempts) >= 2)
          rescueIdle.Set();
      };

      var ioc = new IOConnectionInfo { Path = "file:///storage/locked-fail.kdbx" };
      var (liveWeak, snapWeak) = EnqueueFailAndCloseForGcTest(coordinator, ioc, rescueIdle);

      for (int i = 0; i < 4; i++)
      {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
      }

      Assert.Equal(2, attempts);
      Assert.Equal(1, closedSnapshots);
      var status = coordinator.GetStatus(ioc);
      Assert.Equal(BackgroundSaveState.Failed, status.State);
      Assert.False(status.HasFailedSave);
      Assert.True(status.ChangesLost); // No preserver provided -> truthfully marked lost
      Assert.Equal("Read-only media", status.LostChangesError);
      Assert.Equal("Read-only media", status.ErrorMessage);
      Assert.False(liveWeak.TryGetTarget(out _));
      Assert.False(snapWeak.TryGetTarget(out _));

      // Reopening and calling RetrySave must NOT clear lost-changes warning without the edit.
      var reopened = new Database
      {
        Ioc = ioc,
        Lines = new SortedSet<string> { "shared" }
      };
      Assert.False(coordinator.RetrySave(reopened, CloneStubDb));
      Assert.True(coordinator.GetStatus(ioc).ChangesLost);

      coordinator.AcknowledgeLostChanges(ioc);
      Assert.Equal(BackgroundSaveState.Idle, coordinator.GetStatus(ioc).State);
      Assert.False(coordinator.HasFailedSave(ioc));
      Assert.False(coordinator.GetStatus(ioc).ChangesLost);
      Assert.Null(coordinator.GetStatus(ioc).LostChangesError);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static (WeakReference<Database> liveRef, WeakReference<Database> snapRef) EnqueueFailAndCloseForGcTest(
        BackgroundSaveCoordinator coordinator, IOConnectionInfo ioc, ManualResetEventSlim rescueIdle)
    {
      var live = new Database
      {
        Ioc = ioc,
        Lines = new SortedSet<string> { "secret-edit" }
      };
      var snap = CloneStubDb(live);
      coordinator.EnqueueSave(live, snap);
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.HasFailedSave(ioc));

      // Full lock closes DB: triggers one final rescue attempt, then must release both live DB
      // and failed snapshot so decrypted data cannot stay pinned in heap memory across lock.
      coordinator.OnDatabaseClosed(ioc);
      Assert.True(rescueIdle.Wait(TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));

      return (new WeakReference<Database>(live), new WeakReference<Database>(snap));
    }

    [Fact]
    public void PostLockSaveFailurePreservesEncryptedSnapshotAndClearsError()
    {
      using var saveStarted = new ManualResetEventSlim(false);
      using var allowFail = new ManualResetEventSlim(false);
      using var becameIdle = new ManualResetEventSlim(false);
      string[]? preservedLines = null;
      int closedSnapshots = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            saveStarted.Set();
            Assert.True(allowFail.Wait(TimeSpan.FromSeconds(5)));
            return new BackgroundSaveResult { Success = false, ErrorMessage = "content:// write failed" };
          },
          closeSnapshot: _ => Interlocked.Increment(ref closedSnapshots),
          preserveSnapshotOnLockFailure: snap =>
          {
            preservedLines = snap.Lines.ToArray();
            return true;
          });
      coordinator.ActiveSavesChanged += active =>
      {
        if (!active)
          becameIdle.Set();
      };

      var ioc = new IOConnectionInfo { Path = "content://provider/vault.kdbx" };
      var (liveWeak, snapWeak) = EnqueueLockAndPreserveForGcTest(coordinator, ioc, saveStarted, allowFail, becameIdle);

      for (int i = 0; i < 4; i++)
      {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
      }

      Assert.NotNull(preservedLines);
      Assert.Contains("new-password", preservedLines!);
      Assert.Equal(1, closedSnapshots);
      Assert.False(coordinator.HasFailedSave(ioc));
      Assert.False(coordinator.GetStatus(ioc).ChangesLost);
      Assert.False(liveWeak.TryGetTarget(out _));
      Assert.False(snapWeak.TryGetTarget(out _));
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static (WeakReference<Database> liveRef, WeakReference<Database> snapRef) EnqueueLockAndPreserveForGcTest(
        BackgroundSaveCoordinator coordinator,
        IOConnectionInfo ioc,
        ManualResetEventSlim saveStarted,
        ManualResetEventSlim allowFail,
        ManualResetEventSlim becameIdle)
    {
      var live = new Database
      {
        Ioc = ioc,
        Lines = new SortedSet<string> { "shared", "new-password" }
      };
      var snap = CloneStubDb(live);
      coordinator.EnqueueSave(live, snap);
      Assert.True(saveStarted.Wait(TimeSpan.FromSeconds(5)));

      coordinator.OnDatabaseClosed(ioc);
      allowFail.Set();
      Assert.True(becameIdle.Wait(TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));

      return (new WeakReference<Database>(live), new WeakReference<Database>(snap));
    }

    [Fact]
    public void StuckSaveOnOneDatabaseDoesNotBlockAnotherDatabase()
    {
      using var dbAStarted = new ManualResetEventSlim(false);
      using var releaseDbA = new ManualResetEventSlim(false);
      bool dbBSaved = false;

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        if (req.Ioc.Path.EndsWith("a.kdbx", StringComparison.Ordinal))
        {
          dbAStarted.Set();
          Assert.True(releaseDbA.Wait(TimeSpan.FromSeconds(5)));
          return new BackgroundSaveResult { Success = true };
        }
        dbBSaved = true;
        return new BackgroundSaveResult { Success = true };
      });

      var dbA = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/a.kdbx" },
        Lines = new SortedSet<string> { "a-edit" }
      };
      var dbB = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/b.kdbx" },
        Lines = new SortedSet<string> { "b-edit" }
      };

      coordinator.EnqueueSave(dbA, CloneStubDb(dbA));
      Assert.True(dbAStarted.Wait(TimeSpan.FromSeconds(5)));

      // Database B must finish immediately even while database A waits on an unanswered prompt.
      coordinator.EnqueueSave(dbB, CloneStubDb(dbB));
      Assert.True(coordinator.WaitForPendingSaves(dbB.Ioc, TimeSpan.FromSeconds(2)));
      Assert.True(dbBSaved);

      releaseDbA.Set();
      Assert.True(coordinator.WaitForPendingSaves(dbA.Ioc, TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void MarkExternalSaveSucceededUpdatesHashAndClearsResolvedFailure()
    {
      byte[] initialHash = SHA256.HashData(Text("initial"));
      byte[] syncHash = SHA256.HashData(Text("after-sync"));
      byte[]? observedHash = null;
      string? observedVersion = null;
      int call = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            if (Interlocked.Increment(ref call) == 1)
            {
              return new BackgroundSaveResult
              {
                Success = false,
                ErrorMessage = "Transient error",
                WrittenHashOfFileOnDisk = initialHash,
                WrittenFileVersion = "v1"
              };
            }
            return new BackgroundSaveResult { Success = true };
          },
          applyLastWrittenFileState: (_, hash, ver) =>
          {
            observedHash = hash;
            observedVersion = ver;
          });

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "sftp://server/synced.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.HasFailedSave(db.Ioc));

      coordinator.MarkExternalSaveSucceeded(db, syncHash, "v2-after-sync");
      Assert.False(coordinator.HasFailedSave(db.Ioc));

      coordinator.EnqueueSave(db, CloneStubDb(db));
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));
      Assert.Equal(syncHash, observedHash);
      Assert.Equal("v2-after-sync", observedVersion);
    }

    [Fact]
    public void ManyQuickEditsDuringSlowSaveCreateOneFollowUpSnapshotAndSave()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      var written = new ConcurrentQueue<string[]>();
      var liveLock = new object();
      int snapshotsCreated = 0;
      int saveCount = 0;
      int syncRequests = 0;
      using var syncRequested = new ManualResetEventSlim(false);

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            if (Interlocked.Increment(ref saveCount) == 1)
            {
              firstSaveStarted.Set();
              Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
            }
            written.Enqueue(req.Snapshot.Lines.ToArray());
            return new BackgroundSaveResult { Success = true, RequiresSubsequentSync = true };
          },
          createSnapshot: live =>
          {
            Interlocked.Increment(ref snapshotsCreated);
            lock (liveLock)
              return CloneStubDb(live);
          });
      coordinator.SubsequentSyncRequested += _ =>
      {
        Interlocked.Increment(ref syncRequests);
        syncRequested.Set();
      };

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "sftp://server/deferred.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db);
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      for (int i = 2; i <= 6; i++)
      {
        lock (liveLock)
          db.Lines.Add($"edit-{i}");
        coordinator.EnqueueSave(db);
      }

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));
      Assert.True(syncRequested.Wait(TimeSpan.FromSeconds(5)));

      Assert.Equal(2, snapshotsCreated);
      Assert.Equal(2, saveCount);
      Assert.Equal(1, syncRequests);
      Assert.True(written.TryDequeue(out var first));
      Assert.True(written.TryDequeue(out var second));
      Assert.Equal(new[] { "edit-1", "shared" }, first);
      Assert.Equal(new[] { "edit-1", "edit-2", "edit-3", "edit-4", "edit-5", "edit-6", "shared" }, second);
    }

    [Fact]
    public void MergeWhileEditsWaitUsesLiveDatabaseAndAvoidsSecondConflict()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      var liveLock = new object();
      var diskLines = new SortedSet<string> { "shared", "remote-change" };
      var liveVersions = new Dictionary<Database, string>();
      var snapshotVersions = new Dictionary<Database, string>();
      int questions = 0;
      int appliedStaleHash = 0;
      int saveCount = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            int n = Interlocked.Increment(ref saveCount);
            if (n == 1)
            {
              firstSaveStarted.Set();
              Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
            }

            string diskVer = string.Join('|', diskLines);
            string snapVer = snapshotVersions.GetValueOrDefault(req.Snapshot, string.Empty);
            if (snapVer != diskVer)
            {
              questions++;
              req.Snapshot.Lines.UnionWith(diskLines);
              lock (liveLock)
              {
                req.LiveDatabase!.Lines.UnionWith(diskLines);
                liveVersions[req.LiveDatabase] = string.Join('|', req.Snapshot.Lines);
              }
              diskLines = new SortedSet<string>(req.Snapshot.Lines);
              return new BackgroundSaveResult
              {
                Success = true,
                MergedOtherVersion = true,
                WrittenHashOfFileOnDisk = SHA256.HashData(Text(diskLines.ToArray())),
                WrittenFileVersion = string.Join('|', diskLines)
              };
            }

            diskLines = new SortedSet<string>(req.Snapshot.Lines);
            lock (liveLock)
              liveVersions[req.LiveDatabase!] = string.Join('|', diskLines);
            return new BackgroundSaveResult
            {
              Success = true,
              WrittenHashOfFileOnDisk = SHA256.HashData(Text(diskLines.ToArray())),
              WrittenFileVersion = string.Join('|', diskLines)
            };
          },
          applyLastWrittenFileState: (_, _, _) => Interlocked.Increment(ref appliedStaleHash),
          createSnapshot: live =>
          {
            lock (liveLock)
            {
              var snap = CloneStubDb(live);
              snapshotVersions[snap] = liveVersions.GetValueOrDefault(live, "shared");
              return snap;
            }
          });

      var db = new Database
      {
        Ioc = new IOConnectionInfo { Path = "file:///storage/one-merge.kdbx" },
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };
      liveVersions[db] = "shared";

      coordinator.EnqueueSave(db);
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      // Edits 2 and 3 arrive before Save 1 finishes its remote merge.
      lock (liveLock)
      {
        db.Lines.Add("edit-2");
        db.Lines.Add("edit-3");
      }
      coordinator.EnqueueSave(db);
      coordinator.EnqueueSave(db);

      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(db.Ioc, TimeSpan.FromSeconds(5)));

      Assert.Equal(2, saveCount);
      Assert.Equal(1, questions);
      Assert.Equal(0, appliedStaleHash);
      Assert.Equal(new[] { "edit-1", "edit-2", "edit-3", "remote-change", "shared" }, diskLines.ToArray());
    }

    [Fact]
    public void LockWithPendingDeferredEditSnapshotsBeforeClosingAndKeepsLastEdit()
    {
      using var firstSaveStarted = new ManualResetEventSlim(false);
      using var allowFirstSaveFinish = new ManualResetEventSlim(false);
      var written = new ConcurrentQueue<string[]>();
      var liveLock = new object();

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            if (req.Revision == 1)
            {
              firstSaveStarted.Set();
              Assert.True(allowFirstSaveFinish.Wait(TimeSpan.FromSeconds(5)));
            }
            written.Enqueue(req.Snapshot.Lines.ToArray());
            return new BackgroundSaveResult { Success = true };
          },
          createSnapshot: live =>
          {
            lock (liveLock)
              return CloneStubDb(live);
          });

      var ioc = new IOConnectionInfo { Path = "file:///storage/lock-pending.kdbx" };
      WeakReference<Database> liveWeak = EnqueueDeferredAndLockForGcTest(
          coordinator, ioc, liveLock, firstSaveStarted, allowFirstSaveFinish);

      for (int i = 0; i < 4; i++)
      {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
      }

      var all = written.ToArray();
      Assert.Equal(2, all.Length);
      Assert.Contains("last-edit-before-lock", all[^1]);
      Assert.False(coordinator.HasFailedSave(ioc));
      Assert.False(liveWeak.TryGetTarget(out _));
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static WeakReference<Database> EnqueueDeferredAndLockForGcTest(
        BackgroundSaveCoordinator coordinator,
        IOConnectionInfo ioc,
        object liveLock,
        ManualResetEventSlim firstSaveStarted,
        ManualResetEventSlim allowFirstSaveFinish)
    {
      var db = new Database
      {
        Ioc = ioc,
        Lines = new SortedSet<string> { "shared", "edit-1" }
      };

      coordinator.EnqueueSave(db);
      Assert.True(firstSaveStarted.Wait(TimeSpan.FromSeconds(5)));

      // Second edit is only marked dirty (no snapshot yet when Full Lock runs).
      lock (liveLock)
        db.Lines.Add("last-edit-before-lock");
      coordinator.EnqueueSave(db);

      coordinator.OnDatabaseClosed(ioc);
      allowFirstSaveFinish.Set();
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));

      return new WeakReference<Database>(db);
    }

    [Fact]
    public void EnqueueSaveAfterOnDatabaseClosedNeverResurrectsClosedSessionOrPinsDb()
    {
      bool preserved = false;
      bool sawClosedWhenDequeued = false;
      Database? sawLiveDb = null;

      var coordinator = new BackgroundSaveCoordinator(
          req =>
          {
            sawClosedWhenDequeued = req.WasClosedWhenDequeued;
            sawLiveDb = req.LiveDatabase;
            return new BackgroundSaveResult { Success = false, ErrorMessage = "Storage offline" };
          },
          createSnapshot: CloneStubDb,
          preserveSnapshotOnLockFailure: _ =>
          {
            preserved = true;
            return true;
          });

      var ioc = new IOConnectionInfo { Path = "content://provider/raced-lock.kdbx" };
      WeakReference<Database> closedWeak = CloseBeforeEnqueueForGcTest(coordinator, ioc);

      for (int i = 0; i < 4; i++)
      {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
      }

      Assert.True(sawClosedWhenDequeued);
      Assert.Null(sawLiveDb);
      Assert.True(preserved);
      Assert.False(coordinator.HasFailedSave(ioc));
      Assert.False(coordinator.GetStatus(ioc).ChangesLost);
      Assert.False(closedWeak.TryGetTarget(out _));
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static WeakReference<Database> CloseBeforeEnqueueForGcTest(
        BackgroundSaveCoordinator coordinator, IOConnectionInfo ioc)
    {
      var db = new Database
      {
        Ioc = ioc,
        Lines = new SortedSet<string> { "shared", "raced-edit" }
      };

      // Simulate App.Lock() running before EnqueueSave reaches the coordinator (no slot yet).
      coordinator.OnDatabaseClosed(ioc, CloneStubDb, db);
      coordinator.EnqueueSave(db);
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.False(coordinator.RetrySave(db, CloneStubDb));

      return new WeakReference<Database>(db);
    }

    [Fact]
    public async Task PreloadDuringPendingSaveWaitsAndDoesNotLoseEdit()
    {
      var server = SafeUploadTests.Server.Create();
      server.Content = Text("shared");
      var app = new CoordinatorTestApp(_folder, server);
      app.Storage().OpenFileForRead(app.Database.Ioc).Dispose();
      app.Database.Lines = new SortedSet<string> { "shared" };

      using var saveStarted = new ManualResetEventSlim(false);
      using var allowWrite = new ManualResetEventSlim(false);

      var coordinator = new BackgroundSaveCoordinator(req =>
      {
        saveStarted.Set();
        Assert.True(allowWrite.Wait(TimeSpan.FromSeconds(5)));
        var storage = app.Storage();
        storage.IsOffline = true;
        storage.WarnWhenSaveToRemoteFails = false;
        req.Snapshot.SaveData(storage);
        return new BackgroundSaveResult { Success = true, RequiresSubsequentSync = true };
      });
      app.Coordinator = coordinator;

      // Save edit-1 asynchronously and lock while it is still encrypting/writing.
      app.Database.Lines.Add("edit-1");
      coordinator.EnqueueSave(app.Database, CloneStubDb(app.Database));
      Assert.True(saveStarted.Wait(TimeSpan.FromSeconds(5)));

      app.IsLocked = true;
      coordinator.OnDatabaseClosed(app.Database.Ioc);

      // Simulate PasswordActivity.PreloadDbFile starting immediately on the lock screen
      // before the in-flight save has finished writing to the cache.
      Task<PreloadedDatabaseData> preloadTask = Task.Run(() =>
          LoadDb.PreloadDatabaseFile(app, app.Database.Ioc));

      await Task.Delay(50);
      Assert.False(preloadTask.IsCompleted); // Preload must wait for the pending save!

      allowWrite.Set();
      PreloadedDatabaseData preloaded = await preloadTask;
      Assert.NotNull(preloaded.Data);

      // Unlock using the preloaded data, sync, then make edit-2 and sync again.
      app.IsLocked = false;
      bool loadedOk = false;
      var load = new LoadDb(app, app.Database.Ioc, Task.FromResult(preloaded), new CompositeKey(""), "",
          new ActionOnOperationFinished(app, (ok, _, _) => loadedOk = ok), true, true);
      load.Run();
      Assert.True(loadedOk);
      Assert.Contains("edit-1", app.Database.Lines);

      bool sync1Ok = false;
      new SynchronizeCachedDatabase(app, app.Database,
          new ActionOnOperationFinished(app, (ok, _, _) => sync1Ok = ok),
          new BackgroundDatabaseModificationLocker(app)).Run();
      Assert.True(sync1Ok);

      app.Database.Lines.Add("edit-2");
      var offlineStorage = app.Storage();
      offlineStorage.IsOffline = true;
      offlineStorage.WarnWhenSaveToRemoteFails = false;
      app.Database.SaveData(offlineStorage);

      bool sync2Ok = false;
      new SynchronizeCachedDatabase(app, app.Database,
          new ActionOnOperationFinished(app, (ok, _, _) => sync2Ok = ok),
          new BackgroundDatabaseModificationLocker(app)).Run();
      Assert.True(sync2Ok);

      string[] onServer = Encoding.UTF8.GetString(server.Content!).Split('\n');
      Assert.Contains("edit-1", onServer);
      Assert.Contains("edit-2", onServer);
      Assert.Contains("shared", onServer);
    }

    [Fact]
    public void DismissingLostChangesNoticeDoesNotHideOrLoseNewerFailedSave()
    {
      bool failSaves = true;
      bool preserveEnabled = false;
      string[]? preservedLines = null;
      int preserveAttempts = 0;

      var coordinator = new BackgroundSaveCoordinator(
          req => failSaves
              ? new BackgroundSaveResult { Success = false, ErrorMessage = "Disk full" }
              : new BackgroundSaveResult { Success = true },
          preserveSnapshotOnLockFailure: snap =>
          {
            Interlocked.Increment(ref preserveAttempts);
            if (!preserveEnabled)
              return false;
            preservedLines = snap.Lines.ToArray();
            return true;
          });

      var ioc = new IOConnectionInfo { Path = "file:///storage/lost-then-fail.kdbx" };
      var firstSession = new Database { Ioc = ioc, Lines = new SortedSet<string> { "lost-edit" } };
      coordinator.EnqueueSave(firstSession, CloneStubDb(firstSession));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));

      // Lock while storage is full and unmerged copy fails -> ChangesLost notice raised.
      coordinator.OnDatabaseClosed(ioc);
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.Equal(1, preserveAttempts);
      Assert.True(coordinator.GetStatus(ioc).ChangesLost);
      Assert.False(coordinator.GetStatus(ioc).HasFailedSave);

      // Reopen database and make a new edit that also fails while unlocked.
      var reopened = new Database { Ioc = ioc, Lines = new SortedSet<string> { "new-edit" } };
      coordinator.EnqueueSave(reopened, CloneStubDb(reopened));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));

      DatabaseSaveStatus both = coordinator.GetStatus(ioc);
      Assert.Equal(BackgroundSaveState.Failed, both.State);
      Assert.True(both.ChangesLost);
      Assert.True(both.HasFailedSave);
      Assert.Equal("Disk full", both.ErrorMessage);
      Assert.Equal("Disk full", both.LostChangesError);
      Assert.True(coordinator.HasPendingOrFailedSave(ioc));

      // Dismissing the old lost-changes notice must NOT clear the active failed save.
      coordinator.AcknowledgeLostChanges(ioc);
      DatabaseSaveStatus afterDismiss = coordinator.GetStatus(ioc);
      Assert.Equal(BackgroundSaveState.Failed, afterDismiss.State);
      Assert.False(afterDismiss.ChangesLost);
      Assert.Null(afterDismiss.LostChangesError);
      Assert.True(afterDismiss.HasFailedSave);
      Assert.True(coordinator.HasPendingOrFailedSave(ioc));

      // Retry must work (even if ChangesLost were still set; test retry on a second lost+fail cycle too).
      preserveEnabled = true;
      coordinator.OnDatabaseClosed(ioc);
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.True(preserveAttempts >= 2);
      Assert.NotNull(preservedLines);
      Assert.Contains("new-edit", preservedLines!);
      Assert.False(coordinator.HasFailedSave(ioc));

      // Verify RetrySave also succeeds while ChangesLost and HasFailedSave are simultaneously true,
      // and preserving a newer post-lock failure does not silently clear an earlier unacknowledged loss.
      preserveEnabled = false;
      var session3 = new Database { Ioc = ioc, Lines = new SortedSet<string> { "lost-again" } };
      coordinator.EnqueueSave(session3, CloneStubDb(session3));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      coordinator.OnDatabaseClosed(ioc);
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.GetStatus(ioc).ChangesLost);

      var session4 = new Database { Ioc = ioc, Lines = new SortedSet<string> { "retry-me" } };
      coordinator.EnqueueSave(session4, CloneStubDb(session4));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.True(coordinator.GetStatus(ioc).ChangesLost);
      Assert.True(coordinator.GetStatus(ioc).HasFailedSave);

      failSaves = false;
      Assert.True(coordinator.RetrySave(session4, CloneStubDb));
      Assert.True(coordinator.WaitForPendingSaves(ioc, TimeSpan.FromSeconds(5)));
      Assert.False(coordinator.GetStatus(ioc).HasFailedSave);
      Assert.True(coordinator.GetStatus(ioc).ChangesLost);
      Assert.Equal(BackgroundSaveState.Failed, coordinator.GetStatus(ioc).State);
    }

    private sealed class CoordinatorTestApp : IKp2aApp, ICacheSupervisor
    {
      private readonly Context _context;
      private readonly SafeUploadTests.Server _server;

      public CoordinatorTestApp(string folder, SafeUploadTests.Server server)
      {
        _context = new Context { CacheDir = new Java.IO.File(folder + "/cache"), FilesDir = new Java.IO.File(folder) };
        _server = server;
      }

      public BackgroundSaveCoordinator? Coordinator { get; set; }
      public Database Database { get; private set; } =
        new Database { Ioc = new IOConnectionInfo { Path = "sftp://server/db" } };
      public bool IsLocked { get; set; }
      public bool SyncInBackgroundPreference { get; set; } = SyncPreferencesPolicy.DefaultSyncInBackground;
      public IEnumerable<Database> OpenDatabases => IsLocked ? [] : [Database];
      public ReaderWriterLockSlim DatabasesBackgroundModificationLock { get; } =
        new ReaderWriterLockSlim(LockRecursionPolicy.SupportsRecursion);
      public object LiveDatabaseEditLock { get; } = new object();
      public int Questions { get; private set; }

      public CachingFileStorage Storage() => new CachingFileStorage((IFileStorage)(object)_server, _context, this);
      public IFileStorage GetFileStorage(IOConnectionInfo ioc) => Storage();
      public string GetResourceString(UiStringKey key) => key.ToString();
      public bool GetBooleanPreference(PreferenceKey key) => true;
      public void MarkAllGroupsAsDirty() { }
      public void StoreOpenedFileAsRecent(IOConnectionInfo ioc, string keyfile, bool updateTimestamp) { }
      public void CloseDatabase(Database database) => IsLocked = true;
      public void MarkExternalSaveSucceeded(Database db) => Coordinator?.MarkExternalSaveSucceeded(db);

      public bool HasPendingOrFailedSave(IOConnectionInfo ioc) =>
        Coordinator?.HasPendingOrFailedSave(ioc) == true;

      public void WaitForPendingSaves(IOConnectionInfo? ioc = null, bool interruptible = false)
      {
        Coordinator?.WaitForPendingSaves(
            ioc,
            timeout: TimeSpan.FromSeconds(10),
            isInterrupted: interruptible ? () => Java.Lang.Thread.Interrupted() : null,
            onInterrupted: interruptible ? () => throw new Java.Lang.InterruptedException() : null);
      }

      public Database LoadDatabase(IOConnectionInfo ioc, MemoryStream data, CompositeKey key, IKp2aStatusLogger logger,
        IDatabaseFormat format, bool makeCurrent, IDatabaseModificationWatcher watcher, bool replaceOnly = false)
      {
        var opened = Database.Open(data, key);
        watcher.BeforeModifyDatabases();
        try
        {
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

      public void AskYesNoCancel(UiStringKey titleKey, UiStringKey messageKey, UiStringKey yesString,
        UiStringKey noString, EventHandler<DialogClickEventArgs> yesHandler,
        EventHandler<DialogClickEventArgs>? noHandler, EventHandler<DialogClickEventArgs>? cancelHandler,
        string messageSuffix = "")
      {
        Questions++;
        cancelHandler?.Invoke(this, new DialogClickEventArgs());
      }

      public void CouldntSaveToRemote(IOConnectionInfo ioc, Exception ex) { }
      public void CouldntOpenFromRemote(IOConnectionInfo ioc, Exception ex) { }
      public void UpdatedCachedFileOnLoad(IOConnectionInfo ioc) { }
      public void UpdatedRemoteFileOnLoad(IOConnectionInfo ioc) { }
      public void NotifyOpenFromLocalDueToConflict(IOConnectionInfo ioc) { }
      public void LoadedFromRemoteInSync(IOConnectionInfo ioc) { }
    }
  }
}
