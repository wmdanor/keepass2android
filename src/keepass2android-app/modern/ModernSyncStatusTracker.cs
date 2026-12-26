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
using KeePassLib.Serialization;
using keepass2android.Io;

namespace keepass2android.modern
{
  public enum ModernSyncState
  {
    Idle = 0,
    Syncing = 1,
    Synced = 2,
    OutOfSync = 3,
    Error = 4
  }

  public sealed class ModernSyncSnapshot
  {
    public ModernSyncState State { get; init; }
    public string? LastMessage { get; init; }
    public DateTime? LastUpdatedLocal { get; init; }
    public bool HasLocalChanges { get; init; }
    public bool IsSaving { get; init; }
    public bool SaveFailed { get; init; }
    public bool SaveChangesLost { get; init; }
    public string? LostChangesMessage { get; init; }
  }

  /// <summary>
  /// Thread-safe tracker for vault sync status in Modern UI so sync progress, out-of-sync state,
  /// and expected offline/LAN errors are surfaced subtly in the top-bar sync icon instead of
  /// blocking bottom snackbars.
  /// </summary>
  public static class ModernSyncStatusTracker
  {
    private sealed class Entry
    {
      public ModernSyncState State;
      public string? LastMessage;
      public DateTime? LastUpdatedLocal;
    }

    private static readonly object SyncLock = new object();
    private static readonly Dictionary<string, Entry> Entries = new Dictionary<string, Entry>(StringComparer.Ordinal);

    public static event EventHandler? StatusChanged;

    private static string? GetKey(IOConnectionInfo? ioc) => ioc?.Path;

    public static void NotifySaveStateChanged()
    {
      NotifyChanged();
    }

    public static void ReportSyncStarted(Database? db)
    {
      if (db == null)
        return;
      Update(GetKey(db.Ioc), ModernSyncState.Syncing, null);
    }

    public static void ReportSyncFinished(Database? db, bool success, string? message)
    {
      if (db == null)
        return;

      ModernSyncState state;
      if (!success)
      {
        state = ModernSyncState.Error;
      }
      else if (HasLocalChanges(db) || db.SynchronizationPending)
      {
        state = ModernSyncState.OutOfSync;
      }
      else
      {
        state = ModernSyncState.Synced;
      }

      Update(GetKey(db.Ioc), state, string.IsNullOrWhiteSpace(message) ? null : message.Trim());
    }

    public static void ReportSyncCanceled(Database? db)
    {
      if (db == null)
        return;

      ModernSyncState state = HasLocalChanges(db) || db.SynchronizationPending || App.Kp2a.OfflineMode
          ? ModernSyncState.OutOfSync
          : (db.LastSyncTime != DateTime.MaxValue ? ModernSyncState.Synced : ModernSyncState.Idle);

      Update(GetKey(db.Ioc), state, null);
    }

    public static void ReportPending(Database? db, string? message)
    {
      if (db == null)
        return;
      Update(GetKey(db.Ioc), ModernSyncState.OutOfSync, message);
    }

    public static void ReportError(IOConnectionInfo? ioc, string? message)
    {
      Update(GetKey(ioc), ModernSyncState.Error, string.IsNullOrWhiteSpace(message) ? null : message.Trim());
    }

    public static void ReportSynced(IOConnectionInfo? ioc, string? message)
    {
      Update(GetKey(ioc), ModernSyncState.Synced, string.IsNullOrWhiteSpace(message) ? null : message.Trim());
    }

    public static void ReportOutOfSync(IOConnectionInfo? ioc, string? message)
    {
      Update(GetKey(ioc), ModernSyncState.OutOfSync, string.IsNullOrWhiteSpace(message) ? null : message.Trim());
    }

    public static bool IsSyncing(Database? db)
    {
      if (db == null)
        return false;
      if (App.Kp2a.SaveCoordinator.HasPendingSave(db.Ioc))
        return true;
      if (db.SynchronizationRunning)
        return true;

      string? key = GetKey(db.Ioc);
      if (string.IsNullOrEmpty(key))
        return false;

      lock (SyncLock)
      {
        return Entries.TryGetValue(key!, out var entry) && entry.State == ModernSyncState.Syncing;
      }
    }

    public static ModernSyncSnapshot GetEffectiveSnapshot(Database? db)
    {
      if (db == null)
        return new ModernSyncSnapshot { State = ModernSyncState.Idle };

      var saveStatus = App.Kp2a.SaveCoordinator.GetStatus(db.Ioc);
      if (saveStatus.HasFailedSave || saveStatus.ChangesLost)
      {
        return new ModernSyncSnapshot
        {
          State = ModernSyncState.Error,
          LastMessage = saveStatus.ErrorMessage,
          LostChangesMessage = saveStatus.LostChangesError,
          HasLocalChanges = saveStatus.HasFailedSave,
          IsSaving = saveStatus.IsSaving,
          SaveFailed = saveStatus.HasFailedSave,
          SaveChangesLost = saveStatus.ChangesLost
        };
      }

      if (saveStatus.IsSaving)
      {
        return new ModernSyncSnapshot
        {
          State = ModernSyncState.Syncing,
          HasLocalChanges = true,
          IsSaving = true
        };
      }

      bool hasLocalChanges = HasLocalChanges(db);
      Entry? recorded = null;
      string? key = GetKey(db.Ioc);
      if (!string.IsNullOrEmpty(key))
      {
        lock (SyncLock)
        {
          if (Entries.TryGetValue(key!, out var existing))
          {
            recorded = new Entry
            {
              State = existing.State,
              LastMessage = existing.LastMessage,
              LastUpdatedLocal = existing.LastUpdatedLocal
            };
          }
        }
      }

      if (db.SynchronizationRunning)
      {
        return new ModernSyncSnapshot
        {
          State = ModernSyncState.Syncing,
          LastMessage = recorded?.LastMessage,
          LastUpdatedLocal = recorded?.LastUpdatedLocal,
          HasLocalChanges = hasLocalChanges
        };
      }

      if (recorded != null)
      {
        if (recorded.State == ModernSyncState.Syncing)
        {
          // A CachingFileStorage sync sets SynchronizationRunning=true during Run(); if it's false now
          // and still marked Syncing, treat non-cached CheckDatabaseForChanges as Syncing until Finish().
          bool isCached = App.Kp2a.GetFileStorage(db.Ioc) is CachingFileStorage;
          if (!isCached)
          {
            return new ModernSyncSnapshot
            {
              State = ModernSyncState.Syncing,
              LastMessage = recorded.LastMessage,
              LastUpdatedLocal = recorded.LastUpdatedLocal,
              HasLocalChanges = hasLocalChanges
            };
          }
        }
        else if (recorded.State == ModernSyncState.Error)
        {
          return new ModernSyncSnapshot
          {
            State = ModernSyncState.Error,
            LastMessage = recorded.LastMessage,
            LastUpdatedLocal = recorded.LastUpdatedLocal,
            HasLocalChanges = hasLocalChanges
          };
        }
        else if (hasLocalChanges || db.SynchronizationPending || App.Kp2a.OfflineMode || recorded.State == ModernSyncState.OutOfSync)
        {
          return new ModernSyncSnapshot
          {
            State = ModernSyncState.OutOfSync,
            LastMessage = recorded.LastMessage,
            LastUpdatedLocal = recorded.LastUpdatedLocal,
            HasLocalChanges = hasLocalChanges
          };
        }
        else if (recorded.State == ModernSyncState.Synced)
        {
          return new ModernSyncSnapshot
          {
            State = ModernSyncState.Synced,
            LastMessage = recorded.LastMessage,
            LastUpdatedLocal = recorded.LastUpdatedLocal ?? (db.LastSyncTime != DateTime.MaxValue ? db.LastSyncTime : null),
            HasLocalChanges = false
          };
        }
      }

      if (hasLocalChanges || db.SynchronizationPending || App.Kp2a.OfflineMode)
      {
        return new ModernSyncSnapshot
        {
          State = ModernSyncState.OutOfSync,
          LastMessage = recorded?.LastMessage,
          LastUpdatedLocal = recorded?.LastUpdatedLocal,
          HasLocalChanges = hasLocalChanges
        };
      }

      if (db.LastSyncTime != DateTime.MaxValue)
      {
        return new ModernSyncSnapshot
        {
          State = ModernSyncState.Synced,
          LastMessage = recorded?.LastMessage,
          LastUpdatedLocal = db.LastSyncTime,
          HasLocalChanges = false
        };
      }

      return new ModernSyncSnapshot
      {
        State = ModernSyncState.Idle,
        HasLocalChanges = false
      };
    }

    private static bool HasLocalChanges(Database db)
    {
      try
      {
        if (db.Ioc != null && App.Kp2a.GetFileStorage(db.Ioc) is CachingFileStorage cachingStorage)
          return cachingStorage.HasLocalChanges(db.Ioc);
      }
      catch
      {
      }
      return false;
    }

    private static void Update(string? key, ModernSyncState state, string? message)
    {
      if (string.IsNullOrEmpty(key))
        return;

      lock (SyncLock)
      {
        if (!Entries.TryGetValue(key!, out var entry))
        {
          entry = new Entry();
          Entries[key!] = entry;
        }
        entry.State = state;
        if (state != ModernSyncState.Syncing)
        {
          entry.LastMessage = message;
          entry.LastUpdatedLocal = DateTime.Now;
        }
      }

      NotifyChanged();
    }

    private static void NotifyChanged()
    {
      var handler = StatusChanged;
      if (handler == null)
        return;

      try
      {
        App.Kp2a.UiThreadHandler.Post(() =>
        {
          try
          {
            StatusChanged?.Invoke(null, EventArgs.Empty);
          }
          catch (Exception ex)
          {
            Kp2aLog.LogUnexpectedError(ex);
          }
        });
      }
      catch (Exception ex)
      {
        Kp2aLog.LogUnexpectedError(ex);
      }
    }
  }
}
