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

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KeePassLib;
using KeePassLib.Cryptography.KeyDerivation;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;

namespace KeePassLib.Tests
{
  /// <summary>
  /// Verifies that PwDatabase.CreateSaveSnapshot() produces a consistent, isolated KDBX snapshot
  /// that serializes cleanly in the background while the live database is concurrently mutated.
  /// </summary>
  public class DatabaseSnapshotTests
  {
    private static PwDatabase CreateSampleDatabase(string password = "snapshot-test-pass")
    {
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword(password));

      var db = new PwDatabase();
      db.New(new IOConnectionInfo { Path = "memory://test.kdbx" }, key, "TestVault");
      // Fast AES-KDF rounds for deterministic unit tests
      var kdf = new AesKdf().GetDefaultParameters();
      kdf.SetUInt64(AesKdf.ParamRounds, 1000);
      db.KdfParameters = kdf;
      db.Name = "Snapshot Vault";
      db.DefaultUserName = "alice";
      db.CustomData.Set("custom_key", "custom_value");

      var entry = new PwEntry(true, true);
      entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Initial Entry"));
      entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "Secret123!"));
      entry.Binaries.Set("note.txt", new ProtectedBinary(false, Encoding.UTF8.GetBytes("attachment payload")));
      db.RootGroup.AddEntry(entry, true);

      var icon = new PwCustomIcon(new PwUuid(true), new byte[] { 1, 2, 3, 4 });
      db.CustomIcons.Add(icon);
      db.DeletedObjects.Add(new PwDeletedObject(new PwUuid(true), DateTime.UtcNow));

      return db;
    }

    private static PwDatabase OpenFromBytes(byte[] kdbxBytes, string password = "snapshot-test-pass")
    {
      var key = new CompositeKey();
      key.AddUserKey(new KcpPassword(password));
      var opened = new PwDatabase();
      opened.New(new IOConnectionInfo(), key, "Opened");
      opened.MasterKey = key;
      var kdbx = new KdbxFile(opened);
      using var ms = new MemoryStream(kdbxBytes);
      kdbx.Load(ms, KdbxFormat.Default, null);
      return opened;
    }

    [Fact]
    public void CreateSaveSnapshot_IsIsolatedFromSubsequentLiveMutations()
    {
      PwDatabase live = CreateSampleDatabase();
      PwEntry liveEntry = live.RootGroup.Entries.Single();

      PwDatabase snapshot = live.CreateSaveSnapshot();

      // Mutate every part of the live database after snapshotting
      live.Name = "Mutated Live Name";
      live.DefaultUserName = "bob";
      live.CustomData.Set("custom_key", "mutated_value");
      liveEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Mutated Title"));
      liveEntry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "MutatedPass"));
      liveEntry.Binaries.Remove("note.txt");
      var added = new PwEntry(true, true);
      added.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Added After Snapshot"));
      live.RootGroup.AddEntry(added, true);
      live.CustomIcons.Clear();
      live.DeletedObjects.Clear();

      // Serialize snapshot to real KDBX4 bytes
      byte[] kdbxBytes;
      using (var ms = new MemoryStream())
      {
        snapshot.Save(ms, null);
        kdbxBytes = ms.ToArray();
      }
      Assert.NotNull(snapshot.HashOfFileOnDisk);
      snapshot.Close();

      // Reopen and verify exact pre-mutation state was saved
      PwDatabase reopened = OpenFromBytes(kdbxBytes);
      Assert.Equal("Snapshot Vault", reopened.Name);
      Assert.Equal("alice", reopened.DefaultUserName);
      Assert.Equal("custom_value", reopened.CustomData.Get("custom_key"));
      Assert.Equal(1u, reopened.RootGroup.Entries.UCount);
      PwEntry savedEntry = reopened.RootGroup.Entries.Single();
      Assert.Equal("Initial Entry", savedEntry.Strings.ReadSafe(PwDefs.TitleField));
      Assert.Equal("Secret123!", savedEntry.Strings.ReadSafe(PwDefs.PasswordField));
      Assert.Equal("attachment payload", Encoding.UTF8.GetString(savedEntry.Binaries.Get("note.txt").ReadData()));
      Assert.Single(reopened.CustomIcons);
      Assert.Equal(1u, reopened.DeletedObjects.UCount);
    }

    [Fact]
    public async Task CreateSaveSnapshot_ConcurrentLiveMutationsDuringKdbxSave_NeverCorruptsOrThrows()
    {
      PwDatabase live = CreateSampleDatabase();
      for (int i = 0; i < 40; i++)
      {
        var e = new PwEntry(true, true);
        e.Strings.Set(PwDefs.TitleField, new ProtectedString(false, $"Entry {i}"));
        e.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, $"Pass-{i}"));
        live.RootGroup.AddEntry(e, true);
      }

      PwDatabase snapshot = live.CreateSaveSnapshot();
      using var startGate = new ManualResetEventSlim(false);

      // Concurrently mutate live DB heavily while KdbxFile.Save encrypts snapshot on another thread
      var mutator = Task.Run(() =>
      {
        startGate.Wait();
        for (int i = 0; i < 100; i++)
        {
          var extra = new PwEntry(true, true);
          extra.Strings.Set(PwDefs.TitleField, new ProtectedString(false, $"Concurrent {i}"));
          live.RootGroup.AddEntry(extra, true);
          live.RootGroup.Entries.GetAt(0).Strings.Set(PwDefs.NotesField, new ProtectedString(false, $"Mut {i}"));
          if (live.RootGroup.Entries.UCount > 50)
            live.RootGroup.Entries.RemoveAt(live.RootGroup.Entries.UCount - 1);
        }
      });

      var saver = Task.Run(() =>
      {
        startGate.Wait();
        using var ms = new MemoryStream();
        snapshot.Save(ms, null);
        return ms.ToArray();
      });

      startGate.Set();
      await mutator;
      byte[] savedBytes = await saver;
      snapshot.Close();

      PwDatabase reopened = OpenFromBytes(savedBytes);
      Assert.Equal(41u, reopened.RootGroup.Entries.UCount);
      Assert.Equal("Initial Entry", reopened.RootGroup.Entries.GetAt(0).Strings.ReadSafe(PwDefs.TitleField));
    }

    private sealed class FakeSeedBasedKey : IUserKey, ISeedBasedUserKey
    {
      public ProtectedBinary KeyData => new ProtectedBinary(true, new byte[32]);
      public uint GetMinKdbxVersion() => KdbxFile.FileVersion32_4;
      public void SetParams(byte[] masterSeed, byte[] kdfSeed) { }
    }

    [Fact]
    public void CanSaveInBackground_ReturnsFalseForSeedBasedOrNullMasterKey()
    {
      PwDatabase passwordDb = CreateSampleDatabase();
      Assert.True(passwordDb.CanSaveInBackground);

      var seedKey = new CompositeKey();
      seedKey.AddUserKey(new KcpPassword("pass"));
      seedKey.AddUserKey(new FakeSeedBasedKey());
      var hardwareDb = new PwDatabase();
      hardwareDb.New(new IOConnectionInfo { Path = "memory://hw.kdbx" }, seedKey, "HardwareVault");
      Assert.False(hardwareDb.CanSaveInBackground);

      var keylessDb = new PwDatabase();
      Assert.False(keylessDb.CanSaveInBackground);
    }
  }
}
