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

#nullable enable

using System;
using System.Collections.Generic;
using Android.Content;
using Java.Nio.FileNio;
using KeePassLib.Serialization;
using KeePassLib.Utility;
#if !EXCLUDE_JAVAFILESTORAGE

namespace keepass2android.Io
{
  public sealed class VaultSshIdentityMaterial
  {
    public string Name { get; set; } = string.Empty;
    public byte[]? PrivateKey { get; set; }
    public byte[]? PublicKey { get; set; }
    public byte[]? Passphrase { get; set; }

    public void Wipe()
    {
      if (PrivateKey != null)
      {
        MemUtil.ZeroByteArray(PrivateKey);
        PrivateKey = null;
      }
      if (PublicKey != null)
      {
        MemUtil.ZeroByteArray(PublicKey);
        PublicKey = null;
      }
      if (Passphrase != null)
      {
        MemUtil.ZeroByteArray(Passphrase);
        Passphrase = null;
      }
    }
  }

  public class SftpFileStorage : JavaFileStorage
  {
    public static Func<string, string, int, string, IReadOnlyList<VaultSshIdentityMaterial>>? VaultIdentityResolver { get; set; }
    public static Func<bool>? IsVaultUnlockedForSftp { get; set; }

    public static bool IsVaultKeyPath(IOConnectionInfo? ioc)
    {
      string? path = ioc?.Path;
      if (string.IsNullOrWhiteSpace(path))
        return false;

      string trimmed = path.Trim();
      if (!trimmed.StartsWith("sftp://", StringComparison.OrdinalIgnoreCase))
        return false;

      int qIdx = trimmed.IndexOf('?');
      if (qIdx < 0 || qIdx >= trimmed.Length - 1)
        return false;

      string query = trimmed.Substring(qIdx + 1);
      foreach (string part in query.Split('&'))
      {
        int eq = part.IndexOf('=');
        if (eq <= 0)
          continue;

        string key;
        string val;
        try
        {
          key = Uri.UnescapeDataString(part.Substring(0, eq).Replace('+', ' '));
          val = Uri.UnescapeDataString(part.Substring(eq + 1).Replace('+', ' '));
        }
        catch
        {
          continue;
        }

        if (string.Equals(key, "key", StringComparison.OrdinalIgnoreCase))
          return val.Trim().StartsWith("vault:", StringComparison.OrdinalIgnoreCase);
      }

      return false;
    }

    public SftpFileStorage(Context ctx, IKp2aApp app, bool debugEnabled) :
        base(new Keepass2android.Javafilestorage.SftpStorage(ctx.ApplicationContext), app)
    {
      var storage = BaseStorage;
      if (storage != null)
      {
        storage.SetVaultSshIdentityProvider(new VaultSshIdentityProviderAdapter());
        if (debugEnabled)
        {
          string? logFilename = null;
          if (Kp2aLog.LogToFile)
          {
            logFilename = Kp2aLog.LogFilename;
          }
          storage.SetJschLogging(true, logFilename);
        }
        else
        {
          storage.SetJschLogging(false, null);
        }
      }
    }

    private Keepass2android.Javafilestorage.SftpStorage? BaseStorage
    {
      get
      {
        return _jfs as Keepass2android.Javafilestorage.SftpStorage;
      }
    }

    public override bool UserShouldBackup
    {
      get { return true; }
    }

    private sealed class VaultSshIdentityProviderAdapter : Java.Lang.Object, Keepass2android.Javafilestorage.IVaultSshIdentityProvider
    {
      public Keepass2android.Javafilestorage.VaultSshIdentity[] ResolveIdentities(
          string? keySelector,
          string? host,
          int port,
          string? username)
      {
        var resolver = VaultIdentityResolver;
        if (resolver == null)
          return Array.Empty<Keepass2android.Javafilestorage.VaultSshIdentity>();

        IReadOnlyList<VaultSshIdentityMaterial> materials = resolver(
            keySelector ?? "auto",
            host ?? string.Empty,
            port,
            username ?? string.Empty);

        if (materials == null || materials.Count == 0)
          return Array.Empty<Keepass2android.Javafilestorage.VaultSshIdentity>();

        var result = new List<Keepass2android.Javafilestorage.VaultSshIdentity>(materials.Count);
        try
        {
          foreach (var m in materials)
          {
            if (m == null || m.PrivateKey == null || m.PrivateKey.Length == 0)
              continue;
            result.Add(new Keepass2android.Javafilestorage.VaultSshIdentity(
                m.Name,
                m.PrivateKey,
                m.PublicKey,
                m.Passphrase));
          }
          return result.ToArray();
        }
        finally
        {
          foreach (var m in materials)
          {
            m?.Wipe();
          }
        }
      }
    }
  }
}
#endif