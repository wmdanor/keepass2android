using System;
using System.Collections.Generic;
using System.Linq;
using keepass2android.Io;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class SftpVaultKeyTests
  {
    [Fact]
    public void VaultKeyNameHelpers_ParseAndBuildSelectorsCorrectly()
    {
      Assert.True(ModernSftpVaultKeyHelper.IsVaultKeyName("vault:auto"));
      Assert.True(ModernSftpVaultKeyHelper.IsVaultKeyName("VAULT:49DD48DBFF149445B3392CE90EA75309"));
      Assert.False(ModernSftpVaultKeyHelper.IsVaultKeyName("id_ed25519"));
      Assert.False(ModernSftpVaultKeyHelper.IsVaultKeyName(""));
      Assert.False(ModernSftpVaultKeyHelper.IsVaultKeyName(null));

      Assert.Equal("vault:auto", ModernSftpVaultKeyHelper.BuildVaultKeyName(null));
      Assert.Equal("vault:auto", ModernSftpVaultKeyHelper.BuildVaultKeyName("auto"));
      Assert.Equal("vault:49DD48DBFF149445B3392CE90EA75309",
          ModernSftpVaultKeyHelper.BuildVaultKeyName("{49dd48db-ff14-9445-b339-2ce90ea75309}"));

      Assert.True(ModernSftpVaultKeyHelper.TryExtractVaultKeySelector("vault:auto", out string autoSel));
      Assert.Equal("auto", autoSel);

      Assert.True(ModernSftpVaultKeyHelper.TryExtractVaultKeySelector("vault:49dd48dbff149445b3392ce90ea75309", out string uuidSel));
      Assert.Equal("49DD48DBFF149445B3392CE90EA75309", uuidSel);

      Assert.False(ModernSftpVaultKeyHelper.TryExtractVaultKeySelector("vault:not-a-valid-uuid", out _));
      Assert.False(ModernSftpVaultKeyHelper.TryExtractVaultKeySelector("my_disk_key", out _));
    }

    [Theory]
    [InlineData("sftp://user@host.example.com/vault.kdbx?key=vault:auto", true)]
    [InlineData("sftp://user@host.example.com:2222/vault.kdbx?connectTimeout=15&key=vault%3Aauto", true)]
    [InlineData("sftp://user@host.example.com/vault.kdbx?key=vault%3A49DD48DBFF149445B3392CE90EA75309", true)]
    [InlineData("sftp://user@host.example.com/vault.kdbx?key=id_rsa_disk", false)]
    [InlineData("sftp://user@host.example.com/vault.kdbx", false)]
    [InlineData("https://example.com/vault.kdbx?key=vault:auto", false)]
    [InlineData("/storage/emulated/0/vault.kdbx", false)]
    [InlineData("sftp://user:p%40ss@192.168.1.5:22/my folder/vault#1.kdbx?key=vault:auto", true)]
    [InlineData("sftp://user@host.example.com/vault.kdbx?key=id_rsa&key=vault:auto", true)]
    [InlineData("sftp://user@host.example.com/vault.kdbx?key=vault:auto&key=id_rsa", false)]
    [InlineData("sftp://user@host.example.com/vault.kdbx?phrase=%ZZ&key=vault:auto", true)]
    [InlineData("sftp://user@host.example.com/vault.kdbx?", false)]
    [InlineData("sftp://user@host.example.com/a%3Fkey=vault:auto.kdbx", false)]
    [InlineData("sftp://user@host.example.com/a%3Fkex=weak&phrase=x?key=vault%3Aauto", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsVaultKeyPath_DetectsRawAndEncodedVaultSelectorsOnly(string? path, bool expected)
    {
      Assert.Equal(expected, SftpVaultKeyPath.IsVaultKeyPath(path));
    }

    [Theory]
    [InlineData("nas.local", "sync", "vaults/main.kdbx", "nas.local", "sync", "/vaults/main.kdbx")]
    [InlineData(" 2001:db8::1 ", " alice ", " /backup/vault.kdbx ", "2001:db8::1", "alice", "/backup/vault.kdbx")]
    public void TryValidateBootstrapTarget_AcceptsAndNormalizesValidInputs(
        string host, string username, string remotePath,
        string expectedHost, string expectedUser, string expectedPath)
    {
      Assert.True(ModernSftpVaultKeyHelper.TryValidateBootstrapTarget(
          host, username, remotePath,
          out string normHost, out string normUser, out string normPath, out string? error));
      Assert.Null(error);
      Assert.Equal(expectedHost, normHost);
      Assert.Equal(expectedUser, normUser);
      Assert.Equal(expectedPath, normPath);
    }

    [Theory]
    [InlineData("nas.local", "sync", "/vault.kdbx?kex=diffie-hellman-group1-sha1&phrase=x")]
    [InlineData("nas.local", "sync", "/vault#1.kdbx")]
    [InlineData("nas.local", "sync", "/vault\n.kdbx")]
    [InlineData("nas.local", "sync", "/vault\0.kdbx")]
    [InlineData("nas.local/evil", "sync", "/vault.kdbx")]
    [InlineData("nas.local?key=x", "sync", "/vault.kdbx")]
    [InlineData("user@nas.local", "sync", "/vault.kdbx")]
    [InlineData("nas local", "sync", "/vault.kdbx")]
    [InlineData("nas.local", "sync\r\n", "/vault.kdbx")]
    [InlineData("", "sync", "/vault.kdbx")]
    [InlineData("nas.local", "", "/vault.kdbx")]
    [InlineData("nas.local", "sync", "")]
    public void TryValidateBootstrapTarget_RejectsInjectionAndControlCharacters(
        string host, string username, string remotePath)
    {
      Assert.False(ModernSftpVaultKeyHelper.TryValidateBootstrapTarget(
          host, username, remotePath,
          out _, out _, out _, out string? error));
      Assert.False(string.IsNullOrEmpty(error));
    }

    [Theory]
    [InlineData("nas.local", "", "alice", "secret", "", "nas.local", 22, "alice", "/")]
    [InlineData(" 2001:db8::1 ", "2222", " sync ", null, "vaults/a?b#1.kdbx", "2001:db8::1", 2222, "sync", "/vaults/a?b#1.kdbx")]
    public void TryValidateConnectionInput_AcceptsAndNormalizesValidDialogInputs(
        string host, string portText, string username, string? password, string initialPath,
        string expectedHost, int expectedPort, string expectedUser, string expectedPath)
    {
      Assert.True(ModernSftpVaultKeyHelper.TryValidateConnectionInput(
          host, portText, 22, username, password, initialPath,
          out string normHost, out int port, out string normUser, out string normPath, out string? error));
      Assert.Null(error);
      Assert.Equal(expectedHost, normHost);
      Assert.Equal(expectedPort, port);
      Assert.Equal(expectedUser, normUser);
      Assert.Equal(expectedPath, normPath);
    }

    [Theory]
    [InlineData("", "22", "alice", null, "/")]
    [InlineData("nas.local/evil", "22", "alice", null, "/")]
    [InlineData("user@nas.local", "22", "alice", null, "/")]
    [InlineData("nas.local", "abc", "alice", null, "/")]
    [InlineData("nas.local", "0", "alice", null, "/")]
    [InlineData("nas.local", "65536", "alice", null, "/")]
    [InlineData("nas.local", "-1", "alice", null, "/")]
    [InlineData("nas.local", "22", "", null, "/")]
    [InlineData("nas.local", "22", "alice\n", null, "/")]
    [InlineData("nas.local", "22", "alice", "pw\0", "/")]
    [InlineData("nas.local", "22", "alice", null, "/vault\n.kdbx")]
    public void TryValidateConnectionInput_RejectsIncompleteOrInvalidDialogInputs(
        string host, string portText, string username, string? password, string initialPath)
    {
      Assert.False(ModernSftpVaultKeyHelper.TryValidateConnectionInput(
          host, portText, 22, username, password, initialPath,
          out _, out _, out _, out _, out string? error));
      Assert.False(string.IsNullOrEmpty(error));
    }

    [Fact]
    public void SelectCandidates_ExplicitUuid_ReturnsOnlyExactEligibleEntry()
    {
      const string targetUuid = "49DD48DBFF149445B3392CE90EA75309";
      const string otherUuid = "11111111111111111111111111111111";

      var entries = new[]
      {
        new SshKeyCandidateInfo { UuidHex = targetUuid, Title = "NAS Sync Key", AttachmentName = "id_ed25519" },
        new SshKeyCandidateInfo { UuidHex = otherUuid, Title = "Other Key", AttachmentName = "id_rsa" }
      };

      var selected = ModernSftpVaultKeyHelper.SelectCandidates(entries, targetUuid.ToLowerInvariant(), "nas.local", "sync");
      Assert.Single(selected);
      Assert.Equal(targetUuid, selected[0].UuidHex);

      // Missing UUID returns empty (does not silently fall back to another key)
      var missing = ModernSftpVaultKeyHelper.SelectCandidates(entries, "22222222222222222222222222222222", "nas.local", "sync");
      Assert.Empty(missing);
    }

    [Fact]
    public void SelectCandidates_AutoMode_ExcludesRecycledTemplatesAndUnattached_AndRanksDeterministically()
    {
      var entries = new[]
      {
        new SshKeyCandidateInfo { UuidHex = "AA01", Title = "Recycled Key", AttachmentName = "id_ed25519", IsRecycled = true },
        new SshKeyCandidateInfo { UuidHex = "AA02", Title = "Template Def", AttachmentName = "id_ed25519", IsTemplateDefinition = true },
        new SshKeyCandidateInfo { UuidHex = "AA03", Title = "External Only", AttachmentName = null },
        new SshKeyCandidateInfo { UuidHex = "BB01", Title = "Zebra Generic", AttachmentName = "id_ed25519", AllowUseOfSshKey = true },
        new SshKeyCandidateInfo { UuidHex = "BB02", Title = "Disabled Agent Key", AttachmentName = "id_ed25519", AllowUseOfSshKey = false, Url = "sftp://nas.home" },
        new SshKeyCandidateInfo { UuidHex = "BB03", Title = "NAS Host Match", AttachmentName = "id_ed25519", AllowUseOfSshKey = true, Url = "sftp://nas.home" },
        new SshKeyCandidateInfo { UuidHex = "BB04", Title = "Last Working Hint", AttachmentName = "id_ed25519", AllowUseOfSshKey = true },
        new SshKeyCandidateInfo { UuidHex = "BB05", Title = "Auto Open Key", AttachmentName = "id_ed25519", AllowUseOfSshKey = true, AddAtDatabaseOpen = true },
        new SshKeyCandidateInfo { UuidHex = "BB06", Title = "Extra Key 6", AttachmentName = "id_ed25519", AllowUseOfSshKey = true },
      };

      var ranked = ModernSftpVaultKeyHelper.SelectCandidates(
          entries,
          ModernSftpVaultKeyHelper.AutoSelector,
          host: "nas.home",
          username: "backup",
          lastWorkingUuidHex: "BB04");

      // Capped at MaxAutoCandidates (5) to respect OpenSSH MaxAuthTries
      Assert.Equal(ModernSftpVaultKeyHelper.MaxAutoCandidates, ranked.Count);
      Assert.DoesNotContain(ranked, c => c.IsRecycled || c.IsTemplateDefinition || string.IsNullOrEmpty(c.AttachmentName));

      // Ranking order: LastWorking (BB04) -> HostMatch (BB03) -> AddAtDatabaseOpen (BB05) -> Alphabetical allowed (BB06, BB01)
      Assert.Equal("BB04", ranked[0].UuidHex);
      Assert.Equal("BB03", ranked[1].UuidHex);
      Assert.Equal("BB05", ranked[2].UuidHex);
      Assert.Equal("BB06", ranked[3].UuidHex);
      Assert.Equal("BB01", ranked[4].UuidHex);
    }
  }
}
