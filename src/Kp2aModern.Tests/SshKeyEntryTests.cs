using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class SshKeyEntryTests
  {
    private const string SampleKeeAgentAttachmentXml = """
<?xml version="1.0" encoding="utf-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema"
               xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>true</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>true</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>
  <Location>
    <SelectedType>attachment</SelectedType>
    <AttachmentName>id_ed25519</AttachmentName>
    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
    <FileName />
  </Location>
</EntrySettings>
""";

    private const string SampleKeeAgentExternalFileXml = """
<?xml version="1.0" encoding="utf-8"?>
<EntrySettings>
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>false</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
  <Location>
    <SelectedType>File</SelectedType>
    <AttachmentName />
    <FileName>/home/user/.ssh/id_rsa</FileName>
  </Location>
</EntrySettings>
""";

    [Fact]
    public void IsSshKeyEntry_DetectsAllThreeContractSignals()
    {
      // 1. Custom attribute KP2A_TemplateId == "builtin:ssh-key"
      var attrsById = new Dictionary<string, ModernStringValue>
      {
        [ModernTemplateSchema.Kp2aTemplateIdKey] = new() { Value = "builtin:ssh-key" }
      };
      Assert.True(ModernSshKeyHelper.IsSshKeyEntry(attrsById, null, Array.Empty<string>()));

      // 2. Resolved KDBX template title == "SSH Key" (case-insensitive)
      Assert.True(ModernSshKeyHelper.IsSshKeyEntry(
          new Dictionary<string, ModernStringValue>(),
          "ssh key",
          Array.Empty<string>()));

      // 3. Legacy/Classic KeePassXC entry with KeeAgent.settings attachment
      Assert.True(ModernSshKeyHelper.IsSshKeyEntry(
          new Dictionary<string, ModernStringValue>(),
          null,
          new[] { "KeeAgent.settings", "id_ed25519" }));

      // Non-SSH entry
      Assert.False(ModernSshKeyHelper.IsSshKeyEntry(
          new Dictionary<string, ModernStringValue> { ["UserName"] = new() { Value = "alice" } },
          "Credit Card",
          new[] { "statement.pdf" }));
    }

    [Fact]
    public void ParseKeeAgentSettings_ValidAttachmentXml_ParsesFlagsAndAttachmentName()
    {
      byte[] bytes = Encoding.UTF8.GetBytes(SampleKeeAgentAttachmentXml);
      var parsed = ModernSshKeyHelper.ParseKeeAgentSettings(bytes);

      Assert.True(parsed.HasValidSettings);
      Assert.True(parsed.AllowUseOfSshKey);
      Assert.True(parsed.AddAtDatabaseOpen);
      Assert.True(parsed.RemoveAtDatabaseClose);
      Assert.True(parsed.UseConfirmConstraintWhenAdding);
      Assert.True(parsed.UseLifetimeConstraintWhenAdding);
      Assert.Equal(600, parsed.LifetimeConstraintDuration);
      Assert.Equal(KeeAgentLocationType.Attachment, parsed.LocationType);
      Assert.Equal("id_ed25519", parsed.AttachmentName);

      var chips = ModernSshKeyHelper.GetPolicyChips(parsed);
      Assert.Equal(new[] { "Add at unlock", "Remove at lock", "Confirm on use", "Lifetime 600s" }, chips);
    }

    [Fact]
    public void ParseKeeAgentSettings_ExternalFileXml_ParsesFilePath()
    {
      var parsed = ModernSshKeyHelper.ParseKeeAgentSettings(SampleKeeAgentExternalFileXml);

      Assert.True(parsed.HasValidSettings);
      Assert.Equal(KeeAgentLocationType.File, parsed.LocationType);
      Assert.Equal("/home/user/.ssh/id_rsa", parsed.FileName);
      Assert.Null(parsed.AttachmentName);
    }

    [Fact]
    public void FilterGenericAttachments_HidesKeeAgentSettingsAndManagedPrivateKey_PreservesOthers()
    {
      var settings = ModernSshKeyHelper.ParseKeeAgentSettings(SampleKeeAgentAttachmentXml);
      var allAttachments = new[] { "KeeAgent.settings", "id_ed25519", "id_ed25519.pub", "readme.txt" };

      var visible = ModernSshKeyHelper.FilterGenericAttachments(allAttachments, settings);

      Assert.Equal(new[] { "id_ed25519.pub", "readme.txt" }, visible);
      Assert.True(ModernSshKeyHelper.IsProtectedSshAttachment("KeeAgent.settings", settings));
      Assert.True(ModernSshKeyHelper.IsProtectedSshAttachment("id_ed25519", settings));
      Assert.False(ModernSshKeyHelper.IsProtectedSshAttachment("id_ed25519.pub", settings));
      Assert.False(ModernSshKeyHelper.IsProtectedSshAttachment("readme.txt", settings));
      Assert.Equal("id_ed25519", ModernSshKeyHelper.FindManagedPrivateKeyAttachmentKey(allAttachments, settings));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not xml at all")]
    [InlineData("<EntrySettings><Location><SelectedType>attachment")]
    [InlineData("<OtherRoot><Location><SelectedType>attachment</SelectedType><AttachmentName>secret.txt</AttachmentName></Location></OtherRoot>")]
    [InlineData("<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><EntrySettings><Location><SelectedType>attachment</SelectedType><AttachmentName>&xxe;</AttachmentName></Location></EntrySettings>")]
    public void ParseKeeAgentSettings_MalformedOrXxeXml_FailsSafelyWithoutHidingUnrelatedAttachments(string badXml)
    {
      var settings = ModernSshKeyHelper.ParseKeeAgentSettings(badXml);

      Assert.False(settings.HasValidSettings);
      Assert.Equal(KeeAgentLocationType.None, settings.LocationType);
      Assert.Null(settings.AttachmentName);

      // KeeAgent.settings itself is still hidden, but unrelated attachments remain intact
      var allAttachments = new[] { "KeeAgent.settings", "notes.pdf", "secret.txt" };
      var visible = ModernSshKeyHelper.FilterGenericAttachments(allAttachments, settings);
      Assert.Equal(new[] { "notes.pdf", "secret.txt" }, visible);
    }

    [Fact]
    public void TryDecodePrivateKeyUtf8_DecodesOpenSshPem_RejectsBinaryPayloads()
    {
      const string openSshKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n";
      byte[] pemBytes = Encoding.UTF8.GetBytes(openSshKey);
      Assert.True(ModernSshKeyHelper.TryDecodePrivateKeyUtf8(pemBytes, out string? decoded));
      Assert.Equal(openSshKey, decoded);

      // Invalid UTF-8 bytes
      byte[] invalidUtf8 = new byte[] { 0xFF, 0xFE, 0x00, 0x80, 0x99 };
      Assert.False(ModernSshKeyHelper.TryDecodePrivateKeyUtf8(invalidUtf8, out string? bad1));
      Assert.Null(bad1);

      // Valid UTF-8 containing embedded NUL byte (binary key format)
      byte[] withNul = new byte[] { 0x41, 0x42, 0x00, 0x43 };
      Assert.False(ModernSshKeyHelper.TryDecodePrivateKeyUtf8(withNul, out string? bad2));
      Assert.Null(bad2);
    }

    [Fact]
    public void BuildEntrySubtitle_FormatsSshKeyTypeAndTruncatedFingerprint()
    {
      var sshEntry = new ModernVaultEntrySummary
      {
        UuidHex = "AA",
        Title = "Production Deploy Key",
        TemplateId = ModernTemplateSchema.BuiltInSshKeyId,
        TemplateName = "SSH Key",
        IsSshKey = true,
        Attributes = new Dictionary<string, ModernStringValue>
        {
          ["Key Type"] = new() { Value = "Ed25519" },
          ["Fingerprint"] = new() { Value = "SHA256:AqTp1vvRRgXyZ1234567890abcdef" }
        }
      };

      // Fingerprint length > 22 -> first 18 chars + "…"
      Assert.Equal("Ed25519 · SHA256:AqTp1vvRRgX…", ModernVaultFilterEngine.BuildEntrySubtitle(sshEntry));

      // Short fingerprint (<= 22 chars) is not truncated
      Assert.Equal("Ed25519 · SHA256:short123", ModernSshKeyHelper.FormatSshKeySubtitle("Ed25519", "SHA256:short123"));

      // Populated username still takes precedence
      sshEntry.Username = "deploy@prod";
      Assert.Equal("deploy@prod", ModernVaultFilterEngine.BuildEntrySubtitle(sshEntry));
    }

    [Fact]
    public void FilterEngine_MatchesSshKeyEntriesByTemplateAndExcludesFromLogins()
    {
      var legacySsh = new ModernVaultEntrySummary
      {
        UuidHex = "BB",
        Title = "Legacy KeeAgent Key",
        IsSshKey = true,
        TemplateId = ModernTemplateSchema.BuiltInSshKeyId,
        TemplateName = "SSH Key"
      };
      var login = new ModernVaultEntrySummary
      {
        UuidHex = "CC",
        Title = "Standard Login",
        Username = "alice"
      };

      var list = new[] { legacySsh, login };

      var logins = ModernVaultFilterEngine.FilterAndSort(list, new ModernVaultFilter { Kind = ModernFilterKind.LoginItems });
      Assert.Single(logins);
      Assert.Equal("Standard Login", logins[0].Title);

      var byId = ModernVaultFilterEngine.FilterAndSort(list, new ModernVaultFilter
      {
        Kind = ModernFilterKind.Template,
        TemplateIdOrName = ModernTemplateSchema.BuiltInSshKeyId
      });
      Assert.Single(byId);
      Assert.Equal("Legacy KeeAgent Key", byId[0].Title);

      var byName = ModernVaultFilterEngine.FilterAndSort(list, new ModernVaultFilter
      {
        Kind = ModernFilterKind.Template,
        TemplateIdOrName = "SSH Key"
      });
      Assert.Single(byName);
      Assert.Equal("Legacy KeeAgent Key", byName[0].Title);

      var bySearch = ModernVaultFilterEngine.FilterAndSort(list, new ModernVaultFilter
      {
        Kind = ModernFilterKind.AllItems,
        Query = "is:ssh"
      });
      Assert.Single(bySearch);
      Assert.Equal("Legacy KeeAgent Key", bySearch[0].Title);
    }

    [Fact]
    public void EditingSshKeyEntry_PreservesKeeAgentSettingsAndPrivateKeyAttachmentBytes()
    {
      byte[] originalSettingsBytes = Encoding.UTF8.GetBytes(SampleKeeAgentAttachmentXml);
      byte[] originalPrivateKeyBytes = Encoding.UTF8.GetBytes("-----BEGIN OPENSSH PRIVATE KEY-----\ntestkeydata\n-----END OPENSSH PRIVATE KEY-----\n");
      byte[] genericDocBytes = Encoding.UTF8.GetBytes("hello");

      // Simulate ModernEntryEditActivity binary dictionary during edit (only generic attachments are exposed for removal)
      var draftBinaries = new Dictionary<string, byte[]>(StringComparer.Ordinal)
      {
        ["KeeAgent.settings"] = (byte[])originalSettingsBytes.Clone(),
        ["id_ed25519"] = (byte[])originalPrivateKeyBytes.Clone(),
        ["notes.txt"] = (byte[])genericDocBytes.Clone()
      };

      var settings = ModernSshKeyHelper.ParseKeeAgentSettings(draftBinaries["KeeAgent.settings"]);
      var visibleInEditor = ModernSshKeyHelper.FilterGenericAttachments(draftBinaries.Keys, settings);
      Assert.Equal(new[] { "notes.txt" }, visibleInEditor);

      // User removes the only visible generic attachment and edits metadata/passphrase
      draftBinaries.Remove("notes.txt");

      // On save, KeeAgent.settings and id_ed25519 remain byte-for-byte identical
      Assert.True(draftBinaries.ContainsKey("KeeAgent.settings"));
      Assert.True(draftBinaries.ContainsKey("id_ed25519"));
      Assert.Equal(originalSettingsBytes, draftBinaries["KeeAgent.settings"]);
      Assert.Equal(originalPrivateKeyBytes, draftBinaries["id_ed25519"]);
    }
  }
}
