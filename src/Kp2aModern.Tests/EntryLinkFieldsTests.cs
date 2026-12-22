#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class EntryLinkFieldsTests
  {
    private static Dictionary<string, ModernStringValue> Fields(params (string Key, string Value)[] fields) =>
      fields.ToDictionary(f => f.Key, f => new ModernStringValue { Value = f.Value });

    private static Dictionary<string, string> Write(
      Dictionary<string, ModernStringValue> original, IEnumerable<EntryLink> links, params string[] otherKeys) =>
      EntryLinkFields.Write(original, links, otherKeys).ToDictionary(f => f.Key, f => f.Value.Value);

    private static readonly Dictionary<string, ModernStringValue> AllForms = Fields(
      ("Title", "Example"),
      ("URL", "https://main.example"),
      ("KP2A_URL", "https://first.example"),
      ("KP2A_URL_10", "https://ten.example"),
      ("KP2A_URL_2", "https://two.example"),
      ("KP2A_URL_Work", "https://work.example"),
      ("KP2A_URL_3", "androidapp://com.example.three"),
      ("AndroidApp1", "androidapp://com.example.one"),
      ("AndroidApp", "com.example.pinned"),
      ("AndroidApp Signature", "AA:BB"),
      ("AndroidApp_1", "com.example.unpinned"));

    [Fact]
    public void ReadsTheFieldsOfAllKeePassApps()
    {
      var links = EntryLinkFields.Read(AllForms);

      Assert.Equal(
        new[] { "https://first.example", "https://two.example", "https://ten.example", "https://work.example" },
        links.Where(l => !l.IsApp).Select(l => l.Value));
      Assert.Equal(
        new[] { "com.example.one", "com.example.pinned", "com.example.three", "com.example.unpinned" },
        links.Where(l => l.IsApp).Select(l => l.Value).OrderBy(v => v, StringComparer.Ordinal));
      Assert.Equal("com.example.pinned", Assert.Single(links, l => l.IsVerifiedApp).Value);
    }

    [Theory]
    [InlineData("KP2A_URL", true)]
    [InlineData("KP2A_URL_1", true)]
    [InlineData("AndroidApp", true)]
    [InlineData("AndroidApp1", true)]
    [InlineData("AndroidApp_1", true)]
    [InlineData("AndroidApp Signature", true)]
    [InlineData("AndroidApp Signature_1", true)]
    [InlineData("AndroidApp Signature note", false)]
    [InlineData("AndroidApplication", false)]
    [InlineData("My KP2A_URL_1", false)]
    public void LinkFieldsAreNoCustomFields(string key, bool isLinkField)
    {
      Assert.Equal(isLinkField, EntryLinkFields.IsLinkKey(key) || EntryLinkFields.IsAppSignatureKey(key));
      Assert.Equal(!isLinkField, ModernTemplateSchema.IsCustomFieldKey(key));
    }

    [Fact]
    public void AddingALinkKeepsTheOtherFields()
    {
      var links = EntryLinkFields.Read(AllForms);
      links.Add(EntryLinkFields.Parse(" https://new.example "));
      links.Add(EntryLinkFields.Parse("androidapp://com.example.New"));
      links.Add(EntryLinkFields.Parse(" "));

      var expected = AllForms.Where(f => f.Key != "Title" && f.Key != "URL" && f.Key != "KP2A_URL")
        .ToDictionary(f => f.Key, f => f.Value.Value);
      expected["KP2A_URL_1"] = "https://first.example"; // never written without a number
      expected["KP2A_URL_4"] = "https://new.example";
      expected["AndroidApp2"] = "androidapp://com.example.New";
      Assert.Equal(expected, Write(AllForms, links));
    }

    [Fact]
    public void RemovingAnAppRemovesItsSignatureOnly()
    {
      var original = Fields(
        ("AndroidApp", "com.example.a"), ("AndroidApp Signature", "AA"),
        ("AndroidApp_1", "com.example.b"), ("AndroidApp Signature_1", "BB"));
      var links = EntryLinkFields.Read(original).Where(l => l.Value != "com.example.a");

      Assert.Equal(
        new Dictionary<string, string> { ["AndroidApp_1"] = "com.example.b", ["AndroidApp Signature_1"] = "BB" },
        Write(original, links));
    }

    [Fact]
    public void AChangedAppNeverKeepsTheSignature()
    {
      var original = Fields(("AndroidApp", "com.example.a"), ("AndroidApp Signature", "AA"));
      var links = EntryLinkFields.Read(original);
      links[0].Value = "com.evil";

      Assert.Equal(new Dictionary<string, string> { ["AndroidApp1"] = "androidapp://com.evil" }, Write(original, links));
    }

    [Fact]
    public void AnEditedWebsiteKeepsItsNameAndProtection()
    {
      var original = Fields(("KP2A_URL_Work", "https://old.example"), ("KP2A_URL_1", "https://gone.example"));
      original["KP2A_URL_Work"].IsProtected = true;
      var links = EntryLinkFields.Read(original);
      links.Single(l => l.Key == "KP2A_URL_Work").Value = "https://new.example";
      links.Single(l => l.Key == "KP2A_URL_1").Value = "";

      var field = Assert.Single(EntryLinkFields.Write(original, links, Array.Empty<string>()));
      Assert.Equal("KP2A_URL_Work", field.Key);
      Assert.Equal("https://new.example", field.Value.Value);
      Assert.True(field.Value.IsProtected);
    }

    [Fact]
    public void NewLinksDoNotReplaceOtherFields()
    {
      var links = new[] { EntryLinkFields.Parse("https://new.example") };
      Assert.Equal(
        new Dictionary<string, string> { ["KP2A_URL_2"] = "https://new.example" },
        Write(Fields(), links, "KP2A_URL_1"));
    }

    [Theory]
    [InlineData("KP2A_URL_Work", "Work")]
    [InlineData("KP2A_URL_12", null)]
    [InlineData("KP2A_URL_", null)]
    [InlineData("KP2A_URL", null)]
    [InlineData("AndroidApp1", null)]
    [InlineData(null, null)]
    public void OnlyNamesFromUsersAreShown(string? key, string? label)
    {
      Assert.Equal(label, EntryLinkFields.GetCustomLabel(key));
    }

    [Theory]
    [InlineData("", "example.com", true)]
    [InlineData("", "", true)]
    [InlineData("", "androidapp://com.example.app", true)]
    [InlineData("", "{REF:A@I:00}", true)]
    [InlineData("", "https://exa mple.com", false)]
    [InlineData("", "https://*.example.com", false)]
    [InlineData("https://example.com", "https://*.example.com", false)]
    [InlineData("https://*.example.com", "https://*.example.org", true)]
    public void InvalidAddressesAreRejected(string original, string value, bool accepted)
    {
      Assert.Equal(accepted, EntryLinkFields.IsAcceptedEdit(original, new EntryLink { Value = value }));
    }

    [Theory]
    [InlineData("two.example")]
    [InlineData("url:two.example")]
    [InlineData("url:com.example.pinned")]
    public void SearchFindsLinks(string search)
    {
      var entry = new ModernVaultEntrySummary { Title = "Example", Attributes = AllForms };
      Assert.Single(ModernVaultFilterEngine.FilterAndSort(new[] { entry }, new ModernVaultFilter { Query = search }));
    }
  }
}
