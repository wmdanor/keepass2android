using System;
using System.Collections.Generic;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class VaultFilterAndSearchTests
  {
    private static List<ModernVaultEntrySummary> CreateSampleEntries() => new()
    {
      new ModernVaultEntrySummary
      {
        UuidHex = "01",
        GroupUuidHex = "G1",
        GroupName = "Finance",
        Title = "GitHub",
        Username = "octocat",
        Url = "https://github.com/login",
        HasTotp = true,
        HasPasskey = true,
        PasswordQuality = PasswordQuality.Excellent,
        Tags = new List<string> { "Favorite", "Dev" }
      },
      new ModernVaultEntrySummary
      {
        UuidHex = "02",
        GroupUuidHex = "G1",
        GroupName = "Finance",
        Title = "Personal Visa",
        TemplateName = "Credit Card",
        PasswordQuality = PasswordQuality.Empty,
        Attributes = new Dictionary<string, ModernStringValue>
        {
          ["Card Number"] = new() { Value = "4111 2222 3333 9876", IsProtected = false },
          ["CVV"] = new() { Value = "999", IsProtected = true }
        }
      },
      new ModernVaultEntrySummary
      {
        UuidHex = "03",
        GroupUuidHex = "G2",
        GroupName = "Legacy",
        Title = "Old Router",
        PasswordQuality = PasswordQuality.Weak,
        IsExpired = true
      },
      new ModernVaultEntrySummary
      {
        UuidHex = "04",
        GroupUuidHex = "G3",
        GroupName = "Recycle Bin",
        Title = "Deleted Entry",
        IsRecycled = true
      },
      new ModernVaultEntrySummary
      {
        UuidHex = "05",
        GroupUuidHex = "G4",
        GroupName = "Templates",
        Title = "Credit Card",
        IsTemplateDefinition = true
      }
    };

    [Fact]
    public void Matches_RespectsRecycleBinAndTemplateDefinitionIsolation()
    {
      var items = CreateSampleEntries();

      var all = ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter { Kind = ModernFilterKind.AllItems });
      Assert.Equal(3, all.Count);
      Assert.DoesNotContain(all, e => e.IsRecycled || e.IsTemplateDefinition);

      var recycled = ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter { Kind = ModernFilterKind.RecycleBin });
      Assert.Single(recycled);
      Assert.Equal("Deleted Entry", recycled[0].Title);
    }

    [Fact]
    public void Matches_SupportsSmartFiltersAndSearchPrefixes()
    {
      var items = CreateSampleEntries();

      Assert.Single(ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter { Kind = ModernFilterKind.Favorites }));
      Assert.Single(ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter { Kind = ModernFilterKind.Passkeys }));
      Assert.Single(ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter { Kind = ModernFilterKind.WeakPasswords }));
      Assert.Single(ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter { Kind = ModernFilterKind.Expired }));

      var prefixMatch = ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter
      {
        Kind = ModernFilterKind.AllItems,
        Query = "tag:dev is:totp is:passkey"
      });
      Assert.Single(prefixMatch);
      Assert.Equal("GitHub", prefixMatch[0].Title);

      // Should not match protected CVV "999" in search
      var protectedSearch = ModernVaultFilterEngine.FilterAndSort(items, new ModernVaultFilter
      {
        Kind = ModernFilterKind.AllItems,
        Query = "999"
      });
      Assert.Empty(protectedSearch);
    }

    [Fact]
    public void BuildEntrySubtitle_FormatsCardLast4AndUrlHost()
    {
      var items = CreateSampleEntries();
      Assert.Equal("octocat", ModernVaultFilterEngine.BuildEntrySubtitle(items[0]));
      Assert.Equal("•••• 9876", ModernVaultFilterEngine.BuildEntrySubtitle(items[1]));
    }
  }
}
