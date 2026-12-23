using System.Xml.Linq;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class AppPickerFilterTests
  {
    private static readonly AppChoice[] Apps =
    {
      new("Signal", "org.thoughtcrime.securesms"),
      new("Bank", "com.example.bank"),
      new("Škoda", "cz.skoda.app"),
      new("Bank", "com.attacker.bank"),
    };

    private static string[] Packages(string? search) =>
      AppPickerFilter.Filter(Apps, search).Select(a => a.PackageName).ToArray();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void EmptySearch_ReturnsAllSortedByName(string? search) =>
      Assert.Equal(new[] { "com.attacker.bank", "com.example.bank", "org.thoughtcrime.securesms", "cz.skoda.app" }, Packages(search));

    [Theory]
    [InlineData("signal", "org.thoughtcrime.securesms")]
    [InlineData("THOUGHTCRIME", "org.thoughtcrime.securesms")]
    [InlineData("skoda", "cz.skoda.app")]
    [InlineData(" sig ", "org.thoughtcrime.securesms")]
    [InlineData("androidapp://com.example.bank", "com.example.bank")]
    public void Search_FindsNameOrPackage(string search, string package) =>
      Assert.Equal(new[] { package }, Packages(search));

    [Fact]
    public void SameName_KeepsBothApps() =>
      Assert.Equal(new[] { "com.attacker.bank", "com.example.bank" }, Packages("bank").OrderBy(p => p));

    [Theory]
    [InlineData("com.other.App_1")]
    [InlineData("com.example.Bank")] // package names are case-sensitive
    [InlineData("androidapp://com.other.App_1")]
    public void PackageWhichIsNotInstalled_CanBeAdded(string search)
    {
      string package = search.Replace("androidapp://", "");
      var last = AppPickerFilter.Filter(Apps, search).Last();
      Assert.Equal(new AppChoice(package, package), last);
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("other.")]
    [InlineData(".com.example")]
    [InlineData("com..example")]
    [InlineData("com.1example")]
    [InlineData("com.exa mple")]
    [InlineData("com.example.x/y")]
    [InlineData("com.examplе.x")] // Cyrillic е
    [InlineData("https://example.com")]
    public void TextWhichIsNoPackage_IsNotOffered(string search) => Assert.Empty(Packages(search));

    [Fact]
    public void PickedApp_IsSavedAsAndroidAppLink()
    {
      var fields = EntryLinkFields.Write(
        new Dictionary<string, ModernStringValue>(),
        new[] { new EntryLink { Value = "com.example.bank", IsApp = true } },
        Array.Empty<string>());
      Assert.Equal("androidapp://com.example.bank", Assert.Single(fields, f => f.Key == "AndroidApp1").Value.Value);
    }

    [Theory]
    [InlineData("AndroidManifest_modern_net.xml")]
    [InlineData("AndroidManifest_modern_nonet.xml")]
    public void Manifest_ListsLaunchableAppsWithoutAllPackagesPermission(string manifest)
    {
      XNamespace android = "http://schemas.android.com/apk/res/android";
      XElement root = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "Manifests", manifest)).Root!;
      Assert.Contains(root.Element("queries")!.Elements("intent"), i =>
        (string?)i.Element("action")?.Attribute(android + "name") == "android.intent.action.MAIN"
        && (string?)i.Element("category")?.Attribute(android + "name") == "android.intent.category.LAUNCHER");
      Assert.DoesNotContain(root.Elements("uses-permission"), p =>
        (string?)p.Attribute(android + "name") == "android.permission.QUERY_ALL_PACKAGES");
    }
  }
}
