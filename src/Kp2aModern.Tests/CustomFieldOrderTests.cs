using System.Collections.Generic;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class CustomFieldOrderTests
  {
    [Fact]
    public void OrderKeys_AppliesSavedOrderAndAppendsNewKeys()
    {
      var current = new[] { "Gamma", "Alpha", "Beta", "Delta" };
      const string saved = "[\"Beta\",\"Gamma\"]";

      var ordered = CustomFieldOrderHelper.OrderKeys(current, saved);
      Assert.Equal(new[] { "Beta", "Gamma", "Alpha", "Delta" }, ordered);
    }

    [Fact]
    public void OrderKeys_IgnoresMalformedJsonAndRemovedKeys()
    {
      var current = new[] { "First", "Second" };
      Assert.Equal(current, CustomFieldOrderHelper.OrderKeys(current, "not-json"));
      Assert.Equal(new[] { "Second", "First" },
          CustomFieldOrderHelper.OrderKeys(current, "[\"Missing\",\"Second\",\"Second\"]"));
    }

    [Fact]
    public void SerializeOrder_DeduplicatesAndReturnsNullOnEmpty()
    {
      Assert.Null(CustomFieldOrderHelper.SerializeOrder(new List<string>()));
      string? json = CustomFieldOrderHelper.SerializeOrder(new[] { "A", "B", "A" });
      Assert.Equal("[\"A\",\"B\"]", json);
    }
  }
}
