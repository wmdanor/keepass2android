using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class MasterKeyChangePlanTests
  {
    private static MasterKeyChangePlan FullKey(HardwareKeyKind hardwareKey = HardwareKeyKind.ChallengeResponse) => new()
    {
      HasPassword = true,
      HasKeyFile = true,
      HardwareKey = hardwareKey,
      FormatSupportsHardwareKey = true
    };

    private static List<string> Compose(MasterKeyChangePlan plan) =>
        plan.ComposeParts("password", "keyfile", new[] { "hardware" }, "new password", "new keyfile", "new hardware");

    [Theory]
    [InlineData(HardwareKeyKind.ChallengeResponse)]
    [InlineData(HardwareKeyKind.StoredSecret)]
    public void ChangingOnlyThePassword_KeepsKeyFileAndHardwareKey(HardwareKeyKind hardwareKey)
    {
      var plan = FullKey(hardwareKey);
      plan.NewPassword = plan.NewPasswordConfirmation = "secret";

      Assert.Equal(MasterKeyChangeProblem.None, plan.Validate());
      Assert.False(plan.ChangesRequiredParts);
      Assert.Equal(new[] { "new password", "keyfile", "hardware" }, Compose(plan));
    }

    [Fact]
    public void EmptyPasswordFields_KeepThePassword()
    {
      var plan = FullKey();
      Assert.Equal(MasterKeyChangeProblem.NoChanges, plan.Validate());

      plan.KeyFileAction = MasterKeyPartAction.Remove;
      Assert.Equal(MasterKeyChangeProblem.None, plan.Validate());
      Assert.True(plan.WillHavePassword);
      Assert.Equal(new[] { "password", "hardware" }, Compose(plan));
    }

    [Fact]
    public void NewParts_AreAddedInTheOrderUsedForUnlocking()
    {
      var plan = new MasterKeyChangePlan { HasPassword = true, FormatSupportsHardwareKey = true };
      plan.HardwareKeyAction = MasterKeyPartAction.Set;
      plan.KeyFileAction = MasterKeyPartAction.Set;

      Assert.Equal(MasterKeyChangeProblem.None, plan.Validate());
      Assert.True(plan.ChangesRequiredParts);
      Assert.Equal(new[] { "password", "new keyfile", "new hardware" },
          plan.ComposeParts("password", null, Array.Empty<string>(), null, "new keyfile", "new hardware"));
    }

    [Fact]
    public void ReplacingTheHardwareKey_DropsTheOldOne()
    {
      var plan = FullKey(HardwareKeyKind.StoredSecret);
      plan.HardwareKeyAction = MasterKeyPartAction.Set;

      Assert.Equal(HardwareKeyKind.ChallengeResponse, plan.HardwareKeyAfterChange);
      Assert.Equal(new[] { "password", "keyfile", "new hardware" }, Compose(plan));
    }

    [Fact]
    public void MissingNewPart_IsNotSilentlyDropped()
    {
      var plan = FullKey();
      plan.KeyFileAction = MasterKeyPartAction.Set;
      Assert.Throws<ArgumentNullException>(() =>
          plan.ComposeParts("password", "keyfile", new[] { "hardware" }, null, null, null));
    }

    [Theory]
    [InlineData("a", "b")]
    [InlineData("a", "")]
    [InlineData("", "b")]
    [InlineData("a", "A")]
    public void DifferentPasswords_AreRejected(string password, string confirmation)
    {
      var plan = FullKey();
      plan.NewPassword = password;
      plan.NewPasswordConfirmation = confirmation;
      Assert.Equal(MasterKeyChangeProblem.PasswordsDoNotMatch, plan.Validate());
    }

    [Fact]
    public void PasswordOrKeyFile_IsRequired()
    {
      var plan = FullKey();
      plan.RemovePassword = true;
      Assert.Equal(MasterKeyChangeProblem.None, plan.Validate());
      Assert.Equal(new[] { "keyfile", "hardware" }, Compose(plan));

      plan.KeyFileAction = MasterKeyPartAction.Remove;
      Assert.Equal(MasterKeyChangeProblem.PasswordOrKeyFileRequired, plan.Validate());
    }

    [Fact]
    public void HardwareKey_NeedsASupportingFormat()
    {
      var plan = new MasterKeyChangePlan { HasPassword = true, HardwareKeyAction = MasterKeyPartAction.Set };
      Assert.Equal(MasterKeyChangeProblem.HardwareKeyNotSupportedByFormat, plan.Validate());
    }

    [Fact]
    public void KeyFile_CannotBeAddedToAStoredSecret()
    {
      var plan = new MasterKeyChangePlan
      {
        HasPassword = true,
        HardwareKey = HardwareKeyKind.StoredSecret,
        FormatSupportsHardwareKey = true,
        KeyFileAction = MasterKeyPartAction.Set
      };
      Assert.Equal(MasterKeyChangeProblem.KeyFileNotSupportedWithStoredSecret, plan.Validate());

      plan.HardwareKeyAction = MasterKeyPartAction.Remove;
      Assert.Equal(MasterKeyChangeProblem.None, plan.Validate());
    }

    [Fact]
    public void KeyProviderString_MatchesTheFormatOfTheUnlockScreen()
    {
      Assert.Null(MasterKeyChangePlan.BuildKeyProviderString(null, false));
      Assert.Equal("_KP2A_KEYTYPES:ChallengeXC", MasterKeyChangePlan.BuildKeyProviderString("", true));
      Assert.Equal("_KP2A_KEYTYPES:KeyFilecontent%3A%2F%2Fa%3Bb;",
          MasterKeyChangePlan.BuildKeyProviderString("content://a;b", false));
      Assert.Equal("_KP2A_KEYTYPES:ChallengeXCKeyFile%2Fkey;",
          MasterKeyChangePlan.BuildKeyProviderString("/key", true));
    }
  }
}
