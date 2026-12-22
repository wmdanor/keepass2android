using System.Collections.Generic;
using System.Linq;
using keepass2android;
using keepass2android.modern.Core;
using KeeTrayTOTP.Libraries;
using PluginTOTP;
using Xunit;

namespace Kp2aModern.Tests
{
  public class PassphraseAndOtpTests
  {
    [Fact]
    public void GeneratePassphrase_UsesWordlistAndHonorsOptions()
    {
      Assert.True(Wordlist.DefaultWords.Count >= 7000);

      var opts = new PassphraseOptions
      {
        WordCount = 6,
        Separator = "-",
        WordCase = PassphraseWordCase.TitleCase,
        IncludeNumber = true
      };

      string phrase = PassphraseGeneratorEngine.GeneratePassphrase(opts);
      string[] parts = phrase.Split('-');
      Assert.Equal(6, parts.Length);
      Assert.Contains(parts, p => p.Any(char.IsDigit));
      Assert.All(parts, p => Assert.True(char.IsUpper(p[0])));

      var strength = PassphraseGeneratorEngine.EvaluatePassphrase(opts);
      Assert.True(strength.Entropy >= 75.0);
    }

    [Fact]
    public void GenerateRandomPassword_GuaranteesRequestedClassesAndExcludesLookAlikes()
    {
      string pwd = PassphraseGeneratorEngine.GenerateRandomPassword(
          length: 24,
          includeLower: true,
          includeUpper: true,
          includeDigits: true,
          includeSymbols: true,
          excludeLookAlike: true);

      Assert.Equal(24, pwd.Length);
      Assert.DoesNotContain('l', pwd);
      Assert.DoesNotContain('I', pwd);
      Assert.DoesNotContain('O', pwd);
      Assert.DoesNotContain('0', pwd);
      Assert.DoesNotContain('1', pwd);
    }

    [Fact]
    public void OtpUriHelper_ParsesUriAndRawSecret_AndBuildsCanonicalUri()
    {
      const string uri = "otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60";
      Assert.True(OtpUriHelper.TryParseInput(uri, out var cfg, out var err));
      Assert.Null(err);
      Assert.Equal("JBSWY3DPEHPK3PXP", cfg.Secret);
      Assert.Equal("Example", cfg.Issuer);
      Assert.Equal("alice@example.com", cfg.AccountName);
      Assert.Equal(OtpAlgorithm.Sha256, cfg.Algorithm);
      Assert.Equal(8, cfg.Digits);
      Assert.Equal(60, cfg.Period);

      string rebuilt = OtpUriHelper.BuildOtpAuthUri("Example", "alice@example.com", cfg);
      Assert.Contains("algorithm=SHA256", rebuilt);
      Assert.Contains("digits=8", rebuilt);
      Assert.Contains("period=60", rebuilt);

      // Raw Base32 with spaces and ambiguous digits
      Assert.True(OtpUriHelper.TryParseInput("jbsw y3dp ehpk 3pxp", out var rawCfg, out _));
      Assert.Equal("JBSWY3DPEHPK3PXP", rawCfg.Secret);

      Assert.False(OtpUriHelper.TryParseInput("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP", out _, out _));
      Assert.False(OtpUriHelper.TryParseInput("!!!", out _, out _));
    }

    [Theory]
    [InlineData("JBSWY3DPEHPK3PX9")]
    [InlineData("JBSWY3DPEHPK3PX!")]
    [InlineData("JBSWY3DPEHPK3PXä")]
    [InlineData("otpauth://totp/a?secret=JBSWY3DPEHPK3PX9")]
    [InlineData("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=0")]
    [InlineData("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")]
    [InlineData("otpauth://totp/a?secret=")]
    [InlineData("otpauth://totp/a")]
    public void OtpUriHelper_RejectsInvalidInput(string input)
    {
      Assert.False(OtpUriHelper.TryParseInput(input, out _, out string? error));
      Assert.NotNull(error);
    }

    [Theory]
    [InlineData("", 6, 30, "HMAC-SHA-1")]
    [InlineData("&algorithm=", 6, 30, "HMAC-SHA-1")]
    [InlineData("&algorithm=SHA256&digits=8&period=60", 8, 60, "HMAC-SHA-256")]
    [InlineData("&algorithm=sha256", 6, 30, "HMAC-SHA-256")]
    [InlineData("&algorithm=SHA-512", 6, 30, "HMAC-SHA-512")]
    [InlineData("&period=86400", 6, 86400, "HMAC-SHA-1")]
    [InlineData("&period=abc", 6, 30, "HMAC-SHA-1")]
    [InlineData("&digits=10", 10, 30, "HMAC-SHA-1")]
    public void DisplayedCodeUsesTheSettingsOfTheUri(string options, int digits, int period, string algorithm)
    {
      TotpData data = ReadOtpField("otpauth://totp/a%20b?secret=JBSWY3DPEHPK3PXP" + options);

      Assert.True(data.IsTotpEntry);
      Assert.Equal(algorithm, data.HashAlgorithm);
      var provider = new TOTPProvider(data);
      Assert.Equal(period, provider.Duration);
      Assert.Equal(digits, provider.GenerateByByte(data.TotpSecret).Length);
    }

    [Fact]
    public void DisplayedCode_SupportsSteam()
    {
      TotpData data = ReadOtpField("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&encoder=steam");
      Assert.True(data.IsTotpEntry);
      Assert.Equal(5, new TOTPProvider(data).GenerateByByte(data.TotpSecret).Length);
    }

    [Theory]
    [InlineData("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=0")]
    [InlineData("otpauth://totp/a?secret=not*base32")]
    [InlineData("otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP")]
    [InlineData("key=JBSWY3DPEHPK3PXP")]
    [InlineData("JBSWY3DPEHPK3PXP")]
    [InlineData("")]
    public void UnusableOtpFieldIsNoTotpEntry(string value)
    {
      Assert.False(ReadOtpField(value).IsTotpEntry);
    }

    [Theory]
    [InlineData("0", "6", false)]
    [InlineData("-30", "6", false)]
    [InlineData("abc", "6", false)]
    [InlineData("99999999999", "6", false)]
    [InlineData(null, "6", false)]
    [InlineData("30", "0", false)]
    [InlineData("30", "99", false)]
    [InlineData("40000", "6", true)]
    public void TotpDataWithUnusablePeriodOrLengthIsNoTotpEntry(string? period, string length, bool expected)
    {
      var data = new TotpData { IsTotpEntry = true, TotpSeed = "JBSWY3DPEHPK3PXP", Duration = period!, Length = length };
      Assert.Equal(expected, data.IsTotpEntry);
      if (expected)
        Assert.Equal(6, new TOTPProvider(data).GenerateByByte(data.TotpSecret).Length);
    }

    private static TotpData ReadOtpField(string value) =>
      new KeeWebOtpPluginAdapter().GetTotpData(new Dictionary<string, string> { ["otp"] = value }, null!, true);
  }
}
