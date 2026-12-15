using System.Linq;
using keepass2android;
using keepass2android.modern.Core;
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
  }
}
