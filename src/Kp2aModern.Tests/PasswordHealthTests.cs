using System;
using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class PasswordHealthTests
  {
    [Theory]
    [InlineData("1q2w3e4r5t6y7u8i9o0p")]
    [InlineData("JohnSmith19850312JohnSmith")]
    [InlineData("ManchesterUnited1999!")]
    [InlineData("P@ssw0rd2024!")]
    [InlineData("michael1")]
    public void Evaluate_FlagsGuessablePasswordsAsWeak(string password)
    {
      Assert.True(PasswordHealthEvaluator.Evaluate(password).IsWeakOrWorse);
    }

    [Fact]
    public void Evaluate_LimitsTheWorkForVeryLongText()
    {
      // KeePassLib alone would need minutes for this
      string text = string.Concat(Enumerable.Range(0, 20000).Select(i => (char)('!' + i * 7919L % 90)));
      Task<PasswordStrengthResult> evaluation = Task.Run(() => PasswordHealthEvaluator.Evaluate(text));
      Assert.True(evaluation.Wait(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public void Evaluate_AcceptsAnyText()
    {
      Assert.Equal(PasswordQuality.Excellent, PasswordHealthEvaluator.Evaluate(new string('a', 10) + "k9#Qm!7vZp2$Lx8@Wr4&Nt 日本語🔑\0").Quality);
      Assert.True(PasswordHealthEvaluator.Evaluate("\uD800").IsWeakOrWorse);
    }

    [Fact]
    public void Evaluate_ClassifiesEmptyCommonSequentialAndStrongPasswordsCorrectly()
    {
      Assert.Equal(PasswordQuality.Empty, PasswordHealthEvaluator.Evaluate("").Quality);
      Assert.Equal(PasswordQuality.Bad, PasswordHealthEvaluator.Evaluate("password").Quality);
      Assert.True(PasswordHealthEvaluator.Evaluate("12345678").IsWeakOrWorse);
      Assert.True(PasswordHealthEvaluator.Evaluate("aaaaaaaaaaaa").IsWeakOrWorse);

      var strong = PasswordHealthEvaluator.Evaluate("k9#Qm!7vZp2$Lx8@Wr4&Nt");
      Assert.True(strong.Quality == PasswordQuality.Good || strong.Quality == PasswordQuality.Excellent);
      Assert.False(strong.IsWeakOrWorse);
    }

    [Fact]
    public void EvaluateCached_ReturnsSameResultAcrossCalls()
    {
      const string pwd = "Correct-Horse-Battery-Staple-99!";
      var r1 = PasswordHealthEvaluator.EvaluateCached(pwd);
      var r2 = PasswordHealthEvaluator.EvaluateCached(pwd);
      Assert.Equal(r1, r2);
    }
  }
}
