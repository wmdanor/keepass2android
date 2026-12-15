using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public class PasswordHealthTests
  {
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
