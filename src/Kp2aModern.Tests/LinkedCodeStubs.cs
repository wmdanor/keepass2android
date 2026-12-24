// The few types that the linked app and KeePassLib files need, which can't be built without Android,
// and the parts which read the app's assets.

namespace Android.Content
{
  public class Context
  {
    public Java.IO.File CacheDir { get; init; } = null!;
    public Java.IO.File FilesDir { get; init; } = null!;
  }
}

namespace keepass2android
{
  internal static class Kp2aLog
  {
    public static void Log(string message)
    {
    }

    public static void LogUnexpectedError(Exception e)
    {
    }
  }
}

namespace KeePassLib
{
  public class PwEntry
  {
  }

  public class PwGroup
  {
  }
}

namespace KeePassLib.Collections
{
  internal static class Placeholder
  {
  }
}

namespace KeePassLib.Utility
{
  internal static class StrUtil
  {
    public static readonly System.Text.UTF8Encoding Utf8 = new System.Text.UTF8Encoding(false, false);
  }
}

namespace keepass2android.modern.Core
{
  public static partial class PasswordHealthEvaluator
  {
    private static readonly Lazy<bool> PopularPasswordsLoaded = new Lazy<bool>(() =>
    {
      KeePassLib.Cryptography.PopularPasswords.Add(
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Assets", "MostPopularPasswords.txt")), false);
      return true;
    });

    static partial void LoadPopularPasswords() => _ = PopularPasswordsLoaded.Value;
  }
}
