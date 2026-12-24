// The few Android types and app helpers that KeePassLib needs to compile without Android

namespace Android.Graphics
{
  public class Bitmap
  {
    public static Bitmap CreateScaledBitmap(Bitmap source, int width, int height, bool filter) => source;
  }
}

namespace Android.Webkit
{
}

namespace Java.IO
{
  public class FileNotFoundException : Exception
  {
  }
}

namespace Java.Lang
{
  public static class JavaSystem
  {
    public static void LoadLibrary(string name) => throw new NotSupportedException();
  }
}

namespace Com.Keepassdroid.Crypto.Finalkey
{
  // KeePassLib uses its own code instead
  public class NativeFinalKey
  {
    public byte[] TransformMasterKey(byte[] seed, byte[] key, int rounds) => throw new NotSupportedException();
  }
}

namespace Java.Text
{
}

namespace KeePassLib.Utility
{
  public static class GfxUtil
  {
    public static Android.Graphics.Bitmap LoadImage(byte[] data) => throw new NotSupportedException();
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
