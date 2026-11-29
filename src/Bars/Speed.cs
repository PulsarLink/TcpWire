using System;
using System.Globalization;

namespace TcpWire
{
  public sealed partial class Bars
  {
    public const int SpeedWidth = 9, SpeedSecs = 3;
    static readonly string[] SpeedUnits = { "b/s", "KiB/s", "MiB/s", "GiB/s" };

    public static string SpeedText(double bytesPerSec)
    {
      double v = Math.Max(0, bytesPerSec);
      long r = (long)Math.Round(v, MidpointRounding.AwayFromZero);
      if (r <= 999) return r.ToString(CultureInfo.InvariantCulture) + " " + SpeedUnits[0];
      for (int u = 1; ; u++)
      {
        v /= 1024;
        double t = Math.Round(v, 1, MidpointRounding.AwayFromZero);
        if (t < 10) return t.ToString("0.0", CultureInfo.InvariantCulture) + " " + SpeedUnits[u];
        long n = (long)Math.Round(v, MidpointRounding.AwayFromZero);
        if (n <= 999 || u == SpeedUnits.Length - 1) return n.ToString(CultureInfo.InvariantCulture) + " " + SpeedUnits[u];
      }
    }

    public static string SpeedField(double bytesPerSec, int room, int loss)
    {
      if (room - loss < 1 + SpeedWidth) return "";
      return " " + SpeedText(bytesPerSec).PadLeft(SpeedWidth);
    }
  }
}
