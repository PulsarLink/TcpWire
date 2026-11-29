using System;
using System.Runtime.InteropServices;

namespace TcpWire
{
  public sealed partial class Ui
  {
    static ConsoleColor Color(char c)
    {
      switch (c)
      {
        case 'c': return ConsoleColor.Cyan;
        case 'G': return ConsoleColor.Green;
        case 'p': return ConsoleColor.Magenta;
        case 'r': return ConsoleColor.Red;
        case 'y': return ConsoleColor.Yellow;
        case 'b': return ConsoleColor.DarkYellow;
        case 'd': return ConsoleColor.DarkGreen;
        case 'k': return ConsoleColor.DarkGray;
        default: return ConsoleColor.Gray;
      }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CharInfo { public ushort Ch, Attr; }

    [StructLayout(LayoutKind.Sequential)] struct Coord { public short X, Y; }
    [StructLayout(LayoutKind.Sequential)] struct SmallRect { public short Left, Top, Right, Bottom; }

    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern IntPtr GetStdHandle(int which);

    [DllImport("kernel32.dll", SetLastError = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool WriteConsoleOutputW(IntPtr con, CharInfo[] buf, Coord size, Coord from, ref SmallRect region);

    public static ushort Attr(char fg, char bk, ConsoleColor back)
    {
      return (ushort)((int)Color(fg) | ((int)(bk == ' ' ? back : Color(bk)) << 4));
    }

    public static void Fill(CharInfo[] buf, int at, string s, string a, string b, ConsoleColor back)
    {
      for (int i = 0; i < s.Length; i++) { buf[at + i].Ch = s[i]; buf[at + i].Attr = Attr(a[i], b[i], back); }
    }

    public static bool Odd(char c)
    {
      return (c >= '\uD800' && c <= '\uDFFF') || (c >= '\u1100' && c <= '\u115F') || (c >= '\u2E80' && c <= '\uA4CF') ||
             (c >= '\uAC00' && c <= '\uD7A3') || (c >= '\uF900' && c <= '\uFAFF') || (c >= '\uFE30' && c <= '\uFE6F') ||
             (c >= '\uFF00' && c <= '\uFF60') || (c >= '\uFFE0' && c <= '\uFFE6');
    }

    public static bool AnyOdd(string s)
    {
      for (int i = 0; i < s.Length; i++) if (Odd(s[i])) return true;
      return false;
    }

    sealed class FastPaint
    {
      public static bool Available
      {
        get { return Environment.OSVersion.Platform == PlatformID.Win32NT && Environment.GetEnvironmentVariable("TCPWIRE_SLOWDRAW") == null; }
      }

      readonly int w, h;
      readonly ConsoleColor back;
      readonly CharInfo[] buf;
      readonly bool[] changed;
      readonly IntPtr con;

      public FastPaint(int w, int h, ConsoleColor back)
      {
        this.w = w; this.h = h; this.back = back;
        buf = new CharInfo[w * h]; changed = new bool[h];
        con = GetStdHandle(-11);
        if (con == IntPtr.Zero || con == new IntPtr(-1)) throw new InvalidOperationException("нет дескриптора консоли");
      }

      public void Row(int y, string s, string a, string b) { Fill(buf, y * w, s, a, b, back); changed[y] = true; }

      public bool Flush(int top)
      {
        for (int y = 0; y < h; )
        {
          if (!changed[y]) { y++; continue; }
          int y1 = y;
          while (y1 + 1 < h && changed[y1 + 1]) y1++;
          SmallRect region; region.Left = 0; region.Right = (short)(w - 1); region.Top = (short)(top + y); region.Bottom = (short)(top + y1);
          Coord size; size.X = (short)w; size.Y = (short)h;
          Coord from; from.X = 0; from.Y = (short)y;
          if (!WriteConsoleOutputW(con, buf, size, from, ref region)) return false;
          for (int i = y; i <= y1; i++) changed[i] = false;
          y = y1 + 1;
        }
        return true;
      }
    }
  }
}