using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace TcpWire
{
  static class Listeners
  {
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    const int AfInet = 2, TcpListener = 3, UdpOwnerPid = 1;
    const uint TooSmall = 122;

    public static string Find(int proto, int port)
    {
      if (Environment.OSVersion.Platform != PlatformID.Win32NT) return "";
      bool tcp = proto == 6;
      int row = tcp ? 24 : 12, portAt = tcp ? 8 : 4, pidAt = tcp ? 20 : 8, addrAt = tcp ? 4 : 0;
      int size = 0;
      IntPtr buf = IntPtr.Zero;
      try
      {
        for (int i = 0; i < 4; i++)
        {
          uint rc = tcp ? GetExtendedTcpTable(buf, ref size, false, AfInet, TcpListener, 0)
                        : GetExtendedUdpTable(buf, ref size, false, AfInet, UdpOwnerPid, 0);
          if (rc == 0 && buf != IntPtr.Zero) break;
          if (rc != TooSmall && rc != 0) return "";
          if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
          buf = Marshal.AllocHGlobal(size + 1024);
          size += 1024;
          if (i == 3) return "";
        }
        int n = Marshal.ReadInt32(buf, 0);
        for (int i = 0; i < n; i++)
        {
          int at = 4 + i * row;
          int p = Marshal.ReadInt32(buf, at + portAt);
          p = ((p & 0xFF) << 8) | ((p >> 8) & 0xFF);
          if (p != port) continue;
          uint addr = (uint)Marshal.ReadInt32(buf, at + addrAt);
          if ((addr & 0xFF) == 127) continue;
          return ProcessName(Marshal.ReadInt32(buf, at + pidAt));
        }
        return null;
      }
      catch { return ""; }
      finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); }
    }

    static string ProcessName(int pid)
    {
      if (pid == 0 || pid == 4) return "System";
      try { using (Process p = Process.GetProcessById(pid)) return p.ProcessName + ".exe"; }
      catch { return ""; }
    }
  }
}
