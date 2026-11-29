using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace TcpWire
{
  static class Wintun
  {
    const DllImportSearchPath Here = DllImportSearchPath.ApplicationDirectory | DllImportSearchPath.System32;

    [DllImport("wintun.dll", CharSet = CharSet.Unicode, SetLastError = true), DefaultDllImportSearchPaths(Here)]
    public static extern IntPtr WintunCreateAdapter(string name, string tunnelType, ref Guid requestedGuid);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern void WintunCloseAdapter(IntPtr adapter);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern void WintunGetAdapterLUID(IntPtr adapter, out ulong luid);
    [DllImport("wintun.dll", SetLastError = true), DefaultDllImportSearchPaths(Here)]
    public static extern IntPtr WintunStartSession(IntPtr adapter, uint capacity);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern void WintunEndSession(IntPtr session);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern IntPtr WintunGetReadWaitEvent(IntPtr session);
    [DllImport("wintun.dll", SetLastError = true), DefaultDllImportSearchPaths(Here)]
    public static extern IntPtr WintunReceivePacket(IntPtr session, out uint size);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern void WintunReleaseReceivePacket(IntPtr session, IntPtr packet);
    [DllImport("wintun.dll", SetLastError = true), DefaultDllImportSearchPaths(Here)]
    public static extern IntPtr WintunAllocateSendPacket(IntPtr session, uint size);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern void WintunSendPacket(IntPtr session, IntPtr packet);
    public delegate void LogFn(int level, ulong timestamp, IntPtr message);
    [DllImport("wintun.dll"), DefaultDllImportSearchPaths(Here)]
    public static extern void WintunSetLogger(LogFn fn);

    [DllImport("kernel32.dll", SetLastError = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern uint WaitForMultipleObjects(uint count, IntPtr[] handles, bool waitAll, uint ms);

    public const int NoMoreItems = 259, AlreadyExists = 183;
  }

  static class IpHelper
  {
    const DllImportSearchPath Sys = DllImportSearchPath.System32;
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern void InitializeUnicastIpAddressEntry(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern int CreateUnicastIpAddressEntry(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern void InitializeIpForwardEntry(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern int CreateIpForwardEntry2(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern int DeleteIpForwardEntry2(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern void InitializeIpInterfaceEntry(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern int GetIpInterfaceEntry(IntPtr row);
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(Sys)] static extern int SetIpInterfaceEntry(IntPtr row);
    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(Sys)] public static extern uint GetOEMCP();

    public const int Exists = 5010, NotFound = 1168;

    static IntPtr Alloc(int n)
    {
      IntPtr p = Marshal.AllocHGlobal(n);
      for (int i = 0; i < n; i++) Marshal.WriteByte(p, i, 0);
      return p;
    }

    static void PutIp(IntPtr p, int off, uint ip)
    {
      Marshal.WriteInt16(p, off, 2);
      Marshal.WriteByte(p, off + 4, (byte)(ip >> 24)); Marshal.WriteByte(p, off + 5, (byte)(ip >> 16));
      Marshal.WriteByte(p, off + 6, (byte)(ip >> 8)); Marshal.WriteByte(p, off + 7, (byte)ip);
    }

    public static int SetAddress(ulong luid, uint ip, int prefixLen)
    {
      IntPtr p = Alloc(80);
      try
      {
        InitializeUnicastIpAddressEntry(p);
        PutIp(p, 0, ip);
        Marshal.WriteInt64(p, 32, (long)luid);
        Marshal.WriteByte(p, 60, (byte)prefixLen);
        Marshal.WriteInt32(p, 64, 4);
        return CreateUnicastIpAddressEntry(p);
      }
      finally { Marshal.FreeHGlobal(p); }
    }

    public static int Route(ulong luid, uint net, int prefixLen, bool add)
    {
      IntPtr p = Alloc(104);
      try
      {
        InitializeIpForwardEntry(p);
        Marshal.WriteInt64(p, 0, (long)luid);
        PutIp(p, 12, net);
        Marshal.WriteByte(p, 40, (byte)prefixLen);
        PutIp(p, 44, 0);
        Marshal.WriteInt32(p, 84, 0);
        return add ? CreateIpForwardEntry2(p) : DeleteIpForwardEntry2(p);
      }
      finally { Marshal.FreeHGlobal(p); }
    }

    public static int Mtu(ulong luid, int mtu, out int current)
    {
      current = 0;
      IntPtr p = Alloc(168);
      try
      {
        InitializeIpInterfaceEntry(p);
        Marshal.WriteInt16(p, 0, 2);
        Marshal.WriteInt64(p, 8, (long)luid);
        int rc = GetIpInterfaceEntry(p);
        if (rc != 0) return rc;
        current = Marshal.ReadInt32(p, 152);
        if (mtu <= 0 || current == mtu) return 0;
        Marshal.WriteInt32(p, 144, 0);
        Marshal.WriteInt32(p, 152, mtu);
        rc = SetIpInterfaceEntry(p);
        if (rc == 0) current = mtu;
        return rc;
      }
      finally { Marshal.FreeHGlobal(p); }
    }
  }

  static class TunSys
  {
    public static string WinErr(int code)
    {
      int c = ((uint)code & 0xFFFF0000u) == 0x80070000u ? code & 0xFFFF : code;
      string m = "";
      try { m = new System.ComponentModel.Win32Exception(c).Message.Trim().TrimEnd('.'); } catch { }
      return (m.Length > 0 ? m + " " : "") + "(код " + c + ")";
    }

    public static bool IsAdmin()
    {
      try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
      catch { return true; }
    }

    public static string NameOf(Guid id)
    {
      string want = id.ToString("B");
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
          if (string.Equals(ni.Id, want, StringComparison.OrdinalIgnoreCase)) return ni.Name;
      }
      catch { }
      return null;
    }

    public static bool HasLocalAddress(uint ip)
    {
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
          foreach (UnicastIPAddressInformation u in ni.GetIPProperties().UnicastAddresses)
            if (u.Address.AddressFamily == AddressFamily.InterNetwork && Bytes.IpU(u.Address) == ip) return true;
      }
      catch { }
      return false;
    }

    public static string Problem(uint net, int len, Guid own)
    {
      uint m = Bytes.Mask(len), last = net | ~m;
      bool ok = (Bytes.IsPrivate(net) && Bytes.IsPrivate(last)) || ((net >> 22) == 0x191 && (last >> 22) == 0x191);
      if (!ok) return "нужна сеть из частных адресов: 10.x.x.x, 172.16–31.x.x, 192.168.x.x или 100.64–127.x.x";
      string mine = own.ToString("B");
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
          if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || string.Equals(ni.Id, mine, StringComparison.OrdinalIgnoreCase)) continue;
          IPInterfaceProperties p = ni.GetIPProperties();
          List<IPAddress> addrs = new List<IPAddress>();
          foreach (UnicastIPAddressInformation u in p.UnicastAddresses) addrs.Add(u.Address);
          foreach (GatewayIPAddressInformation g in p.GatewayAddresses) addrs.Add(g.Address);
          foreach (IPAddress a in addrs)
          {
            if (a.AddressFamily != AddressFamily.InterNetwork) continue;
            uint v = Bytes.IpU(a);
            if (Bytes.IsUnicast(v) && (v & m) == net)
              return "в неё попадает адрес из сети этого компьютера (" + a + ", адаптер «" + ni.Name + "»)";
          }
        }
      }
      catch { }
      return null;
    }

    public static string[] RouteProblems(string[] cidrs, Guid own)
    {
      string[] r = new string[cidrs.Length];
      List<KeyValuePair<uint, string>> mine = new List<KeyValuePair<uint, string>>();
      string id = own.ToString("B");
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
          if (string.Equals(ni.Id, id, StringComparison.OrdinalIgnoreCase)) continue;
          IPInterfaceProperties p = ni.GetIPProperties();
          foreach (UnicastIPAddressInformation u in p.UnicastAddresses) Add(mine, u.Address, "адрес этого компьютера", ni.Name);
          foreach (GatewayIPAddressInformation g in p.GatewayAddresses) Add(mine, g.Address, "шлюз", ni.Name);
          foreach (IPAddress d in p.DnsAddresses) Add(mine, d, "DNS", ni.Name);
        }
      }
      catch { }
      for (int i = 0; i < cidrs.Length; i++)
      {
        uint n; int l;
        if (!Bytes.ParseCidr(cidrs[i], 32, out n, out l)) { r[i] = "не понял сеть"; continue; }
        uint m = Bytes.Mask(l);
        foreach (KeyValuePair<uint, string> e in mine)
          if ((e.Key & m) == n) { r[i] = "накрыл бы " + e.Value; break; }
      }
      return r;
    }

    static void Add(List<KeyValuePair<uint, string>> l, IPAddress a, string what, string nic)
    {
      if (a == null || a.AddressFamily != AddressFamily.InterNetwork) return;
      uint v = Bytes.IpU(a);
      if (v != 0) l.Add(new KeyValuePair<uint, string>(v, what + " (" + a + ", адаптер «" + nic + "»)"));
    }

    public static string AllowInbound(uint net, int prefix)
    {
      string exe = System.Reflection.Assembly.GetEntryAssembly().Location;
      int code;
      Run(Netsh(), "advfirewall firewall delete rule name=\"TcpWire\"", out code);
      string o = Run(Netsh(), "advfirewall firewall add rule name=\"TcpWire\" dir=in action=allow program=\"" + exe +
                     "\" localip=" + Bytes.IpS(net) + "/" + prefix + " enable=yes profile=any", out code);
      return code == 0 ? null : "правило брандмауэра «TcpWire» не добавилось (" + Clean(o) + ")";
    }

    public static string Bare(string name, Guid id)
    {
      string why = null;
      try
      {
        int seen = 0, bad = 0;
        ManagementScope scope = new ManagementScope(@"\\.\root\StandardCimv2");
        ObjectQuery q = new ObjectQuery("SELECT * FROM MSFT_NetAdapterBindingSettingData WHERE Name = '" + name.Replace("'", "") + "'");
        using (ManagementObjectSearcher s = new ManagementObjectSearcher(scope, q))
        using (ManagementObjectCollection all = s.Get())
          foreach (ManagementBaseObject b in all)
          {
            ManagementObject o = (ManagementObject)b;
            using (o)
            {
              seen++;
              string comp = o["ComponentID"] as string ?? "";
              object en = o["Enabled"], ch = o["Characteristics"];
              bool on = en is bool && (bool)en;
              uint chv = ch is uint ? (uint)ch : 0;
              if (!on || comp == "ms_tcpip" || (chv & 8) != 0) continue;
              try
              {
                ManagementBaseObject r = o.InvokeMethod("Disable", null, null);
                object rv = r != null ? r["ReturnValue"] : null;
                if (rv is uint && (uint)rv != 0) bad++;
              }
              catch { bad++; }
            }
          }
        if (seen == 0) why = "привязки адаптера не видны";
        else if (bad > 0) why = "не отключились привязки: " + bad;
      }
      catch (Exception ex) { why = "привязки: " + ex.Message; }
      try
      {
        string guid = id.ToString("B").ToUpperInvariant();
        bool done = false;
        using (ManagementObjectSearcher s = new ManagementObjectSearcher(new ManagementScope(@"\\.\root\cimv2"),
          new ObjectQuery("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE SettingID = '" + guid + "'")))
        using (ManagementObjectCollection all = s.Get())
          foreach (ManagementBaseObject b in all)
          {
            ManagementObject o = (ManagementObject)b;
            using (o)
            {
              object r = o.InvokeMethod("SetTcpipNetbios", new object[] { (uint)2 });
              if (r is uint && (uint)r > 1) throw new Exception("код " + r);
              done = true;
            }
          }
        if (!done) why = (why == null ? "" : why + "; ") + "NetBIOS: адаптер не виден";
      }
      catch (Exception ex) { why = (why == null ? "" : why + "; ") + "NetBIOS: " + ex.Message; }
      return why;
    }

    public static string Netsh() { return Path.Combine(Environment.SystemDirectory, "netsh.exe"); }

    public static string Run(string exe, string args) { int code; return Run(exe, args, out code); }

    public static string Run(string exe, string args, out int code)
    {
      code = -1;
      ProcessStartInfo si = new ProcessStartInfo(exe, args);
      si.UseShellExecute = false; si.CreateNoWindow = true; si.RedirectStandardOutput = true;
      using (Process p = Process.Start(si))
      {
        MemoryStream ms = new MemoryStream();
        p.StandardOutput.BaseStream.CopyTo(ms);
        if (p.WaitForExit(20000)) code = p.ExitCode;
        byte[] raw = ms.ToArray();
        try { return new UTF8Encoding(false, true).GetString(raw); }
        catch { }
        try { return Encoding.GetEncoding((int)IpHelper.GetOEMCP()).GetString(raw); }
        catch { return Encoding.ASCII.GetString(raw); }
      }
    }

    public static string Clean(string o)
    {
      StringBuilder sb = new StringBuilder();
      foreach (string line in (o ?? "").Split('\n'))
      {
        string t = line.Trim();
        string low = t.TrimEnd('.').ToLowerInvariant();
        if (t.Length == 0 || low == "ok" || low == "ок") continue;
        if (sb.Length > 0) sb.Append("; ");
        sb.Append(t);
        if (sb.Length > 300) { sb.Append("…"); break; }
      }
      return sb.ToString();
    }
  }
}
