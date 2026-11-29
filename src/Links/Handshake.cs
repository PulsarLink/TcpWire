using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace TcpWire
{
  public sealed partial class Links
  {
    public const byte Proto = 11;
    const int StepMs = 5000;

    internal sealed class Wire { public Socket Sock; public Crypto.Line Tx, Rx; public byte[] Bind; public int Udp; public Crypto.Packet UdpTx, UdpRx; }

    internal static string VersionText(int his)
    {
      return his < Proto ? "у собеседника старая сборка (протокол " + his + ", здесь " + Proto + ") — ему нужно обновить TcpWire"
                         : "здесь старая сборка (протокол " + Proto + ", у собеседника " + his + ") — обновите TcpWire";
    }

    static byte[] Sign(byte[] key, char who, char what, byte[] t)
    {
      byte[] m = new byte[2 + t.Length];
      m[0] = (byte)who; m[1] = (byte)what;
      Buffer.BlockCopy(t, 0, m, 2, t.Length);
      return Crypto.Mac(key, m);
    }

    static bool Same(byte[] a, int ao, byte[] b, int n) { return Crypto.Same(a, ao, b, 0, n); }

    static byte[] Bind(byte[] t)
    {
      byte[] m = new byte[13 + t.Length];
      System.Text.Encoding.ASCII.GetBytes("TcpWire bind\t").CopyTo(m, 0);
      Buffer.BlockCopy(t, 0, m, 13, t.Length);
      return Crypto.Hash(m);
    }

    sealed class Route
    {
      public IPAddress Ip, Os;
      public int OsIf;
      public readonly List<KeyValuePair<IPAddress, int>> Gateways = new List<KeyValuePair<IPAddress, int>>();
    }

    static Route FindRoute(string host)
    {
      IPAddress ip;
      if (!IPAddress.TryParse(host, out ip))
      {
        ip = null;
        foreach (IPAddress a in Dns.GetHostAddresses(host))
          if (a.AddressFamily == AddressFamily.InterNetwork) { ip = a; break; }
      }
      if (ip == null || ip.AddressFamily != AddressFamily.InterNetwork) throw new Exception("адрес не найден");
      Route r = new Route();
      r.Ip = ip;
      if (IPAddress.IsLoopback(ip)) return r;
      try
      {
        using (Socket u = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
          u.Connect(ip, 9);
          r.Os = ((IPEndPoint)u.LocalEndPoint).Address;
        }
        r.OsIf = IfIndexOf(r.Os);
      }
      catch { }
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
          try
          {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            IPInterfaceProperties p = ni.GetIPProperties();
            bool gw = false;
            foreach (GatewayIPAddressInformation g in p.GatewayAddresses)
              if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) gw = true;
            if (!gw) continue;
            int idx = 0;
            try { idx = p.GetIPv4Properties().Index; } catch { }
            foreach (UnicastIPAddressInformation u in p.UnicastAddresses)
              if (u.Address.AddressFamily == AddressFamily.InterNetwork) r.Gateways.Add(new KeyValuePair<IPAddress, int>(u.Address, idx));
          }
          catch { }
        }
      }
      catch { }
      return r;
    }

    bool Usable(IPAddress a)
    {
      return a != null && !IPAddress.IsLoopback(a) && !a.Equals(IPAddress.Any) && (NotThrough == null || !NotThrough(a));
    }

    void Choose(Route r, out IPAddress local, out int ifIndex)
    {
      local = null; ifIndex = 0;
      if (IPAddress.IsLoopback(r.Ip)) return;
      if (Usable(r.Os)) { local = r.Os; ifIndex = r.OsIf; return; }
      foreach (KeyValuePair<IPAddress, int> g in r.Gateways)
        if (Usable(g.Key)) { local = g.Key; ifIndex = g.Value; return; }
    }

    static int IfIndexOf(IPAddress local)
    {
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
          IPInterfaceProperties p = ni.GetIPProperties();
          foreach (UnicastIPAddressInformation u in p.UnicastAddresses)
            if (u.Address.Equals(local)) return p.GetIPv4Properties().Index;
        }
      }
      catch { }
      return 0;
    }

    static void SetUnicastIf(Socket s, int ifIndex)
    {
      if (ifIndex <= 0 || Environment.OSVersion.Platform != PlatformID.Win32NT) return;
      try { s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(ifIndex)); } catch { }
    }

    static void Magic(byte[] b, int o) { b[o] = (byte)'T'; b[o + 1] = (byte)'C'; b[o + 2] = (byte)'P'; b[o + 3] = (byte)'W'; b[o + 4] = Proto; }
    static bool IsMagic(byte[] b, int o) { return b[o] == 'T' && b[o + 1] == 'C' && b[o + 2] == 'P' && b[o + 3] == 'W'; }

    static void ReadFull(Socket s, byte[] b, int off, int n)
    {
      int got = 0;
      while (got < n)
      {
        int r = s.Receive(b, off + got, n - got, SocketFlags.None);
        if (r <= 0) throw new IOException("соединение закрыто той стороной");
        got += r;
      }
    }

    static void ReadBy(Socket s, byte[] b, int off, int n, Stopwatch sw, long due)
    {
      int got = 0;
      while (got < n)
      {
        long left = due - sw.ElapsedMilliseconds;
        if (left <= 0) throw new IOException("таймаут");
        s.ReceiveTimeout = (int)left;
        int r = s.Receive(b, off + got, n - got, SocketFlags.None);
        if (r <= 0) throw new IOException("соединение закрыто той стороной");
        got += r;
      }
    }

    static Wire[] DialLanes(IPAddress ip, int port, int kind, byte[] key, IPAddress local, int ifIndex, ulong sid, int wish, int udpWish)
    {
      int n = wish, udp = udpWish;
      Wire[] w = new Wire[wish];
      try
      {
        for (int lane = 0; lane < n; lane++)
        {
          Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
          w[lane] = new Wire();
          w[lane].Sock = s;
          if (local != null) { s.Bind(new IPEndPoint(local, 0)); SetUnicastIf(s, ifIndex); }
          IAsyncResult ar = s.BeginConnect(ip, port, null, null);
          if (!ar.AsyncWaitHandle.WaitOne(StepMs)) throw new Exception("таймаут");
          s.EndConnect(ar);
          s.NoDelay = true; s.SendTimeout = StepMs;
          Stopwatch sw = Stopwatch.StartNew();
          byte[] t = new byte[53];
          Magic(t, 0); t[5] = (byte)(lane | (kind << 4)); t[6] = (byte)(n | (udp << 4)); Bytes.W64(t, 7, sid);
          Buffer.BlockCopy(Crypto.Random(16), 0, t, 15, 16);
          s.Send(t, 0, 31, SocketFlags.None);
          ReadBy(s, t, 31, 5, sw, StepMs);
          if (!IsMagic(t, 31)) throw new Exception("на том конце не TcpWire");
          int his = t[35];
          ReadBy(s, t, 36, 17, sw, StepMs);
          byte[] r = new byte[33];
          try
          {
            s.Send(Sign(key, 'c', 'p', t));
            ReadBy(s, r, 0, 33, sw, StepMs);
          }
          catch { if (his != Proto) throw new Exception(VersionText(his)); throw; }
          if (r[0] != 1 || !Same(r, 1, Sign(key, 's', 'p', t), 32)) throw new Exception("ключ не совпал");
          if (his != Proto) throw new Exception(VersionText(his));
          int allowed = t[36] & 15, uAllowed = t[36] >> 4;
          if (allowed < 1 || allowed > n || (lane > 0 && allowed != n)) throw new Exception("собеседник назвал неверное число линий: " + allowed);
          if (uAllowed > udp || (lane > 0 && uAllowed != udp)) throw new Exception("собеседник назвал неверное число UDP-линий: " + uAllowed);
          if (lane == 0) { n = allowed; udp = uAllowed; }
          s.ReceiveTimeout = 0; s.SendTimeout = 0;
          w[lane].Tx = new Crypto.Line(Sign(key, 'c', 'e', t), Sign(key, 'c', 'm', t));
          w[lane].Rx = new Crypto.Line(Sign(key, 's', 'e', t), Sign(key, 's', 'm', t));
          w[lane].Bind = Bind(t);
          if (lane == 0 && udp > 0)
          {
            w[0].Udp = udp;
            w[0].UdpTx = new Crypto.Packet(Sign(key, 'c', 'u', t), Sign(key, 'c', 'v', t));
            w[0].UdpRx = new Crypto.Packet(Sign(key, 's', 'u', t), Sign(key, 's', 'v', t));
          }
        }
        if (n == w.Length) return w;
        Wire[] got = new Wire[n];
        Array.Copy(w, got, n);
        return got;
      }
      catch
      {
        foreach (Wire x in w) if (x != null) { try { x.Sock.Close(); } catch { } }
        throw;
      }
    }

    sealed class Answered { public Wire W; public ulong Sid; public int Lane, Lanes, Udp, How = 1, Ver; public bool Proven; public IPAddress Remote, Local; }

    static Answered AnswerLane(Socket sock, int kind, byte[] key, int cap, int udpCap)
    {
      Answered a = new Answered();
      try
      {
        sock.NoDelay = true; sock.SendTimeout = StepMs;
        Stopwatch sw = Stopwatch.StartNew();
        a.Remote = ((IPEndPoint)sock.RemoteEndPoint).Address;
        a.Local = ((IPEndPoint)sock.LocalEndPoint).Address;
        byte[] t = new byte[53];
        ReadBy(sock, t, 0, 7, sw, StepMs);
        if (!IsMagic(t, 0)) throw new Exception("не TcpWire");
        a.Lanes = Math.Max(1, Math.Min(Math.Min(t[6] & 15, cap), LinkOpts.MaxLanes));
        a.Udp = Math.Max(0, Math.Min(Math.Min(t[6] >> 4, udpCap), LinkOpts.MaxUdp));
        Magic(t, 31);
        t[36] = (byte)(a.Lanes | (a.Udp << 4));
        Buffer.BlockCopy(Crypto.Random(16), 0, t, 37, 16);
        sock.Send(t, 31, 22, SocketFlags.None);
        bool other = t[4] != Proto;
        if (other) { a.How = 3; a.Ver = t[4]; }
        a.Lane = t[5] & 15;
        if (!other && (a.Lane >= a.Lanes || (t[5] >> 4) != kind)) throw new Exception("не тот вид связи или лишняя линия");
        ReadBy(sock, t, 7, 24, sw, StepMs);
        a.Sid = Bytes.R64(t, 7);
        byte[] mac = new byte[32];
        ReadBy(sock, mac, 0, 32, sw, StepMs);
        byte[] r = new byte[33];
        if (key == null || !Same(mac, 0, Sign(key, 'c', 'p', t), 32))
        {
          a.How = 2;
          sock.Send(r);
          throw new Exception("ключ");
        }
        r[0] = 1;
        Buffer.BlockCopy(Sign(key, 's', 'p', t), 0, r, 1, 32);
        sock.Send(r);
        if (other) { a.Proven = true; throw new Exception("версия"); }
        sock.ReceiveTimeout = 0; sock.SendTimeout = 0;
        SetUnicastIf(sock, IPAddress.IsLoopback(a.Local) ? 0 : IfIndexOf(a.Local));
        a.W = new Wire();
        a.W.Sock = sock;
        a.W.Tx = new Crypto.Line(Sign(key, 's', 'e', t), Sign(key, 's', 'm', t));
        a.W.Rx = new Crypto.Line(Sign(key, 'c', 'e', t), Sign(key, 'c', 'm', t));
        a.W.Bind = Bind(t);
        if (a.Lane == 0 && a.Udp > 0)
        {
          a.W.Udp = a.Udp;
          a.W.UdpTx = new Crypto.Packet(Sign(key, 's', 'u', t), Sign(key, 's', 'v', t));
          a.W.UdpRx = new Crypto.Packet(Sign(key, 'c', 'u', t), Sign(key, 'c', 'v', t));
        }
        a.How = 0;
      }
      catch { try { sock.Close(); } catch { } }
      return a;
    }
  }
}
