using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace TcpWire
{
  public sealed class Ping : IModule
  {
    const byte SvcProbe = 5;
    const int ProbeWait = 500, ProbeCount = 5, MaxBusy = 32, MaxEach = 8;
    static readonly byte[] A2sInfo = MakeA2s();

    sealed class Job
    {
      public CmdCall C;
      public uint Ip;
      public int Port, Via;
      public string Name;
      public bool Started, NoNat;
      public int Phase, Round, First, Seq;
      public long SentAt, StartAt;
      public readonly bool[] Wait = new bool[3], Late = new bool[3], Closed = new bool[3], Denied = new bool[3];
      public readonly int[] Ok = new int[3], Sum = new int[3];
    }

    sealed class Probed { public char St; public int Ms; }

    readonly Loop loop;
    readonly Jobs jobs;
    readonly Mesh mesh;
    readonly Ip ip;
    readonly Bars bars;
    readonly Control control;
    readonly Dictionary<int, int> busyBy = new Dictionary<int, int>();
    Job job;
    int seq, busy;

    internal readonly Dictionary<uint, uint> Remap = new Dictionary<uint, uint>();
    internal Func<int, uint, int, char> Fake;

    public Ping(Loop loop, Jobs jobs, Mesh mesh, Ip ip, Bars bars, Control control, Commands cmds, Journal log)
    {
      this.loop = loop; this.jobs = jobs; this.mesh = mesh; this.ip = ip; this.bars = bars; this.control = control;
      mesh.Service(SvcProbe, OnMsg, Visible.Talk);
      cmds.Add("ping", CmdFlags.None, CmdPing);
      loop.Add(this);
    }

    static byte[] MakeA2s()
    {
      byte[] q = Encoding.ASCII.GetBytes("....TSource Engine Query\0");
      for (int i = 0; i < 4; i++) q[i] = 0xFF;
      return q;
    }

    void CmdPing(CmdCall c)
    {
      if (job != null) { c.Err("ping: предыдущая проверка ещё идёт"); return; }
      if (c.Args.Length > 2) { c.Err("ping: [адрес][:порт] [имя], например ping 1.1.1.1:80 или ping steam.com Vi"); return; }
      string a = c.Arg(0), host = "1.1.1.1";
      int port = 80;
      if (a != null)
      {
        int i = a.LastIndexOf(':');
        string h = i >= 0 ? a.Substring(0, i) : a;
        if (i >= 0 && (!int.TryParse(a.Substring(i + 1), out port) || port < 1 || port > 65535)) { c.Err("ping: неверный порт"); return; }
        if (h.Length > 0) host = h;
      }
      bool digits = true;
      foreach (char ch in host) if (ch < '0' || ch > '9') digits = false;
      if (digits) { c.Err("ping: порт пишется после двоеточия — ping :" + host + " или ping адрес:" + host); return; }
      int via = -1;
      if (c.Arg(1) != null)
      {
        via = control.Find(c.Arg(1));
        if (via == 0) { c.Err("ping: нет на связи участника «" + c.Arg(1) + "»"); return; }
        if (via == mesh.Me) via = 0;
      }
      Job j = new Job();
      j.C = c; j.Port = port; j.Via = via; j.First = seq + 1;
      job = j;
      uint addr;
      if (Bytes.ParseIp4(host, out addr)) { Start(j, addr, host); return; }
      int member = host.IndexOf('.') < 0 ? control.Find(host) : 0;
      if (member != 0 && ip.AddressOf(member) != 0) { Start(j, ip.AddressOf(member), mesh.Name(member) + " [" + Bytes.IpS(ip.AddressOf(member)) + "]"); return; }
      string hh = host;
      jobs.Run<uint>(delegate
      {
        foreach (IPAddress x in Dns.GetHostAddresses(hh)) if (x.AddressFamily == AddressFamily.InterNetwork) return Bytes.IpU(x);
        return 0u;
      }, delegate(uint found, Exception e)
      {
        if (job != j) return;
        if (e != null || found == 0) { job = null; c.Err("ping: адрес «" + hh + "» не найден"); return; }
        Start(j, found, hh + " [" + Bytes.IpS(found) + "]");
      });
    }

    void Start(Job j, uint addr, string label)
    {
      if (!Bytes.IsUnicast(addr)) { job = null; j.C.Err("ping: адрес " + Bytes.IpS(addr) + " не годится"); return; }
      j.Ip = addr; j.Name = label + ":" + j.Port; j.Started = true; j.StartAt = loop.Now;
      if (ip.InNet(addr)) j.Via = 0;
      else if (j.Via < 0)
      {
        int g = ip.Gateway(addr);
        if (g != 0) j.Via = g;
        else
        {
          j.Via = 0;
          j.C.Warn(ip.NatHere ? "ping: nat запущен здесь — проверяю отсюда" : "ping: nat в сети нет — проверяю отсюда");
        }
      }
      Send(j);
    }

    void Send(Job j)
    {
      j.Seq = ++seq; j.SentAt = loop.Now;
      for (int k = j.Phase == 0 ? 0 : 2; k <= (j.Phase == 0 ? 1 : 2); k++)
      {
        j.Wait[k] = true;
        int id = (j.Seq << 2) | k;
        if (j.Via == 0) Local(id, k, j.Ip, j.Port);
        else mesh.SendTo(j.Via, SvcProbe, Encoding.UTF8.GetBytes("probe\t" + id + "\t" + k + "\t" + Bytes.IpS(j.Ip) + "\t" + j.Port), Cls.Control);
      }
    }

    void Local(int id, int kind, uint addr, int port)
    {
      ip.Probe(addr, kind == 0 ? 6 : kind == 1 ? 17 : 1, port);
      uint target = Target(addr);
      Func<int, uint, int, char> fake = Fake;
      jobs.Run<Probed>(delegate
      {
        if (fake == null) return Probe(kind, target, port);
        Probed f = new Probed();
        f.St = fake(kind, target, port); f.Ms = 1;
        return f;
      }, delegate(Probed r, Exception e)
      {
        if (r != null) OnResult(id, r.St, r.Ms);
      });
    }

    uint Target(uint a) { uint t; return Remap.TryGetValue(a, out t) ? t : a; }

    void OnResult(int id, char st, int ms)
    {
      Job j = job;
      int k = id & 3, s = id >> 2;
      if (j == null || !j.Started || k > 2 || s < j.First || s > j.Seq) return;
      bool cur = s == j.Seq && j.Wait[k];
      if (ms < 0) ms = (int)(loop.Now - j.SentAt);
      if (st == 'o') { if (cur && ms <= ProbeWait) { j.Ok[k]++; j.Sum[k] += ms; } else j.Late[k] = true; }
      else if (st == 'c') j.Closed[k] = true;
      else if (st == 'x') j.Denied[k] = true;
      else if (st == 'n') j.NoNat = true;
      if (cur) j.Wait[k] = false;
    }

    public void Tick(long now)
    {
      Job j = job;
      if (j == null || !j.Started) return;
      if (j.NoNat)
      {
        job = null;
        j.C.Err("ping: у " + mesh.Name(j.Via) + " nat не запущен — проверять через него нечем (без имени — через nat по умолчанию)");
        return;
      }
      bool waiting = j.Phase == 0 ? j.Wait[0] || j.Wait[1] : j.Wait[2];
      if (waiting && now - j.SentAt < ProbeWait) return;
      if (++j.Round < ProbeCount) { Send(j); return; }
      if (j.Phase == 0 && j.Ok[0] + j.Ok[1] == 0 && !j.Late[0] && !j.Late[1]) { j.Phase = 1; j.Round = 0; Send(j); return; }
      job = null;
      MarkBars(j, now);
      j.C.Say("ping " + j.Name + (j.Via != 0 ? " через " + mesh.Name(j.Via) : "") + " — TCP: " + Part(j, 0) + ", UDP: " + Part(j, 1) +
              (j.Phase == 1 ? ", PING: " + Part(j, 2) : ""));
    }

    void MarkBars(Job j, long now)
    {
      int slot = j.Via != 0 ? j.Via : ip.SlotOf(j.Ip);
      if (slot == 0 || slot == mesh.Me) return;
      bool ok = false, denied = false;
      for (int k = 0; k < 3; k++) { if (j.Ok[k] > 0 || j.Late[k]) ok = true; if (j.Denied[k]) denied = true; }
      if (ok || !denied) bars.Mark(slot, j.StartAt, now, ok);
    }

    static string Part(Job j, int k)
    {
      if (j.Ok[k] > 0) return (j.Sum[k] + j.Ok[k] / 2) / j.Ok[k] + " мс" + (j.Ok[k] < ProbeCount ? " (ответов " + j.Ok[k] + " из " + ProbeCount + ")" : "");
      return j.Late[k] ? "открыт" : j.Closed[k] ? "закрыт" : j.Denied[k] ? "запрещён у nat" : "нет ответа";
    }

    bool OnMsg(int from, byte[] m, int off, int len)
    {
      if (len > 120) return false;
      string[] a = Encoding.UTF8.GetString(m, off, len).Split('\t');
      int id, k, port;
      uint addr;
      if (a[0] == "probe" && a.Length == 5 && int.TryParse(a[1], out id) && int.TryParse(a[2], out k) && k >= 0 && k <= 2 &&
          Bytes.ParseIp4(a[3], out addr) && int.TryParse(a[4], out port) && port >= 1 && port <= 65535)
      {
        return ProbeFor(from, id, k, addr, port);
      }
      if (a[0] == "probed" && a.Length == 3 && int.TryParse(a[1], out id) && a[2].Length == 1 && "ocxn".IndexOf(a[2][0]) >= 0)
      {
        if (job != null && job.Via == from) OnResult(id, a[2][0], -1);
        return true;
      }
      return false;
    }

    bool ProbeFor(int from, int id, int kind, uint addr, int port)
    {
      if (!ip.NatHere) { Reply(from, id, 'n'); return true; }
      if (!ip.NatAllows(from, addr, kind == 0 ? 6 : kind == 1 ? 17 : 1, port)) { Reply(from, id, 'x'); return false; }
      int n;
      busyBy.TryGetValue(from, out n);
      if (busy >= MaxBusy || n >= MaxEach) return true;
      busy++; busyBy[from] = n + 1;
      uint target = Target(addr);
      jobs.Run<Probed>(delegate { return Probe(kind, target, port); }, delegate(Probed r, Exception e)
      {
        busy--;
        int left;
        if (busyBy.TryGetValue(from, out left)) { if (left <= 1) busyBy.Remove(from); else busyBy[from] = left - 1; }
        if (r != null && r.St != 't') Reply(from, id, r.St);
      });
      return true;
    }

    void Reply(int to, int id, char st)
    {
      mesh.SendTo(to, SvcProbe, Encoding.UTF8.GetBytes("probed\t" + id + "\t" + st), Cls.Control);
    }

    static Probed Probe(int kind, uint addr, int port)
    {
      Probed r = new Probed();
      r.St = 't';
      long t0 = Environment.TickCount;
      try
      {
        IPAddress a = Bytes.UIp(addr);
        if (kind == 0)
        {
          using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
          {
            NoSynRetries(s);
            IAsyncResult ar = s.BeginConnect(a, port, null, null);
            if (ar.AsyncWaitHandle.WaitOne(ProbeWait * ProbeCount)) { s.EndConnect(ar); r.St = 'o'; }
          }
        }
        else if (kind == 1)
        {
          using (Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
          {
            s.Connect(a, port);
            s.ReceiveTimeout = ProbeWait;
            s.Send(A2sInfo);
            s.Receive(new byte[2048]);
            r.St = 'o';
          }
        }
        else
        {
          using (System.Net.NetworkInformation.Ping pg = new System.Net.NetworkInformation.Ping())
            if (pg.Send(a, ProbeWait, new byte[32], new PingOptions(64, false)).Status == IPStatus.Success) r.St = 'o';
        }
      }
      catch (SocketException ex)
      {
        SocketError e = ex.SocketErrorCode;
        if (e == SocketError.ConnectionRefused || e == SocketError.ConnectionReset) r.St = 'c';
        else if (e == SocketError.MessageSize) r.St = 'o';
      }
      catch { }
      r.Ms = (int)(Environment.TickCount - t0);
      return r;
    }

    static void NoSynRetries(Socket s)
    {
      if (Environment.OSVersion.Platform != PlatformID.Win32NT) return;
      try { s.IOControl(unchecked((int)0x98000011), new byte[] { 0xFF, 0xFF, 0xFE, 0x00 }, null); } catch { }
    }

    public void Status(Action<string> say)
    {
      if (job != null) say("ping: идёт проверка " + (job.Name ?? "") + (job.Via > 0 ? " через " + mesh.Name(job.Via) : ""));
      if (busy > 0) say("ping: проб для других сейчас " + busy);
    }

    public void Shutdown() { }
  }
}
