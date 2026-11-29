using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace TcpWire
{
  public sealed partial class Links : IModule
  {
    public const int DefaultStale = 1000;

    readonly Loop loop;
    readonly Jobs jobs;
    readonly Journal log;
    readonly Settings ini;
    LinkOpts defaults = LinkOpts.Default;
    readonly Inbox<InFrame> frames;
    readonly Inbox<Accepted> accepts;
    readonly Inbox<Datagram> grams;
    readonly List<Link> live = new List<Link>();
    readonly List<Listener> listeners = new List<Listener>();
    int staleWant = DefaultStale;

    public Func<IPAddress, bool> NotThrough;

    public Func<IPAddress, string> Who;

    public Links(Loop loop, Jobs jobs, Settings ini, Commands cmds, Journal log)
    {
      this.loop = loop; this.jobs = jobs; this.ini = ini; this.log = log;
      frames = new Inbox<InFrame>(loop, 30000, 32 << 20, Full.Wait,
        delegate(InFrame x) { return x.F.Length; },
        delegate(InFrame x) { x.Link.OnFrame(x.Lane, x.F); });
      accepts = new Inbox<Accepted>(loop, 256, 0, Full.Drop, null, OnAccepted);
      grams = new Inbox<Datagram>(loop, 8192, 8 << 20, Full.Drop, delegate(Datagram d) { return d.Data.Length; }, OnDatagram);
      ini.Key("key", delegate { return keyStr; }, delegate(string v)
      {
        SetKey(v);
        if (v.Length < 20) log.PrintErr("ключ сети в tcpwire.ini короче 20 знаков — его можно подобрать по записи одного подключения. Надёжный придумает key new");
      }, true);
      cmds.Add("key", CmdFlags.LocalOnly | CmdFlags.Secret, CmdKey);
      loop.Add(this);
    }

    public LinkOpts Defaults
    {
      get { return defaults; }
      set { defaults = value.Clean(); }
    }

    public int Stale
    {
      get { return staleWant; }
      set { staleWant = Math.Max(100, value); foreach (Link l in live) l.UpdateStale(); }
    }

    string keyStr = "";
    byte[] keyBytes;
    bool keyBusy;
    readonly List<Action> whenKey = new List<Action>();

    public bool HasKey { get { return keyStr.Length > 0; } }

    public void SetKey(string secret)
    {
      string k = (secret ?? "").Trim();
      if (k == keyStr && (keyBytes != null || keyBusy || k.Length == 0)) return;
      log.Unhide(keyStr);
      keyStr = k;
      log.Hide(k);
      keyBytes = null;
      if (k.Length == 0) { keyBusy = false; RunWhenKey(); return; }
      keyBusy = true;
      jobs.Run<byte[]>(delegate { return Crypto.NetKey(k); }, delegate(byte[] kb, Exception e)
      {
        if (k != keyStr) return;
        keyBusy = false;
        keyBytes = e == null ? kb : null;
        if (e != null) log.PrintErr("ключ сети не вычислился: " + e.Message);
        RunWhenKey();
      });
    }

    void RunWhenKey()
    {
      List<Action> w = new List<Action>(whenKey);
      whenKey.Clear();
      foreach (Action a in w) { try { a(); } catch (Exception ex) { loop.Fault(ex); } }
    }

    void CmdKey(CmdCall c)
    {
      string a = c.Arg(0);
      if (a == null) { c.Say(HasKey ? "ключ сети задан (key show — показать здесь)" : "ключ сети не задан: key new — придумать надёжный"); return; }
      if (a.ToLowerInvariant() == "show")
      {
        if (HasKey) { c.Secret("ключ сети: " + keyStr); c.Say("ключ показан только на этом экране"); }
        else c.Say("ключ сети не задан: key new — придумать надёжный");
        return;
      }
      if (a.ToLowerInvariant() == "new")
      {
        const string abc = "abcdefghijkmnpqrstuvwxyz23456789";
        byte[] r = Bytes.Random(20);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 20; i++) { if (i > 0 && i % 5 == 0) sb.Append('-'); sb.Append(abc[r[i] & 31]); }
        string k = sb.ToString();
        SetKey(k);
        ini.Dirty();
        c.Secret("новый ключ сети: " + k);
        c.Secret("на остальных компьютерах наберите: key " + k);
        c.Note("не key new — он придумал бы другой ключ. Передайте ключ не через открытый чат; потерялся — key show");
        c.Say("придуман новый ключ сети — он показан только на этом экране");
        return;
      }
      if (a.Length < 20)
      {
        c.Err("ключ короче 20 знаков подбирается по записи одного подключения; надёжный придумает key new");
        return;
      }
      SetKey(a);
      ini.Dirty();
      c.Say("ключ сети задан (действует для новых подключений)");
    }

    public void Dial(string host, int port, int kind, Action<Link, string> done) { Dial(host, port, kind, defaults, done); }

    public void Dial(string host, int port, int kind, LinkOpts opts, Action<Link, string> done)
    {
      opts = opts.Clean();
      if (keyStr.Length == 0) { loop.Post(delegate { done(null, "не задан ключ сети — команда key"); }); return; }
      if (keyBusy) { whenKey.Add(delegate { Dial(host, port, kind, opts, done); }); return; }
      byte[] key = keyBytes;
      if (key == null) { loop.Post(delegate { done(null, "ключ сети не вычислился"); }); return; }
      jobs.Run<Route>(delegate { return FindRoute(host); }, delegate(Route r, Exception e)
      {
        if (e != null) { done(null, e.Message); return; }
        IPAddress local;
        int ifIndex;
        Choose(r, out local, out ifIndex);
        ulong sid = Bytes.R64(Bytes.Random(8), 0);
        int wish = opts.Lanes, udpWish = opts.Udp;
        jobs.Run<Wire[]>(delegate { return DialLanes(r.Ip, port, kind, key, local, ifIndex, sid, wish, udpWish); }, delegate(Wire[] w, Exception e2)
        {
          if (e2 != null) { done(null, e2.Message); return; }
          IPAddress loc = IPAddress.Any;
          try { loc = ((IPEndPoint)w[0].Sock.LocalEndPoint).Address; } catch { }
          Link l = NewLink(kind, false, r.Ip, loc, w, opts, sid);
          if (w[0].Udp > 0) DialUdp(l, w[0], new IPEndPoint(r.Ip, port), local, ifIndex);
          done(l, null);
        });
      });
    }

    Link NewLink(int kind, bool serverSide, IPAddress remote, IPAddress local, Wire[] w, LinkOpts opts, ulong sid)
    {
      Link l = new Link(this, kind, serverSide, remote, local, w, opts, sid);
      live.Add(l);
      for (int i = 0; i < l.LaneCount; i++) StartLane(l.LaneAt(i));
      return l;
    }

    void DialUdp(Link l, Wire w, IPEndPoint to, IPAddress local, int ifIndex)
    {
      UdpPort port;
      try { port = UdpPort.Open(local ?? IPAddress.Any, 0, 2048, grams); }
      catch { return; }
      port.Unicast(ifIndex);
      port.Tag = l;
      UdpLane u = new UdpLane();
      u.Port = port; u.Own = true; u.To = to; u.Tx = w.UdpTx; u.Rx = w.UdpRx; u.Head = SidBytes(l.Sid);
      l.AttachUdp(u);
    }

    void AcceptUdp(Listener from, Link l, Wire w)
    {
      if (from.Udp == null) return;
      UdpLane u = new UdpLane();
      u.Port = from.Udp; u.From = from; u.Tx = w.UdpTx; u.Rx = w.UdpRx; u.Head = SidBytes(l.Sid);
      from.BySid[l.Sid] = l;
      l.AttachUdp(u);
    }

    static byte[] SidBytes(ulong sid) { byte[] b = new byte[8]; Bytes.W64(b, 0, sid); return b; }

    void OnDatagram(Datagram d)
    {
      if (d.Port.Closed || d.Data.Length < 8 + Crypto.Packet.Overhead + 1) return;
      ulong sid = Bytes.R64(d.Data, 0);
      Link l = d.Port.Tag as Link;
      if (l == null)
      {
        Listener from = d.Port.Tag as Listener;
        if (from == null || !from.BySid.TryGetValue(sid, out l)) return;
      }
      else if (l.Sid != sid) return;
      l.OnDatagram(d.Data, d.From);
    }

    public sealed class Listener
    {
      readonly Links links;
      internal readonly TcpListener Tcp;
      internal readonly int Kind;
      internal readonly Action<Link> Accepted;
      internal bool Closed;
      internal UdpPort Udp;
      internal readonly Dictionary<ulong, Link> BySid = new Dictionary<ulong, Link>();

      internal Listener(Links links, TcpListener tcp, int kind, Action<Link> accepted)
      {
        this.links = links; Tcp = tcp; Kind = kind; Accepted = accepted;
      }

      public int Port { get { return ((IPEndPoint)Tcp.LocalEndpoint).Port; } }

      public void Close()
      {
        if (Closed) return;
        Closed = true;
        try { Tcp.Stop(); } catch { }
        if (Udp != null) Udp.Close();
        BySid.Clear();
        links.listeners.Remove(this);
      }
    }

    public Listener Listen(int port, int kind, Action<Link> accepted)
    {
      TcpListener t = new TcpListener(IPAddress.Any, port);
      t.Start();
      Listener l = new Listener(this, t, kind, accepted);
      try { l.Udp = UdpPort.Open(IPAddress.Any, l.Port, 2048, grams); l.Udp.Tag = l; }
      catch { log.PrintErr("UDP-порт " + l.Port + " занят — UDP-линий к этому компьютеру не будет (TCP работает)"); }
      listeners.Add(l);
      Thread th = new Thread(delegate() { AcceptLoop(l); });
      th.IsBackground = true; th.Name = "TcpWire: приём подключений";
      th.Start();
      return l;
    }

    sealed class HsInfo { public int Active, Fails; public long BanUntil, LastLog; }
    readonly Dictionary<uint, HsInfo> hsBy = new Dictionary<uint, HsInfo>();
    int hsActive;

    bool HsBegin(uint ip)
    {
      HsInfo i;
      if (!hsBy.TryGetValue(ip, out i))
      {
        if (hsBy.Count > 4096) hsBy.Clear();
        hsBy[ip] = i = new HsInfo();
      }
      if (hsActive >= 64 || i.Active >= 8 || loop.Now < i.BanUntil) return false;
      hsActive++; i.Active++;
      return true;
    }

    string HsEnd(uint ip, int how, int ver)
    {
      HsInfo i;
      hsActive--;
      if (!hsBy.TryGetValue(ip, out i)) return null;
      i.Active--;
      if (how == 0) { i.Fails = 0; return null; }
      long now = loop.Now;
      if (how == 3)
      {
        if (i.LastLog != 0 && now - i.LastLog <= 60000) return null;
        i.LastLog = now;
        string who = Who != null ? Who(Bytes.UIp(ip)) : null;
        return (who != null ? who + " (" + Bytes.IpS(ip) + ")" : Bytes.IpS(ip)) + ": " + VersionText(ver);
      }
      string msg = null;
      if (++i.Fails >= 5)
      {
        i.Fails = 0; i.BanUntil = now + 60000;
        msg = "с адреса " + Bytes.IpS(ip) + " пять неудачных подключений подряд — минуту его не принимаю";
      }
      else if (how == 2 && (i.LastLog == 0 || now - i.LastLog > 60000)) msg = "отклонено подключение с " + Bytes.IpS(ip) + ": ключ не совпал";
      if (msg != null) i.LastLog = now;
      return msg;
    }

    static void CloseSock(Socket s) { try { s.Close(); } catch { } }

    void OnAccepted(Accepted a)
    {
      uint ip = 0;
      try { ip = Bytes.IpU(((IPEndPoint)a.Sock.RemoteEndPoint).Address); } catch { }
      if (a.From.Closed || !HsBegin(ip)) { CloseSock(a.Sock); return; }
      Answer(a.From, a.Sock, ip);
    }

    void Answer(Listener l, Socket s, uint ip)
    {
      if (keyBusy) { whenKey.Add(delegate { Answer(l, s, ip); }); return; }
      byte[] key = keyBytes;
      int kind = l.Kind, cap = defaults.Lanes, udpCap = l.Udp != null ? defaults.Udp : 0;
      jobs.Run<Answered>(delegate { return AnswerLane(s, kind, key, cap, udpCap); }, delegate(Answered a, Exception e)
      {
        string msg = HsEnd(ip, a != null ? a.How : 1, a != null ? a.Ver : 0);
        if (msg != null) log.PrintErr(msg);
        if (a != null && a.How == 0) OnLane(l, a);
        else CloseSock(s);
      });
    }

    sealed class Pair { public Listener From; public Wire[] W; public IPAddress Remote, Local; public long Born; public int Udp; }
    readonly Dictionary<ulong, Pair> pairs = new Dictionary<ulong, Pair>();

    void OnLane(Listener l, Answered a)
    {
      Pair p;
      if (l.Closed) { CloseSock(a.W.Sock); return; }
      if (!pairs.TryGetValue(a.Sid, out p))
      {
        if (pairs.Count >= 64) { CloseSock(a.W.Sock); return; }
        p = new Pair();
        p.From = l; p.Remote = a.Remote; p.Local = a.Local; p.Born = loop.Now; p.W = new Wire[a.Lanes]; p.Udp = a.Udp;
        pairs[a.Sid] = p;
      }
      if (p.From != l || a.Lanes != p.W.Length || a.Udp != p.Udp || a.Lane >= p.W.Length || p.W[a.Lane] != null || !p.Remote.Equals(a.Remote)) { CloseSock(a.W.Sock); return; }
      p.W[a.Lane] = a.W;
      foreach (Wire w in p.W) if (w == null) return;
      pairs.Remove(a.Sid);
      Link link = NewLink(l.Kind, true, p.Remote, p.Local, p.W, defaults, a.Sid);
      if (p.W[0].Udp > 0) AcceptUdp(l, link, p.W[0]);
      l.Accepted(link);
    }

    public void Tick(long now)
    {
      Link[] ls = live.ToArray();
      foreach (Link l in ls) l.Tick(now);
      if (pairs.Count > 0)
      {
        List<ulong> old = null;
        foreach (KeyValuePair<ulong, Pair> e in pairs)
          if (now - e.Value.Born > StepMs) { if (old == null) old = new List<ulong>(); old.Add(e.Key); }
        if (old != null)
          foreach (ulong k in old)
          {
            foreach (Wire w in pairs[k].W) if (w != null) CloseSock(w.Sock);
            pairs.Remove(k);
          }
      }
    }

    public void Status(Action<string> say)
    {
      say("связей: " + live.Count + (pairs.Count > 0 ? ", собираются: " + pairs.Count : "") +
          "; по умолчанию: tcp " + defaults.Lanes + ", udp " + defaults.Udp + ", step " + defaults.Step + " мс, rto " + defaults.Rto + " мс; срок данных " + staleWant + " мс; протокол " + Proto);
    }

    public void Shutdown()
    {
      foreach (Link l in live.ToArray()) l.Close("выход");
      foreach (Listener l in listeners.ToArray()) l.Close();
      foreach (Pair p in pairs.Values) foreach (Wire w in p.W) if (w != null) CloseSock(w.Sock);
      pairs.Clear();
      frames.Close();
      accepts.Close();
      grams.Close();
    }
  }
}
