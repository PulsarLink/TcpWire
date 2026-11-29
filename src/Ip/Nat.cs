using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace TcpWire
{
  public sealed partial class Ip
  {
    const int NatFlowMs = 120000, MaxNatUdp = 2048, MaxNatUdpEach = 512, MaxIcmp = 64, MaxIcmpEach = 16, AddrsMs = 15000;

    sealed class NatFlow
    {
      public UdpPort Sock;
      public uint Src; public int Sport, Slot;
      public long Last;
      public readonly Dictionary<uint, uint> Peers = new Dictionary<uint, uint>();
    }

    internal sealed class Pong { public IPStatus Status; public uint From; public byte[] Data; public int Ttl; }

    readonly Jobs jobs;
    readonly Dictionary<ulong, NatFlow> natUdp = new Dictionary<ulong, NatFlow>();
    readonly Dictionary<uint, int> udpBy = new Dictionary<uint, int>(), icmpBy = new Dictionary<uint, int>();
    readonly HashSet<uint> myAddrs = new HashSet<uint>();
    Inbox<Datagram> natIn;
    bool natWant, natUp, lanHint, addrsBusy;
    uint lanAddr;
    long addrsAt = -AddrsMs;
    int icmpBusy, ipId;
    long natOutN, natInN, dropNat;

    internal readonly Dictionary<uint, uint> Remap = new Dictionary<uint, uint>();
    internal uint TestPublic, TestLan;
    internal Func<uint, int, byte[], bool, Pong> NatPing = SystemPing;

    public bool NatHere { get { return natUp; } }
    internal long NatOut { get { return natOutN; } }
    internal long NatDropped { get { return dropNat; } }

    void RegisterNat(Commands cmds)
    {
      natIn = new Inbox<Datagram>(loop, 8192, 8 << 20, Full.Drop, delegate(Datagram d) { return d.Data.Length; }, OnNatDatagram);
      ini.Key("nat", delegate { return natWant ? "1" : ""; }, delegate(string v) { natWant = v == "1"; });
      cmds.Add("nat", CmdFlags.None, CmdNat);
      cmds.Add("stop nat", CmdFlags.SafeRemote, delegate(CmdCall c)
      {
        if (!natWant) { c.Err("nat здесь не запущен"); return; }
        natWant = false; ini.Dirty();
        natCall = c;
        ApplyNat();
        if (natCall == c) { natCall = null; c.Say("nat здесь больше не запустится"); }
      });
    }

    CmdCall natCall;

    void CmdNat(CmdCall c)
    {
      if (c.Args.Length > 0) { c.Err("nat: без слов — запустить; stop nat — остановить; что выпускать — правила firewall (open wan …, close wan …; help open)"); return; }
      if (natWant)
      {
        c.Say(natUp ? "nat уже запущен здесь; " + NatRules() : "nat запустится, когда будет паспорт");
        return;
      }
      List<int> others = new List<int>(natOf);
      others.Sort();
      Action go = delegate
      {
        if (natWant) return;
        natWant = true; ini.Dirty();
        if (mesh.Me == 0) c.Say("nat запустится, когда будет паспорт");
        natCall = c;
        ApplyNat();
      };
      if (others.Count == 0) { go(); return; }
      StringBuilder who = new StringBuilder();
      foreach (int s in others) { if (who.Length > 0) who.Append(", "); who.Append(mesh.Name(s)); }
      ask.Question("nat second", "Уже есть nat в сети (у " + who + "). Создать ещё один?", go, delegate { log.Tell(c, 'g', "nat здесь не запущен", false); });
    }

    string NatRules() { return "что выпускается — правила firewall (open без слов)"; }

    void ApplyNat()
    {
      bool want = natWant && mesh.Me != 0 && mesh.Role != Role.None;
      if (want && !natUp)
      {
        natUp = true;
        mesh.Publish("nat", "1");
        RefreshAddrs(true);
        int d = DefaultNat();
        log.Tell(natCall, 'g', "nat запущен здесь: маршруты остальных могут выходить в интернет отсюда (UDP и ping" + (tun.IsOpen ? ", TCP" : "; TCP — когда откроется tun") + ")" +
                (d != 0 && d < mesh.Me ? "; по умолчанию маршруты идут через nat " + mesh.Name(d) + " (меньший номер), сюда — route адрес " + mesh.MyName() : ""), true);
        natCall = null;
      }
      else if (!want && natUp)
      {
        natUp = false;
        mesh.Publish("nat", "");
        StopNatFlows();
        log.Tell(natCall, 'g', "nat остановлен здесь", true);
        natCall = null;
      }
      NatTcpApply();
    }

    void StopNatFlows()
    {
      foreach (NatFlow f in natUdp.Values) f.Sock.Close();
      natUdp.Clear(); udpBy.Clear();
      DropNatMaps(false);
    }

    void RefreshAddrs(bool now)
    {
      if (addrsBusy || (!now && loop.Now - addrsAt < AddrsMs)) return;
      addrsBusy = true;
      addrsAt = loop.Now;
      uint own = net, ownMask = mask;
      jobs.Run<uint[]>(delegate { return LocalAddrs(own, ownMask); }, delegate(uint[] a, Exception e)
      {
        addrsBusy = false;
        if (e != null || a == null) return;
        myAddrs.Clear();
        for (int i = 1; i < a.Length; i++) myAddrs.Add(a[i]);
        lanAddr = a[0];
      });
    }

    static uint[] LocalAddrs(uint tunNet, uint tunMask)
    {
      List<uint> l = new List<uint>();
      uint lan = 0;
      try
      {
        using (Socket u = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
          u.Connect(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53));
          lan = Bytes.IpU(((IPEndPoint)u.LocalEndPoint).Address);
        }
      }
      catch { }
      if ((lan & tunMask) == tunNet) lan = 0;
      l.Add(lan);
      try
      {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
          foreach (UnicastIPAddressInformation u in ni.GetIPProperties().UnicastAddresses)
            if (u.Address.AddressFamily == AddressFamily.InterNetwork) l.Add(Bytes.IpU(u.Address));
      }
      catch { }
      return l.ToArray();
    }

    bool IsSelfAddr(uint a) { return mesh.IsSelf(a) || (TestPublic != 0 && a == TestPublic); }
    uint LanAddr() { return TestLan != 0 ? TestLan : lanAddr; }
    uint Target(uint dst) { uint t; return Remap.TryGetValue(dst, out t) ? t : dst; }

    public int Gateway(uint dst) { return GatewayFor(dst); }
    public bool InNet(uint a) { return (a & mask) == net; }
    public int SlotOf(uint a) { return (a & mask) == net && a != net && a != (net | ~mask) ? (int)(a - net) : 0; }
    public uint AddressOf(int slot) { return slot > 0 && (ulong)slot < (1UL << (32 - plen)) - 1 ? net + (uint)slot : 0; }

    bool IsMine(uint a) { return a != 0 && ((tun.IsOpen && a == tun.Address) || IsSelfAddr(a) || myAddrs.Contains(a) || a == LanAddr()); }

    public bool NatAllows(int from, uint ip, int proto, int port)
    {
      if (!natUp || !Bytes.IsUnicast(ip) || (ip & mask) == net) return false;
      if ((proto == 6 || proto == 17) && (port <= 0 || port > 65535)) return false;
      if (proto != 6 && proto != 17 && proto != 1) return false;
      if (gate.Allows(gate.Point(from, 0), gate.Point(0, ip), proto, port)) return true;
      if (!lanHint && Bytes.IsLocalNet(ip))
      {
        lanHint = true;
        log.Print("nat: обращение в домашнюю сеть (" + Bytes.IpS(ip) + ") отклонено правилами firewall; разрешить — open lan (или точнее: open " + Bytes.IpS(ip) + ")");
      }
      return false;
    }

    static int Quota(Dictionary<uint, int> d, uint ip, int add)
    {
      int n;
      d.TryGetValue(ip, out n);
      n += add;
      if (n <= 0) d.Remove(ip); else if (add != 0) d[ip] = n;
      return n;
    }

    bool Outside(int from, byte[] p, int off, int len, uint dst)
    {
      bool self = IsSelfAddr(dst), mine = self || IsMine(dst);
      if (!self && !natUp) { dropNoRoute++; return false; }
      if (mine && !Pass(from, p, off, len, false, false, false)) return false;
      uint target = self ? LanAddr() : Target(dst);
      int proto = p[off + 9];
      bool ok = proto == 17 ? NatUdp(from, p, off, len, mine, target) : proto == 6 ? NatTcpIn(from, p, off, len, mine, target) : proto == 1 && NatIcmp(from, p, off, len, mine);
      if (ok) natOutN++; else dropNat++;
      return ok;
    }

    bool NatUdp(int from, byte[] p, int off, int len, bool mine, uint target)
    {
      const int ihl = 20;
      if ((p[off + 6] & 0x3F) != 0 || p[off + 7] != 0 || len < ihl + 8) return false;
      uint src = Bytes.R32(p, off + 12), dst = Bytes.R32(p, off + 16);
      int sp = Bytes.R16(p, off + ihl), dp = Bytes.R16(p, off + ihl + 2), ul = Bytes.R16(p, off + ihl + 4);
      if (ul < 8 || ihl + ul > len || dp == 0) return false;
      if (!mine && !NatAllows(from, dst, 17, dp)) return false;
      if (target == 0) return false;
      ulong key = ((ulong)src << 16) | (uint)sp;
      NatFlow f;
      if (!natUdp.TryGetValue(key, out f))
      {
        if (natUdp.Count >= MaxNatUdp || Quota(udpBy, src, 0) >= MaxNatUdpEach) return false;
        f = new NatFlow();
        f.Src = src; f.Sport = sp;
        try { f.Sock = UdpPort.Open(IPAddress.Any, 0, 65536, natIn); }
        catch { return false; }
        f.Sock.Tag = f;
        natUdp[key] = f;
        Quota(udpBy, src, 1);
      }
      f.Slot = from; f.Last = loop.Now;
      if (f.Peers.Count < 256 || f.Peers.ContainsKey(target)) f.Peers[target] = dst;
      f.Sock.SendTo(p, off + ihl + 8, ul - 8, new IPEndPoint(Bytes.UIp(target), dp));
      return true;
    }

    void OnNatDatagram(Datagram d)
    {
      NatFlow f = d.Port.Tag as NatFlow;
      if (f == null || d.Port.Closed || d.Data.Length > 65000) return;
      uint r = Bytes.IpU(d.From.Address), shown;
      if (!f.Peers.TryGetValue(r, out shown)) { dropNat++; return; }
      f.Last = loop.Now;
      byte[] pkt = Bytes.BuildUdp(ipId++ & 0xFFFF, shown, d.From.Port, f.Src, f.Sport, d.Data, 0, d.Data.Length);
      if (mesh.SendTo(f.Slot, SvcIp, pkt, Cls.Data)) natInN++;
    }

    bool NatIcmp(int from, byte[] p, int off, int len, bool mine)
    {
      const int ihl = 20;
      if ((p[off + 6] & 0x3F) != 0 || p[off + 7] != 0 || len < ihl + 8 || p[off + ihl] != 8 || p[off + ihl + 1] != 0) return false;
      uint src = Bytes.R32(p, off + 12), dst = Bytes.R32(p, off + 16), word = Bytes.R32(p, off + ihl + 4);
      int ttl = p[off + 8], n = len - ihl - 8;
      if (mine)
      {
        byte[] r = Bytes.BuildIcmp(ipId++ & 0xFFFF, dst, src, 64, 0, 0, word, p, off + ihl + 8, n);
        mesh.SendTo(from, SvcIp, r, Cls.Data);
        return true;
      }
      if (!NatAllows(from, dst, 1, 0)) return false;
      uint me = tun.IsOpen ? tun.Address : MyAddress();
      byte[] head = new byte[ihl + 8];
      Buffer.BlockCopy(p, off, head, 0, head.Length);
      if (ttl <= 1)
      {
        byte[] r = Bytes.BuildIcmp(ipId++ & 0xFFFF, me, src, 64, 11, 0, 0, head, 0, head.Length);
        mesh.SendTo(from, SvcIp, r, Cls.Data);
        return true;
      }
      if (icmpBusy >= MaxIcmp || Quota(icmpBy, src, 0) >= MaxIcmpEach) return false;
      byte[] data = new byte[n];
      Buffer.BlockCopy(p, off + ihl + 8, data, 0, n);
      bool df = (p[off + 6] & 0x40) != 0;
      icmpBusy++; Quota(icmpBy, src, 1);
      Func<uint, int, byte[], bool, Pong> ping = NatPing;
      uint target = Target(dst);
      jobs.Run<Pong>(delegate { return ping(target, ttl - 1, data, df); }, delegate(Pong r, Exception e)
      {
        icmpBusy--; Quota(icmpBy, src, -1);
        if (r != null && e == null) OnPong(r, from, src, dst, word, head, me);
      });
      return true;
    }

    static Pong SystemPing(uint target, int ttl, byte[] data, bool df)
    {
      using (System.Net.NetworkInformation.Ping pg = new System.Net.NetworkInformation.Ping())
      {
        PingReply rep = pg.Send(Bytes.UIp(target), 4000, data, new PingOptions(ttl, df));
        Pong r = new Pong();
        r.Status = rep.Status;
        r.Data = rep.Buffer;
        r.Ttl = rep.Options != null ? rep.Options.Ttl : 64;
        if (rep.Address != null && rep.Address.AddressFamily == AddressFamily.InterNetwork) r.From = Bytes.IpU(rep.Address);
        return r;
      }
    }

    void OnPong(Pong rep, int to, uint src, uint dst, uint word, byte[] head, uint me)
    {
      uint from = Bytes.IsUnicast(rep.From) && !Remap.ContainsValue(rep.From) ? rep.From : 0;
      byte[] r = null;
      int code = -1;
      switch (rep.Status)
      {
        case IPStatus.Success:
          byte[] d = rep.Data ?? new byte[0];
          r = Bytes.BuildIcmp(ipId++ & 0xFFFF, dst, src, Math.Max(1, rep.Ttl - 1), 0, 0, word, d, 0, d.Length);
          break;
        case IPStatus.TtlExpired: case IPStatus.TimeExceeded:
          r = Bytes.BuildIcmp(ipId++ & 0xFFFF, from != 0 ? from : me, src, 64, 11, 0, 0, head, 0, head.Length);
          break;
        case IPStatus.DestinationNetworkUnreachable: code = 0; break;
        case IPStatus.DestinationHostUnreachable: code = 1; break;
        case IPStatus.DestinationProtocolUnreachable: code = 2; break;
        case IPStatus.DestinationPortUnreachable: code = 3; break;
        case IPStatus.PacketTooBig: code = 4; break;
      }
      if (code >= 0) r = Bytes.BuildIcmp(ipId++ & 0xFFFF, from != 0 ? from : me, src, 64, 3, code, 0, head, 0, head.Length);
      if (r != null && mesh.SendTo(to, SvcIp, r, Cls.Data)) natInN++;
    }

    void NatTick(long now)
    {
      if (natUp) RefreshAddrs(false);
      List<ulong> del = null;
      foreach (KeyValuePair<ulong, NatFlow> e in natUdp) if (now - e.Value.Last > NatFlowMs) { if (del == null) del = new List<ulong>(); del.Add(e.Key); }
      if (del != null)
        foreach (ulong k in del) { NatFlow f = natUdp[k]; f.Sock.Close(); Quota(udpBy, f.Src, -1); natUdp.Remove(k); }
      NatTcpTick(now);
    }

    void NatStatus(Action<string> say)
    {
      if (natUp) say("  nat: запущен здесь — потоков UDP " + natUdp.Count + ", TCP " + NatTcpCount + ", ping " + icmpBusy + "; пакетов наружу " + natOutN + ", обратно " + natInN +
                     (dropNat > 0 ? ", не выпущено " + dropNat : "") + (tun.IsOpen ? "" : "; TCP — когда откроется tun") + "; " + NatRules());
      else if (natWant) say("  nat: запустится, когда будет паспорт");
    }
  }
}
