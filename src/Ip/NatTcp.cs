using System;
using System.Collections.Generic;
using System.Net;

namespace TcpWire
{
  public sealed partial class Ip
  {
    const int MaxMaps = 4096, MaxMapsEach = 1024, RelayWindow = 256 << 10, MapIdleMs = 30000, MapDoneMs = 10000;

    struct MapKey : IEquatable<MapKey>
    {
      public ulong A, B;
      public bool Equals(MapKey o) { return A == o.A && B == o.B; }
      public override bool Equals(object o) { return o is MapKey && Equals((MapKey)o); }
      public override int GetHashCode() { return (A * 1000003UL + B).GetHashCode(); }
    }

    sealed class NatMap
    {
      public MapKey Key;
      public int Fp, Sp, Dp, Slot;
      public uint Src, Dst, Target;
      public long Born, DoneAt;
      public bool Accepted, OutUp, Done;
      public TcpConn In, Out;
    }

    readonly Dictionary<MapKey, NatMap> mapsByKey = new Dictionary<MapKey, NatMap>();
    readonly Dictionary<int, NatMap> mapsByPort = new Dictionary<int, NatMap>();
    readonly Dictionary<uint, int> tcpBy = new Dictionary<uint, int>();
    Tcp natTcp;
    TcpPort natListener;
    int natPort, nextFp = 20000;
    uint natAt, failedAt;
    string allowedNet;

    internal IPAddress NatListenAt;

    int NatTcpCount { get { return mapsByPort.Count; } }

    void NatTcpApply()
    {
      bool want = tun.IsOpen;
      if (want && natListener != null && natAt != tun.Address) StopNatTcp();
      if (want && natListener == null && failedAt != tun.Address)
      {
        if (natTcp == null) natTcp = new Tcp(loop, 2 * MaxMaps + 16, OnNatTcp);
        try
        {
          natListener = natTcp.Listen(NatListenAt ?? Bytes.UIp(tun.Address), 0);
          natPort = natListener.Port;
          natAt = tun.Address;
        }
        catch (Exception ex)
        {
          natListener = null; natPort = 0; failedAt = tun.Address;
          log.PrintErr("nat: TCP недоступен (" + ex.Message + ")");
        }
      }
      else if (!want && natListener != null) StopNatTcp();
    }

    void AllowOnce()
    {
      string key = NetText();
      if (allowedNet == key) return;
      allowedNet = key;
      tun.AllowInbound(net, plen, delegate(string err)
      {
        if (err != null) log.PrintErr("nat: " + err + " — если TCP через nat не пойдёт, разрешите TcpWire.exe входящие в брандмауэре Windows вручную");
      });
    }

    void StopNatTcp()
    {
      if (natListener != null) natListener.Close();
      natListener = null; natPort = 0;
      DropNatMaps(true);
    }

    void DropNatMaps(bool all)
    {
      foreach (NatMap m in new List<NatMap>(mapsByPort.Values))
        if (all || !IsSelfAddr(m.Dst)) DropMap(m);
    }

    void DropMap(NatMap m)
    {
      if (mapsByPort.Remove(m.Fp)) Quota(tcpBy, m.Src, -1);
      mapsByKey.Remove(m.Key);
      if (m.In != null) m.In.Close();
      if (m.Out != null) m.Out.Close();
    }

    static void FixSums(byte[] p, int off, int ihl, int total)
    {
      Bytes.W16(p, off + 10, 0);
      Bytes.W16(p, off + 10, Bytes.Csum(p, off, ihl, 0));
      uint src = Bytes.R32(p, off + 12), dst = Bytes.R32(p, off + 16);
      uint pseudo = (src >> 16) + (src & 0xFFFF) + (dst >> 16) + (dst & 0xFFFF) + 6 + (uint)(total - ihl);
      Bytes.W16(p, off + ihl + 16, 0);
      Bytes.W16(p, off + ihl + 16, Bytes.Csum(p, off + ihl, total - ihl, pseudo));
    }

    bool NatTcpIn(int from, byte[] p, int off, int len, bool mine, uint target0)
    {
      const int ihl = 20;
      if (natPort == 0 || len < ihl + 20 || (p[off + 6] & 0x3F) != 0 || p[off + 7] != 0) return false;
      uint src = Bytes.R32(p, off + 12), dst = Bytes.R32(p, off + 16);
      int sp = Bytes.R16(p, off + ihl), dp = Bytes.R16(p, off + ihl + 2), flags = p[off + ihl + 13];
      if (!mine && !NatAllows(from, dst, 6, dp)) return false;
      MapKey k; k.A = ((ulong)src << 16) | (uint)sp; k.B = ((ulong)dst << 16) | (uint)dp;
      NatMap m;
      if (!mapsByKey.TryGetValue(k, out m))
      {
        if ((flags & 0x17) != 0x02 || mapsByPort.Count >= MaxMaps || Quota(tcpBy, src, 0) >= MaxMapsEach) return false;
        uint target = target0;
        if (target == 0) return false;
        for (int i = 0; i < 40000 && mapsByPort.ContainsKey(nextFp); i++) nextFp = nextFp >= 59999 ? 20000 : nextFp + 1;
        if (mapsByPort.ContainsKey(nextFp)) return false;
        m = new NatMap();
        m.Key = k; m.Fp = nextFp; m.Src = src; m.Sp = sp; m.Dst = dst; m.Dp = dp; m.Slot = from; m.Target = target; m.Born = loop.Now;
        nextFp = nextFp >= 59999 ? 20000 : nextFp + 1;
        mapsByKey[k] = m; mapsByPort[m.Fp] = m;
        Quota(tcpBy, src, 1);
        AllowOnce();
      }
      byte[] q = new byte[len];
      Buffer.BlockCopy(p, off, q, 0, len);
      Bytes.W16(q, ihl, m.Fp);
      Bytes.W32(q, 16, natAt); Bytes.W16(q, ihl + 2, natPort);
      FixSums(q, 0, ihl, len);
      tun.Write(q, 0, len);
      return true;
    }

    bool NatTcpOut(byte[] b, int len)
    {
      if (natPort == 0 || b[9] != 6) return false;
      int ihl = (b[0] & 15) * 4;
      if (len < ihl + 20 || Bytes.R32(b, 12) != natAt || Bytes.R16(b, ihl) != natPort) return false;
      NatMap m;
      if (!mapsByPort.TryGetValue(Bytes.R16(b, ihl + 2), out m) || Bytes.R32(b, 16) != m.Src) return true;
      Bytes.W32(b, 12, m.Dst); Bytes.W16(b, ihl, m.Dp);
      Bytes.W16(b, ihl + 2, m.Sp);
      FixSums(b, 0, ihl, len);
      if (mesh.SendTo(m.Slot, SvcIp, b, 0, len, Cls.Data)) natInN++;
      return true;
    }

    void OnNatTcp(TcpEvent e)
    {
      NatMap m = e.Conn != null ? e.Conn.Tag as NatMap : null;
      switch (e.Kind)
      {
        case TcpEv.Accepted:
          {
            IPEndPoint r = e.Conn.Remote;
            NatMap x;
            if (e.Port != natListener || r == null || !mapsByPort.TryGetValue(r.Port, out x) || x.Accepted ||
                (NatListenAt == null && Bytes.IpU(r.Address) != x.Src)) { e.Conn.Close(); return; }
            x.Accepted = true;
            x.In = e.Conn; e.Conn.Tag = x;
            x.Out = natTcp.Connect(new IPEndPoint(Bytes.UIp(x.Target), x.Dp));
            x.Out.Tag = x;
            return;
          }
        case TcpEv.Connected:
          if (m == null) return;
          m.OutUp = true;
          m.In.Read(); m.Out.Read();
          return;
        case TcpEv.Data:
          {
            if (m == null) return;
            TcpConn to = e.Conn == m.In ? m.Out : m.In;
            to.Write(e.Data);
            if (to.Queued < RelayWindow) e.Conn.Read();
            return;
          }
        case TcpEv.Sent:
          {
            if (m == null) return;
            TcpConn back = e.Conn == m.In ? m.Out : m.In;
            if (e.Conn.Queued < RelayWindow / 2 && back != null && m.OutUp) back.Read();
            return;
          }
        case TcpEv.Eof:
          {
            if (m == null) return;
            TcpConn to = e.Conn == m.In ? m.Out : m.In;
            to.ShutdownSend();
            if (m.In.Eof && m.Out.Eof) Finish(m);
            return;
          }
        case TcpEv.Closed:
          if (m == null) return;
          if (e.Conn == m.Out && !m.OutUp) { if (m.In != null) m.In.Abort(); }
          else { if (m.In != null) m.In.Close(); if (m.Out != null) m.Out.Close(); }
          Finish(m);
          return;
      }
    }

    void Finish(NatMap m)
    {
      if (m.Done) return;
      m.Done = true;
      m.DoneAt = loop.Now;
    }

    void NatTcpTick(long now)
    {
      if (mapsByPort.Count == 0) return;
      List<NatMap> del = null;
      foreach (NatMap m in mapsByPort.Values)
        if ((!m.Accepted && now - m.Born > MapIdleMs) || (m.Done && now - m.DoneAt > MapDoneMs)) { if (del == null) del = new List<NatMap>(); del.Add(m); }
      if (del != null) foreach (NatMap m in del) DropMap(m);
    }
  }
}
