using System;
using System.Collections.Generic;

namespace TcpWire
{
  public sealed partial class Ip
  {
    const byte SvcIp = 1, SvcProbe = 9;
    const int FlowMs = 120000, PingMs = 30000, FragMs = 5000, ProbeMs = 3000, ProbeQuiet = 80;
    const int MaxFlows = 20000, MaxPings = 4096, MaxFrags = 2048, MaxProbes = 256;
    const double BcastPerMs = 0.1, BcastBurst = 200;

    readonly HashSet<int> tunOf = new HashSet<int>();
    readonly Dictionary<ulong, long> flows = new Dictionary<ulong, long>();
    readonly Dictionary<ulong, long> inFlows = new Dictionary<ulong, long>();
    readonly Dictionary<ulong, long> pings = new Dictionary<ulong, long>();
    readonly Dictionary<ulong, long> frags = new Dictionary<ulong, long>();
    readonly Dictionary<ulong, long> probeOut = new Dictionary<ulong, long>();
    readonly Dictionary<ulong, long> probeIn = new Dictionary<ulong, long>();
    bool quiet;
    double bcTokens = BcastBurst;
    long bcAt;
    long outN, inN, dropNoRoute, dropSpoof, dropBad, dropFw, dropSvc, dropBcast, dropClosed, dropOut, probeInN;

    internal long Blocked { get { return dropFw + dropSvc; } }
    internal long Spoofed { get { return dropSpoof; } }
    internal long Malformed { get { return dropBad; } }
    internal long ProbesIn { get { return probeInN; } }
    internal long BlockedOut { get { return dropOut; } }

    void OnMesh()
    {
      tunOf.Clear();
      foreach (Member m in mesh.Members) if (m.Slot != mesh.Me && m.Attr("tun") == "1") tunOf.Add(m.Slot);
      RoutesOnMesh();
      Apply();
    }

    bool IsBroadcast(uint dst) { return dst == 0xFFFFFFFFu || dst == (net | ~mask); }

    static ulong FlowKey(uint ip, int rport, int lport) { return ((ulong)ip << 32) | ((ulong)(uint)rport << 16) | (uint)lport; }

    void OnTunPacket(byte[] b)
    {
      int len = Bytes.IpLen(b, 0, b.Length);
      if (len < 0 || NatTcpOut(b, len)) return;
      uint src = Bytes.R32(b, 12), dst = Bytes.R32(b, 16);
      if (src != tun.Address) return;
      if (dst >= 0xE0000000u && dst < 0xF0000000u) return;
      int dp = Bytes.DstPort(b, 0, len);
      if (IsBroadcast(dst))
      {
        if (dp >= 0 && Gate.IsService(dp)) return;
        if (!BcastToken()) { dropBcast++; return; }
        NoteOut(b, len, true);
        foreach (int s in tunOf)
        {
          if (!OutOk(b, len, gate.Point(s, 0))) continue;
          if (mesh.SendTo(s, SvcIp, b, 0, len, Cls.Data)) outN++;
        }
        return;
      }
      if ((dst & mask) != net)
      {
        int gw = GatewayFor(dst);
        if (gw == 0) { dropNoRoute++; return; }
        if (!OutOk(b, len, gate.Point(0, dst))) return;
        NoteOut(b, len, false);
        if (mesh.SendTo(gw, SvcIp, b, 0, len, Cls.Data)) outN++; else dropNoRoute++;
        return;
      }
      int slot = (int)(dst - net);
      if (!tunOf.Contains(slot)) { dropNoRoute++; return; }
      if (!OutOk(b, len, gate.Point(slot, dst))) return;
      NoteOut(b, len, false);
      if (mesh.SendTo(slot, IsProbe(b, len, dst) ? SvcProbe : SvcIp, b, 0, len, Cls.Data)) outN++; else dropNoRoute++;
    }

    bool OutOk(byte[] b, int len, End to)
    {
      if ((b[6] & 0x1F) != 0 || b[7] != 0) return true;
      int ihl = (b[0] & 15) * 4, proto = b[9], port = 0;
      if (proto == 6 || proto == 17)
      {
        if (len < ihl + 8) return true;
        port = Bytes.R16(b, ihl + 2);
        if (proto == 6 && (len < ihl + 14 || (b[ihl + 13] & 0x12) != 0x02)) return true;
        if (proto == 17 && inFlows.ContainsKey(FlowKey(Bytes.R32(b, 16), port, Bytes.R16(b, ihl)))) return true;
      }
      else if (proto == 1) { if (len < ihl + 1 || b[ihl] != 8) return true; }
      if (gate.Allows(gate.Me(), to, proto, port)) return true;
      dropOut++;
      return false;
    }

    public void Probe(uint dst, int proto, int port)
    {
      if ((dst & mask) != net || (proto != 6 && proto != 17 && proto != 1)) return;
      ulong k = PKey(dst, proto, proto == 1 ? 0 : port, 0);
      if (probeOut.Count < MaxProbes || probeOut.ContainsKey(k)) probeOut[k] = loop.Now + ProbeMs;
    }

    ulong PKey(uint addr, int proto, int peerPort, int myPort)
    {
      ulong p = proto == 6 ? 1UL : proto == 17 ? 2UL : 3UL;
      return ((ulong)(addr & ~mask) << 34) | (p << 32) | ((ulong)(uint)peerPort << 16) | (uint)myPort;
    }

    static bool Live(Dictionary<ulong, long> d, ulong k, long now)
    {
      long t;
      return d.TryGetValue(k, out t) && now < t;
    }

    bool IsProbe(byte[] b, int len, uint dst)
    {
      if ((probeOut.Count == 0 && probeIn.Count == 0) || (b[6] & 0x1F) != 0 || b[7] != 0) return false;
      int ihl = (b[0] & 15) * 4, proto = b[9];
      if (len < ihl + 8) return false;
      long now = loop.Now;
      if (proto == 6 || proto == 17)
      {
        int sp = Bytes.R16(b, ihl), dp = Bytes.R16(b, ihl + 2);
        return Live(probeOut, PKey(dst, proto, dp, 0), now) || Live(probeIn, PKey(dst, proto, dp, sp), now);
      }
      if (proto != 1) return false;
      int type = b[ihl];
      if (type == 8) return Live(probeOut, PKey(dst, 1, 0, 0), now);
      if (type == 0) return Live(probeIn, PKey(dst, 1, Bytes.R16(b, ihl + 4), 0), now);
      if (type != 3 && type != 11) return false;
      int io = ihl + 8;
      if (len < io + 20 + 4) return false;
      int ip2 = b[io + 9], iihl = (b[io] & 15) * 4;
      if ((ip2 != 6 && ip2 != 17) || len < io + iihl + 4) return false;
      return Live(probeIn, PKey(Bytes.R32(b, io + 12), ip2, Bytes.R16(b, io + iihl), Bytes.R16(b, io + iihl + 2)), now);
    }

    bool OnProbeMsg(int from, byte[] m, int off, int len)
    {
      int n = Bytes.IpLen(m, off, len);
      if (n < 0 || (m[off] & 15) != 5) { dropBad++; return false; }
      uint src = Bytes.R32(m, off + 12), dst = Bytes.R32(m, off + 16);
      if (from == mesh.Me || src != net + (uint)from) { dropSpoof++; return false; }
      if (!tun.IsOpen) { dropClosed++; return false; }
      if (dst != tun.Address) { dropNoRoute++; return false; }
      quiet = false;
      if (!Pass(from, m, off, n, false, false, true)) return quiet;
      int proto = m[off + 9];
      ulong k = 0;
      if ((m[off + 6] & 0x1F) == 0 && m[off + 7] == 0 && n >= 28)
      {
        if (proto == 6 || proto == 17) k = PKey(src, proto, Bytes.R16(m, off + 20), Bytes.R16(m, off + 22));
        else if (proto == 1 && m[off + 20] == 8) k = PKey(src, 1, Bytes.R16(m, off + 24), 0);
      }
      if (k != 0 && (probeIn.Count < MaxProbes || probeIn.ContainsKey(k))) probeIn[k] = loop.Now + ProbeMs;
      tun.Write(m, off, n);
      inN++; probeInN++;
      return true;
    }

    bool BcastToken()
    {
      long now = loop.Now;
      bcTokens = Math.Min(BcastBurst, bcTokens + (now - bcAt) * BcastPerMs);
      bcAt = now;
      if (bcTokens < 1) return false;
      bcTokens -= 1;
      return true;
    }

    void NoteOut(byte[] b, int len, bool bc)
    {
      if ((b[6] & 0x1F) != 0 || b[7] != 0) return;
      int ihl = (b[0] & 15) * 4, proto = b[9];
      long now = loop.Now;
      if (proto == 17 && len >= ihl + 8)
      {
        ulong k = FlowKey(bc ? 0 : Bytes.R32(b, 16), Bytes.R16(b, ihl + 2), Bytes.R16(b, ihl));
        if (flows.Count < MaxFlows || flows.ContainsKey(k)) flows[k] = now;
      }
      else if (proto == 1 && !bc && len >= ihl + 8 && b[ihl] == 8)
      {
        ulong k = ((ulong)Bytes.R32(b, 16) << 16) | (uint)Bytes.R16(b, ihl + 4);
        if (pings.Count < MaxPings || pings.ContainsKey(k)) pings[k] = now;
      }
    }

    bool OnIpMsg(int from, byte[] m, int off, int len)
    {
      int n = Bytes.IpLen(m, off, len);
      if (n < 0 || (m[off] & 15) != 5) { dropBad++; return false; }
      uint src = Bytes.R32(m, off + 12), dst = Bytes.R32(m, off + 16);
      if (from == mesh.Me) { dropSpoof++; return false; }
      if (src != net + (uint)from)
      {
        if ((src & mask) == net || !Bytes.IsUnicast(src) || IsSelfAddr(src) || GatewayFor(AnsweredFor(m, off, n, src)) != from || OthersPublic(src, from))
        { dropSpoof++; return false; }
        if (!tun.IsOpen) { dropClosed++; return false; }
        if (dst != tun.Address) { dropNoRoute++; return false; }
        if (!Pass(from, m, off, n, false, true, false)) return false;
        tun.Write(m, off, n);
        inN++;
        return true;
      }
      bool bc = IsBroadcast(dst);
      if (!bc && (dst & mask) != net) return Outside(from, m, off, n, dst);
      if (!tun.IsOpen) { dropClosed++; return false; }
      if (!bc && dst != tun.Address) { dropNoRoute++; return false; }
      if (!Pass(from, m, off, n, bc, false, false)) return false;
      tun.Write(m, off, n);
      inN++;
      return true;
    }

    static uint AnsweredFor(byte[] p, int off, int len, uint src)
    {
      if (p[off + 9] != 1 || len < 20 + 8 + 20) return src;
      int type = p[off + 20];
      return type == 3 || type == 11 ? Bytes.R32(p, off + 20 + 8 + 16) : src;
    }

    bool OthersPublic(uint a, int from)
    {
      foreach (Member m in mesh.Members)
        if (m.Slot != from && m.Public != null && Bytes.IpU(m.Public) == a) return true;
      return false;
    }

    bool Pass(int from, byte[] p, int off, int len, bool bc, bool foreign, bool probe)
    {
      const int ihl = 20;
      int proto = p[off + 9], fl = p[off + 6];
      bool more = (fl & 0x20) != 0, cont = (fl & 0x1F) != 0 || p[off + 7] != 0;
      uint src = Bytes.R32(p, off + 12);
      long now = loop.Now, t;
      ulong fk = ((ulong)src << 16) | (uint)Bytes.R16(p, off + 4);
      if (cont)
      {
        if (frags.TryGetValue(fk, out t) && now < t) return true;
        dropFw++;
        return false;
      }
      End who = gate.Point(foreign ? 0 : from, src), me = gate.Me();
      switch (proto)
      {
        case 17:
          {
            if (len < ihl + 8) { dropBad++; return false; }
            int sp = Bytes.R16(p, off + ihl), dp = Bytes.R16(p, off + ihl + 2);
            Gate.Verdict v = gate.Check(who, me, Gate.Udp, dp);
            if (v.Service && !v.Ok) { dropSvc++; return false; }
            ulong k = FlowKey(src, sp, dp);
            bool ok;
            if (flows.ContainsKey(k)) { flows[k] = now; ok = true; }
            else if (flows.ContainsKey(FlowKey(0, sp, dp))) ok = true;
            else
            {
              ok = v.Ok;
              if (ok && (inFlows.Count < MaxFlows || inFlows.ContainsKey(k))) inFlows[k] = now;
            }
            if (!ok)
            {
              dropFw++;
              if (probe && dp == ProbeQuiet) quiet = true;
              else if (!bc && !foreign && v.By == null) gate.Knock(from, Gate.Udp, dp);
              return false;
            }
            break;
          }
        case 6:
          {
            if (bc || len < ihl + 20) { dropBad++; return false; }
            int dp = Bytes.R16(p, off + ihl + 2), flags = p[off + ihl + 13];
            bool syn = (flags & 0x12) == 0x02;
            if (!syn && !Gate.IsService(dp)) break;
            Gate.Verdict v = gate.Check(who, me, Gate.Tcp, dp);
            if (v.Service && !v.Ok) { dropSvc++; return false; }
            if (syn && !v.Ok)
            {
              dropFw++;
              if (probe && dp == ProbeQuiet) quiet = true;
              else if (!foreign && v.By == null) gate.Knock(from, Gate.Tcp, dp);
              return false;
            }
            break;
          }
        case 1:
          {
            if (bc || len < ihl + 8) { dropBad++; return false; }
            int type = p[off + ihl];
            bool ok;
            if (type == 8) { Gate.Verdict v = gate.Check(who, me, 1, 0); ok = v.Ok || v.By == null; }
            else if (type == 0) ok = pings.TryGetValue(((ulong)src << 16) | (uint)Bytes.R16(p, off + ihl + 4), out t) && now - t < PingMs;
            else if (type == 3 || type == 11)
            {
              uint inner = len >= ihl + 8 + 20 ? Bytes.R32(p, off + ihl + 8 + 16) : 0;
              ok = inner != 0 && Bytes.R32(p, off + ihl + 8 + 12) == tun.Address &&
                   (foreign || inner == src || ((inner & mask) != net && GatewayFor(inner) == from));
            }
            else ok = false;
            if (!ok) { dropFw++; return false; }
            break;
          }
        default:
          dropFw++;
          return false;
      }
      if (more) { if (frags.Count >= MaxFrags) frags.Clear(); frags[fk] = now + FragMs; }
      return true;
    }

    void Expire(long now)
    {
      Drop(flows, delegate(long at) { return now - at > FlowMs; });
      Drop(inFlows, delegate(long at) { return now - at > FlowMs; });
      Drop(pings, delegate(long at) { return now - at > PingMs; });
      Drop(frags, delegate(long till) { return now >= till; });
      Drop(probeOut, delegate(long till) { return now >= till; });
      Drop(probeIn, delegate(long till) { return now >= till; });
    }

    static void Drop(Dictionary<ulong, long> d, Func<long, bool> old)
    {
      if (d.Count == 0) return;
      List<ulong> del = null;
      foreach (KeyValuePair<ulong, long> e in d) if (old(e.Value)) { if (del == null) del = new List<ulong>(); del.Add(e.Key); }
      if (del != null) foreach (ulong k in del) d.Remove(k);
    }

    void ResetPlane()
    {
      flows.Clear(); inFlows.Clear(); pings.Clear(); frags.Clear(); probeOut.Clear(); probeIn.Clear();
    }

    void PlaneStatus(Action<string> say)
    {
      long drops = dropNoRoute + dropSpoof + dropBad + dropFw + dropSvc + dropBcast + dropClosed + dropOut;
      if (outN + inN + drops == 0) return;
      say("  пакетов участникам " + outN + ", от участников " + inN +
          (drops > 0 ? "; не доставлено: без адресата " + dropNoRoute + ", закрыто firewall " + dropFw + ", порты служб " + dropSvc +
                       ", не выпущено отсюда firewall " + dropOut +
                       ", чужой адрес отправителя " + dropSpoof + ", испорченных " + dropBad + ", лишних широковещательных " + dropBcast +
                       ", tun закрыт " + dropClosed : ""));
    }
  }
}
