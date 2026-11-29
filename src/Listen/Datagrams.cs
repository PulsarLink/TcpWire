using System;
using System.Collections.Generic;
using System.Net;

namespace TcpWire
{
  public sealed partial class Listen
  {
    sealed class Flow { public int From, Port, Src; public UdpPort Sock; public long Last; }

    const int FlowMs = 120000, MaxFlows = 1024, MaxFlowsPerPeer = 256;
    const int MaxDatagram = Mesh.MaxMessage - 5;

    readonly Dictionary<long, Flow> flows = new Dictionary<long, Flow>();
    readonly Dictionary<int, int> flowsOf = new Dictionary<int, int>();
    sealed class Seen { public long At; public IPEndPoint App; }
    readonly Dictionary<long, Seen> sentFrom = new Dictionary<long, Seen>();
    long udpNoRecv, udpClosed, udpOut;

    static long PortKey(int port, int src) { return ((long)port << 16) + src; }

    void OnDatagram(Datagram d)
    {
      if (d.Port.Closed) return;
      Flow f = d.Port.Tag as Flow;
      if (f != null)
      {
        f.Last = loop.Now;
        SendUdp(f.From, 2, f.Port, f.Src, d.Data);
        return;
      }
      if (!IPAddress.IsLoopback(d.From.Address)) return;
      int port = d.Port.Port, recv = udpTo[port];
      if (recv == 0) { udpNoRecv++; return; }
      if (!gate.Out(recv, Gate.Udp, port)) { udpOut++; return; }
      long pk = PortKey(port, d.From.Port);
      Seen seen;
      if (!sentFrom.TryGetValue(pk, out seen)) sentFrom[pk] = seen = new Seen();
      seen.At = loop.Now; seen.App = d.From;
      SendUdp(recv, 1, port, d.From.Port, d.Data);
    }

    void SendUdp(int to, byte type, int port, int src, byte[] data)
    {
      if (data.Length > MaxDatagram) return;
      byte[] m = new byte[5 + data.Length];
      m[0] = type;
      Bytes.W16(m, 1, port); Bytes.W16(m, 3, src);
      Buffer.BlockCopy(data, 0, m, 5, data.Length);
      mesh.SendTo(to, SvcUdp, m, Cls.Data);
    }

    bool OnUdpMsg(int from, byte[] m, int off, int len)
    {
      if (len < 5) return false;
      int type = m[off], port = Bytes.R16(m, off + 1), src = Bytes.R16(m, off + 3);
      if (port == 0) return false;
      if (type == 1)
      {
        if (!gate.In(from, Gate.Udp, port)) { udpClosed++; return false; }
        long key = ((long)from << 32) + PortKey(port, src);
        Flow f;
        if (!flows.TryGetValue(key, out f))
        {
          int n;
          flowsOf.TryGetValue(from, out n);
          if (flows.Count >= MaxFlows || n >= MaxFlowsPerPeer) return false;
          f = new Flow();
          f.From = from; f.Port = port; f.Src = src;
          try { f.Sock = UdpPort.Open(IPAddress.Loopback, 0, 65536, udpIn); }
          catch { return false; }
          f.Sock.Tag = f;
          flows[key] = f;
          flowsOf[from] = n + 1;
        }
        f.Last = loop.Now;
        f.Sock.SendTo(m, off + 5, len - 5, new IPEndPoint(Target, port));
        return true;
      }
      if (type == 2)
      {
        Seen t;
        UdpPort s;
        if (from != udpTo[port] || !sentFrom.TryGetValue(PortKey(port, src), out t) || loop.Now - t.At > FlowMs) return false;
        if (!udpPorts.TryGetValue(port, out s) || s.Closed) return false;
        s.SendTo(m, off + 5, len - 5, t.App);
        return true;
      }
      return false;
    }

    void ExpireFlows(long now)
    {
      foreach (KeyValuePair<long, Flow> e in new List<KeyValuePair<long, Flow>>(flows))
        if (now - e.Value.Last > FlowMs || !online.Contains(e.Value.From)) DropFlow(e.Key, e.Value);
      foreach (long k in new List<long>(sentFrom.Keys)) if (now - sentFrom[k].At > FlowMs) sentFrom.Remove(k);
    }

    void DropFlow(long key, Flow f)
    {
      f.Sock.Close();
      flows.Remove(key);
      int n;
      if (flowsOf.TryGetValue(f.From, out n)) { if (n <= 1) flowsOf.Remove(f.From); else flowsOf[f.From] = n - 1; }
    }

    void DropGone()
    {
      foreach (KeyValuePair<long, Flow> e in new List<KeyValuePair<long, Flow>>(flows))
        if (!online.Contains(e.Value.From)) DropFlow(e.Key, e.Value);
      foreach (Stream s in new List<Stream>(streams.Values)) if (!online.Contains(s.Peer)) Kill(s, false);
    }
  }
}
