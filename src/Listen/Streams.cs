using System;
using System.Collections.Generic;
using System.Net;

namespace TcpWire
{
  public sealed partial class Listen
  {
    sealed class Stream
    {
      public int Peer, Port;
      public bool Mine;
      public uint Sid, SendSeq, RecvSeq;
      public TcpConn Conn;
      public readonly Queue<byte[]> Out = new Queue<byte[]>();
      public long Sent, Acked;
      public long Written, AckSent;
      public bool LocalEof, RemoteEof, Dead;
    }

    const int Window = 64 * 1024, MaxStreams = 256, MaxStreamsPerPeer = 64;
    const byte OpOpen = 1, OpData = 2, OpAck = 3, OpFin = 4, OpReset = 5;

    readonly Dictionary<long, Stream> streams = new Dictionary<long, Stream>();
    readonly HashSet<Stream> stuck = new HashSet<Stream>();
    uint nextSid = 1;
    long lastAcks, tcpNoRecv, tcpOut;

    static long Key(int peer, bool mine, uint sid) { return ((long)peer << 33) | ((mine ? 1L : 0L) << 32) | sid; }

    int StreamsOf(int peer)
    {
      int n = 0;
      foreach (Stream s in streams.Values) if (s.Peer == peer) n++;
      return n;
    }

    byte[] Msg(Stream s, byte op, int extra)
    {
      byte[] m = new byte[6 + extra];
      m[0] = op; m[1] = (byte)(s.Mine ? 0 : 1);
      Bytes.W32(m, 2, s.Sid);
      return m;
    }

    void OnTcp(TcpEvent e)
    {
      if (e.Kind == TcpEv.Accepted) { OnAccepted(e.Conn, e.Port); return; }
      Stream s = e.Conn.Tag as Stream;
      if (s == null || s.Dead) { e.Conn.Close(); return; }
      switch (e.Kind)
      {
        case TcpEv.Data:
          byte[] m = Msg(s, OpData, 4 + e.N);
          Bytes.W32(m, 6, s.SendSeq++);
          Buffer.BlockCopy(e.Data, 0, m, 10, e.N);
          s.Sent += e.N;
          Queue(s, m);
          break;
        case TcpEv.Sent:
          s.Written += e.N;
          if (s.Written - s.AckSent >= Window / 4 || s.Conn.Queued == 0) SendAck(s);
          Finish(s);
          break;
        case TcpEv.Eof:
          s.LocalEof = true;
          Queue(s, Msg(s, OpFin, 0));
          Finish(s);
          break;
        case TcpEv.Closed:
          Kill(s, true);
          break;
      }
    }

    void OnAccepted(TcpConn c, TcpPort from)
    {
      int port = from.Port, recv = tcpTo[port];
      if (recv == 0 || streams.Count >= MaxStreams || StreamsOf(recv) >= MaxStreamsPerPeer) { tcpNoRecv++; c.Close(); return; }
      if (!gate.Out(recv, Gate.Tcp, port)) { tcpOut++; c.Abort(); return; }
      Stream s = new Stream();
      s.Peer = recv; s.Port = port; s.Mine = true; s.Sid = nextSid++; s.Conn = c;
      c.Tag = s;
      streams[Key(recv, true, s.Sid)] = s;
      byte[] m = Msg(s, OpOpen, 2);
      Bytes.W16(m, 6, port);
      Queue(s, m);
    }

    void Queue(Stream s, byte[] m)
    {
      s.Out.Enqueue(m);
      Flush(s);
    }

    void Flush(Stream s)
    {
      if (s.Dead) { stuck.Remove(s); return; }
      while (s.Out.Count > 0)
      {
        if (!mesh.SendTo(s.Peer, SvcTcp, s.Out.Peek(), Cls.Bulk)) { stuck.Add(s); return; }
        s.Out.Dequeue();
      }
      stuck.Remove(s);
      if (!s.LocalEof && s.Sent - s.Acked < Window) s.Conn.Read();
      Finish(s);
    }

    void SendAck(Stream s)
    {
      byte[] m = Msg(s, OpAck, 8);
      Bytes.W64(m, 6, (ulong)s.Written);
      if (mesh.SendTo(s.Peer, SvcTcp, m, Cls.Bulk)) s.AckSent = s.Written;
    }

    void Finish(Stream s)
    {
      if (s.Dead || !s.LocalEof || !s.RemoteEof || s.Out.Count > 0 || s.Conn.Queued > 0) return;
      s.Dead = true;
      s.Conn.Close();
      streams.Remove(Key(s.Peer, s.Mine, s.Sid));
      stuck.Remove(s);
    }

    void Kill(Stream s, bool tell)
    {
      if (s.Dead) return;
      s.Dead = true;
      if (tell) mesh.SendTo(s.Peer, SvcTcp, Msg(s, OpReset, 0), Cls.Bulk);
      s.Conn.Close();
      streams.Remove(Key(s.Peer, s.Mine, s.Sid));
      stuck.Remove(s);
    }

    void ResendAcks(long now)
    {
      if (now - lastAcks < 2000) return;
      lastAcks = now;
      foreach (Stream s in new List<Stream>(streams.Values)) if (s.Written > 0) SendAck(s);
    }

    bool OnTcpMsg(int from, byte[] m, int off, int len)
    {
      if (len < 6) return false;
      byte op = m[off];
      bool fromOpener = m[off + 1] == 0;
      uint sid = Bytes.R32(m, off + 2);
      if (op == OpOpen) return fromOpener && len == 8 && Open(from, sid, Bytes.R16(m, off + 6));
      Stream s;
      if (!streams.TryGetValue(Key(from, !fromOpener, sid), out s) || s.Dead) return false;
      switch (op)
      {
        case OpData:
          if (len < 10) return false;
          if (Bytes.R32(m, off + 6) != s.RecvSeq) { Kill(s, true); return false; }
          s.RecvSeq++;
          if (len > 10)
          {
            byte[] d = new byte[len - 10];
            Buffer.BlockCopy(m, off + 10, d, 0, d.Length);
            s.Conn.Write(d);
          }
          return true;
        case OpAck:
          if (len < 14) return false;
          long total = (long)Bytes.R64(m, off + 6);
          if (total > s.Acked && total <= s.Sent) s.Acked = total;
          if (!s.LocalEof && s.Out.Count == 0 && s.Sent - s.Acked < Window) s.Conn.Read();
          return true;
        case OpFin:
          s.RemoteEof = true;
          s.Conn.ShutdownSend();
          Finish(s);
          return true;
        case OpReset:
          Kill(s, false);
          return true;
      }
      return false;
    }

    bool Open(int from, uint sid, int port)
    {
      long k = Key(from, false, sid);
      if (streams.ContainsKey(k)) return false;
      Stream s = new Stream();
      s.Peer = from; s.Port = port; s.Mine = false; s.Sid = sid;
      if (port == 0 || !gate.In(from, Gate.Tcp, port) || streams.Count >= MaxStreams || StreamsOf(from) >= MaxStreamsPerPeer)
      {
        mesh.SendTo(from, SvcTcp, Msg(s, OpReset, 0), Cls.Bulk);
        return false;
      }
      s.Conn = tcp.Connect(new IPEndPoint(Target, port));
      s.Conn.Tag = s;
      streams[k] = s;
      s.Conn.Read();
      return true;
    }
  }
}
