using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

namespace TcpWire
{
  public enum TcpEv
  {
    Accepted,
    Connected,
    Data,
    Sent,
    Eof,
    Closed
  }

  public struct TcpEvent
  {
    public TcpEv Kind;
    public TcpConn Conn;
    public TcpPort Port;
    public byte[] Data;
    public int N;
    public string Why;
  }

  public sealed class Tcp
  {
    public const int Chunk = 16384;

    struct Raw { public TcpEv Kind; public TcpConn Conn; public TcpPort Port; public Socket Sock; public byte[] Data; public int N; public string Err; }

    readonly Inbox<Raw> box;
    readonly Action<TcpEvent> onEvent;
    readonly int maxConns;
    internal readonly HashSet<TcpConn> conns = new HashSet<TcpConn>();
    internal readonly List<TcpPort> ports = new List<TcpPort>();

    public Tcp(Loop loop, int maxConns, Action<TcpEvent> onEvent)
    {
      this.maxConns = maxConns; this.onEvent = onEvent;
      box = new Inbox<Raw>(loop, 2 * maxConns + 4096, 0, Full.Drop, null, Handle);
    }

    public int Count { get { return conns.Count; } }
    public long Lost { get { return box.Dropped; } }

    public TcpPort Listen(IPAddress ip, int port)
    {
      Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
      try { s.ExclusiveAddressUse = true; } catch { }
      try { s.Bind(new IPEndPoint(ip, port)); s.Listen(64); }
      catch { s.Close(); throw; }
      TcpPort p = new TcpPort(this, s);
      ports.Add(p);
      p.Accept();
      return p;
    }

    public TcpConn Connect(IPEndPoint ep)
    {
      Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
      s.NoDelay = true;
      TcpConn c = new TcpConn(this, s, false);
      conns.Add(c);
      try
      {
        s.BeginConnect(ep, delegate(IAsyncResult ar)
        {
          string err = null;
          try { s.EndConnect(ar); } catch (Exception ex) { err = ex.Message; }
          Put(TcpEv.Connected, c, null, null, null, 0, err);
        }, null);
      }
      catch (Exception ex) { Put(TcpEv.Connected, c, null, null, null, 0, ex.Message); }
      return c;
    }

    public void Close()
    {
      foreach (TcpPort p in ports.ToArray()) p.Close();
      foreach (TcpConn c in new List<TcpConn>(conns)) c.Close();
      box.Close();
    }

    internal void Put(TcpEv kind, TcpConn c, TcpPort p, Socket s, byte[] data, int n, string err)
    {
      Raw r; r.Kind = kind; r.Conn = c; r.Port = p; r.Sock = s; r.Data = data; r.N = n; r.Err = err;
      if (!box.Put(r) && s != null) { try { s.Close(); } catch { } }
    }

    void Emit(TcpEv kind, TcpConn c, TcpPort p, byte[] data, int n, string why)
    {
      TcpEvent e; e.Kind = kind; e.Conn = c; e.Port = p; e.Data = data; e.N = n; e.Why = why;
      onEvent(e);
    }

    void Handle(Raw r)
    {
      if (r.Kind == TcpEv.Accepted)
      {
        TcpPort p = r.Port;
        if (p.Closed) { if (r.Sock != null) try { r.Sock.Close(); } catch { } return; }
        if (r.Sock == null && ++p.fails > 100) { p.Close(); return; }
        if (r.Sock != null)
        {
          p.fails = 0;
          if (conns.Count >= maxConns) { try { r.Sock.Close(); } catch { } }
          else
          {
            try { r.Sock.NoDelay = true; } catch { }
            TcpConn c = new TcpConn(this, r.Sock, true);
            conns.Add(c);
            Emit(TcpEv.Accepted, c, p, null, 0, null);
          }
        }
        p.Accept();
        return;
      }
      TcpConn k = r.Conn;
      if (k.Closed) return;
      switch (r.Kind)
      {
        case TcpEv.Connected:
          if (r.Err != null) { k.Fail("не подключиться: " + r.Err); Emit(TcpEv.Closed, k, null, null, 0, k.Why); return; }
          k.OnConnected();
          Emit(TcpEv.Connected, k, null, null, 0, null);
          k.Pump();
          return;
        case TcpEv.Data:
          k.reading = false;
          if (r.Err != null) { k.Fail(r.Err); Emit(TcpEv.Closed, k, null, null, 0, k.Why); return; }
          if (r.N == 0) { k.eof = true; Emit(TcpEv.Eof, k, null, null, 0, null); return; }
          byte[] d = r.Data;
          if (r.N < d.Length) { byte[] t = new byte[r.N]; Buffer.BlockCopy(d, 0, t, 0, r.N); d = t; }
          Emit(TcpEv.Data, k, null, d, d.Length, null);
          return;
        case TcpEv.Sent:
          k.sending = false;
          if (r.Err != null) { k.Fail(r.Err); Emit(TcpEv.Closed, k, null, null, 0, k.Why); return; }
          k.OnSent(r.N);
          Emit(TcpEv.Sent, k, null, null, r.N, null);
          if (!k.Closed) k.Pump();
          return;
        case TcpEv.Closed:
          k.Fail(r.Err ?? "ошибка сокета");
          Emit(TcpEv.Closed, k, null, null, 0, k.Why);
          return;
      }
    }
  }

  public sealed class TcpPort
  {
    readonly Tcp tcp;
    readonly Socket sock;
    internal int fails;
    public object Tag;

    internal TcpPort(Tcp tcp, Socket s) { this.tcp = tcp; sock = s; }

    public bool Closed { get; private set; }
    public int Port { get { return ((IPEndPoint)sock.LocalEndPoint).Port; } }

    internal void Accept()
    {
      if (Closed) return;
      try
      {
        sock.BeginAccept(delegate(IAsyncResult ar)
        {
          Socket s = null;
          try { s = sock.EndAccept(ar); } catch { }
          tcp.Put(TcpEv.Accepted, null, this, s, null, 0, null);
        }, null);
      }
      catch { tcp.Put(TcpEv.Accepted, null, this, null, null, 0, null); }
    }

    public void Close()
    {
      if (Closed) return;
      Closed = true;
      try { sock.Close(); } catch { }
      tcp.ports.Remove(this);
    }
  }

  public sealed class TcpConn
  {
    readonly Tcp tcp;
    readonly Socket sock;
    readonly Queue<byte[]> queue = new Queue<byte[]>();
    byte[] cur;
    int curOff, curLen;
    bool connected, wantRead, wantShutdown, shutDone;
    internal bool reading, sending, eof;
    long queued;
    public object Tag;

    internal TcpConn(Tcp tcp, Socket s, bool connected)
    {
      this.tcp = tcp; sock = s; this.connected = connected;
    }

    public bool Closed { get; private set; }
    public string Why { get; private set; }
    public long Queued { get { return queued; } }
    public bool Eof { get { return eof; } }

    public IPEndPoint Remote { get { try { return (IPEndPoint)sock.RemoteEndPoint; } catch { return null; } } }

    public void Read()
    {
      if (Closed || reading || eof) return;
      if (!connected) { wantRead = true; return; }
      reading = true;
      byte[] buf = new byte[Tcp.Chunk];
      try
      {
        sock.BeginReceive(buf, 0, buf.Length, SocketFlags.None, delegate(IAsyncResult ar)
        {
          int n = 0;
          string err = null;
          try { n = sock.EndReceive(ar); } catch (Exception ex) { err = ex.Message; }
          tcp.Put(TcpEv.Data, this, null, null, buf, n, err);
        }, null);
      }
      catch (Exception ex) { tcp.Put(TcpEv.Data, this, null, null, buf, 0, ex.Message); }
    }

    public void Write(byte[] b)
    {
      if (Closed || wantShutdown || b.Length == 0) return;
      queue.Enqueue(b);
      queued += b.Length;
      Pump();
    }

    public void ShutdownSend()
    {
      if (Closed) return;
      wantShutdown = true;
      Pump();
    }

    public void Close()
    {
      if (Closed) return;
      Fail("закрыто");
    }

    public void Abort()
    {
      if (Closed) return;
      try { sock.LingerState = new LingerOption(true, 0); } catch { }
      Fail("сброшено");
    }

    internal void Fail(string why)
    {
      Closed = true;
      Why = why;
      try { sock.Close(); } catch { }
      tcp.conns.Remove(this);
      queue.Clear();
    }

    internal void OnConnected()
    {
      connected = true;
      if (wantRead) { wantRead = false; Read(); }
    }

    internal void OnSent(int n)
    {
      queued -= n;
      curOff += n; curLen -= n;
      if (curLen <= 0) cur = null;
    }

    internal void Pump()
    {
      if (Closed || !connected || sending) return;
      if (cur == null && queue.Count > 0) { cur = queue.Dequeue(); curOff = 0; curLen = cur.Length; }
      if (cur == null)
      {
        if (wantShutdown && !shutDone) { shutDone = true; try { sock.Shutdown(SocketShutdown.Send); } catch { } }
        return;
      }
      sending = true;
      byte[] b = cur;
      try
      {
        sock.BeginSend(b, curOff, curLen, SocketFlags.None, delegate(IAsyncResult ar)
        {
          int n = 0;
          string err = null;
          try { n = sock.EndSend(ar); } catch (Exception ex) { err = ex.Message; }
          tcp.Put(TcpEv.Sent, this, null, null, null, n, err);
        }, null);
      }
      catch (Exception ex) { tcp.Put(TcpEv.Sent, this, null, null, null, 0, ex.Message); }
    }
  }
}
