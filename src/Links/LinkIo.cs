using System;
using System.Net.Sockets;
using System.Threading;

namespace TcpWire
{
  public sealed partial class Links
  {
    internal struct InFrame { public Link Link; public int Lane; public byte[] F; }
    struct Accepted { public Listener From; public Socket Sock; }

    internal sealed class Lane
    {
      public Link Link;
      public int Idx;
      public Socket Sock;
      public Crypto.Line Tx, Rx;
      public Outbox<byte[]> Out;
      public long TxBytes, RxBytes;
    }

    void StartLane(Lane l)
    {
      Thread r = new Thread(delegate() { ReadLoop(l); });
      r.IsBackground = true; r.Name = "TcpWire: чтение линии";
      Thread w = new Thread(delegate() { WriteLoop(l); });
      w.IsBackground = true; w.Name = "TcpWire: запись линии";
      r.Start(); w.Start();
    }

    void ReadLoop(Lane l)
    {
      byte[] hdr = new byte[2], tag = new byte[16];
      string why = "связь потеряна";
      try
      {
        while (true)
        {
          ReadFull(l.Sock, hdr, 0, 2);
          int len = Bytes.R16(hdr, 0) - 16;
          if (len < 1) { why = "неверный кадр"; break; }
          byte[] f = new byte[len];
          ReadFull(l.Sock, f, 0, len);
          ReadFull(l.Sock, tag, 0, 16);
          Interlocked.Add(ref l.RxBytes, 2 + len + 16);
          if (!l.Rx.Open(hdr, f, tag)) { why = "кадр не прошёл проверку подписи — поток повреждён или подменён"; break; }
          InFrame x;
          x.Link = l.Link; x.Lane = l.Idx; x.F = f;
          if (!frames.Put(x)) return;
        }
      }
      catch { }
      Link k = l.Link;
      loop.Post(delegate { k.Fail(why); });
    }

    void WriteLoop(Lane l)
    {
      byte[] buf = new byte[140000];
      try
      {
        while (true)
        {
          byte[] f;
          long born;
          if (!l.Out.Take(out f, out born, -1)) { if (l.Out.Closed) return; continue; }
          int n = 0;
          while (true)
          {
            if (f[2] != T_DATA || loop.Now - born <= l.Link.StaleMs)
            {
              if (n + f.Length + 16 > buf.Length) { l.Sock.Send(buf, 0, n, SocketFlags.None); Interlocked.Add(ref l.TxBytes, n); n = 0; }
              n += l.Tx.Seal(f, buf, n);
            }
            if (n >= 60000 || !l.Out.Take(out f, out born, 0)) break;
          }
          if (n > 0) { l.Sock.Send(buf, 0, n, SocketFlags.None); Interlocked.Add(ref l.TxBytes, n); }
        }
      }
      catch { }
      Link k = l.Link;
      loop.Post(delegate { k.Fail("связь потеряна"); });
    }

    void AcceptLoop(Listener l)
    {
      while (true)
      {
        Socket s;
        try { s = l.Tcp.AcceptSocket(); } catch { return; }
        Accepted a;
        a.From = l; a.Sock = s;
        if (!accepts.Put(a)) { try { s.Close(); } catch { } }
      }
    }
  }
}
