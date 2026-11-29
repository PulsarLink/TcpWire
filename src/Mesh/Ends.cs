using System;
using System.Collections.Generic;

namespace TcpWire
{
  public sealed partial class Mesh
  {
    const int EndRto = 1000, EndHelloMs = 2000, EndBulk = 2 << 20, EndControl = 4096, EndHeld = 8192;

    sealed class OutMsg { public uint Seq; public byte Svc, Vis; public byte[] Msg; public long SentAt; }

    sealed class Flow
    {
      public uint Next = 1;
      public readonly Queue<OutMsg> Q = new Queue<OutMsg>();
      public long Bytes, Progress;
      public int Try;
      public uint Want = 1;
      public readonly Dictionary<uint, OutMsg> Held = new Dictionary<uint, OutMsg>();
      public bool AckDue;

      public void Reset()
      {
        Want = 1; Held.Clear(); AckDue = false;
        uint n = 1;
        foreach (OutMsg m in Q) { m.Seq = n++; m.SentAt = 0; }
        Next = n;
      }
    }

    sealed class End
    {
      public int Slot;
      public Crypto.Pair Pair;
      public long HelloAt = -100000, BadAt = -100000;
      public readonly Flow C = new Flow(), B = new Flow();
    }

    End EndOf(Card c)
    {
      if (c.End != null && c.End.Pair.His == c.Pid) return c.End;
      if (id == null || c.Key.Length == 0 || c.Slot == me) return null;
      End e = new End();
      e.Slot = c.Slot;
      e.Pair = new Crypto.Pair(id, c.Key);
      c.End = e;
      return e;
    }

    End EndOf(int slot)
    {
      Card c;
      return book.TryGetValue(slot, out c) ? EndOf(c) : null;
    }

    bool SendEnd(int slot, byte svc, byte[] msg, int off, int len, Cls cls)
    {
      End e = EndOf(slot);
      if (e == null) return false;
      List<Route> r = Routes(slot);
      if (r.Count == 0) return false;
      byte vis = svc == 0 ? (byte)0 : VisBits(visible[svc]);
      if (cls == Cls.Data)
      {
        if (!e.Pair.Ready) return false;
        byte[] box = Plain(e, (byte)'D', svc, 0, msg, off, len);
        bool ok = Hop1(r[0].Next, slot, TBox, vis, box, Cls.Data);
        if (r.Count > 1) ok |= Hop1(r[1].Next, slot, TBox, vis, box, Cls.Data);
        return ok;
      }
      Flow f = cls == Cls.Control ? e.C : e.B;
      if (cls == Cls.Bulk && f.Bytes + len > EndBulk) return false;
      if (cls == Cls.Control && f.Q.Count >= EndControl) return false;
      OutMsg m = new OutMsg();
      m.Seq = f.Next++; m.Svc = svc; m.Vis = vis;
      m.Msg = new byte[len];
      Buffer.BlockCopy(msg, off, m.Msg, 0, len);
      if (f.Q.Count == 0) f.Progress = loop.Now;
      f.Q.Enqueue(m);
      f.Bytes += len;
      if (e.Pair.Ready) Transmit(e, f, m, r, 0);
      return true;
    }

    bool SayEnd(int slot, string text)
    {
      byte[] b = System.Text.Encoding.UTF8.GetBytes(text);
      return SendEnd(slot, 0, b, 0, b.Length, Cls.Control);
    }

    byte[] Plain(End e, byte kind, byte svc, uint seq, byte[] msg, int off, int len)
    {
      byte[] p = new byte[6 + len];
      p[0] = kind; p[1] = svc; Bytes.W32(p, 2, seq);
      if (len > 0) Buffer.BlockCopy(msg, off, p, 6, len);
      return e.Pair.Seal(p, 0, p.Length);
    }

    void Transmit(End e, Flow f, OutMsg m, List<Route> r, int first)
    {
      Cls cls = f == e.C ? Cls.Control : Cls.Bulk;
      byte[] box = Plain(e, (byte)(f == e.C ? 'C' : 'B'), m.Svc, m.Seq, m.Msg, 0, m.Msg.Length);
      m.SentAt = loop.Now;
      Hop1(r[first % r.Count].Next, e.Slot, TBox, m.Vis, box, cls);
      if (cls == Cls.Control && r.Count > 1) Hop1(r[(first + 1) % r.Count].Next, e.Slot, TBox, m.Vis, box, cls);
    }

    bool Hop1(Peer next, int to, byte t, byte vis, byte[] body, Cls cls)
    {
      byte[] env = new byte[5 + body.Length];
      env[0] = t; env[1] = (byte)to; env[2] = (byte)me; env[3] = 0; env[4] = vis;
      Buffer.BlockCopy(body, 0, env, 5, body.Length);
      if (!next.Link.Send(env, cls)) return false;
      next.Out |= vis;
      return true;
    }

    void SendHello(End e)
    {
      List<Route> r = Routes(e.Slot);
      if (r.Count == 0) return;
      e.HelloAt = loop.Now;
      byte[] h = e.Pair.Hello;
      Hop1(r[0].Next, e.Slot, THello, 0, h, Cls.Control);
      if (r.Count > 1) Hop1(r[1].Next, e.Slot, THello, 0, h, Cls.Control);
    }

    void OnHelloMsg(Peer p, int from, byte[] m, int off, int len)
    {
      End e = EndOf(from);
      if (e == null) { NoteDrop(p); return; }
      byte[] h = new byte[len];
      Buffer.BlockCopy(m, off, h, 0, len);
      int r = e.Pair.Take(h);
      if (r < 0) { NoteDrop(p); return; }
      if (r == 1)
      {
        e.C.Reset(); e.B.Reset();
        SendHello(e);
        SayMe(from);
        List<Route> rt = Routes(from);
        if (rt.Count > 0) Pump(e, rt);
        Recompute();
        return;
      }
      if (loop.Now - e.HelloAt > 1000) SendHello(e);
    }

    void OnBox(Peer p, int from, byte[] m, int off, int len)
    {
      End e = EndOf(from);
      if (e == null) { NoteDrop(p); return; }
      bool repeat;
      byte[] b = e.Pair.Open(m, off, len, out repeat);
      if (b == null)
      {
        if (repeat) return;
        NoteDrop(p);
        if (loop.Now - e.BadAt > 1000 && loop.Now - e.HelloAt > 1000) { e.BadAt = loop.Now; SendHello(e); }
        return;
      }
      if (b.Length < 6) return;
      byte kind = b[0], svc = b[1];
      uint seq = Bytes.R32(b, 2);
      switch (kind)
      {
        case (byte)'D':
          if (svc != 0) Deliver(p, from, svc, b, 6, b.Length - 6);
          return;
        case (byte)'A':
          if (b.Length >= 14) { Acked(e.C, Bytes.R32(b, 6)); Acked(e.B, Bytes.R32(b, 10)); }
          return;
        case (byte)'C':
        case (byte)'B':
          Flow f = kind == 'C' ? e.C : e.B;
          f.AckDue = true;
          if (seq - f.Want >= 0x80000000u) return;
          OutMsg x = new OutMsg();
          x.Svc = svc; x.Msg = b; x.Seq = seq;
          if (seq != f.Want)
          {
            if (f.Held.Count < EndHeld) f.Held[seq] = x;
            return;
          }
          f.Want++;
          Hand(p, from, x);
          OutMsg next;
          while (f.Held.TryGetValue(f.Want, out next)) { f.Held.Remove(f.Want); f.Want++; Hand(p, from, next); }
          return;
      }
    }

    void Hand(Peer p, int from, OutMsg x)
    {
      if (x.Svc == 0) OnEndText(from, x.Msg, 6, x.Msg.Length - 6);
      else Deliver(p, from, x.Svc, x.Msg, 6, x.Msg.Length - 6);
    }

    void Acked(Flow f, uint upto)
    {
      bool any = false;
      while (f.Q.Count > 0 && upto - f.Q.Peek().Seq < 0x80000000u)
      {
        OutMsg m = f.Q.Dequeue();
        f.Bytes -= m.Msg.Length;
        any = true;
      }
      if (any) { f.Progress = loop.Now; f.Try = 0; }
    }

    internal bool Forge(int to, int fakeFrom, byte hops, byte svc, byte[] msg)
    {
      End e = EndOf(to);
      Peer d;
      if (e == null || !e.Pair.Ready || !nbr.TryGetValue(to, out d)) return false;
      byte[] box = Plain(e, (byte)'D', svc, 0, msg, 0, msg.Length);
      byte[] env = new byte[5 + box.Length];
      env[0] = TBox; env[1] = (byte)to; env[2] = (byte)fakeFrom; env[3] = hops; env[4] = 2;
      Buffer.BlockCopy(box, 0, env, 5, box.Length);
      return d.Link.Send(env, Cls.Data);
    }

    void TickEnds(long now)
    {
      foreach (Card c in book.Values)
      {
        End e = c.End;
        if (c.Slot == me) continue;
        if (e == null)
        {
          if (!nbr.ContainsKey(c.Slot) && !Reachable(c.Slot)) continue;
          e = EndOf(c);
          if (e == null) continue;
        }
        List<Route> r = null;
        if (!e.Pair.Ready)
        {
          if (now - e.HelloAt >= EndHelloMs) { r = Routes(c.Slot); if (r.Count > 0) SendHello(e); }
          continue;
        }
        if (e.C.AckDue || e.B.AckDue)
        {
          r = r ?? Routes(c.Slot);
          if (r.Count > 0)
          {
            byte[] a = new byte[8];
            Bytes.W32(a, 0, e.C.Want - 1); Bytes.W32(a, 4, e.B.Want - 1);
            byte[] box = Plain(e, (byte)'A', 0, 0, a, 0, 8);
            Hop1(r[0].Next, c.Slot, TBox, 0, box, Cls.Control);
            if (r.Count > 1) Hop1(r[1].Next, c.Slot, TBox, 0, box, Cls.Control);
          }
          e.C.AckDue = false; e.B.AckDue = false;
        }
        if (e.C.Q.Count == 0 && e.B.Q.Count == 0) continue;
        r = r ?? Routes(c.Slot);
        if (r.Count == 0) continue;
        Pump(e, r);
        Stall(e, e.C, r, now);
        Stall(e, e.B, r, now);
      }
    }

    void Pump(End e, List<Route> r)
    {
      foreach (OutMsg m in e.C.Q) if (m.SentAt == 0) Transmit(e, e.C, m, r, 0);
      foreach (OutMsg m in e.B.Q) if (m.SentAt == 0) Transmit(e, e.B, m, r, 0);
    }

    void Stall(End e, Flow f, List<Route> r, long now)
    {
      if (f.Q.Count == 0) return;
      OutMsg head = f.Q.Peek();
      if (head.SentAt == 0 || now - head.SentAt < EndRto || now - f.Progress < EndRto) return;
      f.Try++;
      f.Progress = now;
      foreach (OutMsg m in f.Q) if (m.SentAt != 0) Transmit(e, f, m, r, f.Try);
    }
  }
}
