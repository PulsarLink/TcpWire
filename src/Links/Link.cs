using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace TcpWire
{
  public enum Cls { Control, Data, Bulk }

  public struct LinkOpts
  {
    public const int MaxLanes = 4, MaxUdp = 1;
    public int Lanes;
    public int Udp;
    public int Step;
    public int Rto;

    public static LinkOpts Default { get { LinkOpts o; o.Lanes = 2; o.Udp = 1; o.Step = 50; o.Rto = 150; return o; } }

    public LinkOpts Clean()
    {
      LinkOpts o = this;
      o.Lanes = Math.Max(1, Math.Min(MaxLanes, o.Lanes));
      o.Udp = Math.Max(0, Math.Min(MaxUdp, o.Udp));
      o.Step = o.Step <= 0 ? 0 : Math.Max(10, Math.Min(2000, o.Step));
      o.Rto = Math.Max(30, Math.Min(5000, o.Rto));
      return o;
    }
  }

  public struct LinkSecond
  {
    public bool LossIn;
    public int OutGap;
    public byte OutBits;
    public byte In, Out;
    public long BytesIn, BytesOut;
    public Loss Loss;
  }

  public struct Loss
  {
    public long Ti, TiBad, To, ToBad, Ui, UiBad, Uo, UoBad;

    public void Add(Loss x)
    {
      Ti += x.Ti; TiBad += x.TiBad; To += x.To; ToBad += x.ToBad;
      Ui += x.Ui; UiBad += x.UiBad; Uo += x.Uo; UoBad += x.UoBad;
    }
  }

  public struct LaneStats
  {
    public int Rtt;
    public bool Stalled;
    public long Retrans, Timeouts;
  }

  public struct LinkStats
  {
    public int Rtt, RttMin;
    public int QueueMs;
    public int Lane;
    public long Sent, Received, Resent, Copies, Late, Stale, Dropped;
    public LinkOpts Opts;
    public LaneStats[] Lanes;
    public int UdpRtt;
    public bool UdpUp;
    public long UdpSent, UdpGot;
    public Loss Loss;
    public IPAddress Remote, Local;
  }

  public interface ILinkOwner
  {
    void Received(Links.Link link, byte[] msg, Cls cls);
    void Down(Links.Link link, string why);
    void Second(Links.Link link, LinkSecond s);
  }

  public sealed partial class Links
  {
    const byte T_ACK = 1, T_PING = 2, T_PONG = 3, T_CTRL = 4, T_DATA = 5, T_BULK = 6;
    public const int MaxMessage = 65000;
    public const int BulkMax = 4 << 20;
    const int MaxPending = 60000, MaxHeld = 8192;

    sealed class Pend { public byte[] F; public long Born, NextCopy; public int On; public bool Data, Bulk, Urgent; }

    sealed class Entry { public uint Seq; public long Idx, Born; public bool Urgent, Data, Done; }

    internal sealed class UdpLane
    {
      public const int Window = 65536, MaxFrame = 1400, LiveMs = 3000;
      public UdpPort Port;
      public bool Own;
      public Listener From;
      public IPEndPoint To;
      public Crypto.Packet Tx, Rx;
      public byte[] Head;
      public ulong TxN, High;
      public readonly bool[] Seen = new bool[Window];
      public uint Got, Late;
      public long LastRecv = -100000;
      public int Rtt = -1;
    }

    public sealed class Link
    {
      readonly Links links;
      readonly int n;
      readonly Lane[] lanes;
      readonly List<uint>[] acks;
      ILinkOwner owner;
      List<InFrame> early = new List<InFrame>();
      bool dead, downSent;
      string downWhy;
      int step, rto;
      internal volatile int StaleMs;

      public readonly int Kind;
      public readonly bool ServerSide;
      public readonly IPAddress Remote, Local;
      public object Tag;
      internal readonly ulong Sid;

      readonly int U;
      UdpLane udp;

      uint nextSeq = 1, nextCtrl = 1, nextBulk = 1;
      long bulkBytes;
      int primary;
      readonly Dictionary<uint, Pend> pend = new Dictionary<uint, Pend>();
      readonly Queue<uint> copyQ = new Queue<uint>();
      readonly Queue<Entry>[] order;
      readonly Dictionary<uint, Entry>[] onLane;
      readonly long[] enq, waiting, lastAck;
      readonly bool[] stalled;
      long sent, resent, copies, dropped, stale;

      uint high;
      readonly bool[] seen = new bool[65536];
      uint wantCtrl = 1, wantBulk = 1;
      readonly Dictionary<uint, byte[]> held = new Dictionary<uint, byte[]>(), heldBulk = new Dictionary<uint, byte[]>();
      int curMin = int.MaxValue, prevMin = int.MaxValue, lateNow;
      long winStart, lateTotal, recvd, lastRecv, lastPing, lastData;
      readonly byte[] bind;

      uint highT, tcpGot, tcpBad;
      readonly bool[] seenT = new bool[65536];
      uint pTcpGot, pTcpBad, pUdpExp, pUdpBad, pUdpSent, pUdpSentPrev;
      Loss lossLast, lossAll;

      uint myShifts, peerShifts;
      readonly long[] pingAt = new long[64];
      readonly int[] rttLane;
      int rttMin, rttN;
      readonly int[] rtts = new int[8];
      ulong lossHist;
      int peerGap;
      byte peerBits, nowIn, nowOut;
      long udpTx, udpRx;

      bool kernel = true;
      readonly long[] kRetrans, kTimeouts;

      internal Link(Links links, int kind, bool serverSide, IPAddress remote, IPAddress local, Wire[] w, LinkOpts opts, ulong sid)
      {
        bind = w[0].Bind;
        this.links = links; Kind = kind; ServerSide = serverSide; Remote = remote; Local = local; Sid = sid;
        n = w.Length;
        U = n;
        lanes = new Lane[n]; acks = new List<uint>[n + 1]; order = new Queue<Entry>[n]; onLane = new Dictionary<uint, Entry>[n];
        acks[U] = new List<uint>();
        enq = new long[n]; waiting = new long[n]; lastAck = new long[n]; stalled = new bool[n];
        rttLane = new int[n]; kRetrans = new long[n]; kTimeouts = new long[n];
        long now = links.loop.Now;
        lastRecv = lastPing = lastData = winStart = now;
        for (int i = 0; i < n; i++)
        {
          Lane l = new Lane();
          l.Link = this; l.Idx = i; l.Sock = w[i].Sock; l.Tx = w[i].Tx; l.Rx = w[i].Rx;
          l.Out = new Outbox<byte[]>(links.loop, 20000, 32 << 20);
          lanes[i] = l;
          acks[i] = new List<uint>(); order[i] = new Queue<Entry>(); onLane[i] = new Dictionary<uint, Entry>();
          rttLane[i] = -1; kRetrans[i] = -1; kTimeouts[i] = -1;
        }
        Set(opts);
      }

      internal int LaneCount { get { return n; } }
      internal Lane LaneAt(int i) { return lanes[i]; }

      internal void AttachUdp(UdpLane u) { udp = u; }

      bool UdpLive(long now) { return udp != null && udp.To != null && now - udp.LastRecv <= UdpLane.LiveMs; }

      public bool Up { get { return !dead; } }
      public string DownWhy { get { return downWhy; } }

      public byte[] Binding { get { return (byte[])bind.Clone(); } }

      public int IdleMs { get { return (int)Math.Min(int.MaxValue, links.loop.Now - lastRecv); } }

      public LinkOpts Opts { get { LinkOpts o; o.Lanes = n; o.Udp = udp != null ? 1 : 0; o.Step = step; o.Rto = rto; return o; } }

      public void Set(LinkOpts o)
      {
        o.Lanes = n; o.Udp = udp != null ? 1 : 0;
        o = o.Clean();
        step = o.Step; rto = o.Rto;
        UpdateStale();
      }

      internal void UpdateStale() { StaleMs = Math.Max(links.staleWant, 2 * rto); }

      public void Start(ILinkOwner o)
      {
        if (owner != null) throw new InvalidOperationException("Start вызывается один раз");
        owner = o;
        List<InFrame> e = early;
        early = null;
        foreach (InFrame x in e) OnFrame(x.Lane, x.F);
        if (dead) RaiseDown();
      }

      public bool Send(byte[] msg, Cls cls) { return Send(msg, 0, msg.Length, cls); }

      public bool Send(byte[] msg, int off, int len, Cls cls)
      {
        if (dead || len > MaxMessage) return false;
        long now = links.loop.Now;
        if (cls == Cls.Data && (pend.Count >= MaxPending || lanes[Best(0, true)].Out.OldestAge(now) > StaleMs)) { dropped++; return false; }
        if (cls == Cls.Bulk && (pend.Count >= MaxPending || bulkBytes + len > BulkMax)) return false;
        if (cls == Cls.Control && pend.Count >= MaxPending) { Close("очередь управления переполнена"); return false; }
        if (!Track(cls == Cls.Data ? T_DATA : cls == Cls.Bulk ? T_BULK : T_CTRL, now, msg, off, len, -1)) return false;
        nowOut |= (byte)(cls == Cls.Control ? 1 : 2);
        return true;
      }

      public int BulkRoom { get { return dead ? 0 : (int)Math.Max(0, BulkMax - bulkBytes); } }

      bool Track(byte type, long now, byte[] body, int off, int len, int lane)
      {
        bool data = type == T_DATA, bulk = type == T_BULK;
        int head = type == T_CTRL || bulk ? 13 : 9;
        byte[] f = new byte[2 + head + len];
        uint seq = nextSeq;
        Bytes.W16(f, 0, head + len); f[2] = type; Bytes.W32(f, 3, seq); Bytes.W32(f, 7, (uint)now);
        if (type == T_CTRL) Bytes.W32(f, 11, nextCtrl);
        if (bulk) Bytes.W32(f, 11, nextBulk);
        if (len > 0) Buffer.BlockCopy(body, off, f, 2 + head, len);
        Pend p = new Pend();
        p.F = f; p.Born = now; p.Data = data; p.Bulk = bulk; p.Urgent = !data && !bulk;
        if (!Put(lane >= 0 ? lane : Best(0, true), seq, p))
        {
          if (data) { dropped++; return false; }
          if (bulk || lane >= 0) return false;
          Close("очередь отправки переполнена");
          return false;
        }
        nextSeq++;
        if (type == T_CTRL) nextCtrl++;
        if (bulk) { nextBulk++; bulkBytes += f.Length; }
        pend[seq] = p;
        sent++;
        if (lane < 0 && !bulk && step > 0 && n > 1) { p.NextCopy = now + step; copyQ.Enqueue(seq); }
        if (lane < 0 && !bulk && f.Length - 2 <= UdpLane.MaxFrame && UdpLive(now)) SendUdp(f);
        return true;
      }

      void UdpFrame(byte type, long now, byte[] body, int off, int len)
      {
        byte[] f = new byte[2 + 9 + len];
        Bytes.W16(f, 0, 9 + len); f[2] = type; Bytes.W32(f, 3, nextSeq++); Bytes.W32(f, 7, (uint)now);
        if (len > 0) Buffer.BlockCopy(body, off, f, 11, len);
        SendUdp(f);
      }

      void SendUdp(byte[] f)
      {
        if (udp == null || udp.To == null || udp.Port.Closed) return;
        byte[] d = udp.Tx.Seal(udp.Head, ++udp.TxN, f, 2, f.Length - 2);
        udp.Port.SendTo(d, 0, d.Length, udp.To);
        udpTx += d.Length;
      }

      internal void OnDatagram(byte[] d, IPEndPoint from)
      {
        if (dead || udp == null) return;
        ulong k;
        byte[] m = udp.Rx.Open(d, 8, out k);
        if (m == null || m.Length < 1 || !UdpAccept(k)) return;
        if (ServerSide && k == udp.High) udp.To = from;
        udp.Got++;
        udp.LastRecv = links.loop.Now;
        udpRx += d.Length;
        OnFrame(U, m);
      }

      bool UdpAccept(ulong k)
      {
        bool[] seen = udp.Seen;
        const int W = UdpLane.Window;
        if (k > udp.High)
        {
          if (k - udp.High >= W) Array.Clear(seen, 0, W);
          else for (ulong i = udp.High + 1; i < k; i++) seen[i % W] = false;
          seen[k % W] = true;
          udp.High = k;
          return true;
        }
        if (udp.High - k >= W || seen[k % W]) return false;
        seen[k % W] = true;
        return true;
      }

      bool Put(int l, uint seq, Pend p)
      {
        if (!lanes[l].Out.Put(p.F, p.F.Length, p.Urgent)) return false;
        Entry e = new Entry();
        e.Seq = seq; e.Urgent = p.Urgent; e.Data = p.Data; e.Born = p.Born; e.Idx = p.Urgent ? -1 : enq[l]++;
        order[l].Enqueue(e);
        onLane[l][seq] = e;
        p.On |= 1 << l;
        return true;
      }

      int Best(int exclude, bool any)
      {
        if ((exclude & (1 << primary)) == 0 && !stalled[primary]) return primary;
        int best = -1;
        for (int l = 0; l < n; l++)
        {
          if ((exclude & (1 << l)) != 0 || stalled[l]) continue;
          if (best < 0 || Rank(l) < Rank(best)) best = l;
        }
        if (best >= 0 || !any) return best;
        if ((exclude & (1 << primary)) == 0) return primary;
        for (int l = 0; l < n; l++) if ((exclude & (1 << l)) == 0) return l;
        return -1;
      }

      int Rank(int l) { return rttLane[l] < 0 ? 100000 : rttLane[l]; }

      bool Queued(uint seq, int on)
      {
        for (int l = 0; l < n; l++)
        {
          Entry e;
          if ((on & (1 << l)) != 0 && onLane[l].TryGetValue(seq, out e) && !e.Urgent && e.Idx >= lanes[l].Out.Taken) return true;
        }
        return false;
      }

      void Forget(uint seq)
      {
        Pend p;
        if (!pend.TryGetValue(seq, out p)) return;
        pend.Remove(seq);
        if (p.Bulk) bulkBytes -= p.F.Length;
      }

      void Copies(long now)
      {
        while (copyQ.Count > 0 && !dead)
        {
          uint seq = copyQ.Peek();
          Pend p;
          if (!pend.TryGetValue(seq, out p)) { copyQ.Dequeue(); continue; }
          if (p.NextCopy > now) break;
          copyQ.Dequeue();
          if (p.Data && now - p.Born > StaleMs) continue;
          if (Queued(seq, p.On)) { p.NextCopy = now + step; copyQ.Enqueue(seq); continue; }
          int l = Idle(p.On);
          if (l == -2) { p.NextCopy = now + step; copyQ.Enqueue(seq); continue; }
          if (l < 0 || !Put(l, seq, p)) continue;
          copies++;
          if (Best(p.On, false) >= 0) { p.NextCopy = now + step; copyQ.Enqueue(seq); }
        }
      }

      int Idle(int exclude)
      {
        int best = -1;
        bool busy = false;
        for (int l = 0; l < n; l++)
        {
          if ((exclude & (1 << l)) != 0 || stalled[l]) continue;
          if (lanes[l].Out.Count > 0) { busy = true; continue; }
          if (best < 0 || Rank(l) < Rank(best)) best = l;
        }
        return best >= 0 ? best : busy ? -2 : -1;
      }

      void Acked(uint seq, int lane, long now)
      {
        lastAck[lane] = now;
        stalled[lane] = false;
        Entry e;
        if (onLane[lane].TryGetValue(seq, out e))
        {
          if (e.Urgent) e.Done = true;
          else
          {
            Queue<Entry> q = order[lane];
            while (q.Count > 0)
            {
              Entry h = q.Dequeue();
              onLane[lane].Remove(h.Seq);
              Forget(h.Seq);
              if (h == e) break;
            }
          }
        }
        Forget(seq);
      }

      void CheckLanes(long now)
      {
        int limit = rto + rttMin, staleMs = StaleMs;
        for (int l = 0; l < n && !dead; l++)
        {
          Queue<Entry> q = order[l];
          Entry head = null;
          while (q.Count > 0)
          {
            Entry h = q.Peek();
            if (h.Done || (h.Data && now - h.Born > staleMs))
            {
              q.Dequeue();
              onLane[l].Remove(h.Seq);
              if (!h.Done && pend.ContainsKey(h.Seq)) { Forget(h.Seq); stale++; }
              continue;
            }
            head = h;
            break;
          }
          if (head == null || stalled[l]) { waiting[l] = 0; continue; }
          if (!head.Urgent && head.Idx >= lanes[l].Out.Taken) { waiting[l] = 0; continue; }
          if (waiting[l] == 0) waiting[l] = now;
          if (now - Math.Max(waiting[l], lastAck[l]) >= limit) Stall(l, now);
        }
      }

      void Stall(int l, long now)
      {
        stalled[l] = true;
        waiting[l] = 0;
        int live = 0, staleMs = StaleMs;
        for (int i = 0; i < n; i++) if (!stalled[i]) live |= 1 << i;
        foreach (Entry e in order[l])
        {
          Pend p;
          if (e.Done || !pend.TryGetValue(e.Seq, out p)) continue;
          if (p.Data && now - p.Born > staleMs) { Forget(e.Seq); stale++; continue; }
          if ((p.On & live) != 0) continue;
          int to = Best(p.On, true);
          if (to < 0) continue;
          if (Put(to, e.Seq, p)) { resent++; continue; }
          if (!p.Data) { Close("очередь отправки переполнена"); return; }
          dropped++;
        }
        order[l].Clear();
        onLane[l].Clear();
        if (primary == l) { int b = Best(0, false); if (b >= 0) primary = b; }
      }

      void FlushAcks()
      {
        for (int li = 0; li <= n; li++)
        {
          List<uint> a = acks[li];
          int k0 = a.Count, per = li == U ? (UdpLane.MaxFrame - 1) / 4 : 2048;
          for (int at = 0; at < k0; at += per)
          {
            int k = Math.Min(per, k0 - at);
            byte[] f = new byte[3 + 4 * k];
            Bytes.W16(f, 0, 1 + 4 * k); f[2] = T_ACK;
            for (int i = 0; i < k; i++) Bytes.W32(f, 3 + 4 * i, a[at + i]);
            if (li == U) SendUdp(f);
            else lanes[li].Out.Put(f, f.Length, true);
          }
          a.Clear();
        }
      }

      bool AcceptT(uint seq)
      {
        if (seq > highT)
        {
          if (seq - highT >= 65536) Array.Clear(seenT, 0, seenT.Length);
          else for (uint i = highT + 1; i < seq; i++) seenT[i & 0xFFFF] = false;
          seenT[seq & 0xFFFF] = true;
          highT = seq;
          return true;
        }
        if (highT - seq >= 65536 || seenT[seq & 0xFFFF]) return false;
        seenT[seq & 0xFFFF] = true;
        return true;
      }

      bool Accept(uint seq)
      {
        if (seq > high)
        {
          if (seq - high >= 65536) Array.Clear(seen, 0, seen.Length);
          else for (uint i = high + 1; i < seq; i++) seen[i & 0xFFFF] = false;
          seen[seq & 0xFFFF] = true;
          high = seq;
          return true;
        }
        if (high - seq >= 65536 || seen[seq & 0xFFFF]) return false;
        seen[seq & 0xFFFF] = true;
        return true;
      }

      int Lateness(uint ts, long now)
      {
        int d = unchecked((int)((uint)now - ts));
        if (now - winStart > 60000) { prevMin = curMin; curMin = int.MaxValue; winStart = now; }
        if (d < curMin) curMin = d;
        lastData = now;
        return d - Math.Min(curMin, prevMin);
      }

      internal void OnFrame(int lane, byte[] f)
      {
        if (dead) return;
        if (owner == null)
        {
          if (early.Count < 256) { InFrame x; x.Link = this; x.Lane = lane; x.F = f; early.Add(x); }
          return;
        }
        long now = links.loop.Now;
        lastRecv = now;
        byte type = f[0];
        bool viaUdp = lane == U;
        if (type == T_ACK)
        {
          for (int i = 1; i + 4 <= f.Length; i += 4) { if (viaUdp) Forget(Bytes.R32(f, i)); else Acked(Bytes.R32(f, i), lane, now); }
          return;
        }
        if (f.Length < 9) return;
        uint seq = Bytes.R32(f, 1);
        if (!viaUdp || (type != T_PING && type != T_PONG)) acks[lane].Add(seq);
        int extra = Lateness(Bytes.R32(f, 5), now);
        if (viaUdp) { if (extra > rto) udp.Late++; }
        else if (AcceptT(seq)) { tcpGot++; if (extra > rto) tcpBad++; }
        if (!Accept(seq)) return;
        if (extra > rto)
        {
          lateNow++; lateTotal++;
          if (!viaUdp && !stalled[lane]) primary = lane;
        }
        recvd++;
        int len = f.Length - 9;
        switch (type)
        {
          case T_PING:
            if (len >= 5)
            {
              OnPing(f, 9, len);
              if (viaUdp) UdpFrame(T_PONG, now, f, 9, 4);
              else Track(T_PONG, now, f, 9, 4, lane);
            }
            return;
          case T_PONG:
            if (len >= 4) OnPong(Bytes.R32(f, 9), now, lane);
            return;
          case T_DATA:
            nowIn |= 2;
            if (extra > StaleMs) { stale++; return; }
            owner.Received(this, Slice(f, 9, len), Cls.Data);
            return;
          case T_CTRL:
            if (len < 4) return;
            nowIn |= 1;
            uint c = Bytes.R32(f, 9);
            byte[] m = Slice(f, 13, len - 4);
            if (c == wantCtrl)
            {
              wantCtrl++;
              owner.Received(this, m, Cls.Control);
              byte[] next;
              while (!dead && held.TryGetValue(wantCtrl, out next)) { held.Remove(wantCtrl); wantCtrl++; owner.Received(this, next, Cls.Control); }
            }
            else if (c - wantCtrl < 0x80000000u)
            {
              if (held.Count >= MaxHeld) { Close("порядок служебных кадров нарушен"); return; }
              held[c] = m;
            }
            return;
          case T_BULK:
            if (len < 4) return;
            nowIn |= 2;
            uint b = Bytes.R32(f, 9);
            byte[] bm = Slice(f, 13, len - 4);
            if (b == wantBulk)
            {
              wantBulk++;
              owner.Received(this, bm, Cls.Bulk);
              byte[] next;
              while (!dead && heldBulk.TryGetValue(wantBulk, out next)) { heldBulk.Remove(wantBulk); wantBulk++; owner.Received(this, next, Cls.Bulk); }
            }
            else if (b - wantBulk < 0x80000000u)
            {
              if (heldBulk.Count >= MaxHeld) { Close("порядок потока нарушен"); return; }
              heldBulk[b] = bm;
            }
            return;
        }
      }

      static byte[] Slice(byte[] f, int off, int len)
      {
        byte[] m = new byte[len];
        Buffer.BlockCopy(f, off, m, 0, len);
        return m;
      }

      void OnPing(byte[] f, int off, int len)
      {
        uint seq = Bytes.R32(f, off);
        uint gap = seq - peerShifts;
        if (gap >= 0x80000000u) return;
        peerShifts = seq;
        peerGap = (int)Math.Min(64u, (uint)peerGap + gap);
        peerBits = f[off + 4];
        if (len < 25) return;
        pTcpGot = Bytes.R32(f, off + 5); pTcpBad = Bytes.R32(f, off + 9);
        pUdpExp = Bytes.R32(f, off + 13); pUdpBad = Bytes.R32(f, off + 17);
        pUdpSent = Bytes.R32(f, off + 21);
      }

      void OnPong(uint seq, long now, int lane)
      {
        if (myShifts - seq >= 64) return;
        int r = (int)(now - pingAt[seq & 63]);
        if (lane == U) { udp.Rtt = r; return; }
        rttLane[lane] = r;
        rtts[rttN++ & 7] = r;
        int m = int.MaxValue;
        for (int i = 0; i < Math.Min(rttN, 8); i++) m = Math.Min(m, rtts[i]);
        rttMin = m;
      }

      int Rtt
      {
        get
        {
          if (rttLane[primary] >= 0) return rttLane[primary];
          int r = -1;
          for (int l = 0; l < n; l++) if (rttLane[l] >= 0 && (r < 0 || rttLane[l] < r)) r = rttLane[l];
          return r;
        }
      }

      void Second(long now)
      {
        lastPing = now;
        bool lost = lateNow > 0 || now - lastData > 1000 + rto;
        lateNow = 0;
        lossHist = (lossHist << 1) | (lost ? 1UL : 0UL);
        LinkSecond s;
        s.LossIn = lost; s.OutGap = peerGap; s.OutBits = peerBits; s.In = nowIn; s.Out = nowOut;
        s.BytesIn = udpRx; s.BytesOut = udpTx; udpRx = 0; udpTx = 0;
        for (int l = 0; l < n; l++) { s.BytesIn += Interlocked.Exchange(ref lanes[l].RxBytes, 0); s.BytesOut += Interlocked.Exchange(ref lanes[l].TxBytes, 0); }
        uint uExp, uBad;
        s.Loss = LossStep(out uExp, out uBad);
        peerGap = 0; nowIn = 0; nowOut = 0;
        myShifts++;
        pingAt[myShifts & 63] = now;
        byte[] b = new byte[25];
        Bytes.W32(b, 0, myShifts); b[4] = (byte)lossHist;
        Bytes.W32(b, 5, tcpGot); Bytes.W32(b, 9, tcpBad); Bytes.W32(b, 13, uExp); Bytes.W32(b, 17, uBad);
        Bytes.W32(b, 21, udp != null ? (uint)udp.TxN : 0);
        for (int l = 0; l < n && !dead; l++) Track(T_PING, now, b, 0, b.Length, l);
        if (!dead && udp != null && udp.To != null) UdpFrame(T_PING, now, b, 0, b.Length);
        if (stalled[primary]) { int best = Best(0, false); if (best >= 0) primary = best; }
        Kernel();
        if (!dead) owner.Second(this, s);
      }

      Loss LossStep(out uint uExp, out uint uBad)
      {
        uExp = 0; uBad = 0;
        if (udp != null)
        {
          uExp = Math.Max((uint)udp.High, pUdpSentPrev);
          uBad = uExp - udp.Got + udp.Late;
        }
        pUdpSentPrev = pUdpSent;
        Loss now;
        now.Ti = tcpGot; now.TiBad = tcpBad; now.To = pTcpGot; now.ToBad = pTcpBad;
        now.Ui = uExp; now.UiBad = uBad; now.Uo = pUdpExp; now.UoBad = pUdpBad;
        Loss d;
        d.Ti = Step(now.Ti, ref lossLast.Ti); d.TiBad = Step(now.TiBad, ref lossLast.TiBad);
        d.To = Step(now.To, ref lossLast.To); d.ToBad = Step(now.ToBad, ref lossLast.ToBad);
        d.Ui = Step(now.Ui, ref lossLast.Ui); d.UiBad = Step(now.UiBad, ref lossLast.UiBad);
        d.Uo = Step(now.Uo, ref lossLast.Uo); d.UoBad = Step(now.UoBad, ref lossLast.UoBad);
        d.TiBad = Math.Min(d.TiBad, d.Ti); d.ToBad = Math.Min(d.ToBad, d.To);
        d.UiBad = Math.Min(d.UiBad, d.Ui); d.UoBad = Math.Min(d.UoBad, d.Uo);
        lossAll.Add(d);
        return d;
      }

      static long Step(long now, ref long last)
      {
        long d = (uint)((uint)now - (uint)last);
        if (d >= 0x80000000L) return 0;
        last = now;
        return d;
      }

      void Kernel()
      {
        if (!kernel) return;
        for (int l = 0; l < n; l++)
        {
          if (TcpInfo(lanes[l].Sock, out kRetrans[l], out kTimeouts[l])) continue;
          kernel = false;
          for (int i = 0; i < n; i++) { kRetrans[i] = -1; kTimeouts[i] = -1; }
          return;
        }
      }

      internal void Tick(long now)
      {
        if (dead) return;
        if (owner != null)
        {
          FlushAcks();
          Copies(now);
          if (!dead) CheckLanes(now);
          if (!dead && now - lastPing >= 1000) Second(now);
        }
        if (!dead && now - lastRecv > 10000) Close("нет ответа 10 с");
      }

      public LinkStats Stats
      {
        get
        {
          long now = links.loop.Now;
          LinkStats s;
          s.Rtt = Rtt; s.RttMin = Rtt < 0 ? -1 : rttMin; s.Lane = primary;
          long q = 0;
          for (int l = 0; l < n; l++) q = Math.Max(q, lanes[l].Out.OldestAge(now));
          s.QueueMs = (int)q;
          s.Sent = sent; s.Received = recvd; s.Resent = resent; s.Copies = copies; s.Late = lateTotal; s.Stale = stale; s.Dropped = dropped;
          s.Opts = Opts;
          s.Lanes = new LaneStats[n];
          for (int l = 0; l < n; l++)
          {
            s.Lanes[l].Rtt = rttLane[l]; s.Lanes[l].Stalled = stalled[l];
            s.Lanes[l].Retrans = kRetrans[l]; s.Lanes[l].Timeouts = kTimeouts[l];
          }
          s.UdpRtt = udp != null ? udp.Rtt : -1;
          s.UdpUp = UdpLive(now);
          s.UdpSent = udp != null ? (long)udp.TxN : 0; s.UdpGot = udp != null ? udp.Got : 0;
          s.Loss = lossAll;
          s.Remote = Remote; s.Local = Local;
          return s;
        }
      }

      public void Close(string why)
      {
        if (dead) return;
        dead = true;
        downWhy = why;
        foreach (Lane l in lanes)
        {
          l.Out.Close();
          try { l.Sock.Close(); } catch { }
        }
        links.live.Remove(this);
        if (udp != null)
        {
          if (udp.Own) udp.Port.Close();
          else if (udp.From != null) { Link x; if (udp.From.BySid.TryGetValue(Sid, out x) && x == this) udp.From.BySid.Remove(Sid); }
        }
        pend.Clear(); copyQ.Clear(); held.Clear(); heldBulk.Clear(); bulkBytes = 0;
        for (int l = 0; l < n; l++) { order[l].Clear(); onLane[l].Clear(); }
        if (owner != null) RaiseDown();
      }

      internal void Fail(string why) { Close(why); }

      void RaiseDown()
      {
        if (downSent) return;
        downSent = true;
        owner.Down(this, downWhy);
      }
    }

    static bool TcpInfo(Socket s, out long retrans, out long timeouts)
    {
      retrans = -1; timeouts = -1;
      if (Environment.OSVersion.Platform != PlatformID.Win32NT) return false;
      try
      {
        byte[] o = new byte[88];
        if (s.IOControl(unchecked((int)0xD8000027), new byte[4], o) < 84) return false;
        retrans = BitConverter.ToUInt32(o, 68);
        timeouts = BitConverter.ToUInt32(o, 80);
        return true;
      }
      catch { return false; }
    }
  }
}
