using System;
using System.Collections.Generic;

namespace TcpWire
{
  public sealed class BarRow
  {
    public string Name = "";
    public char Color;
    public bool Mine;
    public ulong LossTo, LossFrom;
    public ulong DropTo, DropFrom;
    public ulong LiveTo, LiveFrom;
    public ulong SvcTo, SvcFrom;
    public string Pct = "";
    public string Speed = "";
    public double Bps = -1;
    public Loss Loss;
  }

  public sealed partial class Bars : IModule
  {
    public const int Width = 60;
    const long GhostMs = Width * 1000L, SilentMs = 2500, RedWaitMs = 2500;
    const byte Svc = 6;

    sealed class Marks
    {
      public ulong Ok, Lost;
      public bool OkNow, LostNow;

      public void Step(int g)
      {
        if (g <= 0) return;
        Ok = g >= 64 ? 0UL : Ok << g; Lost = g >= 64 ? 0UL : Lost << g;
        if (OkNow) Ok |= 1UL;
        if (LostNow) Lost |= 1UL;
        OkNow = false; LostNow = false;
      }
    }

    sealed class Hist
    {
      public string Key = "", Name = "";
      public int Slot;
      public Hop Hop;
      public long LastAt, GoneAt, StepAt;
      public ulong LossTo, LossFrom, SvcTo, LiveTo, SvcFrom, LiveFrom, DropTo, DropFrom;
      public bool DropToNow;
      public readonly Marks M = new Marks();
      public uint ToN, FromN;
      public readonly Loss[] Win = new Loss[Width];
      public int WinAt;
      public readonly long[] Rate = new long[SpeedSecs];
      public int RateN, RateAt;

      public void Bytes(long b) { RateAt = (RateAt + 1) % SpeedSecs; Rate[RateAt] = b; if (RateN < SpeedSecs) RateN++; }
      public double Speed { get { long s = 0; for (int i = 0; i < RateN; i++) s += Rate[(RateAt - i + SpeedSecs) % SpeedSecs]; return RateN == 0 ? 0 : (double)s / RateN; } }

      public Loss Loss { get { Loss s = new Loss(); foreach (Loss x in Win) s.Add(x); return s; } }
      public readonly LossView View = new LossView();

      public void Tick(bool loss, int to, int from, bool drop, long now)
      {
        LossFrom = (LossFrom << 1) | (loss ? 1UL : 0UL); FromN++;
        SvcTo = (SvcTo << 1) | (ulong)(to & 1); LiveTo = (LiveTo << 1) | (ulong)(to >> 1 & 1);
        SvcFrom = (SvcFrom << 1) | (ulong)(from & 1); LiveFrom = (LiveFrom << 1) | (ulong)(from >> 1 & 1);
        DropFrom = (DropFrom << 1) | (drop ? 1UL : 0UL);
        DropTo = (DropTo << 1) | (DropToNow ? 1UL : 0UL); DropToNow = false;
        M.Step(1);
        WinAt = (WinAt + 1) % Width; Win[WinAt] = new Loss();
        StepAt = now;
      }

      public void Peer(int gap, ulong bits)
      {
        LossTo = (gap >= 64 ? 0UL : LossTo << gap) | bits;
        ToN += (uint)gap;
      }
    }

    sealed class Bar
    {
      public ulong To, From, DropTo, DropFrom;
      public readonly Marks M = new Marks();
      public int SeqTo, SeqFrom;
      public bool Init;
      public string Name = "", Who = "";
      public long GoneAt, StepAt;
    }

    readonly Loop loop;
    readonly Mesh mesh;
    readonly Dictionary<string, Hist> hists = new Dictionary<string, Hist>();
    readonly Dictionary<int, Bar> bars = new Dictionary<int, Bar>();
    readonly List<int> tell = new List<int>();
    readonly List<Red> reds = new List<Red>();

    sealed class Red { public int Slot; public long From, To, At; }
    long lastSecond;

    public Bars(Loop loop, Mesh mesh)
    {
      this.loop = loop; this.mesh = mesh;
      mesh.Second += OnSecond;
      mesh.Drop += OnDrop;
      mesh.Changed += OnChanged;
      mesh.Service(Svc, OnBars, Visible.None);
      loop.Add(this);
    }

    static string KeyOf(Hop hop, int slot) { return (hop == Hop.Client ? "c:" : hop == Hop.Uplink ? "up:" : "d:") + slot; }

    void OnSecond(int slot, Hop hop, LinkSecond s, bool dropped)
    {
      string key = KeyOf(hop, slot), name = mesh.Name(slot);
      Hist h;
      if (!hists.TryGetValue(key, out h) || (h.GoneAt != 0 && h.Name != name)) { h = new Hist(); h.Key = key; hists[key] = h; }
      h.LastAt = loop.Now; h.GoneAt = 0; h.Name = name; h.Slot = slot; h.Hop = hop;
      h.Tick(s.LossIn, s.Out, s.In, dropped, loop.Now);
      h.Bytes(s.BytesIn + s.BytesOut);
      if (s.OutGap > 0) h.Peer(s.OutGap, s.OutBits);
      h.Win[h.WinAt].Add(s.Loss);
    }

    void OnDrop(int slot, Hop hop)
    {
      if (tell.Count < 256) tell.Add((slot << 8) | (hop == Hop.Uplink ? 'u' : hop == Hop.Client ? 'c' : 'd'));
    }

    public void Tick(long now)
    {
      if (tell.Count > 0)
      {
        foreach (int t in tell) mesh.SendTo(t >> 8, Svc, new byte[] { (byte)'D', (byte)(t & 255) }, Cls.Control);
        tell.Clear();
      }
      if (reds.Count > 0) Reds(now);
      if (now - lastSecond < 1000) return;
      lastSecond = now;
      List<string> dh = null;
      foreach (Hist h in hists.Values)
      {
        if (now - h.LastAt <= SilentMs) continue;
        if (h.GoneAt == 0) { h.GoneAt = now; h.RateN = 0; }
        h.Tick(false, 0, 0, false, now); h.Peer(1, 0);
        if (now - h.GoneAt >= GhostMs) { if (dh == null) dh = new List<string>(); dh.Add(h.Key); }
      }
      if (dh != null) foreach (string k in dh) hists.Remove(k);
      List<int> db = null;
      foreach (KeyValuePair<int, Bar> e in bars)
      {
        Bar b = e.Value;
        if (b.GoneAt == 0) continue;
        b.From <<= 1; b.To <<= 1; b.DropFrom <<= 1; b.DropTo <<= 1; b.M.Step(1); b.StepAt = now;
        b.SeqFrom = (b.SeqFrom + 1) & 255; b.SeqTo = (b.SeqTo + 1) & 255;
        if (now - b.GoneAt >= GhostMs) { if (db == null) db = new List<int>(); db.Add(e.Key); }
      }
      if (db != null) foreach (int k in db) bars.Remove(k);
      if (mesh.Role == Role.Hub) SendBars(now);
    }

    void SendBars(long now)
    {
      List<byte> b = new List<byte>();
      b.Add((byte)'B');
      foreach (Hist h in hists.Values)
      {
        if (h.Hop != Hop.Client || h.GoneAt != 0) continue;
        b.Add((byte)h.Slot); b.Add((byte)h.FromN); b.Add((byte)h.ToN);
        b.Add((byte)(((h.LossTo & 15) << 4) | (h.LossFrom & 15)));
        b.Add((byte)(((h.DropTo & 15) << 4) | (h.DropFrom & 15)));
      }
      if (b.Count > 1) mesh.SendTo(Mesh.All, Svc, b.ToArray(), Cls.Data);
    }

    bool OnBars(int from, byte[] f, int off, int n)
    {
      if (n < 1) return true;
      if (f[off] == 'D' && n >= 2)
      {
        int c = f[off + 1];
        Hop mine = c == 'u' ? Hop.Client : c == 'c' ? Hop.Uplink : Hop.Direct;
        Hist h;
        if ((c == 'u' || c == 'c' || c == 'd') && hists.TryGetValue(KeyOf(mine, from), out h) && h.GoneAt == 0) h.DropToNow = true;
        return true;
      }
      if (f[off] != 'B' || from != Mesh.Hub) return true;
      for (int i = 1; i + 5 <= n; i += 5)
      {
        int slot = f[off + i], sf = f[off + i + 1], st = f[off + i + 2], nib = f[off + i + 3], dn = f[off + i + 4];
        if (slot == mesh.Me) continue;
        Bar b;
        if (!bars.TryGetValue(slot, out b)) { b = new Bar(); bars[slot] = b; }
        int g = b.Init ? (sf - b.SeqFrom) & 255 : 64;
        if (g >= 128) g = 0;
        b.From = (g >= 64 ? 0UL : b.From << g) | (ulong)(nib & 15);
        b.DropFrom = (g >= 64 ? 0UL : b.DropFrom << g) | (ulong)(dn & 15);
        b.DropTo = (g >= 64 ? 0UL : b.DropTo << g) | (ulong)(dn >> 4);
        if (b.Init && g > 0) { b.M.Step(g); b.StepAt = loop.Now; }
        else if (!b.Init) b.StepAt = loop.Now;
        b.SeqFrom = sf;
        g = b.Init ? (st - b.SeqTo) & 255 : 64;
        if (g >= 128) g = 0;
        b.To = (g >= 64 ? 0UL : b.To << g) | (ulong)(nib >> 4); b.SeqTo = st;
        b.Init = true;
      }
      return true;
    }

    public void Mark(int slot, long from, long to, bool ok)
    {
      if (slot <= 0 || slot == mesh.Me || to < from) return;
      if (ok) { Put(slot, from, to, true); return; }
      if (reds.Count >= 64) return;
      Red r = new Red();
      r.Slot = slot; r.From = from; r.To = to; r.At = loop.Now + RedWaitMs;
      reds.Add(r);
    }

    void Reds(long now)
    {
      for (int i = reds.Count - 1; i >= 0; i--)
      {
        Red r = reds[i];
        if (now < r.At) continue;
        reds.RemoveAt(i);
        Put(r.Slot, r.From, r.To, false);
      }
    }

    void Put(int slot, long from, long to, bool ok)
    {
      if (!ok && YellowAny(slot, from)) return;
      Hist h = RowHist(slot);
      if (h != null)
      {
        if (ok) Paint(ref h.M.Ok, ref h.M.OkNow, from, to, h.StepAt);
        else Paint(ref h.M.Lost, ref h.M.LostNow, from, to, h.StepAt);
        return;
      }
      if (mesh.Role != Role.Spoke || slot == Mesh.Hub || !HubHere()) return;
      Bar b;
      if (!bars.TryGetValue(slot, out b))
      {
        bool live = false;
        foreach (Member m in mesh.Members) if (m.Slot == slot) live = true;
        if (!live) return;
        b = new Bar(); bars[slot] = b;
      }
      if (b.GoneAt != 0) return;
      if (ok) Paint(ref b.M.Ok, ref b.M.OkNow, from, to, b.StepAt);
      else Paint(ref b.M.Lost, ref b.M.LostNow, from, to, b.StepAt);
    }

    bool HubHere()
    {
      foreach (Member m in mesh.Members) if (m.Slot == Mesh.Hub) return true;
      return false;
    }

    bool YellowAny(int slot, long from)
    {
      Hist h;
      foreach (Hop hop in new Hop[] { Hop.Client, Hop.Uplink, Hop.Direct })
        if (hists.TryGetValue(KeyOf(hop, slot), out h) && Yellow(h.DropTo, h.DropToNow, from, h.StepAt)) return true;
      Bar b;
      return bars.TryGetValue(slot, out b) && Yellow(b.DropTo, false, from, b.StepAt);
    }

    Hist RowHist(int slot)
    {
      Hist h;
      string key = mesh.Role == Role.Hub ? KeyOf(Hop.Client, slot)
                 : mesh.Role != Role.Spoke ? null
                 : slot == Mesh.Hub ? KeyOf(Hop.Uplink, slot)
                 : mesh.Path(slot).Via == Via.Direct ? KeyOf(Hop.Direct, slot) : null;
      return key != null && hists.TryGetValue(key, out h) && h.GoneAt == 0 ? h : null;
    }

    static void Paint(ref ulong bits, ref bool now, long from, long to, long stepAt)
    {
      if (to >= stepAt) now = true;
      if (from >= stepAt) return;
      long hi = (stepAt - 1 - from) / 1000, lo = to >= stepAt ? 0 : (stepAt - 1 - to) / 1000;
      for (long i = lo; i <= hi && i < 64; i++) bits |= 1UL << (int)i;
    }

    static bool Yellow(ulong drop, bool now, long from, long stepAt)
    {
      if (now) return true;
      long hi = from >= stepAt ? 0 : (stepAt - 1 - from) / 1000 + 1;
      ulong m = hi >= 63 ? ~0UL : (1UL << (int)(hi + 1)) - 1;
      return (drop & m) != 0;
    }

    void OnChanged()
    {
      Dictionary<int, Member> live = new Dictionary<int, Member>();
      foreach (Member m in mesh.Members) live[m.Slot] = m;
      bool hub = live.ContainsKey(Mesh.Hub);
      List<int> del = null;
      foreach (KeyValuePair<int, Bar> e in bars)
      {
        Bar b = e.Value;
        if (e.Key == mesh.Me || !live.ContainsKey(e.Key) || mesh.Role != Role.Spoke || !hub) { if (b.GoneAt == 0) b.GoneAt = loop.Now; continue; }
        string who = mesh.Name(e.Key);
        if (b.GoneAt != 0 && b.Who.Length > 0 && b.Who != who) { if (del == null) del = new List<int>(); del.Add(e.Key); continue; }
        b.GoneAt = 0; b.Name = who; b.Who = who;
      }
      if (del != null) foreach (int k in del) bars.Remove(k);
    }

    public BarRow[] Rows() { return Rows(5); }

    public BarRow[] Rows(int room)
    {
      int rm = room;
      List<BarRow> rows = new List<BarRow>();
      List<Hist> hs = new List<Hist>(hists.Values);
      hs.Sort(delegate(Hist x, Hist y) { return x.Slot != y.Slot ? x.Slot - y.Slot : (x.GoneAt != 0 ? 1 : 0) - (y.GoneAt != 0 ? 1 : 0); });
      foreach (Hist h in hs)
      {
        if (h.Hop == Hop.Client) rows.Add(HistRow(h.GoneAt == 0 ? mesh.Name(h.Slot) : h.Name, 'c', h, rm));
        else if (h.Hop == Hop.Uplink) rows.Add(HistRow(h.GoneAt == 0 ? mesh.Name(Mesh.Hub) : h.Name, 'p', h, rm));
      }
      SortedSet<int> others = new SortedSet<int>();
      bool hub = mesh.Role == Role.Spoke && HubHere();
      if (hub) foreach (Member m in mesh.Members) if (m.Slot != Mesh.Hub && m.Slot != mesh.Me) others.Add(m.Slot);
      foreach (KeyValuePair<int, Bar> e in bars) if (e.Value.GoneAt != 0) others.Add(e.Key);
      foreach (Hist h in hs) if (h.Hop == Hop.Direct) others.Add(h.Slot);
      foreach (int slot in others)
      {
        Bar bar;
        Hist d;
        bars.TryGetValue(slot, out bar);
        hists.TryGetValue(KeyOf(Hop.Direct, slot), out d);
        bool live = bar == null || bar.GoneAt == 0;
        string nm = live ? mesh.Name(slot) : bar.Name;
        if (bar != null || hub)
        {
          BarRow r = new BarRow();
          r.Name = nm; r.Color = live && bar != null ? 'c' : live ? 'c' : 'r';
          if (bar != null)
          {
            r.LossTo = bar.To | bar.M.Lost; r.LossFrom = bar.From; r.DropTo = bar.DropTo; r.DropFrom = bar.DropFrom;
            r.SvcTo = bar.M.Ok;
          }
          rows.Add(r);
        }
        if (d == null) continue;
        string dn = d.GoneAt == 0 ? mesh.Name(slot) : d.Name;
        rows.Add(HistRow((dn.Length > 14 ? dn.Substring(0, 14) : dn) + "*", 'c', d, rm));
      }
      return rows.ToArray();
    }

    BarRow HistRow(string name, char col, Hist h, int room)
    {
      BarRow r = new BarRow();
      r.Name = name; r.Color = h.GoneAt == 0 ? col : 'r'; r.Mine = true;
      r.LossTo = h.LossTo | h.M.Lost; r.LossFrom = h.LossFrom; r.LiveTo = h.LiveTo; r.LiveFrom = h.LiveFrom;
      r.SvcTo = h.SvcTo | h.M.Ok; r.SvcFrom = h.SvcFrom; r.DropTo = h.DropTo; r.DropFrom = h.DropFrom;
      r.Loss = h.Loss;
      r.Pct = LossText(r.Loss, room, h.View, loop.Now);
      if (h.GoneAt == 0 && h.RateN > 0) { r.Bps = h.Speed; r.Speed = SpeedField(r.Bps, room, LossWidth(h.View, room)); }
      return r;
    }

    public void Status(Action<string> say) { }
    public void Shutdown() { }
  }
}
