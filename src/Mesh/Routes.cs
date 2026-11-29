using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public sealed partial class Mesh
  {
    const int NearMs = 3500, UnknownRtt = 500;

    struct Route { public Peer Next; public int Cost; }

    static int RttOf(Peer p) { return p.Rtt < 0 ? UnknownRtt : p.Rtt; }

    List<Route> Routes(int slot)
    {
      List<Route> l = new List<Route>();
      if (slot == me || slot < 1 || slot > MaxSlot) return l;
      long now = loop.Now;
      Peer d;
      if (nbr.TryGetValue(slot, out d) && d.Link.Up) { Route r; r.Next = d; r.Cost = RttOf(d); l.Add(r); }
      foreach (Peer p in nbr.Values)
      {
        int rtt;
        if (p.Slot == slot || !p.Link.Up || now - p.NearAt > NearMs || !p.Near.TryGetValue(slot, out rtt)) continue;
        Route r; r.Next = p; r.Cost = RttOf(p) + (rtt < 0 ? UnknownRtt : rtt);
        l.Add(r);
      }
      l.Sort(delegate(Route x, Route y)
      {
        bool dx = x.Next.Slot == slot, dy = y.Next.Slot == slot;
        if (dx != dy) return dx ? -1 : 1;
        return x.Cost - y.Cost;
      });
      return l;
    }

    bool Reachable(int slot) { return Routes(slot).Count > 0; }

    public PathInfo Path(int slot)
    {
      PathInfo p; p.Via = Via.None; p.Rtt = -1;
      if (role == Role.None) return p;
      List<Route> r = Routes(slot);
      if (r.Count == 0) return p;
      p.Via = r[0].Next.Slot == slot ? Via.Direct : Via.Relay;
      p.Rtt = r[0].Cost;
      return p;
    }

    void SendNb(Peer to)
    {
      StringBuilder sb = new StringBuilder("nb");
      foreach (Peer p in nbr.Values)
      {
        if (p == to || !p.Link.Up) continue;
        sb.Append('\t').Append(p.Slot).Append(',').Append(p.Rtt);
      }
      Near(to, sb.ToString());
    }

    void OnNb(Peer p, string[] a)
    {
      p.Near.Clear();
      p.NearAt = loop.Now;
      for (int i = 1; i < a.Length; i++)
      {
        int c = a[i].IndexOf(','), slot, rtt;
        if (c <= 0 || !int.TryParse(a[i].Substring(0, c), out slot) || !int.TryParse(a[i].Substring(c + 1), out rtt)) continue;
        if (slot >= 1 && slot <= MaxSlot && slot != p.Slot && p.Near.Count < 64) p.Near[slot] = rtt;
      }
    }

    void TickSecond(long now)
    {
      foreach (Peer p in peers) p.Rtt = p.Link.Stats.Rtt;
      foreach (Peer p in new List<Peer>(nbr.Values)) if (p.Link.Up) SendNb(p);
      if (role == Role.Spoke) TryBook(now);
      RefreshLocals(now);
    }
  }
}
