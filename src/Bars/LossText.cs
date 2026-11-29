using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public sealed partial class Bars
  {
    public const int DiffPct = 20, NarrowMs = 30000, MinFrames = 20;

    public sealed class LossView
    {
      public string Shown = "";
      public int Rank = -1;
      public long At;
    }

    struct Part { public string Short, Long; public long N, Bad; }

    static Part P(string sh, string lg, long n, long bad) { Part p; p.Short = sh; p.Long = lg; p.N = n; p.Bad = bad; return p; }

    static int Pct(long n, long bad) { return n < MinFrames ? -1 : (int)Math.Min(100, bad * 100 / n); }

    static bool Differ(int a, int b) { return a >= 0 && b >= 0 && Math.Abs(a - b) > DiffPct; }

    static List<Part> Parts(Loss l, string kind)
    {
      List<Part> r = new List<Part>();
      foreach (string k in kind.Split(','))
        switch (k)
        {
          case "A": r.Add(P("", "", l.Ti + l.To + l.Ui + l.Uo, l.TiBad + l.ToBad + l.UiBad + l.UoBad)); break;
          case "I": r.Add(P("i", "in", l.Ti + l.Ui, l.TiBad + l.UiBad)); break;
          case "O": r.Add(P("o", "out", l.To + l.Uo, l.ToBad + l.UoBad)); break;
          case "T": r.Add(P("T", "TCP", l.Ti + l.To, l.TiBad + l.ToBad)); break;
          case "U": r.Add(P("U", "UDP", l.Ui + l.Uo, l.UiBad + l.UoBad)); break;
          case "Ti": r.Add(P("Ti", "TCPin", l.Ti, l.TiBad)); break;
          case "To": r.Add(P("To", "TCPout", l.To, l.ToBad)); break;
          case "Ui": r.Add(P("Ui", "UDPin", l.Ui, l.UiBad)); break;
          case "Uo": r.Add(P("Uo", "UDPout", l.Uo, l.UoBad)); break;
        }
      return r;
    }

    static int RankOf(string kind) { return kind == "A" ? 0 : kind == "I,O" ? 1 : kind == "T,U" ? 2 : kind.Split(',').Length; }

    static string Wanted(Loss l)
    {
      int ti = Pct(l.Ti, l.TiBad), to = Pct(l.To, l.ToBad), ui = Pct(l.Ui, l.UiBad), uo = Pct(l.Uo, l.UoBad);
      int[] all = { ti, to, ui, uo };
      int lo = 101, hi = -1;
      foreach (int v in all) if (v >= 0) { lo = Math.Min(lo, v); hi = Math.Max(hi, v); }
      if (hi < 0 || hi - lo <= DiffPct) return "A";
      bool hasT = Pct(l.Ti + l.To, l.TiBad + l.ToBad) >= 0, hasU = Pct(l.Ui + l.Uo, l.UiBad + l.UoBad) >= 0;
      bool tDir = Differ(ti, to), uDir = Differ(ui, uo);
      if (hasT && hasU && !tDir && !uDir) return "T,U";
      bool hasI = Pct(l.Ti + l.Ui, l.TiBad + l.UiBad) >= 0, hasO = Pct(l.To + l.Uo, l.ToBad + l.UoBad) >= 0;
      if (hasI && hasO && !Differ(ti, ui) && !Differ(to, uo)) return "I,O";
      if (!hasU) return "I,O";
      if (!hasT) return "Ui,Uo";
      return (tDir ? "Ti,To" : "T") + "," + (uDir ? "Ui,Uo" : "U");
    }

    static string Shorter(string kind) { return kind == "A" ? null : RankOf(kind) > 2 ? "T,U" : "A"; }

    static int WidthOf(string kind, bool full)
    {
      if (kind == "A") return 5;
      string[] k = kind.Split(',');
      int w = 1 + 2 * (k.Length - 1);
      foreach (Part p in Parts(new Loss(), kind)) w += (full ? p.Long : p.Short).Length + 1 + 4;
      return w;
    }

    static bool Fits(string kind, int room) { return WidthOf(kind, false) <= room; }

    public static int LossWidth(LossView v, int room)
    {
      string k = v.Shown.Length > 0 ? v.Shown : "A";
      int full = WidthOf(k, true);
      return full <= room ? full : WidthOf(k, false);
    }

    static string Num(long n, long bad)
    {
      if (n <= 0) return "—";
      long p = Math.Min(100, bad * 100 / n);
      return p == 0 && bad > 0 ? "<1%" : p + "%";
    }

    static string Render(Loss l, string kind, int room)
    {
      List<Part> ps = Parts(l, kind);
      if (kind == "A") return ps[0].N <= 0 || ps[0].Bad == 0 ? "" : " " + Num(ps[0].N, ps[0].Bad);
      bool full = WidthOf(kind, true) <= room;
      StringBuilder sb = new StringBuilder(" ");
      for (int i = 0; i < ps.Count; i++)
      {
        if (i > 0) sb.Append(", ");
        sb.Append(full ? ps[i].Long : ps[i].Short).Append(':').Append(Num(ps[i].N, ps[i].Bad));
      }
      return sb.ToString();
    }

    public static string LossText(Loss l, int room, LossView v, long now)
    {
      string want = Wanted(l);
      while (want != "A" && !Fits(want, room)) want = Shorter(want);
      string shown = want;
      if (v.Shown.Length > 0 && v.Shown != want && RankOf(want) < v.Rank && Fits(v.Shown, room) && now - v.At < NarrowMs)
        shown = v.Shown;
      if (shown != v.Shown) { v.Shown = shown; v.Rank = RankOf(shown); v.At = now; }
      return Render(l, shown, room);
    }
  }
}
