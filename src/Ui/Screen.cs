using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace TcpWire
{
  public sealed partial class Ui
  {
    sealed class Frame { public int W, H, Cx; public string[] Rows, Attrs, Backs; public string Title; }

    readonly Latest<Frame> frames = new Latest<Frame>();
    volatile int uiW = 79, uiH = 25;
    bool dirty = true;
    long lastFrame, lastSecond;
    int scroll;
    int inView;

    static char RoleCol(int r) { return r == 1 ? 'p' : r == 2 ? 'c' : 'g'; }
    
    static bool Bad(char c)
    {
      return char.IsControl(c) || (c >= '\u202A' && c <= '\u202E') || (c >= '\u2066' && c <= '\u2069') ||
             c == '\u200E' || c == '\u200F' || c == '\u061C';
    }

    static string Clean(string s)
    {
      if (s == null) return "";
      int i = 0;
      while (i < s.Length && !Bad(s[i])) i++;
      if (i == s.Length) return s;
      char[] c = s.ToCharArray();
      for (; i < c.Length; i++) if (Bad(c[i])) c[i] = c[i] == '\t' ? ' ' : '·';
      return new string(c);
    }

    static void Seg(StringBuilder t, StringBuilder a, string s, char c) { s = Clean(s); t.Append(s); a.Append(c, s.Length); }
    
    static string Stamp() { return DateTime.Now.ToString("MMdd HHmm", CultureInfo.InvariantCulture); }

    static char CellCol(ulong drop, ulong loss, ulong live, ulong svc, int bit)
    {
      return ((drop >> bit) & 1) != 0 ? 'b' : ((loss >> bit) & 1) != 0 ? 'r' : ((live >> bit) & 1) != 0 ? 'd' : ((svc >> bit) & 1) != 0 ? 'k' : ' ';
    }

    static void BarCells(BarRow row, int n, StringBuilder t, StringBuilder a, StringBuilder b)
    {
      for (int i = 0; i < n; i++)
      {
        char top = CellCol(row.DropTo, row.LossTo, row.LiveTo, row.SvcTo, n - 1 - i);
        char bot = CellCol(row.DropFrom, row.LossFrom, row.LiveFrom, row.SvcFrom, i);
        if (top == ' ' && bot == ' ') { t.Append(' '); a.Append('g'); b.Append(' '); }
        else if (bot == ' ') { t.Append('▀'); a.Append(top); b.Append(' '); }
        else if (top == ' ') { t.Append('▄'); a.Append(bot); b.Append(' '); }
        else if (top == bot) { t.Append('█'); a.Append(top); b.Append(' '); }
        else { t.Append('▀'); a.Append(top); b.Append(bot); }
      }
    }

    const int Indent = 1;

    static int Fit(string s, int from, int room)
    {
      int left = s.Length - from;
      if (left <= room) return left;
      for (int i = from + room; i > from; i--)
        if (s[i] == ' ' && s[i - 1] != ' ') return i - from;
      int n = room;
      if (char.IsHighSurrogate(s[from + n - 1])) n--;
      return n;
    }

    static void Wrap(string s, string at, int w, int indent, List<string> rows, List<string> attrs)
    {
      int room = Math.Max(10, w - indent);
      string pad = new string(' ', indent), pa = new string('g', indent);
      if (s.Length == 0) { rows.Add(pad); attrs.Add(pa); return; }
      for (int from = 0; from < s.Length; )
      {
        int n = Fit(s, from, room);
        rows.Add(pad + s.Substring(from, n)); attrs.Add(pa + at.Substring(from, n));
        from += n;
        while (from < s.Length && s[from] == ' ') from++;
      }
    }

    void BuildFrame(long now)
    {
      lastFrame = now; dirty = false;
      int w = uiW, h = uiH;
      if (w < 30 || h < 5) return;
      Frame f = new Frame();
      f.W = w; f.H = h; f.Rows = new string[h]; f.Attrs = new string[h]; f.Backs = new string[h];
      StringBuilder t = new StringBuilder(), a = new StringBuilder(), b = new StringBuilder();
      char mc = RoleCol(mesh.Role == Role.Hub ? 1 : mesh.Role == Role.Spoke ? 2 : 0);

      int cells = Math.Min(Bars.Width, w - 24);
      BarRow[] bl = bars.Rows(w - 16 - cells - 3);
      int cap = Math.Max(1, (h - 3) / 3);
      int nb = bl.Length <= cap + 1 ? bl.Length : cap;
      int R = bl.Length <= cap + 1 ? bl.Length : cap + 1;
      for (int r = 0; r < nb; r++)
      {
        BarRow row = bl[r];
        string pn = row.Name.Length > 15 ? row.Name.Substring(0, 15) : row.Name;
        t.Length = 0; a.Length = 0; b.Length = 0;
        Seg(t, a, pn, row.Color);
        Seg(t, a, "".PadRight(16 - pn.Length), 'g');
        b.Append(' ', 16);
        BarCells(row, cells, t, a, b);
        Seg(t, a, row.Mine ? " Я" : "  ", mc);
        Seg(t, a, "│", 'g');
        Seg(t, a, row.Speed, 'g');
        Seg(t, a, row.Pct, 'r');
        f.Rows[r] = t.ToString(); f.Attrs[r] = a.ToString(); f.Backs[r] = b.ToString();
      }
      if (nb < R)
      {
        string more = "… ещё связей: " + (bl.Length - nb);
        f.Rows[nb] = more; f.Attrs[nb] = new string('g', more.Length);
      }
      if (R == 0)
      {
        R = 1;
        f.Rows[0] = mesh.Role == Role.Hub ? (mesh.HostPort > 0 ? "жду клиентов на порту " + mesh.HostPort : "сервер: порт ещё не открыт")
                  : mesh.Role == Role.Spoke ? "подключаюсь к серверу…" : "нет соединения: host [порт] или connect адрес[:порт]";
        f.Attrs[0] = new string('g', f.Rows[0].Length);
      }

      string q = ask.Pending;
      bool asking = q != null;
      List<string> pt = new List<string>(), pa = new List<string>();
      if (asking)
      {
        t.Length = 0; a.Length = 0;
        Seg(t, a, "? " + q + (ask.Waiting > 1 ? " (вопросов ещё: " + (ask.Waiting - 1) + ")" : "") + " — ответ: yes или no", 'y');
        Wrap(t.ToString(), a.ToString(), w, 0, pt, pa);
        int qcap = Math.Max(1, Math.Min(4, (h - 3) / 3));
        if (pt.Count > qcap)
        {
          pt.RemoveRange(qcap, pt.Count - qcap); pa.RemoveRange(qcap, pa.Count - qcap);
          string last = pt[qcap - 1];
          if (last.Length >= w) last = last.Substring(0, w - 1);
          pt[qcap - 1] = last + "…"; pa[qcap - 1] = pa[qcap - 1].Substring(0, last.Length) + "y";
        }
      }
      int pin = pt.Count;

      string em = null, de = drawErr;
      if (de != null && unchecked(Environment.TickCount - drawErrAt) < 5000)
      {
        em = "<< " + Clean(de);
        if (em.Length > w - 3) em = em.Substring(0, w - 4) + "…";
        em += " >>";
      }
      int err = em != null ? 1 : 0;

      int area = h - 1 - R - pin - err, need = area + scroll;
      List<string> vt = new List<string>(), va = new List<string>(), et = new List<string>(), ea = new List<string>();
      IList<Entry> ents = log.Entries;
      for (int i = ents.Count - 1; i >= 0 && vt.Count < need; i--)
      {
        Entry e = ents[i];
        et.Clear(); ea.Clear();
        if (e.Head != null)
        {
          Line l = e.Head;
          t.Length = 0; a.Length = 0;
          Seg(t, a, l.Stamp + " ", 'g');
          if (l.Name != null) { Seg(t, a, l.Name, RoleCol(l.Role)); Seg(t, a, l.Sep + " ", 'g'); }
          Seg(t, a, l.Text, l.Col);
          Wrap(t.ToString(), a.ToString(), w, 0, et, ea);
        }
        foreach (Line l in e.Out)
        {
          bool dim = l.By != 0;
          t.Length = 0; a.Length = 0;
          if (l.By != e.Author && l.Name != null) { Seg(t, a, l.Name, dim ? 'k' : RoleCol(l.Role)); Seg(t, a, ": ", dim ? 'k' : 'g'); }
          Seg(t, a, l.Text, dim ? 'k' : l.Col);
          Wrap(t.ToString(), a.ToString(), w, Indent, et, ea);
        }
        if (e.Waiting(now)) Wrap("...", "kkk", w, Indent, et, ea);
        for (int r = et.Count - 1; r >= 0 && vt.Count < need; r--) { vt.Add(et[r]); va.Add(ea[r]); }
      }
      if (vt.Count < need) scroll = Math.Max(0, vt.Count - area);
      int shown = Math.Min(area, vt.Count - scroll);
      for (int r = 0; r < shown; r++)
      {
        f.Rows[R + r] = vt[scroll + shown - 1 - r];
        f.Attrs[R + r] = va[scroll + shown - 1 - r];
      }

      if (err == 1) { f.Rows[h - 2 - pin] = em; f.Attrs[h - 2 - pin] = new string('r', em.Length); }
      for (int i = 0; i < pin; i++) { f.Rows[h - 1 - pin + i] = pt[i]; f.Attrs[h - 1 - pin + i] = pa[i]; }

      string me = mesh.MyName(), inp = input.Text, yn = asking ? " yes/no" : "";
      string[] iw = Commands.Words(inp);
      char ic = iw.Length > 0 && control.IsCommandWord(iw[0]) ? 'G' : 'c';
      int room = Math.Max(1, w - (me.Length + yn.Length + 12) - 1);
      inView = input.View(inView, room);
      int take = Math.Min(room, inp.Length - inView);
      if (take > 0 && inView + take < inp.Length && char.IsHighSurrogate(inp[inView + take - 1])) take--;
      string vis = inp.Substring(inView, take);
      t.Length = 0; a.Length = 0;
      Seg(t, a, Stamp() + " ", 'g'); Seg(t, a, me, mc);
      Seg(t, a, yn, 'y'); Seg(t, a, "> ", 'g');
      int cx = t.Length + input.Pos - inView;
      Seg(t, a, vis, ic);
      f.Rows[h - 1] = t.ToString(); f.Attrs[h - 1] = a.ToString();
      f.Cx = Math.Min(w - 1, cx);

      PathInfo up = mesh.Path(Mesh.Hub);
      f.Title = Clean("TcpWire" +
        (mesh.Role == Role.Hub ? " — сервер, клиентов: " + Math.Max(0, mesh.Members.Length - 1) : mesh.Role == Role.Spoke ? " — клиент" : "") +
        (mesh.Role == Role.Spoke && up.Via != Via.None ? " — " + mesh.Name(Mesh.Hub) + ", пинг " + (up.Rtt < 0 ? "?" : up.Rtt.ToString()) + " мс" : "") +
        (asking ? " — ЖДЁТ ОТВЕТА (yes/no)" : ""));
      frames.Set(f);
    }
  }
}
