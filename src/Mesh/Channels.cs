using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public sealed partial class Mesh
  {
    void RegisterChannels(Commands cmds)
    {
      ini.Key("links", GetWishes, SetWishes);
      cmds.Add("link", CmdFlags.None, CmdLink);
    }

    sealed class Wish { public string Name = ""; public int Lanes, Udp = -1, Step = -1, Rto; }
    readonly Dictionary<string, Wish> wishes = new Dictionary<string, Wish>();
    LinkOpts defOpts = LinkOpts.Default;

    static bool IsPid(string s)
    {
      if (s == null || s.Length != 16) return false;
      foreach (char ch in s) if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
      return true;
    }

    string PidOf(int slot)
    {
      Card c;
      return book.TryGetValue(slot, out c) ? c.Pid : "";
    }

    LinkOpts OptsFor(string pid)
    {
      LinkOpts o = defOpts;
      Wish w;
      if (!string.IsNullOrEmpty(pid) && wishes.TryGetValue(pid, out w))
      {
        if (w.Lanes > 0) o.Lanes = w.Lanes;
        if (w.Udp >= 0) o.Udp = w.Udp;
        if (w.Step >= 0) o.Step = w.Step;
        if (w.Rto > 0) o.Rto = w.Rto;
      }
      return o.Clean();
    }

    List<KeyValuePair<string, Peer>> Channels()
    {
      List<KeyValuePair<string, Peer>> l = new List<KeyValuePair<string, Peer>>();
      List<int> keys = new List<int>(nbr.Keys);
      keys.Sort();
      foreach (int s in keys) l.Add(new KeyValuePair<string, Peer>(Name(s) + (HopOf(nbr[s]) == Hop.Direct ? "*" : ""), nbr[s]));
      return l;
    }

    bool Accepts(string pid)
    {
      if (role == Role.Hub) return true;
      foreach (Card c in book.Values)
        if (c.Pid == pid && c.Slot != Hub) return MyPort > 0 && (c.Port <= 0 || me < c.Slot);
      return false;
    }

    void ApplyWishes()
    {
      foreach (KeyValuePair<string, Peer> c in Channels()) c.Value.Link.Set(OptsFor(PidOf(c.Value.Slot)));
    }

    static bool ParseOpts(string[] w, int at, ref int lanes, ref int udp, ref int step, ref int rto)
    {
      if (at >= w.Length || (w.Length - at) % 2 != 0) return false;
      for (int i = at; i + 1 < w.Length; i += 2)
      {
        int v;
        if (!int.TryParse(w[i + 1], out v)) return false;
        switch (w[i].ToLowerInvariant())
        {
          case "tcp": if (v < 1 || v > LinkOpts.MaxLanes) return false; lanes = v; break;
          case "udp": if (v < 0 || v > LinkOpts.MaxUdp) return false; udp = v; break;
          case "step": if (v != 0 && (v < 10 || v > 2000)) return false; step = v; break;
          case "rto": if (v < 30 || v > 5000) return false; rto = v; break;
          default: return false;
        }
      }
      return true;
    }

    static string OptsText(int lanes, int udp, int step, int rto)
    {
      List<string> l = new List<string>();
      if (lanes > 0) l.Add("tcp " + lanes);
      if (udp >= 0) l.Add("udp " + udp);
      if (step >= 0) l.Add("step " + step);
      if (rto > 0) l.Add("rto " + rto);
      return string.Join(" ", l.ToArray());
    }

    static string OptsLine(LinkOpts o) { return "tcp " + o.Lanes + ", udp " + o.Udp + ", step " + o.Step + " мс, rto " + o.Rto + " мс"; }

    string GetWishes()
    {
      StringBuilder sb = new StringBuilder();
      LinkOpts d = LinkOpts.Default;
      string def = OptsText(defOpts.Lanes != d.Lanes ? defOpts.Lanes : 0, defOpts.Udp != d.Udp ? defOpts.Udp : -1, defOpts.Step != d.Step ? defOpts.Step : -1, defOpts.Rto != d.Rto ? defOpts.Rto : 0);
      if (def.Length > 0) sb.Append("* ").Append(def);
      foreach (KeyValuePair<string, Wish> e in wishes)
      {
        string t = OptsText(e.Value.Lanes, e.Value.Udp, e.Value.Step, e.Value.Rto);
        if (t.Length == 0) continue;
        if (sb.Length > 0) sb.Append("; ");
        sb.Append(e.Value.Name.Length > 0 ? e.Value.Name : "?").Append('#').Append(e.Key).Append(' ').Append(t);
      }
      return sb.ToString();
    }

    void SetWishes(string v)
    {
      foreach (string part in v.Split(';'))
      {
        string[] w = Commands.Words(part);
        int lanes = 0, udp = -1, step = -1, rto = 0;
        if (w.Length < 3 || !ParseOpts(w, 1, ref lanes, ref udp, ref step, ref rto)) continue;
        if (w[0] == "*")
        {
          if (lanes > 0) defOpts.Lanes = lanes;
          if (udp >= 0) defOpts.Udp = udp;
          if (step >= 0) defOpts.Step = step;
          if (rto > 0) defOpts.Rto = rto;
          defOpts = defOpts.Clean();
          links.Defaults = defOpts;
          continue;
        }
        int h = w[0].LastIndexOf('#');
        string pid = h >= 0 ? w[0].Substring(h + 1).ToLowerInvariant() : "";
        if (!IsPid(pid)) continue;
        Wish x = new Wish();
        x.Name = CleanNick(w[0].Substring(0, h)); x.Lanes = lanes; x.Udp = udp; x.Step = step; x.Rto = rto;
        wishes[pid] = x;
      }
    }

    bool FindPid(string key, out string pid, out string name)
    {
      pid = ""; name = key;
      int n;
      foreach (Card m in book.Values)
      {
        if (m.Slot == me || m.Pid.Length == 0) continue;
        if ((int.TryParse(key, out n) && n == m.Slot) || string.Equals(Name(m.Slot), key, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(m.Nick, key, StringComparison.OrdinalIgnoreCase)) { pid = m.Pid; name = Name(m.Slot); return true; }
      }
      foreach (KeyValuePair<string, Wish> e in wishes)
        if (string.Equals(e.Value.Name, key, StringComparison.OrdinalIgnoreCase)) { pid = e.Key; name = e.Value.Name; return true; }
      return false;
    }

    void CmdLink(CmdCall c)
    {
      if (c.Args.Length == 0) { ShowLinks(c); return; }
      string who = c.Arg(0), pid, name;
      if (c.Args.Length == 2 && c.Arg(1).ToLowerInvariant() == "default")
      {
        if (who == "*") { defOpts = LinkOpts.Default; links.Defaults = defOpts; ini.Dirty(); ApplyWishes(); c.Say("каналы по умолчанию: " + OptsLine(defOpts)); return; }
        if (!FindPid(who, out pid, out name)) { c.Err("link: нет участника «" + who + "»"); return; }
        if (!wishes.Remove(pid)) { c.Say("канал с " + name + " и так по умолчанию: " + OptsLine(OptsFor(pid))); return; }
        ini.Dirty(); ApplyWishes();
        c.Say("канал с " + name + " — по умолчанию: " + OptsLine(OptsFor(pid)));
        return;
      }
      int lanes = 0, udp = -1, step = -1, rto = 0;
      if (c.Args.Length < 3 || !ParseOpts(c.Args, 1, ref lanes, ref udp, ref step, ref rto))
      {
        c.Err("link: имя или * и что менять — tcp 1–" + LinkOpts.MaxLanes + ", udp 0–" + LinkOpts.MaxUdp + ", step 0 или 10–2000 мс, rto 30–5000 мс; например link vi tcp 3 rto 200");
        return;
      }
      string later = lanes > 0 || udp >= 0 ? " (линии — со следующего подключения; выйдет меньшее из желаний обеих сторон)" : "";
      if (who == "*")
      {
        if (lanes > 0) defOpts.Lanes = lanes;
        if (udp >= 0) defOpts.Udp = udp;
        if (step >= 0) defOpts.Step = step;
        if (rto > 0) defOpts.Rto = rto;
        defOpts = defOpts.Clean();
        links.Defaults = defOpts;
        ini.Dirty(); ApplyWishes();
        c.Say("каналы по умолчанию: " + OptsLine(defOpts) + later);
        return;
      }
      if (!FindPid(who, out pid, out name)) { c.Err("link: нет участника «" + who + "» (имя или номер)"); return; }
      if ((lanes > 0 || udp >= 0) && Accepts(pid))
        later = " (линии предлагает тот, кто подключается: " + name + " подключается сюда, и здесь примут не больше «по умолчанию» — link * tcp N)";
      Wish x;
      if (!wishes.TryGetValue(pid, out x)) { x = new Wish(); wishes[pid] = x; }
      foreach (Card m in book.Values) if (m.Pid == pid && m.Nick.Length > 0) x.Name = m.Nick;
      if (lanes > 0) x.Lanes = lanes;
      if (udp >= 0) x.Udp = udp;
      if (step >= 0) x.Step = step;
      if (rto > 0) x.Rto = rto;
      ini.Dirty(); ApplyWishes();
      c.Say("канал с " + name + ": " + OptsLine(OptsFor(pid)) + later);
    }

    void ShowLinks(CmdCall c)
    {
      c.Say("каналы по умолчанию: " + OptsLine(defOpts));
      HashSet<string> shown = new HashSet<string>();
      foreach (KeyValuePair<string, Peer> ch in Channels())
      {
        shown.Add(PidOf(ch.Value.Slot));
        c.Say("  " + ch.Key + ": " + ChannelInfo(ch.Value.Link.Stats));
      }
      foreach (KeyValuePair<string, Wish> e in wishes)
        if (!shown.Contains(e.Key)) c.Say("  " + (e.Value.Name.Length > 0 ? e.Value.Name : e.Key) + ": " + OptsText(e.Value.Lanes, e.Value.Udp, e.Value.Step, e.Value.Rto) + " — сейчас не на связи");
    }

    static string ChannelInfo(LinkStats s)
    {
      StringBuilder sb = new StringBuilder();
      sb.Append("линий ").Append(s.Opts.Lanes).Append(", пинг ");
      long retrans = 0, timeouts = 0;
      bool kernel = true;
      for (int i = 0; i < s.Lanes.Length; i++)
      {
        LaneStats l = s.Lanes[i];
        if (i > 0) sb.Append('/');
        sb.Append(l.Rtt < 0 ? "?" : l.Rtt.ToString()).Append(l.Stalled ? "(стоит)" : "");
        if (l.Retrans < 0) kernel = false; else { retrans += l.Retrans; timeouts += l.Timeouts; }
      }
      sb.Append(" мс");
      if (s.Opts.Udp > 0) sb.Append(s.UdpUp && s.UdpRtt >= 0 ? ", udp " + s.UdpRtt + " мс" : ", udp не отвечает");
      sb.Append(", step ").Append(s.Opts.Step).Append(", rto ").Append(s.Opts.Rto);
      sb.Append("; копий ").Append(s.Copies).Append(", при замирании ").Append(s.Resent);
      if (kernel) sb.Append("; TCP повторил ").Append(retrans >= 10240 ? (retrans / 1024) + " КБ" : retrans + " байт").Append(", таймаутов ").Append(timeouts);
      return sb.ToString();
    }
  }
}
