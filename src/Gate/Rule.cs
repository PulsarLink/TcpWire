using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public struct End
  {
    public bool My;
    public int Slot;
    public uint Addr;
    public bool Lan, Wan;
  }

  public enum Place { Any, My, Lan, Wan, Net, Peer }

  public sealed class Spot
  {
    public Place Kind;
    public uint Net, Mask;
    public string Name = "";
    public int Num;
    public int Slot;
    public bool IsMe;
    public string Text = "";

    public bool Hits(End e)
    {
      switch (Kind)
      {
        case Place.Any: return true;
        case Place.My: return e.My;
        case Place.Lan: return !e.My && e.Lan;
        case Place.Wan: return !e.My && e.Wan;
        case Place.Net: return !e.My && e.Addr != 0 && (e.Addr & Mask) == Net;
        default: return IsMe ? e.My : !e.My && Slot > 0 && e.Slot == Slot;
      }
    }

    public string Sig
    {
      get
      {
        switch (Kind)
        {
          case Place.Net: return "n" + Net.ToString("x8") + "/" + Mask.ToString("x8");
          case Place.Peer: return Num > 0 ? "#" + Num : "@" + Name.ToLowerInvariant();
          default: return Kind.ToString().ToLowerInvariant();
        }
      }
    }
  }

  public sealed class Rule
  {
    public bool Deny;
    public Spot To, From;
    public int Proto;
    public int Lo, Hi;
    public int Parts;
    public int Order;
    public string Text = "";

    public string Key
    {
      get
      {
        return (To != null ? To.Sig : "-") + " " + Proto + " " + Lo + "-" + Hi + " " + (From != null ? From.Sig : "-");
      }
    }

    public string Canon
    {
      get
      {
        StringBuilder sb = new StringBuilder();
        if (Deny) sb.Append('!');
        if (To != null) sb.Append(To.Text).Append(' ');
        if (Proto != 0) sb.Append(Proto == 6 ? "tcp " : "udp ");
        if (Lo != 0) sb.Append(Lo == Hi ? Lo.ToString() : Lo + "-" + Hi).Append(' ');
        if (From != null) sb.Append("from ").Append(From.Text);
        return sb.ToString().TrimEnd();
      }
    }

    public bool Hits(End from, End to, int proto, int port, bool service)
    {
      if (Proto != 0 && Proto != proto) return false;
      if (Lo != 0)
      {
        if ((proto != 6 && proto != 17) || port < Lo || port > Hi) return false;
      }
      if (service && !Deny && !(Lo == port && Hi == port)) return false;
      if (To != null && !To.Hits(to)) return false;
      if (From != null && !From.Hits(from)) return false;
      return true;
    }

    public static int Compare(Rule a, Rule b)
    {
      if (a.Parts != b.Parts) return b.Parts - a.Parts;
      if (a.Deny != b.Deny) return a.Deny ? -1 : 1;
      return a.Order - b.Order;
    }

    public static bool IsWord(string w) { return Commands.IsRuleWord(w); }

    sealed class Tok { public string S; public bool From; public int Kind; public Spot Spot; public bool Poss; }

    public static string Parse(string line, out Rule r)
    {
      r = null;
      string[] w = Commands.Words(line);
      if (w.Length == 0) return "пустое правило";
      List<Tok> t = new List<Tok>();
      bool from = false, deny = false, sawFrom = false;
      for (int i = 0; i < w.Length; i++)
      {
        string s = w[i], low = s.ToLowerInvariant();
        if (i == 0)
        {
          if (low == "!" || low == "close" || low == "block") { deny = true; continue; }
          if (low == "open") continue;
          if (s.Length > 1 && s[0] == '!') { deny = true; s = s.Substring(1); low = s.ToLowerInvariant(); }
        }
        if (low == "from")
        {
          if (sawFrom) return "from — только один раз";
          if (i == w.Length - 1) return "после from нужно «откуда»";
          sawFrom = from = true;
          continue;
        }
        if (low == "!" || low == "close" || low == "block" || low == "open") return "«" + s + "» — только в начале правила";
        Tok k = new Tok();
        k.S = s; k.From = from;
        from = false;
        t.Add(k);
      }
      if (t.Count == 0) return "в правиле нет ни одной части (куда, протокол, порт, откуда)";

      Rule n = new Rule();
      n.Deny = deny;
      int first = -1, last = -1;
      for (int i = 0; i < t.Count; i++)
      {
        Tok k = t[i];
        string low = k.S.ToLowerInvariant();
        if (low == "udp" || low == "tcp")
        {
          if (n.Proto != 0) return "протокол — только один";
          n.Proto = low == "tcp" ? 6 : 17;
          k.Kind = 1;
        }
        else if (IsPorts(k.S))
        {
          if (n.Lo != 0) return "порт или диапазон — только один";
          if (!Bytes.ParsePorts(k.S, out n.Lo, out n.Hi)) return "порт «" + k.S + "»: от 1 до 65535, диапазон — от меньшего к большему";
          k.Kind = 2;
        }
        else
        {
          string err = ParseSpot(k.S, out k.Spot, out k.Poss);
          if (err != null) return err;
          k.Kind = 3;
        }
        if (k.From && k.Kind != 3) return "после from нужно «откуда» (адрес или имя), а не «" + k.S + "»";
        if (k.From && k.Poss) return "«" + k.S + "» после from: 's — это «куда»";
        if (k.Kind != 3) { if (first < 0) first = i; last = i; }
      }

      List<Tok> free = new List<Tok>();
      for (int i = 0; i < t.Count; i++)
      {
        Tok k = t[i];
        if (k.Kind != 3) continue;
        if (k.From) { if (n.From != null) return "два «откуда»"; n.From = k.Spot; continue; }
        if (k.Poss) { if (n.To != null) return "два «куда»"; n.To = k.Spot; continue; }
        if (first < 0) { free.Add(k); continue; }
        if (i < first) { if (n.To != null) return "два «куда»"; n.To = k.Spot; }
        else if (i > last) { if (n.From != null) return "два «откуда»"; n.From = k.Spot; }
        else return "«" + k.S + "» между протоколом и портом: «куда» пишется левее, «откуда» — правее";
      }
      foreach (Tok k in free)
      {
        if (n.To == null) n.To = k.Spot;
        else if (n.From == null) n.From = k.Spot;
        else return "адресов больше двух";
      }
      n.Parts = (n.To != null ? 1 : 0) + (n.Proto != 0 ? 1 : 0) + (n.Lo != 0 ? 1 : 0) + (n.From != null ? 1 : 0);
      if (n.Parts == 0) return "в правиле нет ни одной части (куда, протокол, порт, откуда)";
      n.Text = n.Canon;
      r = n;
      return null;
    }

    static bool IsPorts(string s)
    {
      int dash = 0;
      if (s.Length == 0 || s[0] == '-' || s[s.Length - 1] == '-') return false;
      foreach (char ch in s)
      {
        if (ch == '-') { if (++dash > 1) return false; }
        else if (ch < '0' || ch > '9') return false;
      }
      return true;
    }

    static string ParseSpot(string s, out Spot p, out bool poss)
    {
      p = null; poss = false;
      string t = s;
      if (t.Length > 2 && (t.EndsWith("'s", StringComparison.OrdinalIgnoreCase) || t.EndsWith("’s", StringComparison.OrdinalIgnoreCase)))
      {
        poss = true;
        t = t.Substring(0, t.Length - 2);
      }
      string low = t.ToLowerInvariant();
      Spot x = new Spot();
      switch (low)
      {
        case "*": x.Kind = Place.Any; x.Text = "*"; p = x; return null;
        case "my": case "me": case "self": x.Kind = Place.My; x.Text = "my"; p = x; return null;
        case "lan": x.Kind = Place.Lan; x.Text = "lan"; p = x; return null;
        case "wan": x.Kind = Place.Wan; x.Text = "wan"; p = x; return null;
        case "all": return "all — не адрес (все правила сразу убирает только stop open all или stop close all)";
      }
      if (IsNetText(low))
      {
        string err = ParseNet(low, x);
        if (err != null) return err;
        p = x;
        return null;
      }
      string name = t;
      if (name.StartsWith("@")) name = name.Substring(1);
      int num;
      if (name.Length > 0 && name.Length <= 3 && int.TryParse(name, out num) && t.StartsWith("@"))
      {
        if (num < 1 || num > Mesh.MaxSlot) return "номер участника «" + s + "»: от 1 до " + Mesh.MaxSlot;
        x.Kind = Place.Peer; x.Num = num; x.Text = "@" + num;
        p = x;
        return null;
      }
      if (!IsName(name)) return "непонятная часть правила: «" + s + "»";
      x.Kind = Place.Peer; x.Name = name; x.Text = name;
      p = x;
      return null;
    }

    static bool IsNetText(string s)
    {
      if (s.Length == 0) return false;
      foreach (char ch in s) if (!(ch >= '0' && ch <= '9') && ch != '.' && ch != '*' && ch != '/') return false;
      return true;
    }

    static string ParseNet(string s, Spot x)
    {
      string bad = "адрес «" + s + "»: нужен вид 1.2.3.4, 192.168.1.*, 192.168.* или 192.168.0.0/16";
      x.Kind = Place.Net;
      if (s.IndexOf('/') >= 0)
      {
        uint net; int len;
        string[] h = s.Split('/');
        if (h.Length != 2 || h[1].Length == 0 || !Bytes.ParseCidr(s, 32, out net, out len)) return bad;
        x.Net = net; x.Mask = Bytes.Mask(len);
        x.Text = Bytes.IpS(net) + "/" + len;
        return null;
      }
      string[] a = s.Split('.');
      if (a.Length > 4) return bad;
      uint v = 0;
      int known = 0;
      bool star = false;
      foreach (string part in a)
      {
        if (part == "*") { star = true; continue; }
        int b;
        if (star || part.Length == 0 || part.Length > 3 || !int.TryParse(part, out b) || b < 0 || b > 255) return bad;
        foreach (char ch in part) if (ch < '0' || ch > '9') return bad;
        v = (v << 8) | (uint)b;
        known++;
      }
      if (!star && known != 4) return bad;
      if (known == 0) { x.Kind = Place.Any; x.Text = "*"; return null; }
      v <<= 8 * (4 - known);
      x.Mask = Bytes.Mask(8 * known);
      x.Net = v & x.Mask;
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < known; i++) { if (i > 0) sb.Append('.'); sb.Append((x.Net >> (24 - 8 * i)) & 255); }
      if (star && known < 4) sb.Append(".*");
      x.Text = sb.ToString();
      return null;
    }

    static bool IsName(string n)
    {
      if (n.Length == 0 || n.Length > 20) return false;
      int hash = n.IndexOf('#');
      if (hash == 0) return false;
      if (hash > 0)
      {
        string d = n.Substring(hash + 1);
        int k;
        if (d.Length == 0 || !int.TryParse(d, out k) || k <= 0) return false;
        n = n.Substring(0, hash);
      }
      bool letter = false;
      foreach (char ch in n)
      {
        if (char.IsLetter(ch)) { letter = true; continue; }
        if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.') continue;
        return false;
      }
      return letter && !IsWord(n);
    }
  }
}
