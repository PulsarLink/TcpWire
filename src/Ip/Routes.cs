using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace TcpWire
{
  public sealed partial class Ip
  {
    public const string SteamDefault = "1086940";
    const int MaxRules = 256, MaxSteam = 8192;

    sealed class RouteRule
    {
      public uint Net; public int Len; public int Gw;
      public string Cidr { get { return Bytes.IpS(Net) + "/" + Len; } }
    }

    readonly List<RouteRule> rules = new List<RouteRule>();
    readonly HashSet<uint> steam = new HashSet<uint>();
    readonly HashSet<int> natOf = new HashSet<int>();
    readonly string steamPath;
    string steamApp;
    int steamGw, shownDefault = -1;
    bool steamBusy;

    internal Func<string, string> SteamFetch = DownloadSteam;

    void RegisterRoutes(Commands cmds)
    {
      ini.Key("route", GetRules, SetRules);
      ini.Key("steam", delegate { return steamApp == null ? "" : steamApp + (steamGw != 0 ? " #" + steamGw : ""); }, SetSteam);
      cmds.Add("route", CmdFlags.None, CmdRoute);
      cmds.Add("stop route", CmdFlags.SafeRemote, CmdStopRoute);
    }

    int GatewayFor(uint dst)
    {
      RouteRule best = null;
      foreach (RouteRule r in rules)
        if ((dst & Bytes.Mask(r.Len)) == r.Net && (best == null || r.Len > best.Len)) best = r;
      int gw = best != null ? best.Gw : 0;
      if ((best == null || best.Len < 32) && steam.Contains(dst)) gw = steamGw;
      if (gw != 0) return Present(gw) ? gw : 0;
      int owner = PublicOwner(dst);
      return owner != 0 ? owner : DefaultNat();
    }

    int DefaultNat()
    {
      int best = 0;
      foreach (int s in natOf) if (best == 0 || s < best) best = s;
      return best;
    }

    int PublicOwner(uint a)
    {
      foreach (Member m in mesh.Members)
        if (m.Slot != mesh.Me && m.Public != null && Bytes.IpU(m.Public) == a) return m.Slot;
      return 0;
    }

    bool Present(int slot)
    {
      foreach (Member m in mesh.Members) if (m.Slot == slot) return true;
      return false;
    }

    string GwText(int gw, uint dst)
    {
      if (gw != 0)
      {
        string n = Present(gw) ? mesh.Name(gw) : "#" + gw;
        if (!Present(gw)) return n + " — сейчас не на связи";
        if (dst != 0 && PublicOwner(dst) == gw) return n + " (его белый адрес)";
        return n + (natOf.Contains(gw) ? " (nat)" : " — у него nat не запущен (годится только для его белого адреса)");
      }
      if (dst != 0 && PublicOwner(dst) != 0) return mesh.Name(PublicOwner(dst)) + " (его белый адрес)";
      int d = DefaultNat();
      return d != 0 ? "nat " + mesh.Name(d) + " (по умолчанию — меньший номер)" : "nat в сети нет — заработает, когда он появится";
    }

    void RoutesOnMesh()
    {
      natOf.Clear();
      foreach (Member m in mesh.Members) if (m.Slot != mesh.Me && m.Attr("nat") == "1") natOf.Add(m.Slot);
      int d = DefaultNat();
      bool used = steamApp != null;
      foreach (RouteRule r in rules) if (r.Gw == 0) used = true;
      if (d != shownDefault && shownDefault != -1 && used)
        log.Print(d != 0 ? "маршруты по умолчанию теперь выходят через nat " + mesh.Name(d) : "nat в сети больше нет — маршруты по умолчанию не работают");
      shownDefault = d;
    }

    void CmdRoute(CmdCall c)
    {
      if (c.Args.Length == 0) { ShowRoutes(c); return; }
      if (c.Arg(0).ToLowerInvariant() == "steam")
      {
        int at = 1;
        string app = SteamDefault;
        if (c.Arg(1) != null && IsDigits(c.Arg(1))) { app = c.Arg(1); at = 2; }
        int g = ParseGw(c, at);
        if (g < 0) return;
        steamApp = app; steamGw = g; ini.Dirty();
        c.Say("запрашиваю список релеев Steam (appid " + app + ")…");
        steamCall = c;
        FetchSteam(app);
        return;
      }
      uint n; int l;
      if (!Bytes.ParseCidr(c.Arg(0), 32, out n, out l)) { c.Err("route: не понял адрес «" + c.Arg(0) + "» (адрес, сеть вида 1.2.3.0/24 или steam)"); return; }
      string cidr = Bytes.IpS(n) + "/" + l, why = StaticProblem(n, l);
      if (why != null) { c.Err("route " + cidr + ": " + why); return; }
      int gw = ParseGw(c, 1);
      if (gw < 0) return;
      RouteRule old = rules.Find(delegate(RouteRule r) { return r.Net == n && r.Len == l; });
      if (old != null && old.Gw == gw) { c.Say("маршрут " + cidr + " уже есть, выход: " + GwText(gw, l == 32 ? n : 0)); return; }
      if (old == null && rules.Count >= MaxRules) { c.Err("route: не больше " + MaxRules + " маршрутов"); return; }
      tun.CheckRoutes(new string[] { cidr }, delegate(string[] pb)
      {
        if (pb[0] != null) { c.Err("route " + cidr + ": " + pb[0]); return; }
        RouteRule r = rules.Find(delegate(RouteRule x) { return x.Net == n && x.Len == l; });
        bool fresh = r == null;
        if (fresh) { r = new RouteRule(); r.Net = n; r.Len = l; rules.Add(r); }
        r.Gw = gw;
        ini.Dirty();
        if (fresh && tun.IsOpen) PutRoutes(new string[] { cidr }, true);
        c.Say("маршрут " + cidr + " → tun, выход: " + GwText(gw, l == 32 ? n : 0) + (tun.IsOpen ? "" : " (поставлю, когда откроется tun)"));
      });
    }

    int ParseGw(CmdCall c, int at)
    {
      string k = c.Arg(at);
      if (k == null) return 0;
      if (c.Args.Length > at + 1) { c.Err("route: лишние слова после «" + k + "»"); return -1; }
      int slot = control.Find(k);
      if (slot == 0) { c.Err("route: нет на связи участника «" + k + "» (имя, номер или адрес в сети)"); return -1; }
      if (slot == mesh.Me) { c.Err("route: через себя нельзя — свой трафик и так выходит отсюда"); return -1; }
      return slot;
    }

    static bool IsDigits(string s)
    {
      if (s.Length == 0 || s.Length > 10) return false;
      foreach (char ch in s) if (ch < '0' || ch > '9') return false;
      return true;
    }

    static string StaticProblem(uint n, int l)
    {
      if (l < 8) return "слишком широкая сеть (не шире /8)";
      uint last = n | ~Bytes.Mask(l);
      if (!Bytes.IsUnicast(n) || !Bytes.IsUnicast(last)) return "это не обычные адреса интернета";
      for (int i = 0; i < LocalNets.Length; i += 2)
        if (n <= LocalNets[i] + ~Bytes.Mask((int)LocalNets[i + 1]) && last >= LocalNets[i])
          return "частные и служебные сети (10.x, 172.16–31.x, 192.168.x, 100.64/10, 169.254.x) в маршруты не берутся";
      return null;
    }

    static readonly uint[] LocalNets = { 0x0A000000u, 8, 0xAC100000u, 12, 0xC0A80000u, 16, 0x64400000u, 10, 0xA9FE0000u, 16 };

    void CmdStopRoute(CmdCall c)
    {
      string a = c.Arg(0);
      if (a == null || c.Args.Length > 1) { c.Err("stop route: адрес или сеть (как в route), steam или all"); return; }
      string k = a.ToLowerInvariant();
      if (k == "all" || k == "steam")
      {
        int cnt = DropSteam();
        if (k == "all")
        {
          List<string> l = new List<string>();
          foreach (RouteRule r in rules) l.Add(r.Cidr);
          if (tun.IsOpen && l.Count > 0) PutRoutes(l.ToArray(), false);
          cnt += rules.Count;
          rules.Clear();
        }
        ini.Dirty();
        c.Say("убрано маршрутов: " + cnt);
        return;
      }
      uint n; int len;
      RouteRule found = Bytes.ParseCidr(a, 32, out n, out len) ? rules.Find(delegate(RouteRule r) { return r.Net == n && r.Len == len; }) : null;
      if (found == null) { c.Err("такого маршрута нет: " + a); return; }
      rules.Remove(found);
      ini.Dirty();
      if (tun.IsOpen) PutRoutes(new string[] { found.Cidr }, false);
      c.Say("маршрут " + found.Cidr + " убран");
    }

    int DropSteam()
    {
      int cnt = steam.Count;
      if (tun.IsOpen && cnt > 0) PutRoutes(SteamList(), false);
      steam.Clear();
      steamApp = null; steamGw = 0;
      return cnt;
    }

    string[] SteamList()
    {
      List<string> l = new List<string>();
      foreach (uint a in steam) l.Add(Bytes.IpS(a) + "/32");
      return l.ToArray();
    }

    void ShowRoutes(CmdCall c)
    {
      List<int> nats = new List<int>(natOf);
      nats.Sort();
      StringBuilder ns = new StringBuilder();
      foreach (int s in nats) { if (ns.Length > 0) ns.Append(", "); ns.Append(mesh.Name(s)); }
      if (NatHere) ns.Insert(0, ns.Length > 0 ? "здесь, " : "здесь");
      if (rules.Count == 0 && steamApp == null) { c.Say("маршрутов нет (route адрес|сеть [имя], route steam); nat в сети: " + (ns.Length > 0 ? ns.ToString() : "нет")); return; }
      c.Say("маршруты в tun" + (tun.IsOpen ? "" : " (tun закрыт — поставлю, когда откроется)") + "; nat в сети: " + (ns.Length > 0 ? ns.ToString() : "нет"));
      foreach (RouteRule r in rules) c.Say("  " + r.Cidr + " → " + GwText(r.Gw, r.Len == 32 ? r.Net : 0));
      if (steamApp != null) c.Say("  steam " + steamApp + ": " + (steam.Count > 0 ? steam.Count + " релеев" : steamBusy ? "список загружается" : "списка нет") + " → " + GwText(steamGw, 0));
    }

    void ApplyRoutes()
    {
      List<string> all = new List<string>();
      foreach (RouteRule r in rules) all.Add(r.Cidr);
      int own = all.Count;
      all.AddRange(SteamList());
      if (all.Count == 0) return;
      string[] list = all.ToArray();
      tun.CheckRoutes(list, delegate(string[] pb)
      {
        List<string> ok = new List<string>();
        for (int i = 0; i < list.Length; i++)
        {
          if (pb[i] == null) { ok.Add(list[i]); continue; }
          if (i < own) log.Err("маршрут " + list[i] + " не ставлю: " + pb[i]);
        }
        if (ok.Count > 0 && tun.IsOpen) PutRoutes(ok.ToArray(), true);
      });
    }

    void PutRoutes(string[] list, bool add)
    {
      tun.Route(list, add, delegate(string err) { if (err != null) log.Err("маршруты: " + err); });
    }

    string GetRules()
    {
      StringBuilder sb = new StringBuilder();
      foreach (RouteRule r in rules) { if (sb.Length > 0) sb.Append(", "); sb.Append(r.Cidr); if (r.Gw != 0) sb.Append(" #").Append(r.Gw); }
      return sb.ToString();
    }

    void SetRules(string v)
    {
      rules.Clear();
      foreach (string part in v.Split(','))
      {
        string[] w = Commands.Words(part);
        uint n; int l, gw = 0;
        if (w.Length == 0 || !Bytes.ParseCidr(w[0], 32, out n, out l) || StaticProblem(n, l) != null) continue;
        if (w.Length > 1 && (!w[1].StartsWith("#") || !int.TryParse(w[1].Substring(1), out gw) || gw < 1 || gw > Mesh.MaxSlot)) continue;
        if (rules.Count >= MaxRules || rules.Exists(delegate(RouteRule r) { return r.Net == n && r.Len == l; })) continue;
        RouteRule x = new RouteRule(); x.Net = n; x.Len = l; x.Gw = gw;
        rules.Add(x);
      }
    }

    void SetSteam(string v)
    {
      string[] w = Commands.Words(v);
      int gw = 0;
      if (w.Length == 0 || !IsDigits(w[0])) return;
      if (w.Length > 1 && (!w[1].StartsWith("#") || !int.TryParse(w[1].Substring(1), out gw) || gw < 1 || gw > Mesh.MaxSlot)) gw = 0;
      steamApp = w[0]; steamGw = gw;
      string app = steamApp, path = steamPath;
      jobs.Run<List<uint>>(delegate { return ReadSteamCache(path, app); }, delegate(List<uint> l, Exception e)
      {
        if (steamApp != app) return;
        if (l != null && l.Count > 0)
        {
          SetSteamList(l);
          log.Print("steam: " + l.Count + " релеев из сохранённого списка (обновить — route steam)");
        }
        else FetchSteam(app);
      });
    }

    CmdCall steamCall;

    void FetchSteam(string app)
    {
      if (steamBusy) return;
      steamBusy = true;
      Func<string, string> fetch = SteamFetch;
      jobs.Run<List<uint>>(delegate { return ParseSteam(fetch(app)); }, delegate(List<uint> l, Exception e)
      {
        steamBusy = false;
        if (steamApp != app) return;
        if (e != null) { log.Tell(steamCall, 'r', "route steam: не удалось получить список (" + e.Message + ")", true); steamCall = null; return; }
        if (l.Count == 0) { log.Tell(steamCall, 'r', "route steam: в ответе Steam не нашлось адресов релеев", true); steamCall = null; return; }
        SetSteamList(l);
        StringBuilder sb = new StringBuilder(app);
        foreach (uint a in l) sb.Append("\r\n").Append(Bytes.IpS(a));
        string text = sb.ToString(), path = steamPath;
        jobs.InOrder<int>(delegate { File.WriteAllText(path, text, Encoding.ASCII); return 0; }, delegate(int r, Exception x)
        {
          if (x != null) log.PrintErr("steam: не записать " + Path.GetFileName(path) + " (" + x.Message + ")");
        });
        log.Tell(steamCall, 'g', "steam: " + l.Count + " релеев → tun, выход: " + GwText(steamGw, 0) + (tun.IsOpen ? "" : " (поставлю, когда откроется tun)"), true);
        steamCall = null;
      });
    }

    void SetSteamList(List<uint> l)
    {
      if (tun.IsOpen && steam.Count > 0) PutRoutes(SteamList(), false);
      steam.Clear();
      foreach (uint a in l) steam.Add(a);
      if (!tun.IsOpen) return;
      string[] list = SteamList();
      tun.CheckRoutes(list, delegate(string[] pb)
      {
        List<string> ok = new List<string>();
        for (int i = 0; i < list.Length; i++) if (pb[i] == null) ok.Add(list[i]);
        if (ok.Count > 0 && tun.IsOpen) PutRoutes(ok.ToArray(), true);
      });
    }

    static List<uint> ParseSteam(string json)
    {
      SortedDictionary<uint, bool> ips = new SortedDictionary<uint, bool>();
      foreach (Match m in Regex.Matches(json ?? "", "\"ipv4\"\\s*:\\s*\"(\\d{1,3}(?:\\.\\d{1,3}){3})\""))
      {
        uint a;
        if (ips.Count < MaxSteam && Bytes.ParseIp4(m.Groups[1].Value, out a) && StaticProblem(a, 32) == null) ips[a] = true;
      }
      return new List<uint>(ips.Keys);
    }

    static string DownloadSteam(string app)
    {
      using (WebClient wc = new WebClient())
      {
        wc.Proxy = null;
        wc.Headers[HttpRequestHeader.UserAgent] = "TcpWire/4.0";
        return wc.DownloadString("https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=" + app);
      }
    }

    static List<uint> ReadSteamCache(string path, string app)
    {
      if (path == null || !File.Exists(path)) return null;
      string[] lines = File.ReadAllLines(path);
      if (lines.Length < 2 || lines[0].Trim() != app) return null;
      List<uint> l = new List<uint>();
      for (int i = 1; i < lines.Length && l.Count < MaxSteam; i++)
      {
        uint a;
        if (Bytes.ParseIp4(lines[i].Trim(), out a) && StaticProblem(a, 32) == null) l.Add(a);
      }
      return l;
    }

    void RoutesStatus(Action<string> say)
    {
      if (rules.Count == 0 && steamApp == null) return;
      say("  маршрутов " + rules.Count + (steamApp != null ? ", релеев Steam " + steam.Count : "") + "; nat по умолчанию: " + (DefaultNat() != 0 ? mesh.Name(DefaultNat()) : "нет"));
    }
  }
}
