using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace TcpWire
{
  public sealed partial class Gate : IModule
  {
    public const int Udp = 17, Tcp = 6;
    public const int MaskUdp = 1, MaskTcp = 2, MaskBoth = 3;

    static readonly int[] WindowsPorts = { 135, 137, 138, 139, 445, 593, 1900, 2869, 3389, 3702, 5040, 5353, 5355, 5357, 5358, 5985, 5986, 47001 };
    static readonly int[] DangerPorts = { 22, 23, 25, 69, 110, 111, 143, 161, 162, 389, 465, 512, 513, 514, 587, 636, 993, 995 };
    static readonly bool[] service = new bool[65536], windows = new bool[65536];
    static Gate()
    {
      foreach (int p in WindowsPorts) { service[p] = true; windows[p] = true; }
      foreach (int p in DangerPorts) service[p] = true;
    }

    struct Range { public int Mask, Lo, Hi; }

    public struct Verdict { public bool Ok; public Rule By; public bool Service; }

    readonly Loop loop;
    readonly Mesh mesh;
    readonly Jobs jobs;
    readonly Journal log;
    readonly Ask ask;
    readonly Settings ini;
    readonly string path;
    Rule[] sorted = new Rule[0];
    readonly bool[] openU = new bool[65536], openT = new bool[65536];
    bool game, silent;
    public enum Wall { Block, Ask, Off }
    Wall wall;
    uint tunNet = 0x0A040400, tunMask = 0xFFFFFF00;
    readonly HashSet<int> knocked = new HashSet<int>();
    readonly Dictionary<int, long> lookedAt = new Dictionary<int, long>();
    readonly Dictionary<int, long[]> knocksBy = new Dictionary<int, long[]>();
    readonly Dictionary<int, List<Range>> openOf = new Dictionary<int, List<Range>>();
    readonly HashSet<int> gameOf = new HashSet<int>();

    public event Action Changed;

    public Func<uint, bool> Mine;

    public Gate(Loop loop, Jobs jobs, Mesh mesh, Settings ini, Commands cmds, Journal log, Ask ask, string rulesPath)
    {
      this.loop = loop; this.jobs = jobs; this.mesh = mesh; this.ini = ini; this.log = log; this.ask = ask; path = rulesPath;
      ini.Key("game", delegate { return game ? "1" : ""; }, delegate(string v) { game = v == "1"; Publish(); });
      ini.Key("gameask", delegate { return silent ? "silent" : ""; }, delegate(string v) { silent = v == "silent"; });
      ini.Key("firewall", delegate { return wall == Wall.Ask ? "ask" : wall == Wall.Off ? "off" : ""; }, delegate(string v)
      {
        v = v.ToLowerInvariant();
        wall = v == "ask" ? Wall.Ask : v == "off" ? Wall.Off : Wall.Block;
        if (wall == Wall.Off) log.PrintErr("firewall выключен: что не запрещено правилом, разрешено (кроме портов служб); включить: firewall");
      });
      ini.Key("natlan", delegate { return ""; }, delegate(string v) { if (v == "1") OldNatLan(); });
      ini.Key("natclose", delegate { return ""; }, OldNatClose);
      LoadRules();
      mesh.Changed += OnMesh;
      cmds.Add("open", CmdFlags.None, CmdOpen);
      cmds.Add("close", CmdFlags.SafeRemote, CmdClose);
      cmds.Add("stop open", CmdFlags.SafeRemote, delegate(CmdCall c) { CmdUnrule(c, false); });
      cmds.Add("stop close", CmdFlags.None, delegate(CmdCall c) { CmdUnrule(c, true); });
      cmds.Add("firewall", CmdFlags.LocalOnly, CmdFirewall);
      cmds.Add("stop firewall", CmdFlags.LocalOnly, delegate(CmdCall c)
      {
        if (wall == Wall.Off) { c.Err("firewall и так выключен"); return; }
        wall = Wall.Off; ini.Dirty(); Raise();
        c.Err("firewall выключен: что не запрещено правилом, разрешено (кроме портов служб); включить: firewall");
      });
      cmds.Add("game", CmdFlags.LocalOnly, CmdGame);
      cmds.Add("stop game", CmdFlags.LocalOnly, delegate(CmdCall c)
      {
        if (!game) { c.Say("отметки «запускаю игру» и так нет"); return; }
        game = false; ini.Dirty(); Publish(); Raise();
        c.Say("больше не запускаю игру");
      });
      loop.Add(this);
    }

    public string RulesPath { get { return path; } }
    public Wall Mode { get { return wall; } }

    public void SetNet(uint net, int prefix)
    {
      tunMask = Bytes.Mask(prefix); tunNet = net & tunMask;
    }

    public bool AnyService
    {
      get
      {
        foreach (Rule r in sorted)
          if (!r.Deny && r.Lo != 0 && r.Lo == r.Hi && windows[r.Lo] && (r.To == null || r.To.Kind == Place.Any || r.To.Kind == Place.My || r.To.IsMe)) return true;
        return false;
      }
    }

    internal Func<int, int, string> WhoListens = Listeners.Find;
    public bool Game { get { return game; } }
    public bool Silent { get { return silent; } }

    public static bool IsService(int port) { return port > 0 && port < 65536 && service[port]; }

    public static bool HasService(int lo, int hi)
    {
      for (int p = lo; p <= hi; p++) if (service[p]) return true;
      return false;
    }

    bool InTun(uint a) { return (a & tunMask) == tunNet; }
    uint AddrOf(int slot) { return slot > 0 && (ulong)slot < (ulong)(~tunMask) ? tunNet + (uint)slot : 0; }

    public End Me()
    {
      End e = new End();
      e.My = true; e.Slot = mesh.Me; e.Addr = AddrOf(mesh.Me);
      return e;
    }

    public End Point(int slot, uint addr)
    {
      End e = new End();
      if (slot == 0 && addr != 0 && InTun(addr))
      {
        uint h = addr & ~tunMask;
        if (h != 0 && h != ~tunMask) slot = (int)h;
      }
      if (addr == 0 && slot > 0) addr = AddrOf(slot);
      e.Slot = slot; e.Addr = addr;
      e.My = (slot > 0 && slot == mesh.Me) || (addr != 0 && ((addr >> 24) == 127 || (Mine != null && Mine(addr))));
      if (!e.My && addr != 0 && !InTun(addr))
      {
        e.Lan = Bytes.IsLocalNet(addr);
        e.Wan = !e.Lan && Bytes.IsUnicast(addr);
      }
      return e;
    }

    public Verdict Check(End from, End to, int proto, int port)
    {
      Verdict v = new Verdict();
      v.Service = (proto == Tcp || proto == Udp) && IsService(port) && !from.My;
      foreach (Rule r in sorted)
        if (r.Hits(from, to, proto, port, v.Service)) { v.Ok = !r.Deny; v.By = r; return v; }
      v.Ok = !v.Service && wall == Wall.Off;
      return v;
    }

    public bool Allows(End from, End to, int proto, int port) { return Check(from, to, proto, port).Ok; }

    public bool In(int from, int proto, int port) { return Check(Point(from, 0), Me(), proto, port).Ok; }
    public bool Out(int to, int proto, int port) { return Check(Me(), Point(to, 0), proto, port).Ok; }

    public bool OpenHere(int proto, int port) { return port > 0 && port < 65536 && (proto == Udp ? openU : openT)[port]; }

    public Rule Decided(int bit, int lo, int hi)
    {
      int proto = bit == MaskTcp ? Tcp : Udp;
      foreach (Rule r in sorted)
        if (r.From == null && r.To != null && r.To.Kind == Place.My && r.Proto == proto && r.Lo == lo && r.Hi == hi) return r;
      return null;
    }

    public int Undecided(int mask, int lo, int hi)
    {
      int m = 0;
      if ((mask & MaskUdp) != 0 && Decided(MaskUdp, lo, hi) == null) m |= MaskUdp;
      if ((mask & MaskTcp) != 0 && Decided(MaskTcp, lo, hi) == null) m |= MaskTcp;
      return m;
    }

    public static string AnswerRules(int mask, int lo, int hi)
    {
      List<string> l = new List<string>();
      foreach (int bit in new int[] { MaskUdp, MaskTcp })
        if ((mask & bit) != 0) l.Add(MyRule(bit, lo, hi, false).Canon);
      return string.Join(", ", l.ToArray());
    }

    static Rule MyRule(int bit, int lo, int hi, bool deny)
    {
      Rule r;
      Rule.Parse((deny ? "!" : "") + "my " + (bit == MaskTcp ? "tcp " : "udp ") + (lo == hi ? lo.ToString() : lo + "-" + hi), out r);
      return r;
    }

    public void Answer(int mask, int lo, int hi, bool yes, string why)
    {
      List<string> done = new List<string>();
      foreach (int bit in new int[] { MaskUdp, MaskTcp })
      {
        if ((mask & bit) == 0) continue;
        Rule r = MyRule(bit, lo, hi, !yes);
        if (Put(r)) done.Add(r.Canon);
      }
      if (done.Count == 0) return;
      Changed2();
      string rules = string.Join(", ", done.ToArray());
      if (yes) log.Say("открыто участникам: " + rules + (why != null ? " (" + why + ")" : "") + (HasService(lo, hi) && lo != hi ? " — кроме портов служб в диапазоне" : ""));
      else
      {
        List<string> undo = new List<string>();
        foreach (string d in done) undo.Add("stop close " + d.Substring(1));
        log.Say("закрыто: " + rules + (why != null ? " (" + why + ")" : "") + "; снять: " + string.Join("; ", undo.ToArray()));
      }
    }

    public void Accept(int mask, int lo, int hi, string why) { Answer(mask, lo, hi, true, why); }

    public void Knock(int from, int proto, int port)
    {
      if (wall != Wall.Ask || port <= 0 || port > 65535 || service[port] || (proto != Udp && proto != Tcp)) return;
      int bit = proto == Tcp ? MaskTcp : MaskUdp;
      if (Decided(bit, port, port) != null) return;
      int key = (proto << 16) | port;
      long now = loop.Now, at;
      if (knocked.Contains(key) || (lookedAt.TryGetValue(key, out at) && now - at < 10000)) return;
      long[] q;
      if (!knocksBy.TryGetValue(from, out q)) { if (knocksBy.Count > 256) knocksBy.Clear(); knocksBy[from] = q = new long[] { now, 0 }; }
      if (now - q[0] > 60000) { q[0] = now; q[1] = 0; }
      if (q[1] >= 4)
      {
        if (q[1]++ == 4) log.Print(mesh.Name(from) + " стучится в разные закрытые порты — похоже на перебор; минуту о его попытках не спрашиваю");
        return;
      }
      if (lookedAt.Count > 4096) lookedAt.Clear();
      lookedAt[key] = now;
      Func<int, int, string> who = WhoListens;
      jobs.Run<string>(delegate { return who(proto, port); }, delegate(string prog, Exception e)
      {
        if (e != null) prog = "";
        if (prog == null || wall != Wall.Ask || OpenHere(proto, port) || knocked.Contains(key) || Decided(bit, port, port) != null) return;
        knocked.Add(key);
        q[1]++;
        string name = mesh.Name(from), kind = proto == Tcp ? "tcp" : "udp";
        ask.Question("knock " + key, name + " подключается к " + kind.ToUpperInvariant() + " " + port + " этого компьютера" +
          (prog.Length > 0 ? " (там слушает " + prog + ")" : "") + " — открыть этот порт участникам (ответ запомнится правилом " + AnswerRules(bit, port, port) + ")?",
          delegate { Answer(bit, port, port, true, "к нему подключается " + name); },
          delegate { Answer(bit, port, port, false, "отказ " + name); },
          delegate { log.Print("о порте " + kind + " " + port + " не ответили — до перезапуска не спрашиваю (открыть: open my " + kind + " " + port + ")"); });
      });
    }

    public bool OpenAt(int slot, int mask, int lo, int hi)
    {
      if (slot == mesh.Me)
      {
        for (int p = lo; p <= hi; p++)
          if (((mask & MaskUdp) != 0 && !openU[p]) || ((mask & MaskTcp) != 0 && !openT[p])) return false;
        return true;
      }
      List<Range> l;
      if (!openOf.TryGetValue(slot, out l)) return false;
      for (int bit = 1; bit <= 2; bit <<= 1)
      {
        if ((mask & bit) == 0) continue;
        bool ok = false;
        foreach (Range r in l) if (r.Mask == bit && r.Lo <= lo && hi <= r.Hi) { ok = true; break; }
        if (!ok) return false;
      }
      return true;
    }

    public bool GameAt(int slot) { return slot == mesh.Me ? game : gameOf.Contains(slot); }

    public void NoGameCheck(string key, string what, Action go) { NoGameCheck(key, what, go, null); }

    public void NoGameCheck(string key, string what, Action go, Action no)
    {
      if (game || silent) { go(); return; }
      ask.Question(key, "У вас нет игры. Точно продолжить — " + what + "?", go, no, null);
    }

    public void GameCheck(string key, string what, Action go)
    {
      if (!game || silent) { go(); return; }
      ask.Question(key, "У вас запущена игра, а listen нужен тем, кто к ней подключается. Точно продолжить — " + what + "?", go, null);
    }

    public static bool ParseSpec(string[] args, int at, out int mask, out int lo, out int hi)
    {
      mask = MaskBoth; lo = hi = 0;
      if (at >= args.Length) return false;
      string a = args[at].ToLowerInvariant();
      if (a == "udp" || a == "tcp") { mask = a == "udp" ? MaskUdp : MaskTcp; at++; }
      if (at != args.Length - 1) return false;
      return Bytes.ParsePorts(args[at], out lo, out hi);
    }

    public static string Spec(int mask, int lo, int hi)
    {
      return (mask == MaskUdp ? "udp " : mask == MaskTcp ? "tcp " : "udp и tcp ") + (lo == hi ? lo.ToString() : lo + "-" + hi);
    }

    Rule CmdRule(CmdCall c, string name, bool deny)
    {
      Rule r;
      string err = Rule.Parse(string.Join(" ", c.Args), out r);
      if (err != null) { c.Err(name + ": " + err + " (вид: " + name + " [куда] [udp|tcp] [порт[-порт]] [откуда]; help " + name + ")"); return null; }
      if (r.Deny && !deny) { c.Err(name + ": запрет — это close (или block), а не open !"); return null; }
      r.Deny = deny;
      r.Text = r.Canon;
      return r;
    }

    bool RemoteOk(CmdCall c, Rule r, string what)
    {
      if (c.From == 0) return true;
      bool my = r.To != null && (r.To.Kind == Place.My || (r.To.Kind == Place.Peer && r.To.IsMe));
      if (!my) { c.Err(what + " по просьбе — только для этого компьютера: " + what + " my …; сквозь него (lan, wan, адреса, *) — только с его клавиатуры"); return false; }
      if (r.Lo != 0 && r.Lo == r.Hi && service[r.Lo]) { c.Err("порт " + r.Lo + " — порт службы: его разрешает только владелец компьютера, с этой клавиатуры"); return false; }
      return true;
    }

    void CmdOpen(CmdCall c)
    {
      if (c.Args.Length == 0) { ListRules(c); return; }
      Rule r = CmdRule(c, "open", false);
      if (r == null) return;
      Resolve(r);
      if (!RemoteOk(c, r, "open")) return;
      string text = r.Canon;
      Action go = delegate
      {
        if (!Put(r)) { log.Tell(c, 'g', "уже есть: " + text, true); return; }
        Changed2();
        log.Tell(c, 'g', "открыто: " + text + Notes(r), true);
      };
      bool here = r.To == null || r.To.Kind == Place.Any || r.To.Kind == Place.My || r.To.IsMe;
      if (here) NoGameCheck("open " + text, "открыть " + text, go); else go();
    }

    void CmdClose(CmdCall c)
    {
      if (c.Args.Length == 0) { ListRules(c); return; }
      Rule r = CmdRule(c, "close", true);
      if (r == null) return;
      Resolve(r);
      if (!Put(r)) { c.Say("уже есть: " + r.Canon); return; }
      Changed2();
      c.Say("закрыто: " + r.Canon + Notes(r));
    }

    void CmdUnrule(CmdCall c, bool deny)
    {
      string name = deny ? "stop close" : "stop open";
      if (c.Args.Length == 1 && c.Arg(0).ToLowerInvariant() == "all")
      {
        if (c.From != 0) { c.Err(name + " all — только с клавиатуры этого компьютера (по просьбе — по одному правилу)"); return; }
        int n = RemoveAll(delegate(Rule x) { return x.Deny == deny; });
        if (n == 0) { c.Say(deny ? "запрещающих правил нет" : "разрешающих правил нет"); return; }
        Changed2();
        c.Say("убрано правил: " + n);
        return;
      }
      if (c.Args.Length == 0) { c.Err(name + ": какое правило — так же, как в " + (deny ? "close" : "open") + " (или all)"); return; }
      Rule r = CmdRule(c, deny ? "close" : "open", deny);
      if (r == null) return;
      Resolve(r);
      if (deny && !RemoteOk(c, r, name)) return;
      string key = r.Key;
      int k = RemoveAll(delegate(Rule x) { return x.Deny == deny && x.Key == key; });
      if (k == 0) { c.Err(name + ": такого правила нет — " + r.Canon + " (список: open без слов)"); return; }
      Changed2();
      c.Say("убрано: " + r.Canon);
    }

    string Notes(Rule r)
    {
      StringBuilder sb = new StringBuilder();
      foreach (Spot s in new Spot[] { r.To, r.From })
        if (s != null && s.Kind == Place.Peer && s.Slot == 0 && !s.IsMe) sb.Append("; участника «" + s.Text + "» сейчас нет — правило ждёт его");
      if (!r.Deny && r.Lo != 0 && r.Lo != r.Hi && HasService(r.Lo, r.Hi)) sb.Append("; кроме портов служб в диапазоне — их разрешает только правило с портом отдельно");
      return sb.ToString();
    }

    void CmdFirewall(CmdCall c)
    {
      string a = c.Arg(0) == null ? "block" : c.Arg(0).ToLowerInvariant();
      if ((a != "block" && a != "ask") || c.Args.Length > 1) { c.Err("firewall: без слов или block — что не разрешено правилом, запрещено; ask — спрашивать, когда стучатся в закрытый порт; stop firewall — выключить"); return; }
      Wall w = a == "ask" ? Wall.Ask : Wall.Block;
      if (w != wall) { wall = w; ini.Dirty(); Raise(); }
      if (w == Wall.Ask) knocked.Clear();
      string p = path, file = Path.GetFileName(path);
      int at = edits;
      jobs.InOrder<RulesFile>(delegate { return ReadFile(p); }, delegate(RulesFile f, Exception e)
      {
        if (f == null) { f = new RulesFile(); f.Error = e != null ? e.Message : "?"; }
        string err = null;
        List<string> change = null;
        if (f.Error != null) err = "firewall: не прочитать " + file + " (" + f.Error + ") — правила прежние";
        else if (edits != at) err = "firewall: пока читался " + file + ", правила поменяла команда — файл не применён (прочитать снова: firewall)";
        else change = Reload(f);
        c.Say(w == Wall.Block
          ? "firewall: что не разрешено правилом, запрещено — это видно на полосках; правил: " + sorted.Length
          : "firewall: учусь — когда к закрытому порту подключаются, а на нём слушает программа, спрошу, открыть ли его; правил: " + sorted.Length);
        if (err != null) { c.Err(err); return; }
        foreach (string l in change) c.Say(l);
        foreach (string b in f.Bad) c.Err("firewall: " + file + ", " + b);
      });
    }

    void CmdGame(CmdCall c)
    {
      string a = c.Arg(0);
      if (a == null)
      {
        if (game) { c.Say("уже отмечено: запускаю игру"); return; }
        game = true; ini.Dirty(); Publish(); Raise();
        c.Say("запускаю игру — видят все" + (silent ? "" : "; при своём listen спрошу «точно?»"));
        return;
      }
      a = a.ToLowerInvariant();
      if (a != "ask" && a != "silent") { c.Err("game: без слов — отметить «запускаю игру»; ask | silent — задавать ли лишние вопросы «точно?»"); return; }
      silent = a == "silent";
      ini.Dirty();
      c.Say("лишние вопросы «точно?» (об игре): " + (silent ? "не задаю (silent)" : "задаю (ask)"));
    }

    void ListRules(CmdCall c)
    {
      c.Say("firewall: " + ModeText() + "; правила, сверху — главнее" + (sorted.Length == 0 ? ": нет" : ":"));
      foreach (Rule r in sorted)
      {
        string note = "";
        foreach (Spot s in new Spot[] { r.To, r.From })
          if (s != null && s.Kind == Place.Peer && s.Slot == 0 && !s.IsMe) note = "  (участника «" + s.Text + "» нет)";
        c.Say("  " + r.Text + note);
      }
      foreach (Member m in mesh.Members)
      {
        if (m.Slot == mesh.Me) continue;
        List<Range> l;
        string g = gameOf.Contains(m.Slot) ? " (запускает игру)" : "";
        if (openOf.TryGetValue(m.Slot, out l) && l.Count > 0) c.Say("у " + mesh.Name(m.Slot) + g + " открыто: " + Describe(l));
        else if (g.Length > 0) c.Say("у " + mesh.Name(m.Slot) + g + ": закрыто всё");
      }
    }

    string ModeText()
    {
      return wall == Wall.Block ? "block (не разрешено — запрещено)" : wall == Wall.Ask ? "ask (спрашиваю о закрытых портах)" : "ВЫКЛЮЧЕН (не запрещено — разрешено, кроме служб)";
    }

    void Compile()
    {
      List<Rule> l = new List<Rule>();
      int order = 0;
      foreach (Item it in items) if (it.Rule != null) { it.Rule.Order = order++; Resolve(it.Rule); l.Add(it.Rule); }
      l.Sort(Rule.Compare);
      sorted = l.ToArray();
      FillOpen();
    }

    void Resolve(Rule r)
    {
      foreach (Spot s in new Spot[] { r.To, r.From })
      {
        if (s == null || s.Kind != Place.Peer) continue;
        s.Slot = 0; s.IsMe = false;
        if (s.Num > 0) s.Slot = s.Num;
        else
        {
          int found = 0, nick = 0, nicks = 0;
          foreach (Member m in mesh.Members)
          {
            if (string.Equals(mesh.Name(m.Slot), s.Name, StringComparison.OrdinalIgnoreCase)) { found = m.Slot; break; }
            if (string.Equals(m.Nick, s.Name, StringComparison.OrdinalIgnoreCase)) { nick = m.Slot; nicks++; }
          }
          if (found == 0 && nicks == 1) found = nick;
          if (found == 0 && mesh.Me == 0 && string.Equals(mesh.MyName(), s.Name, StringComparison.OrdinalIgnoreCase)) s.IsMe = true;
          s.Slot = found;
        }
        if (s.Slot != 0 && s.Slot == mesh.Me) s.IsMe = true;
      }
    }

    void FillOpen()
    {
      End any = new End(), me = Me();
      any.Slot = -1;
      List<int> cut = new List<int>();
      cut.Add(1); cut.Add(65536);
      foreach (Rule r in sorted) if (r.Lo != 0) { cut.Add(r.Lo); cut.Add(r.Hi + 1); }
      for (int p = 1; p < 65536; p++) if (service[p]) { cut.Add(p); cut.Add(p + 1); }
      cut.Sort();
      foreach (int proto in new int[] { Udp, Tcp })
      {
        bool[] a = proto == Udp ? openU : openT;
        for (int i = 0; i + 1 < cut.Count; i++)
        {
          int lo = cut[i], hi = cut[i + 1] - 1;
          if (lo > hi || lo > 65535) continue;
          bool svc = service[lo] && lo == hi;
          bool ok = false;
          foreach (Rule r in sorted) if (r.Hits(any, me, proto, lo, svc)) { ok = !r.Deny; break; }
          for (int p = lo; p <= hi && p < 65536; p++) a[p] = ok;
        }
      }
    }

    void Changed2()
    {
      Compile();
      Publish(); Raise();
      Save();
    }

    static List<Range> Ranges(bool[] a, int mask)
    {
      List<Range> l = new List<Range>();
      for (int p = 1; p < 65536; p++)
      {
        if (!a[p]) continue;
        int q = p;
        while (q + 1 < 65536 && a[q + 1]) q++;
        Range r; r.Mask = mask; r.Lo = p; r.Hi = q;
        l.Add(r);
        p = q;
      }
      return l;
    }

    static string Describe(bool[] u, bool[] t)
    {
      List<Range> l = Ranges(u, MaskUdp);
      l.AddRange(Ranges(t, MaskTcp));
      return Describe(l);
    }

    static string Describe(List<Range> l)
    {
      if (l.Count == 0) return "закрыто всё";
      StringBuilder sb = new StringBuilder();
      foreach (Range r in l) { if (sb.Length > 0) sb.Append(", "); sb.Append(Spec(r.Mask, r.Lo, r.Hi)); }
      return sb.ToString();
    }

    void Publish()
    {
      StringBuilder sb = new StringBuilder();
      foreach (Range r in Ranges(openU, MaskUdp)) if (!AppendRange(sb, 'u', r)) break;
      foreach (Range r in Ranges(openT, MaskTcp)) if (!AppendRange(sb, 't', r)) break;
      mesh.Publish("open", sb.ToString());
      mesh.Publish("game", game ? "1" : "");
    }

    static bool AppendRange(StringBuilder sb, char p, Range r)
    {
      string s = p + (r.Lo == r.Hi ? r.Lo.ToString() : r.Lo + "-" + r.Hi);
      if (sb.Length + s.Length + 1 > 500) return false;
      if (sb.Length > 0) sb.Append(',');
      sb.Append(s);
      return true;
    }

    void OnMesh()
    {
      openOf.Clear(); gameOf.Clear();
      foreach (Member m in mesh.Members)
      {
        if (m.Attr("game") == "1") gameOf.Add(m.Slot);
        string o = m.Attr("open");
        if (o == null) continue;
        List<Range> l = new List<Range>();
        foreach (string part in o.Split(','))
        {
          if (part.Length < 2 || (part[0] != 'u' && part[0] != 't')) continue;
          int lo, hi;
          if (!Bytes.ParsePorts(part.Substring(1), out lo, out hi)) continue;
          Range r; r.Mask = part[0] == 'u' ? MaskUdp : MaskTcp; r.Lo = lo; r.Hi = hi;
          l.Add(r);
        }
        openOf[m.Slot] = l;
      }
      string before = OpenSig();
      Compile();
      if (OpenSig() != before) { Publish(); Raise(); }
    }

    string OpenSig() { return Describe(openU, openT); }

    void Raise()
    {
      Action a = Changed;
      if (a != null) a();
    }

    public void Tick(long now) { }

    public void Status(Action<string> say)
    {
      say("firewall: " + ModeText() + "; правил " + sorted.Length + "; открыто здесь любому участнику — " + Describe(openU, openT) +
          "; игра: " + (game ? "запускаю" : "нет") + (silent ? " (без лишних вопросов)" : ""));
    }

    public void Shutdown() { }
  }
}
