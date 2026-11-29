using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace TcpWire
{
  public sealed class Control : IModule
  {
    public enum Mode { Deny, Ask, Allow }
    static readonly string[] ModeNames = { "deny", "ask", "allow" };
    const byte SvcLine = 3, SvcCmd = 4;
    const int LineBurst = 40, LinePerSec = 10, MaxRemoteLine = 300, HelpWidth = 76;

    readonly Loop loop;
    readonly Mesh mesh;
    readonly Commands cmds;
    readonly Ask ask;
    readonly Journal log;
    readonly Settings ini;
    readonly HelpText help = HelpText.Load();
    readonly List<Func<string, int>> resolvers = new List<Func<string, int>>();
    readonly Dictionary<int, double[]> lineTokens = new Dictionary<int, double[]>();
    Mode mode = Mode.Ask;
    string logWant;

    public Control(Loop loop, Mesh mesh, Commands cmds, Ask ask, Journal log, Settings ini)
    {
      this.loop = loop; this.mesh = mesh; this.cmds = cmds; this.ask = ask; this.log = log; this.ini = ini;
      mesh.Service(SvcLine, OnLine, Visible.Talk);
      mesh.Service(SvcCmd, OnCmd, Visible.Talk);
      log.Added += OnAdded;
      log.Replaced += OnReplaced;
      log.LogStopped += delegate { logWant = null; ini.Dirty(); };

      ini.Key("remote", delegate { return mode == Mode.Ask ? "" : ModeNames[(int)mode]; }, delegate(string v)
      {
        int m = Array.IndexOf(ModeNames, v.ToLowerInvariant());
        if (m >= 0) mode = (Mode)m;
        if (mode == Mode.Allow) log.Print("команды от других участников выполняются без вопросов (remote allow); спрашивать — remote ask");
      });
      ini.Key("log", delegate { return logWant ?? ""; }, delegate(string v) { OpenLog(v, null); });

      cmds.Add("help", CmdFlags.LocalOnly, Help);
      cmds.Add("status", CmdFlags.SafeRemote, delegate(CmdCall c) { foreach (IModule m in loop.Modules) m.Status(c.Say); });
      cmds.Add("remote", CmdFlags.LocalOnly, CmdRemote);
      cmds.Add("log", CmdFlags.LocalOnly, delegate(CmdCall c) { OpenLog(c.Arg(0) ?? "tcpwire.log", c); });
      cmds.Add("stop log", CmdFlags.LocalOnly, delegate(CmdCall c)
      {
        if (log.LogPath == null) { c.Err("лог не ведётся"); return; }
        c.Say("лог остановлен");
        log.CloseLog(); logWant = null; ini.Dirty();
      });
      loop.Add(this);
    }

    public void Resolver(Func<string, int> find) { resolvers.Add(find); }

    public int Find(string key) { return Resolve(key); }

    public List<string> HelpErrors() { return help.Check(cmds, "@", "server", "client"); }

    public void Submit(string line, long started)
    {
      line = (line ?? "").Trim();
      if (line.Length == 0 || ask.Answer(line, started)) return;
      string[] w = Commands.Words(line);
      string first = w[0].ToLowerInvariant();
      if (first == "server" || first == "client" || (first.Length > 1 && first[0] == '@')) { Addressed(line, w); return; }
      Cmd c = cmds.Find(w);
      if (c != null)
      {
        Entry e = log.Echo(Masked(c, line, w, 0), true);
        Expect(e, 0, line);
        Run(c, line, w, 0, e, Local(e));
        return;
      }
      if (cmds.IsFirstWord(first))
      {
        Entry e = log.Echo(line, true);
        log.Under(e, 'r', first + ": " + Hint(first), true);
        return;
      }
      if (log.Leaks(line)) { log.PrintErr("в строке ключ сети — в чат она не отправлена"); return; }
      log.Echo(line, false);
    }

    public bool IsCommandWord(string w)
    {
      string c = (w ?? "").ToLowerInvariant();
      return c == "server" || c == "client" || (c.Length > 1 && c[0] == '@') || cmds.IsFirstWord(c);
    }

    string Hint(string first)
    {
      List<string> l = new List<string>();
      foreach (Cmd c in cmds.Starting(first)) l.Add(c.Words.Length > 1 ? c.Words[1] : c.Name);
      return l.Count > 0 ? string.Join(" | ", l.ToArray()) : "?";
    }

    static string Masked(Cmd c, string line, string[] w, int skip)
    {
      if (c == null || (c.Flags & CmdFlags.Secret) == 0 || w.Length <= skip + c.Words.Length) return line;
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < skip + c.Words.Length; i++) sb.Append(w[i]).Append(' ');
      return sb.Append("***").ToString();
    }

    Action<char, string> Local(Entry e) { return delegate(char col, string t) { log.Under(e, col, t, true); }; }

    void Run(Cmd c, string line, string[] words, int from, Entry e, Action<char, string> output)
    {
      CmdCall k = cmds.Call(c, line, words, from, output);
      k.At = loop.Now;
      k.All = delegate(char col, string t) { log.Under(e, col, t, true); };
      k.Here = delegate(char col, string t) { if (col == 's') log.UnderSecret(e, t); else log.Under(e, col, t, false); };
      try { c.Run(k); }
      catch (Exception ex) { output('r', c.Name + ": " + ex.Message); }
    }

    void Addressed(string line, string[] w)
    {
      string[] rest = new string[w.Length - 1];
      Array.Copy(w, 1, rest, 0, rest.Length);
      Cmd c = rest.Length > 0 ? cmds.Find(rest) : null;
      Entry e = log.Echo(Masked(c, line, w, 1), true);
      Expect(e, 0, line);
      if (rest.Length == 0 || c == null) { log.Under(e, 'r', w[0] + ": дальше нужна команда, например " + w[0] + " status", true); return; }
      if ((c.Flags & CmdFlags.LocalOnly) != 0) { log.Under(e, 'r', "«" + c.Name + "» выполняется только на своей стороне", true); return; }
      string restLine = line.Substring(line.IndexOf(w[0], StringComparison.Ordinal) + w[0].Length).Trim();
      List<int> targets = Targets(w[0]);
      if (targets == null) { log.Under(e, 'r', "нет участника «" + w[0].Substring(1) + "» (имя, номер или адрес)", true); return; }
      if (targets.Count == 0) { log.Under(e, 'r', "клиентов нет", true); return; }
      byte[] req = Encoding.UTF8.GetBytes("req\t" + e.Id.ToString(CultureInfo.InvariantCulture) + "\t" + restLine);
      foreach (int t in targets)
      {
        if (t == mesh.Me) { Run(c, restLine, rest, 0, e, Local(e)); continue; }
        if (!mesh.SendTo(t, SvcCmd, req, Cls.Control)) log.Under(e, 'r', "нет связи с " + mesh.Name(t), true);
      }
    }

    List<int> Targets(string word)
    {
      List<int> targets = new List<int>();
      string first = word.ToLowerInvariant();
      if (first == "server") targets.Add(Mesh.Hub);
      else if (first == "client") { foreach (Member m in mesh.Members) if (m.Slot != Mesh.Hub) targets.Add(m.Slot); }
      else
      {
        int slot = Resolve(word.Substring(1));
        if (slot == 0) return null;
        targets.Add(slot);
      }
      return targets;
    }

    int Resolve(string key)
    {
      int n;
      Member[] ms = mesh.Members;
      if (int.TryParse(key, out n)) { foreach (Member m in ms) if (m.Slot == n) return n; }
      foreach (Member m in ms) if (string.Equals(mesh.Name(m.Slot), key, StringComparison.OrdinalIgnoreCase)) return m.Slot;
      int found = 0;
      foreach (Member m in ms)
        if (string.Equals(m.Nick, key, StringComparison.OrdinalIgnoreCase)) { if (found != 0) return 0; found = m.Slot; }
      if (found != 0) return found;
      foreach (Func<string, int> f in resolvers) { int s = f(key); if (s != 0) return s; }
      return 0;
    }

    void Expect(Entry e, int author, string text)
    {
      string[] w = Commands.Words(text);
      if (w.Length == 0) return;
      string first = w[0].ToLowerInvariant();
      bool want;
      if (first == "server" || first == "client" || (first.Length > 1 && first[0] == '@'))
      {
        if (author == 0) want = true;
        else
        {
          List<int> to = first == "server" ? new List<int>(new int[] { Mesh.Hub })
                       : first == "client" ? (mesh.Me != Mesh.Hub ? new List<int>(new int[] { mesh.Me }) : new List<int>())
                       : Targets(w[0]);
          want = to != null && to.Contains(mesh.Me);
        }
      }
      else if (cmds.Find(w) == null) want = cmds.IsFirstWord(first);
      else
      {
        HelpText.Seen s = help.SeenBy(w);
        want = s == HelpText.Seen.All || (s == HelpText.Seen.Self && author == 0);
      }
      if (want) log.Expect(e, loop.Now + Commands.LateMs);
    }

    public void Remote(int from, string what, Action run) { Decide(from, what, run, false, null); }

    public void Approve(int from, string what, Action run) { Decide(from, what, run, true, null); }

    void Decide(int from, string what, Action run, bool shared, Entry e)
    {
      if (from == mesh.Me || from == 0) { run(); return; }
      string who = mesh.Name(from);
      Cmd c = cmds.Find(Commands.Words(what));
      if (c != null && (c.Flags & CmdFlags.LocalOnly) != 0) { Tell(e, 'r', "«" + c.Name + "» выполняется только на своей стороне", "«" + c.Name + "» выполняется только на своей стороне (просит " + who + ")", true); return; }
      if (mode == Mode.Deny) { Tell(e, 'r', "просьба отклонена: здесь remote deny", "просьба от " + who + " отклонена, здесь remote deny: " + what, true); return; }
      if (!shared && mode != Mode.Allow && c != null && (c.Flags & CmdFlags.SafeRemote) != 0)
      {
        Tell(e, 'g', "выполняю по просьбе " + who, "выполняю по просьбе " + who + ": " + what, false);
        run();
        return;
      }
      if (mode == Mode.Allow)
      {
        Tell(e, 'g', "выполняю без вопросов (remote allow)", "выполняю по просьбе " + who + ": " + what, true);
        run();
        return;
      }
      Line wait = Tell(e, 'g', "жду ответа здесь (yes/no)", who + " просит здесь: " + what + " — жду ответа", true);
      ask.Question("cmd " + from + " " + what, who + " просит выполнить здесь: " + what,
        delegate { Retell(wait, e, 'g', "разрешено", "разрешено по просьбе " + who + ": " + what); run(); },
        delegate { Retell(wait, e, 'r', "просьба отклонена", "просьба от " + who + " отклонена: " + what); });
    }

    Line Tell(Entry e, char col, string under, string alone, bool all)
    {
      if (e != null) return log.Under(e, col, under, all);
      if (!all) return (col == 'r' ? log.PrintErr(alone) : log.Print(alone)).Head;
      return (col == 'r' ? log.Err(alone) : log.Say(alone)).Head;
    }

    void Retell(Line wait, Entry e, char col, string under, string alone)
    {
      if (wait != null) log.Replace(wait, col, e != null ? under : alone);
      else Tell(e, col, under, alone, true);
    }

    void CmdRemote(CmdCall c)
    {
      string a = c.Arg(0);
      int m = a == null ? -1 : Array.IndexOf(ModeNames, a.ToLowerInvariant());
      if (a != null && m < 0) { c.Err("remote: ask — спрашивать меня, allow — выполнять без вопросов, deny — отклонять"); return; }
      if (m >= 0) { mode = (Mode)m; ini.Dirty(); }
      c.Say("команды от других участников: " + (mode == Mode.Ask ? "спрашивать меня (ask); status, stop … выполняются без вопроса"
                                                : mode == Mode.Allow ? "выполнять без вопросов (allow) — любой участник распоряжается этим компьютером в пределах TcpWire"
                                                : "отклонять (deny)"));
    }

    bool OnCmd(int from, byte[] m, int off, int len)
    {
      string[] p = Encoding.UTF8.GetString(m, off, len).Split(new char[] { '\t' }, 4);
      uint id;
      if (p.Length < 3 || !uint.TryParse(p[1], NumberStyles.None, CultureInfo.InvariantCulture, out id)) return false;
      if (p[0] == "req")
      {
        string rest = p[2];
        if (rest.Length > MaxRemoteLine) return false;
        string[] w = Commands.Words(rest);
        Cmd c = w.Length > 0 ? cmds.Find(w) : null;
        Entry e = log.Find(from, id, true);
        Action<char, string> reply = delegate(char col, string text)
        {
          log.Under(e, col, text, false);
          mesh.SendTo(from, SvcCmd, Encoding.UTF8.GetBytes("rep\t" + p[1] + "\t" + col + "\t" + text), Cls.Control);
        };
        if (c == null) { reply('r', "нет такой команды: " + (w.Length > 0 ? w[0] : "")); return true; }
        if ((c.Flags & CmdFlags.LocalOnly) != 0) { reply('r', "«" + c.Name + "» выполняется только на своей стороне"); return true; }
        Decide(from, rest, delegate { Run(c, rest, w, from, e, reply); }, false, e);
        return true;
      }
      if (p[0] == "rep")
      {
        if (p.Length < 4 || p[2].Length != 1) return false;
        Entry e = log.Find(0, id, true);
        log.UnderFrom(e, from, mesh.Name(from), from == Mesh.Hub ? 1 : 2, Foreign(p[2][0]), Unask(p[3]));
        return true;
      }
      return false;
    }

    static char Foreign(char col) { return col == 'y' ? 'b' : "gcGr".IndexOf(col) >= 0 ? col : 'g'; }
    static string Unask(string t) { return t.TrimStart().StartsWith("?") ? t.TrimStart().TrimStart('?').TrimStart() : t; }

    void OnAdded(Line l)
    {
      if (!l.Shared || mesh.Role == Role.None || l.Entry == null) return;
      Entry e = l.Entry;
      char kind = l.Head ? l.Sep : '-';
      int author = l.Head ? 0 : e.Author;
      string s = kind + "\t" + l.Col + "\t" + author.ToString(CultureInfo.InvariantCulture) + "\t" + e.Id.ToString(CultureInfo.InvariantCulture) + "\t" + l.Text;
      mesh.SendTo(Mesh.All, SvcLine, Encoding.UTF8.GetBytes(s), Cls.Control);
    }

    void OnReplaced(Line l)
    {
      if (!l.Shared || mesh.Role == Role.None || l.Entry == null) return;
      Entry e = l.Entry;
      int author = l.Head ? 0 : e.Author;
      string s = "~\t" + l.Col + "\t" + author.ToString(CultureInfo.InvariantCulture) + "\t" + e.Id.ToString(CultureInfo.InvariantCulture) + "\t" + l.Text;
      mesh.SendTo(Mesh.All, SvcLine, Encoding.UTF8.GetBytes(s), Cls.Control);
    }

    bool OnLine(int from, byte[] m, int off, int len)
    {
      if (len < 2 || !LineOk(from)) return false;
      string[] p = Encoding.UTF8.GetString(m, off, len).Split(new char[] { '\t' }, 5);
      int author;
      uint id;
      if (p.Length < 5 || p[0].Length != 1 || p[1].Length != 1 || !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out author)
          || !uint.TryParse(p[3], NumberStyles.None, CultureInfo.InvariantCulture, out id)) return false;
      char kind = p[0][0], col = Foreign(p[1][0]);
      string text = Unask(p[4].Length > 2000 ? p[4].Substring(0, 2000) : p[4]);
      int role = from == Mesh.Hub ? 1 : 2;
      if (kind == '>' || kind == ':')
      {
        Entry e = log.AddFrom(from, id, mesh.Name(from), role, kind, col, text);
        if (kind == '>' && col == 'G') Expect(e, from, text);
        return true;
      }
      if (kind == '~')
      {
        Entry at = log.Find(author == 0 ? from : author == mesh.Me ? 0 : author, id, false);
        Line was = null;
        if (at != null)
        {
          for (int i = at.Out.Count - 1; i >= 0 && was == null; i--) if (at.Out[i].By == from) was = at.Out[i];
          if (was == null && author == 0 && at.Head != null && at.Head.By == from) was = at.Head;
        }
        if (was != null) { log.Replace(was, col, text); return true; }
        kind = '-';
      }
      if (kind != '-') return false;
      Entry under = log.Find(author == 0 ? from : author == mesh.Me ? 0 : author, id, true);
      log.UnderFrom(under, from, mesh.Name(from), role, col, text);
      return true;
    }

    bool LineOk(int from)
    {
      double[] tk;
      long now = loop.Now;
      if (!lineTokens.TryGetValue(from, out tk)) lineTokens[from] = tk = new double[] { LineBurst, now };
      tk[0] = Math.Min(LineBurst, tk[0] + (now - tk[1]) * LinePerSec / 1000.0);
      tk[1] = now;
      if (tk[0] < 1) return false;
      tk[0] -= 1;
      return true;
    }

    void Help(CmdCall c)
    {
      foreach (string s in help.Answer(c.Args, HelpWidth)) c.Note(s);
    }

    void OpenLog(string path, CmdCall c)
    {
      string full = System.IO.Path.IsPathRooted(path) ? path : System.IO.Path.Combine(System.IO.Path.GetDirectoryName(ini.Path) ?? "", path);
      log.OpenLog(full);
      logWant = path;
      ini.Dirty();
      if (c != null) c.Say("пишу ленту в " + System.IO.Path.GetFileName(full));
    }

    public void Tick(long now) { }

    public void Status(Action<string> say)
    {
      say("команды от других: " + ModeNames[(int)mode] + (log.LogPath != null ? "; лог: " + System.IO.Path.GetFileName(log.LogPath) : ""));
    }

    public void Shutdown() { }
  }
}
