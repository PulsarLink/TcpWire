using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;

namespace TcpWire
{
  public sealed class Line
  {
    public string Stamp, Name, Text;
    public int Role;
    public char Sep;
    public char Col;
    public bool Shared;
    public bool Secret;
    public Entry Entry;
    public bool Head;
    public int By;
    public bool Cont;
  }

  public sealed class Entry
  {
    public int Author;
    public uint Id;
    public Line Head;
    public readonly List<Line> Out = new List<Line>();
    public long WaitUntil;
    public bool Mine { get { return Author == 0; } }
    public bool Waiting(long now) { return Out.Count == 0 && WaitUntil > now; }
  }

  public sealed class Journal
  {
    const int Keep = 6000;
    readonly Loop loop;
    readonly List<Line> lines = new List<Line>();
    readonly ReadOnlyCollection<Line> view;
    readonly List<Entry> entries = new List<Entry>();
    readonly ReadOnlyCollection<Entry> entryView;
    readonly Dictionary<ulong, Entry> byKey = new Dictionary<ulong, Entry>();
    readonly List<string> secrets = new List<string>();
    int entryLines;
    uint nextId = (uint)new Random().Next();
    LogFile log;

    public Func<string> MyName = delegate { return "здесь"; };
    public Func<int> MyRole = delegate { return 0; };

    public event Action<Line> Added;
    public event Action<Line> Replaced;
    public event Action LogStopped;

    public Journal(Loop loop)
    {
      this.loop = loop;
      view = lines.AsReadOnly();
      entryView = entries.AsReadOnly();
    }

    public IList<Line> Lines { get { return view; } }
    public IList<Entry> Entries { get { return entryView; } }

    public Entry Say(string t) { return Own(':', 'g', t); }
    public Entry Warn(string t) { return Own(':', 'y', t); }
    public Entry Err(string t) { return Own(':', 'r', t); }
    public Entry Echo(string typed, bool isCmd) { return Own('>', isCmd ? 'G' : 'c', typed); }

    public Entry Print(string t) { return Head(null, 0, 0, 0, ' ', 'g', t, false, false); }
    public Entry PrintErr(string t) { return Head(null, 0, 0, 0, ' ', 'r', t, false, false); }
    public Entry PrintAsk(string t) { return Head(null, 0, 0, 0, ' ', 'y', t, false, false); }

    public Entry PrintSecret(string t) { return Head(null, 0, 0, 0, ' ', 'G', t, false, true); }

    public Entry AddFrom(int from, uint id, string name, int role, char sep, char col, string text)
    {
      return Head(name, role, from, id, sep, col, text, false, false);
    }

    public Line Under(Entry e, char col, string text, bool shared) { return Child(e, MyName(), MyRole(), 0, col, text, shared, false); }

    public void UnderSecret(Entry e, string text) { Child(e, MyName(), MyRole(), 0, 'G', text, false, true); }

    public Line UnderFrom(Entry e, int from, string name, int role, char col, string text) { return Child(e, name, role, from, col, text, false, false); }

    public void Replace(Line l, char col, string text)
    {
      if (l == null) return;
      text = Clean(text ?? "");
      if (!l.Secret) text = Mask(text);
      l.Col = col; l.Text = text;
      if (!l.Secret && log != null) log.Write(Plain(l));
      Action<Line> a = Replaced;
      if (a != null) a(l);
    }

    public void Tell(CmdCall c, char col, string text, bool all)
    {
      if (c != null && loop.Now - c.At < Commands.LateMs) { if (all) c.All(col, text); else c.Here(col, text); return; }
      if (all) Own(':', col, text);
      else Head(null, 0, 0, 0, ' ', col, text, false, false);
    }

    public Entry Find(int author, uint id, bool create)
    {
      Entry e;
      if (byKey.TryGetValue(Key(author, id), out e) || !create) return e;
      e = NewEntry(author, id);
      return e;
    }

    public void Expect(Entry e, long until) { if (e != null && e.Out.Count == 0) e.WaitUntil = until; }

    static ulong Key(int author, uint id) { return ((ulong)(uint)author << 32) + id; }

    Entry NewEntry(int author, uint id)
    {
      Entry e = new Entry();
      e.Author = author; e.Id = id;
      entries.Add(e);
      byKey[Key(author, id)] = e;
      return e;
    }

    Entry Own(char sep, char col, string t) { return Head(MyName(), MyRole(), 0, 0, sep, col, t, true, false); }

    Entry Head(string name, int role, int author, uint id, char sep, char col, string text, bool shared, bool secret)
    {
      Entry e = null;
      if (author == 0) e = NewEntry(0, nextId++);
      else if (!byKey.TryGetValue(Key(author, id), out e) || e.Head != null) e = NewEntry(author, id);
      Line l = Make(name, role, author, sep, col, text, shared, secret);
      l.Entry = e; l.Head = true;
      e.Head = l;
      Put(l);
      return e;
    }

    Line Child(Entry e, string name, int role, int by, char col, string text, bool shared, bool secret)
    {
      if (e == null) return Head(by == 0 ? null : name, role, 0, 0, ' ', col, text, false, secret).Head;
      Line l = Make(name, role, by, ':', col, text, shared, secret);
      l.Entry = e;
      Line prev = lines.Count > 0 ? lines[lines.Count - 1] : null;
      l.Cont = prev != null && prev.Entry == e;
      int at = e.Out.Count;
      for (int i = e.Out.Count - 1; i >= 0; i--) if (e.Out[i].By == by) { at = i + 1; break; }
      e.Out.Insert(at, l);
      e.WaitUntil = 0;
      Put(l);
      return l;
    }

    Line Make(string name, int role, int by, char sep, char col, string text, bool shared, bool secret)
    {
      text = Clean(text ?? "");
      if (!secret) text = Mask(text);
      if (name != null) name = Clean(name);
      Line l = new Line();
      l.Stamp = DateTime.Now.ToString("MMdd HHmm", CultureInfo.InvariantCulture);
      l.Name = name; l.Role = role; l.Sep = sep; l.Col = col; l.Text = text; l.Shared = shared && !secret; l.Secret = secret; l.By = by;
      return l;
    }

    void Put(Line l)
    {
      if (!l.Secret && log != null && !log.Write(Plain(l))) { }
      lines.Add(l);
      if (lines.Count > Keep) lines.RemoveRange(0, 1000);
      entryLines++;
      if (entryLines > Keep) Trim();
      Action<Line> a = Added;
      if (a != null) a(l);
    }

    void Trim()
    {
      int n = 0;
      while (n < entries.Count && entryLines > Keep - 1000)
      {
        Entry e = entries[n++];
        entryLines -= (e.Head != null ? 1 : 0) + e.Out.Count;
        byKey.Remove(Key(e.Author, e.Id));
      }
      entries.RemoveRange(0, n);
    }

    public static string Plain(Line l)
    {
      Entry e = l.Entry;
      if (l.Head || e == null) return l.Stamp + " " + (l.Name != null ? l.Name + l.Sep + " " : "") + l.Text;
      string by = l.By != e.Author && l.Name != null ? l.Name + ": " : "";
      if (l.Cont) return l.Stamp + "   " + by + l.Text;
      string head = e.Head == null ? "?" : (e.Head.Name != null ? e.Head.Name + e.Head.Sep + " " : "") + e.Head.Text;
      if (head.Length > 40) head = head.Substring(0, 39) + "…";
      return l.Stamp + " ↳ " + head + " — " + by + l.Text;
    }

    static string Clean(string t)
    {
      StringBuilder sb = null;
      for (int i = 0; i < t.Length; i++)
        if (char.IsControl(t[i])) { if (sb == null) sb = new StringBuilder(t); sb[i] = ' '; }
      return sb != null ? sb.ToString() : t;
    }

    public void Hide(string s) { if (s != null && s.Length >= 6 && !secrets.Contains(s)) secrets.Add(s); }
    public void Unhide(string s) { secrets.Remove(s); }

    public bool Leaks(string text)
    {
      if (text == null) return false;
      foreach (string s in secrets) if (text.IndexOf(s, StringComparison.Ordinal) >= 0) return true;
      return false;
    }

    string Mask(string t)
    {
      foreach (string s in secrets) if (t.IndexOf(s, StringComparison.Ordinal) >= 0) t = t.Replace(s, "***");
      return t;
    }

    public string LogPath { get { return log != null ? log.Path : null; } }

    public void OpenLog(string path)
    {
      CloseLog();
      LogFile f = null;
      f = new LogFile(loop, path, delegate(string why)
      {
        if (log != f) return;
        log = null;
        PrintErr(why);
        Action a = LogStopped;
        if (a != null) a();
      });
      log = f;
    }

    public void CloseLog()
    {
      if (log == null) return;
      log.Close();
      log = null;
    }

    public void FlushLog(int ms)
    {
      LogFile f = log;
      if (f == null) return;
      f.Close();
      f.Wait(ms);
    }
  }

  [Flags]
  public enum CmdFlags
  {
    None = 0,
    LocalOnly = 1,
    SafeRemote = 2,
    Secret = 4
  }

  public sealed class Cmd
  {
    public string Name;
    public string[] Words;
    public CmdFlags Flags;
    public Action<CmdCall> Run;
  }

  public sealed class CmdCall
  {
    public Cmd Cmd;
    public string Line;
    public string[] Args;
    public int From;
    public long At;
    public Action<char, string> Out, All, Here;

    public string Arg(int i) { return i < Args.Length ? Args[i] : null; }
    public void Say(string t) { Out('g', t); }
    public void Warn(string t) { Out('y', t); }
    public void Err(string t) { Out('r', t); }
    public void Share(string t) { All('g', t); }
    public void Note(string t) { Here('g', t); }
    public void NoteErr(string t) { Here('r', t); }
    public void Secret(string t) { Here('s', t); }
  }

  public sealed class Commands
  {
    public const int LateMs = 10000;

    readonly List<Cmd> all = new List<Cmd>();
    readonly Dictionary<string, List<Cmd>> byFirst = new Dictionary<string, List<Cmd>>();

    static readonly Dictionary<string, string> alias = new Dictionary<string, string>
    {
      { "remove", "stop" }, { "delete", "stop" }, { "cancel", "stop" }, { "block", "close" }
    };

    static string Norm(string w)
    {
      string l = (w ?? "").ToLowerInvariant(), a;
      return alias.TryGetValue(l, out a) ? a : l;
    }

    public static bool IsRuleWord(string w)
    {
      switch ((w ?? "").ToLowerInvariant())
      {
        case "!": case "open": case "close": case "block": case "from": case "udp": case "tcp":
        case "my": case "me": case "self": case "lan": case "wan": case "all":
          return true;
      }
      return false;
    }

    public void Add(string name, CmdFlags flags, Action<CmdCall> run)
    {
      string[] w = Words(name.ToLowerInvariant());
      if (w.Length == 0) throw new ArgumentException("пустое имя команды");
      if (w[0].Length < 2) throw new ArgumentException("команда из одного знака: " + name);
      foreach (string x in w) if (alias.ContainsKey(x)) throw new ArgumentException("слово «" + x + "» — синоним «" + alias[x] + "»: " + name);
      foreach (Cmd x in all)
        if (string.Join(" ", x.Words) == string.Join(" ", w)) throw new ArgumentException("команда уже есть: " + name);
      Cmd c = new Cmd();
      c.Name = string.Join(" ", w); c.Words = w; c.Flags = flags; c.Run = run;
      all.Add(c);
      List<Cmd> l;
      if (!byFirst.TryGetValue(w[0], out l)) byFirst[w[0]] = l = new List<Cmd>();
      l.Add(c);
      l.Sort(delegate(Cmd a, Cmd b) { return b.Words.Length - a.Words.Length; });
    }

    public IList<Cmd> All { get { return all.AsReadOnly(); } }

    public Cmd Find(string[] words)
    {
      if (words.Length == 0) return null;
      List<Cmd> l;
      if (!byFirst.TryGetValue(Norm(words[0]), out l)) return null;
      foreach (Cmd c in l)
      {
        if (c.Words.Length > words.Length) continue;
        bool ok = true;
        for (int i = 1; i < c.Words.Length && ok; i++) ok = c.Words[i] == Norm(words[i]);
        if (ok) return c;
      }
      return null;
    }

    public bool IsFirstWord(string w) { return w != null && byFirst.ContainsKey(Norm(w)); }

    public List<Cmd> Starting(string first)
    {
      List<Cmd> l;
      return byFirst.TryGetValue(Norm(first), out l) ? new List<Cmd>(l) : new List<Cmd>();
    }

    public CmdCall Call(Cmd c, string line, string[] words, int from, Action<char, string> output)
    {
      CmdCall k = new CmdCall();
      k.Cmd = c; k.Line = line; k.From = from; k.Out = output; k.All = output; k.Here = output;
      k.Args = new string[Math.Max(0, words.Length - c.Words.Length)];
      Array.Copy(words, c.Words.Length, k.Args, 0, k.Args.Length);
      return k;
    }

    public static string[] Words(string s)
    {
      return (s ?? "").Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
    }
  }

  public sealed class Ask : IModule
  {
    sealed class Q { public string Key, Text; public Action Yes, No, Late; public long Shown, Due; public bool Up; }

    const int Pause = 1500, Wait = 60000, MaxQueued = 8;
    readonly Loop loop;
    readonly Journal log;
    readonly List<Q> qs = new List<Q>();

    public Ask(Loop loop, Journal log)
    {
      this.loop = loop; this.log = log;
      loop.Add(this);
    }

    public string Pending { get { return qs.Count > 0 ? qs[0].Text : null; } }
    public int Waiting { get { return qs.Count; } }
    public event Action Asked;

    public void Question(string key, string text, Action yes, Action no) { Question(key, text, yes, no, no); }

    public void Question(string key, string text, Action yes, Action no, Action late)
    {
      foreach (Q q in qs) if (q.Key == key) return;
      if (qs.Count >= MaxQueued) { if (late != null) late(); return; }
      Q n = new Q();
      n.Key = key; n.Text = text; n.Yes = yes; n.No = no; n.Late = late;
      qs.Add(n);
      if (qs.Count == 1) Show();
    }

    void Show()
    {
      Q q = qs[0];
      q.Shown = loop.Now; q.Due = q.Shown + Wait; q.Up = true;
      string t = q.Text.EndsWith("?") ? q.Text : q.Text + ". Разрешить?";
      log.PrintAsk("? " + t + " yes — да, no — нет" + (qs.Count > 1 ? " (вопросов ещё: " + (qs.Count - 1) + ")" : ""));
      Action a = Asked;
      if (a != null) a();
    }

    public bool Answer(string line, long started)
    {
      if (qs.Count == 0) return false;
      string t = (line ?? "").Trim().ToLowerInvariant();
      bool yes = t == "yes" || t == "да";
      bool no = t == "no" || t == "нет";
      if (!yes && !no)
      {
        if (!Mistype(t)) return false;
        log.PrintAsk("ответ не принят: на вопрос отвечают словом — yes или no");
        return true;
      }
      Q q = qs[0];
      if (started < q.Shown || loop.Now - q.Shown < Pause)
      {
        log.PrintAsk("ответ не принят: на вопрос отвечают новой строкой, набранной после него, и не раньше чем через 1,5 с");
        return true;
      }
      Close(yes, false, yes ? "  да — " + q.Text : "  нет");
      return true;
    }

    static bool Mistype(string t)
    {
      switch (t)
      {
        case "y": case "n": case "д": case "н": case "нуы": case "тщ": case "lf": case "ytn": return true;
      }
      return false;
    }

    void Close(bool yes, bool late, string note)
    {
      Q q = qs[0];
      qs.RemoveAt(0);
      log.Print(note);
      Action f = yes ? q.Yes : late ? q.Late : q.No;
      if (f != null) f();
      if (qs.Count > 0 && !qs[0].Up) Show();
    }

    public void Tick(long now)
    {
      if (qs.Count > 0 && now > qs[0].Due) Close(false, true, "  ответа нет — считаю, что нет");
    }

    public bool Asking(string key)
    {
      foreach (Q q in qs) if (q.Key == key) return true;
      return false;
    }

    public bool Withdraw(string key, string why)
    {
      for (int i = 0; i < qs.Count; i++)
      {
        if (qs[i].Key != key) continue;
        qs.RemoveAt(i);
        if (i == 0)
        {
          if (why != null) log.Print("  вопрос снят: " + why);
          if (qs.Count > 0) Show();
        }
        return true;
      }
      return false;
    }

    public void Status(Action<string> say) { if (qs.Count > 0) say("ждут ответа вопросов: " + qs.Count); }
    public void Shutdown() { }
  }
}
