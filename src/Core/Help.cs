using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

namespace TcpWire
{
  public sealed class HelpText
  {
    public enum Seen { All, Self, None }

    public sealed class Topic
    {
      public string Head = "";
      public string Name = "";
      public bool Main;
      public string Short = "";
      public readonly List<string> More = new List<string>();
      public readonly List<string> Names = new List<string>();
      public int Line;
    }

    public const string Resource = "TcpWire.help.txt";
    const int MaxWords = 4;
    static readonly Regex NameWord = new Regex("^[a-z][a-z0-9-]*$");
    static readonly Regex Placeholder = new Regex(@"\{([A-Za-z_]\w*)\.([A-Za-z_]\w*)\}");
    static readonly Regex HelpRef = new Regex(@"\bhelp ((?:[a-z@][a-z0-9-]*)(?: [a-z][a-z0-9-]*)*)");

    readonly List<Topic> topics = new List<Topic>();
    readonly Dictionary<string, Topic> byName = new Dictionary<string, Topic>();
    readonly Dictionary<string, Seen> seen = new Dictionary<string, Seen>();
    public readonly List<string> Errors = new List<string>();
    public string Source = "";

    public IList<Topic> Topics { get { return topics.AsReadOnly(); } }

    public static HelpText Parse(string text, Func<string, string> value)
    {
      HelpText h = new HelpText();
      string[] ls = (text ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
      Topic cur = null;
      for (int i = 0; i < ls.Length; i++)
      {
        string l = ls[i].TrimEnd(), at = "строка " + (i + 1) + ": ";
        if (l.Length == 0 || l.TrimStart().StartsWith("#")) continue;
        if (char.IsWhiteSpace(l[0]))
        {
          if (cur == null) { h.Errors.Add(at + "текст до первой команды"); continue; }
          string s = h.Expand(l.Trim(), value, at);
          if (cur.Short.Length == 0) cur.Short = s; else cur.More.Add(s);
          continue;
        }
        if (cur == null || cur.Short.Length > 0)
        {
          cur = new Topic(); cur.Line = i + 1;
          h.topics.Add(cur);
        }
        h.Signature(cur, l, at);
      }
      foreach (Topic t in h.topics) if (t.Short.Length == 0) h.Errors.Add("строка " + t.Line + ": у «" + t.Head + "» нет текста");
      return h;
    }

    void Signature(Topic t, string l, string at)
    {
      bool main = l.StartsWith("+");
      if (main) l = l.Substring(1).Trim();
      Seen s = Seen.All;
      int arrow = l.IndexOf("->", StringComparison.Ordinal);
      if (arrow >= 0)
      {
        string m = l.Substring(arrow + 2).Trim();
        if (m == "себе") s = Seen.Self;
        else if (m == "нет") s = Seen.None;
        else Errors.Add(at + "после «->» — «себе» или «нет», а не «" + m + "»");
        l = l.Substring(0, arrow).TrimEnd();
      }
      string name = NameOf(l);
      if (name == null) { Errors.Add(at + "строка начинается не с имени команды: «" + l + "»"); return; }
      if (byName.ContainsKey(name)) { Errors.Add(at + "команда «" + name + "» уже описана (строка " + byName[name].Line + ")"); return; }
      if (t.Names.Count == 0) { t.Head = l; t.Name = name == "@" ? Commands.Words(l)[0] : name; t.Main = main; }
      else if (main) Errors.Add(at + "«+» ставится только у первой команды статьи");
      t.Names.Add(name);
      byName[name] = t;
      seen[name] = s;
    }

    static string NameOf(string l)
    {
      string[] w = Commands.Words(l);
      if (w.Length == 0) return null;
      if (w[0].StartsWith("@")) return "@";
      List<string> n = new List<string>();
      foreach (string x in w) { if (!NameWord.IsMatch(x) || n.Count == MaxWords) break; n.Add(x); }
      return n.Count > 0 ? string.Join(" ", n.ToArray()) : null;
    }

    string Expand(string s, Func<string, string> value, string at)
    {
      return Placeholder.Replace(s, delegate(Match m)
      {
        string v = value != null ? value(m.Groups[1].Value + "." + m.Groups[2].Value) : null;
        if (v == null) { Errors.Add(at + "нет константы " + m.Value); return m.Value; }
        return v;
      });
    }

    public static HelpText Load()
    {
      string text = null, src = null;
      try
      {
        using (Stream s = typeof(HelpText).Assembly.GetManifestResourceStream(Resource))
          if (s != null) using (StreamReader r = new StreamReader(s, Encoding.UTF8)) { text = r.ReadToEnd(); src = "TcpWire.exe"; }
      }
      catch { }
      if (text == null)
        foreach (string p in new string[] { Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "help.txt"), "help.txt" })
          try { if (File.Exists(p)) { text = File.ReadAllText(p, Encoding.UTF8); src = p; break; } } catch { }
      HelpText h = Parse(text ?? "", Constant);
      h.Source = src ?? "";
      if (text == null) h.Errors.Add("help.txt не найден: ни в TcpWire.exe, ни рядом с программой");
      return h;
    }

    public static string Constant(string key)
    {
      int dot = key.IndexOf('.');
      if (dot <= 0) return null;
      string cls = key.Substring(0, dot), field = key.Substring(dot + 1);
      try
      {
        foreach (Type t in typeof(HelpText).Assembly.GetTypes())
        {
          if (t.Name != cls) continue;
          FieldInfo f = t.GetField(field, BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
          if (f != null) return Convert.ToString(f.GetValue(null), CultureInfo.InvariantCulture);
        }
      }
      catch { }
      return null;
    }

    static string Norm(string w) { w = w.ToLowerInvariant(); return w.StartsWith("@") ? "@" : w; }

    string Longest(string[] words, ICollection<string> names)
    {
      for (int k = Math.Min(words.Length, MaxWords); k >= 1; k--)
      {
        string[] p = new string[k];
        for (int i = 0; i < k; i++) p[i] = Norm(words[i]);
        string n = string.Join(" ", p);
        if (names.Contains(n)) return n;
      }
      return null;
    }

    public Topic Find(string[] words)
    {
      string n = Longest(words, byName.Keys);
      return n != null ? byName[n] : null;
    }

    public Seen SeenBy(string[] words)
    {
      string n = Longest(words, seen.Keys);
      return n != null ? seen[n] : Seen.All;
    }

    public List<Topic> Search(string word)
    {
      List<Topic> r = new List<Topic>();
      string w = (word ?? "").Trim();
      if (w.Length == 0) return r;
      foreach (Topic t in topics)
      {
        bool hit = Has(t.Head, w) || Has(t.Short, w);
        foreach (string m in t.More) hit = hit || Has(m, w);
        if (hit) r.Add(t);
      }
      return r;
    }

    static bool Has(string s, string w) { return s.IndexOf(w, StringComparison.OrdinalIgnoreCase) >= 0; }

    public List<string> Check(Commands cmds, params string[] extra)
    {
      List<string> e = new List<string>(Errors);
      List<string> ex = new List<string>(extra);
      foreach (Cmd c in cmds.All) if (!byName.ContainsKey(c.Name)) e.Add("нет статьи для команды «" + c.Name + "»");
      foreach (string n in byName.Keys)
        if (!ex.Contains(n) && cmds.Find(Commands.Words(n)) == null) e.Add("статья «" + byName[n].Head + "»: команды «" + n + "» нет");
      foreach (Topic t in topics)
      {
        List<string> all = new List<string>(t.More);
        all.Add(t.Short);
        foreach (string s in all)
          foreach (Match m in HelpRef.Matches(s))
          {
            string r = m.Groups[1].Value;
            if (r != "all" && Find(Commands.Words(r)) == null) e.Add("статья «" + t.Head + "»: «help " + r + "» никуда не ведёт");
          }
      }
      return e;
    }

    public List<string> Answer(string[] args, int width)
    {
      if (args.Length == 0) return Brief();
      if (args.Length == 1 && args[0].ToLowerInvariant() == "all") return Index(width);
      Topic t = Find(args);
      if (t != null) return Article(t);
      string w = string.Join(" ", args);
      List<Topic> found = Search(w);
      List<string> names = new List<string>();
      foreach (Topic x in found) names.Add(x.Name);
      List<string> r = new List<string>();
      if (names.Count > 0) r.AddRange(Pack("про «" + w + "»: ", names, width));
      else r.Add("нет такой команды, и в описаниях «" + w + "» не встречается; все команды — help all");
      return r;
    }

    public List<string> Brief()
    {
      List<string> r = new List<string>();
      int col = 0;
      foreach (Topic t in topics) if (t.Main) col = Math.Max(col, Math.Min(t.Head.Length, 22));
      foreach (Topic t in topics) if (t.Main) r.Add(t.Head.PadRight(col) + "  " + t.Short);
      Topic h;
      if (byName.TryGetValue("help", out h)) r.AddRange(h.More);
      return r;
    }

    public List<string> Article(Topic t)
    {
      List<string> r = new List<string>();
      r.Add(t.Head + " — " + t.Short);
      r.AddRange(t.More);
      return r;
    }

    public List<string> Index(int width)
    {
      List<string> names = new List<string>();
      foreach (Topic t in topics) names.Add(t.Name);
      return Pack("", names, width);
    }

    static List<string> Pack(string lead, List<string> items, int width)
    {
      List<string> r = new List<string>();
      StringBuilder sb = new StringBuilder(lead);
      for (int i = 0; i < items.Count; i++)
      {
        string it = items[i] + (i < items.Count - 1 ? "," : "");
        if (sb.Length > lead.Length && sb.Length + 1 + it.Length > width) { r.Add(sb.ToString()); sb.Length = 0; sb.Append("  "); }
        if (sb.Length > 0 && sb[sb.Length - 1] != ' ') sb.Append(' ');
        sb.Append(it);
      }
      if (sb.Length > 0) r.Add(sb.ToString());
      return r;
    }
  }
}
