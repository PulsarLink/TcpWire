using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace TcpWire
{
  public sealed class Notes : IModule
  {
    sealed class Sec { public string Name; public Func<List<string>> Get; public Action<List<string>> Set; }

    readonly Loop loop;
    readonly Jobs jobs;
    readonly Journal log;
    readonly List<Sec> secs = new List<Sec>();
    bool dirty, urgent, saving = true;
    long lastSave, firstDirty;

    readonly string pattern;
    bool loaded;
    int gen;

    public string Net { get; private set; }
    public string Path { get; private set; }
    public int FastMs = 1000, SlowMs = 3600000;

    public Notes(Loop loop, Jobs jobs, Journal log, string pattern)
    {
      this.loop = loop; this.jobs = jobs; this.log = log; this.pattern = pattern;
      Net = "";
      Path = pattern.Contains("{0}") ? null : pattern;
      loop.Add(this);
      loop.Stopping += delegate { if (saving && dirty) Save(true); saving = false; };
    }

    public void Section(string name, Func<List<string>> get, Action<List<string>> set)
    {
      string n = name.ToLowerInvariant();
      foreach (Sec x in secs) if (x.Name == n) throw new ArgumentException("раздел уже есть: " + name);
      Sec s = new Sec();
      s.Name = n; s.Get = get; s.Set = set;
      secs.Add(s);
    }

    public void Changed(bool important)
    {
      if (!dirty) firstDirty = loop.Now;
      dirty = true;
      urgent |= important;
    }

    string PathOf(string net)
    {
      if (!pattern.Contains("{0}")) return pattern;
      return net.Length > 0 ? string.Format(pattern, net) : null;
    }

    static string FileName(string path) { return path == null ? "" : System.IO.Path.GetFileName(path); }

    public string FileOf(string net) { return FileName(PathOf(net ?? "")); }

    public void Select(string net)
    {
      if (loaded) return;
      Net = net ?? ""; Path = PathOf(Net);
    }

    public void Load()
    {
      loaded = true;
      if (Path == null || !File.Exists(Path)) return;
      Dictionary<string, List<string>> got = Read(Path);
      foreach (Sec s in secs)
      {
        List<string> l;
        if (!got.TryGetValue(s.Name, out l)) continue;
        try { s.Set(l); } catch (Exception ex) { log.PrintErr(FileName(Path) + ": [" + s.Name + "]: " + ex.Message); }
      }
    }

    public void Use(string net, Action done)
    {
      net = net ?? "";
      string old = Path;
      if (old != null && dirty && saving) Save(false);
      dirty = false; urgent = false;
      Net = net; Path = PathOf(net); loaded = true;
      string np = Path;
      bool fresh = np == null || np == old;
      int g = ++gen;
      jobs.InOrder<Dictionary<string, List<string>>>(delegate
      {
        return fresh || !File.Exists(np) ? new Dictionary<string, List<string>>() : Read(np);
      }, delegate(Dictionary<string, List<string>> got, Exception e)
      {
        if (g != gen) return;
        if (e != null) { log.PrintErr(FileName(np) + " не прочитался: " + e.Message); got = new Dictionary<string, List<string>>(); }
        foreach (Sec s in secs)
        {
          List<string> l;
          if (!got.TryGetValue(s.Name, out l)) l = new List<string>();
          try { s.Set(l); } catch (Exception ex) { log.PrintErr(FileName(np) + ": [" + s.Name + "]: " + ex.Message); }
        }
        if (done != null) done();
      });
    }

    static Dictionary<string, List<string>> Read(string path)
    {
      Dictionary<string, List<string>> r = new Dictionary<string, List<string>>();
      List<string> cur = null;
      foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
      {
        string l = raw.TrimEnd();
        if (l.StartsWith("[") && l.EndsWith("]")) { cur = new List<string>(); r[l.Substring(1, l.Length - 2).Trim().ToLowerInvariant()] = cur; continue; }
        if (cur == null || l.Length == 0 || l[0] == ';' || l[0] == '#') continue;
        cur.Add(l);
      }
      return r;
    }

    public void Tick(long now)
    {
      if (!dirty || !saving) return;
      if ((urgent && now - firstDirty >= 0 && now - lastSave >= FastMs) || now - firstDirty >= SlowMs) Save(false);
    }

    void Save(bool now)
    {
      dirty = false; urgent = false; lastSave = loop.Now;
      if (Path == null) return;
      Dictionary<string, List<string>> vals = new Dictionary<string, List<string>>();
      foreach (Sec s in secs)
      {
        try { vals[s.Name] = s.Get() ?? new List<string>(); }
        catch (Exception ex) { log.PrintErr(FileName(Path) + ": [" + s.Name + "]: " + ex.Message); }
      }
      string path = Path;
      if (now) { try { Write(path, vals); } catch { } return; }
      jobs.InOrder<int>(delegate { Write(path, vals); return 0; }, delegate(int r, Exception e)
      {
        if (e != null) log.PrintErr(FileName(path) + " не записался: " + e.Message);
      });
    }

    static void Write(string path, Dictionary<string, List<string>> vals)
    {
      List<string> lines = new List<string>();
      lines.Add("; TcpWire: известное об одной сети — кого мы знаем. Пишет программа; удалить файл — забыть эту сеть (и её сервер).");
      foreach (KeyValuePair<string, List<string>> e in vals)
      {
        lines.Add("");
        lines.Add("[" + e.Key + "]");
        lines.AddRange(e.Value);
      }
      if (File.Exists(path))
        foreach (KeyValuePair<string, List<string>> e in Read(path))
        {
          if (vals.ContainsKey(e.Key)) continue;
          lines.Add("");
          lines.Add("[" + e.Key + "]");
          lines.AddRange(e.Value);
        }
      string tmp = path + ".tmp";
      File.WriteAllLines(tmp, lines.ToArray(), new UTF8Encoding(false));
      if (File.Exists(path)) File.Replace(tmp, path, null); else File.Move(tmp, path);
    }

    public void Status(Action<string> say) { }
    public void Shutdown() { }
  }
}
