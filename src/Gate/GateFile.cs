using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace TcpWire
{
  public sealed partial class Gate
  {
    sealed class Item { public char Kind; public string Text = ""; public Rule Rule; }

    sealed class RulesFile
    {
      public readonly List<Item> Items = new List<Item>();
      public readonly List<string> Bad = new List<string>();
      public bool Created, Migrated;
      public string Error;
    }

    const string OldHead = "# TcpWire — firewall:";

    static readonly string[] Head = {
      "# TcpWire — правила firewall. Строка — одно правило:",
      "#   [!] [куда] [udp|tcp] [порт[-порт]] [from] [откуда]",
      "# Любую часть можно опустить, но не все. Опущенное «куда» или «откуда» — любое, протокол — оба, порт — любой.",
      "# ! (или close, block) — запретить, пишется слитно: !lan, !udp 27015; без него — разрешить.",
      "# куда и откуда: my — этот компьютер; lan — локальные сети; wan — интернет; * — что угодно; участник —",
      "#   Vi, @Vi, @2 (по номеру; его адрес в общей сети, не белый); адрес 1.2.3.4; маска 192.168.1.*; сеть 10.0.0.0/8.",
      "#   Vi's — явно «куда», from Vi — явно «откуда»; без протокола и порта один адрес — «куда».",
      "# Главнее правило, где частей больше; при равенстве — запрет. Не подошло ни одно — решает режим:",
      "#   firewall — запрещено, stop firewall — разрешено.",
      "# Порты служб (25, 135-139, 445, 3389 и др.) разрешает только правило, где порт назван отдельно.",
      "# Правку вручную применяет команда firewall (или перезапуск). Эту шапку программа пишет сама:",
      "# свои комментарии отделяйте от неё пустой строкой.",
    };

    static readonly string[] Defaults = {
      "",
      "# от этого компьютера — куда угодно",
      "* from my",
      "# сквозь этот компьютер (когда здесь запущен nat): в интернет — можно, в домашнюю сеть — нельзя",
      "wan",
      "!lan",
    };

    readonly List<Item> items = new List<Item>();
    int edits;

    static bool IsComment(string l) { string t = l.TrimStart(); return t.StartsWith("#") || t.StartsWith(";"); }

    static Item Line(string raw, int n, List<string> bad)
    {
      Item it = new Item();
      it.Text = raw.TrimEnd();
      string t = raw.Trim();
      if (t.Length == 0) { it.Kind = ' '; it.Text = ""; return it; }
      if (IsComment(raw)) { it.Kind = '#'; return it; }
      Rule r;
      string err = Rule.Parse(t, out r);
      if (err != null) { it.Kind = '?'; if (bad != null) bad.Add("строка " + n + ": «" + t + "» — " + err + " (строка оставлена как есть)"); return it; }
      r.Text = t;
      it.Kind = 'r'; it.Rule = r;
      return it;
    }

    static void AddDefaults(List<Item> to)
    {
      foreach (string l in Defaults) to.Add(Line(l, 0, null));
    }

    static RulesFile ReadFile(string path)
    {
      RulesFile f = new RulesFile();
      string[] ls;
      try
      {
        if (!File.Exists(path)) { AddDefaults(f.Items); f.Created = true; return f; }
        ls = File.ReadAllLines(path, Encoding.UTF8);
      }
      catch (Exception ex) { f.Error = ex.Message; return f; }
      int i = 0, end = ls.Length;
      while (i < end && ls[i].Trim().Length == 0) i++;
      bool old = false;
      if (i < end && IsComment(ls[i]))
      {
        old = ls[i].TrimStart().StartsWith(OldHead, StringComparison.Ordinal);
        while (i < end && IsComment(ls[i])) i++;
      }
      while (end > i && ls[end - 1].Trim().Length == 0) end--;
      for (; i < end; i++)
      {
        Item it = Line(ls[i], i + 1, old ? null : f.Bad);
        if (old && it.Kind == 'r' && it.Rule.To == null && it.Rule.From == null)
        {
          Item m = Line("my " + it.Text, i + 1, f.Bad);
          if (m.Kind == 'r') it = m;
        }
        else if (old && it.Kind == '?') Line(ls[i], i + 1, f.Bad);
        f.Items.Add(it);
      }
      if (old)
      {
        AddDefaults(f.Items);
        f.Migrated = true;
      }
      return f;
    }

    void LoadRules()
    {
      RulesFile f = ReadFile(path);
      string file = Path.GetFileName(path);
      if (f.Error != null)
      {
        log.PrintErr("firewall: не прочитать " + path + " (" + f.Error + ") — пока работают правила по умолчанию: * from my, wan, !lan");
        f = new RulesFile();
        AddDefaults(f.Items);
      }
      items.Clear();
      items.AddRange(f.Items);
      Compile();
      Publish();
      foreach (string b in f.Bad) log.PrintErr("firewall: " + file + ", " + b);
      if (f.Created) { log.Print("firewall: создан " + file + " с правилами по умолчанию: * from my, wan, !lan"); Save(); }
      if (f.Migrated) { log.Print("firewall: " + file + " переведён на новые правила: к прежним дописано my, ниже — правила по умолчанию (* from my, wan, !lan)"); Save(); }
    }

    List<string> Reload(RulesFile f)
    {
      List<string> was = new List<string>(), now = new List<string>(), lines = new List<string>();
      foreach (Rule r in sorted) was.Add(r.Canon);
      items.Clear();
      items.AddRange(f.Items);
      Compile();
      foreach (Rule r in sorted) now.Add(r.Canon);
      List<string> plus = new List<string>(), minus = new List<string>();
      foreach (string s in now) if (!was.Remove(s)) plus.Add(s);
      minus.AddRange(was);
      if (plus.Count == 0 && minus.Count == 0) lines.Add("файл правил перечитан: без изменений");
      else
      {
        Publish(); Raise();
        if (plus.Count > 0) lines.Add("по файлу правил добавлено: " + string.Join("; ", plus.ToArray()));
        if (minus.Count > 0) lines.Add("по файлу правил убрано: " + string.Join("; ", minus.ToArray()));
      }
      if (f.Created || f.Migrated)
      {
        Save();
        lines.Add(f.Created ? "файла не было — создан с правилами по умолчанию" : "файл прежней версии переведён на новые правила");
      }
      return lines;
    }

    bool Put(Rule r)
    {
      string key = r.Key;
      int at = -1;
      for (int i = 0; i < items.Count; i++)
      {
        Rule x = items[i].Rule;
        if (x == null || x.Key != key) continue;
        if (at < 0)
        {
          if (x.Deny == r.Deny) return false;
          at = i;
        }
        else { items.RemoveAt(i); i--; }
      }
      Item it = new Item();
      it.Kind = 'r'; it.Rule = r; it.Text = r.Text = r.Canon;
      if (at >= 0) items[at] = it; else items.Add(it);
      edits++;
      return true;
    }

    int RemoveAll(Predicate<Rule> what)
    {
      int n = items.RemoveAll(delegate(Item it) { return it.Rule != null && what(it.Rule); });
      if (n > 0) edits++;
      return n;
    }

    void Save()
    {
      StringBuilder sb = new StringBuilder();
      foreach (string h in Head) sb.Append(h).Append("\r\n");
      if (items.Count > 0 && items[0].Kind == '#') sb.Append("\r\n");
      foreach (Item it in items) sb.Append(it.Text).Append("\r\n");
      string text = sb.ToString(), p = path;
      jobs.InOrder<int>(delegate { File.WriteAllText(p, text, new UTF8Encoding(false)); return 0; }, delegate(int r, Exception e)
      {
        if (e != null) log.PrintErr("firewall: не записать " + p + " (" + e.Message + ") — правила действуют до выхода");
      });
    }

    void OldNatLan()
    {
      Rule r;
      Rule.Parse("lan", out r);
      ini.Dirty();
      if (!Put(r)) return;
      Changed2();
      log.Print("firewall: nat lan из tcpwire.ini перенесён в правила: lan (сквозь этот компьютер в домашнюю сеть — можно)");
    }

    void OldNatClose(string v)
    {
      List<string> done = new List<string>();
      foreach (string part in v.Split(','))
      {
        string t = part.Trim();
        int lo, hi;
        if (t.Length < 2 || (t[0] != 'u' && t[0] != 't') || !Bytes.ParsePorts(t.Substring(1), out lo, out hi)) continue;
        Rule r;
        if (Rule.Parse("!wan " + (t[0] == 'u' ? "udp " : "tcp ") + t.Substring(1), out r) == null && Put(r)) done.Add(r.Canon);
      }
      ini.Dirty();
      if (done.Count == 0) return;
      Changed2();
      log.Print("firewall: nat close из tcpwire.ini перенесён в правила: " + string.Join("; ", done.ToArray()));
    }
  }
}
