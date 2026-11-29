using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public sealed partial class Listen
  {
    sealed class Item
    {
      public int Id, Owner, Bit, Lo, Hi, Recv;
      public char State;
      public string RecvName = "";
      public long TakeAt;
      public string Note;
      public string Key { get { return Owner + ":" + Id; } }
    }

    sealed class Group { public Item First; public int Mask, Lo, Hi; public readonly List<int> Ids = new List<int>(); }

    sealed class Theirs { public long Ver = -1; public List<Item> Items = new List<Item>(); }

    const int TakeMs = 10000, MaxItems = 512;
    const string Late = "ответ опоздал: этот проброс уже не ждёт приёмника";

    readonly List<Item> own = new List<Item>();
    readonly List<Item> notes = new List<Item>();
    int nextId = 1;
    long ownVer;

    readonly Dictionary<int, Theirs> theirs = new Dictionary<int, Theirs>();

    List<Item> board = new List<Item>();
    readonly int[] udpTo = new int[65536], tcpTo = new int[65536];
    readonly Dictionary<string, Group> questions = new Dictionary<string, Group>();
    readonly HashSet<string> taking = new HashSet<string>();

    internal int BoardCount { get { return board.Count; } }

    static List<Group> Together(List<Item> items, Func<Item, string> key)
    {
      List<Group> l = new List<Group>();
      Dictionary<string, Group> by = new Dictionary<string, Group>();
      foreach (Item it in items)
      {
        string k = it.Owner + "\t" + it.Lo + "\t" + it.Hi + "\t" + key(it);
        Group g;
        if (!by.TryGetValue(k, out g) || (g.Mask & it.Bit) != 0)
        {
          g = new Group();
          g.First = it; g.Lo = it.Lo; g.Hi = it.Hi;
          by[k] = g;
          l.Add(g);
        }
        g.Mask |= it.Bit;
        g.Ids.Add(it.Id);
      }
      return l;
    }

    static string NoKey(Item it) { return ""; }

    void SendWant(int mask, int lo, int hi, bool on)
    {
      if (on) OwnWant(mask, lo, hi); else OwnUnwant(mask, lo, hi);
    }

    void OwnWant(int mask, int lo, int hi)
    {
      bool added = false;
      foreach (int bit in Bits(mask))
      {
        if (own.Exists(delegate(Item it) { return it.Bit == bit && it.Lo == lo && it.Hi == hi; })) continue;
        if (own.Count >= MaxItems) break;
        Item n = new Item();
        n.Id = nextId++; n.Owner = mesh.Me; n.Bit = bit; n.Lo = lo; n.Hi = hi; n.State = '?';
        own.Add(n);
        added = true;
      }
      if (added && !Judge()) Publish();
    }

    void OwnUnwant(int mask, int lo, int hi)
    {
      if (own.RemoveAll(delegate(Item it) { return (it.Bit & mask) != 0 && it.Lo == lo && it.Hi == hi; }) > 0) Publish();
    }

    void OwnTake(int from, List<int> ids)
    {
      bool any = false;
      foreach (int id in ids)
      {
        Item it = own.Find(delegate(Item x) { return x.Id == id; });
        if (it == null || it.State != 'a' || from == mesh.Me || !online.Contains(from)) continue;
        char was = it.State;
        int wasRecv = it.Recv;
        it.Recv = from; it.RecvName = mesh.Name(from); it.TakeAt = loop.Now; it.State = 'b';
        Announce(it, was, wasRecv);
        any = true;
      }
      if (!any) return;
      SayNotes();
      Publish();
    }

    bool Judge()
    {
      if (!joined) return false;
      long now = loop.Now;
      bool changed = false;
      foreach (Item it in own) { it.Owner = mesh.Me; changed |= Evaluate(it, now); }
      SayNotes();
      if (changed) Publish();
      return changed;
    }

    bool Evaluate(Item it, long now)
    {
      char was = it.State;
      int wasRecv = it.Recv;
      if (it.Recv != 0 && online.Contains(it.Recv) && (gate.OpenAt(it.Recv, it.Bit, it.Lo, it.Hi) || now - it.TakeAt < TakeMs))
        it.State = 'b';
      else
      {
        int best = 0;
        bool bestGame = false;
        foreach (Member m in mesh.Members)
        {
          if (m.Slot == it.Owner || !gate.OpenAt(m.Slot, it.Bit, it.Lo, it.Hi)) continue;
          bool g = gate.GameAt(m.Slot);
          if (best == 0 || (g && !bestGame)) { best = m.Slot; bestGame = g; }
        }
        if (best != 0) { it.Recv = best; it.RecvName = mesh.Name(best); it.TakeAt = 0; it.State = 'b'; }
        else if (it.Recv != 0 && !online.Contains(it.Recv)) it.State = 'w';
        else { it.Recv = 0; it.State = Gate.HasService(it.Lo, it.Hi) ? 's' : 'a'; }
      }
      if (it.State == was && it.Recv == wasRecv) return false;
      Announce(it, was, wasRecv);
      return true;
    }

    void Announce(Item it, char was, int wasRecv)
    {
      switch (it.State)
      {
        case 'b':
          it.Note = " → " + it.RecvName + (it.TakeAt != 0 ? " (принял " + it.RecvName + ")" : " (порт открыт у " + it.RecvName + ")");
          break;
        case 'a':
          it.Note = ": ищу, кто примет порт" + (was == 'b' && wasRecv != 0 ? " (" + it.RecvName + " его закрыл)" : "") + " — вопрос всем";
          break;
        case 'w':
          it.Note = ": приёмник " + it.RecvName + " вышел из сети — жду его";
          break;
        case 's':
          it.Note = ": порты служб — примет только тот, у кого они разрешены правилом с портом отдельно";
          break;
        default:
          return;
      }
      notes.Add(it);
    }

    void SayNotes()
    {
      if (notes.Count == 0) return;
      foreach (Group g in Together(notes, delegate(Item it) { return it.Note; }))
        log.Say("listen " + Gate.Spec(g.Mask, g.Lo, g.Hi) + g.First.Note);
      notes.Clear();
    }

    string BoardText()
    {
      StringBuilder sb = new StringBuilder("board\t");
      sb.Append(ownVer).Append('\t').Append(own.Count);
      foreach (Item it in own)
        sb.Append('\t').Append(it.Id).Append('\t').Append(it.Bit).Append('\t').Append(it.Lo).Append('\t').Append(it.Hi).Append('\t')
          .Append(it.Recv).Append('\t').Append(it.State).Append('\t').Append(Clean(it.RecvName));
      return sb.ToString();
    }

    void Publish()
    {
      ownVer++;
      if (joined) SendBoard(Mesh.All, BoardText());
      Rebuild();
    }

    void SendBoard(int to, string text)
    {
      byte[] b = Encoding.UTF8.GetBytes(text);
      mesh.SendTo(to, SvcBoard, b, Cls.Control);
    }

    static string Clean(string s)
    {
      StringBuilder sb = new StringBuilder();
      foreach (char ch in s ?? "") if (!char.IsControl(ch)) sb.Append(ch);
      return sb.ToString();
    }

    bool OnBoardMsg(int from, byte[] m, int off, int len)
    {
      string[] a = Encoding.UTF8.GetString(m, off, len).Split('\t');
      if (a[0] == "take" && a.Length >= 2 && a.Length <= 3)
      {
        List<int> ids = new List<int>();
        int id;
        for (int i = 1; i < a.Length; i++) { if (!int.TryParse(a[i], out id)) return false; ids.Add(id); }
        OwnTake(from, ids);
        return true;
      }
      if (a[0] == "board" && from != mesh.Me) { OnBoard(from, a); return true; }
      return false;
    }

    void OnBoard(int owner, string[] a)
    {
      long ver;
      int n;
      if (a.Length < 3 || !long.TryParse(a[1], out ver) || !int.TryParse(a[2], out n) || n < 0 || n > MaxItems || a.Length < 3 + 7 * n) return;
      Theirs t;
      if (!theirs.TryGetValue(owner, out t)) { t = new Theirs(); theirs[owner] = t; }
      if (ver <= t.Ver && ver > 1) return;
      t.Ver = ver;
      List<Item> l = new List<Item>();
      for (int i = 0; i < n; i++)
      {
        int at = 3 + 7 * i;
        Item it = new Item();
        it.Owner = owner;
        if (!int.TryParse(a[at], out it.Id) || !int.TryParse(a[at + 1], out it.Bit) || !int.TryParse(a[at + 2], out it.Lo) ||
            !int.TryParse(a[at + 3], out it.Hi) || !int.TryParse(a[at + 4], out it.Recv) ||
            a[at + 5].Length != 1 || it.Lo < 1 || it.Hi > 65535 || it.Lo > it.Hi || (it.Bit != Gate.MaskUdp && it.Bit != Gate.MaskTcp)) continue;
        it.State = a[at + 5][0];
        it.RecvName = a[at + 6];
        l.Add(it);
      }
      t.Items = l;
      Rebuild();
    }

    static bool Waits(Item it, int me) { return it.State == 'a' && it.Owner != me; }

    void Rebuild()
    {
      int me = mesh.Me;
      List<Item> l = new List<Item>();
      if (joined) l.AddRange(own);
      List<int> owners = new List<int>(theirs.Keys);
      owners.Sort();
      foreach (int o in owners) if (joined && online.Contains(o)) l.AddRange(theirs[o].Items);
      board = l;
      Array.Clear(udpTo, 0, udpTo.Length);
      Array.Clear(tcpTo, 0, tcpTo.Length);
      Dictionary<string, Item> byKey = new Dictionary<string, Item>();
      foreach (Item it in l)
      {
        byKey[it.Key] = it;
        if (it.Owner == me && it.State == 'b')
        {
          int[] to = it.Bit == Gate.MaskUdp ? udpTo : tcpTo;
          for (int p = it.Lo; p <= it.Hi; p++) to[p] = it.Recv;
        }
      }
      HashSet<string> inQuestion = new HashSet<string>();
      foreach (KeyValuePair<string, Group> q in new List<KeyValuePair<string, Group>>(questions))
      {
        Item still = null, gone = null;
        foreach (int id in q.Value.Ids)
        {
          Item it;
          if (!byKey.TryGetValue(q.Value.First.Owner + ":" + id, out it)) continue;
          if (Waits(it, me)) still = it;
          else if (gone == null || it.State == 'b') gone = it;
        }
        if (still != null) { foreach (int id in q.Value.Ids) inQuestion.Add(q.Value.First.Owner + ":" + id); continue; }
        questions.Remove(q.Key);
        string why = gone == null ? "проброс отменён" : gone.State == 'b' ? "порт уже принял " + gone.RecvName : "ответ больше не нужен";
        ask.Withdraw("listen " + q.Key, why);
        ask.Withdraw("listen game " + q.Key, why);
      }
      List<Item> fresh = new List<Item>();
      foreach (Item it in l) if (Waits(it, me) && !inQuestion.Contains(it.Key) && !taking.Contains(it.Key)) fresh.Add(it);
      foreach (Group g in Together(fresh, NoKey)) AskTake(g);
      List<Item> mine = new List<Item>(), lost = new List<Item>();
      foreach (string k in new List<string>(taking))
      {
        Item it;
        if (!byKey.TryGetValue(k, out it)) { taking.Remove(k); continue; }
        if (it.State != 'b') continue;
        taking.Remove(k);
        if (it.Recv == me) mine.Add(it); else lost.Add(it);
      }
      foreach (Group g in Together(lost, delegate(Item it) { return it.RecvName; }))
        log.Print("порт " + Gate.Spec(g.Mask, g.Lo, g.Hi) + " принял " + g.First.RecvName + " раньше вас");
      foreach (Group g in Together(mine, NoKey)) gate.Accept(g.Mask, g.Lo, g.Hi, "для listen " + mesh.Name(g.First.Owner));
    }

    void AskTake(Group g)
    {
      int mask = gate.Undecided(g.Mask, g.Lo, g.Hi);
      if (mask == 0) return;
      string key = g.First.Key;
      int owner = g.First.Owner;
      List<int> ids = new List<int>();
      foreach (int id in g.Ids)
      {
        Item it = board.Find(delegate(Item x) { return x.Owner == owner && x.Id == id; });
        if (it != null && (it.Bit & mask) != 0) ids.Add(id);
      }
      Group q = new Group();
      q.First = g.First; q.Mask = mask; q.Lo = g.Lo; q.Hi = g.Hi; q.Ids.AddRange(ids);
      questions[key] = q;
      int lo = g.Lo, hi = g.Hi;
      string who = mesh.Name(owner), why = "для listen " + who;
      ask.Question("listen " + key, who + " хочет подключаться к " + Gate.Spec(mask, lo, hi) + " — принять этот порт у себя (ответ запомнится правилом " +
        Gate.AnswerRules(mask, lo, hi) + ")?", delegate
      {
        int m = 0;
        foreach (Item it in Still(owner, ids)) m |= it.Bit;
        if (m == 0) { gate.Answer(mask, lo, hi, true, why); log.Print(Late); return; }
        gate.NoGameCheck("listen game " + key, "принять " + Gate.Spec(m, lo, hi) + " для " + who,
          delegate { Take(owner, ids); gate.Answer(mask, lo, hi, true, why); },
          delegate { gate.Answer(mask, lo, hi, false, why); });
      }, delegate { gate.Answer(mask, lo, hi, false, why); }, null);
    }

    List<Item> Still(int owner, List<int> ids)
    {
      List<Item> l = new List<Item>();
      foreach (int id in ids)
      {
        Item it = board.Find(delegate(Item x) { return x.Owner == owner && x.Id == id; });
        if (it != null && it.State == 'a') l.Add(it);
      }
      return l;
    }

    void Take(int owner, List<int> ids)
    {
      StringBuilder sb = new StringBuilder("take");
      int n = 0;
      foreach (Item it in Still(owner, ids)) { sb.Append('\t').Append(it.Id); taking.Add(it.Key); n++; }
      if (n == 0) { log.Print(Late); return; }
      SendBoard(owner, sb.ToString());
    }

    void ShowBoard(CmdCall c)
    {
      if (board.Count == 0)
      {
        StringBuilder own2 = new StringBuilder();
        foreach (Want w in wants) { if (own2.Length > 0) own2.Append(", "); own2.Append(Gate.Spec(w.Mask, w.Lo, w.Hi)); }
        c.Say("пробросов в сети нет" + (own2.Length > 0 ? "; свои ждут сети: " + own2 : ""));
        return;
      }
      List<Group> gs = Together(board, delegate(Item it) { return it.State + "\t" + it.Recv + "\t" + it.RecvName + "\t" + Path(it); });
      c.Say("пробросы сети (listen): " + gs.Count);
      foreach (Group g in gs)
      {
        Item it = g.First;
        string spec = Gate.Spec(g.Mask, g.Lo, g.Hi), who = mesh.Name(it.Owner), line;
        switch (it.State)
        {
          case 'b': line = who + " → " + it.RecvName + "  " + spec + Path(it); break;
          case 'a': line = who + " → ?  " + spec + "  — ждёт, кто примет"; break;
          case 'w': line = who + " → (" + it.RecvName + ")  " + spec + "  — ждёт возвращения приёмника"; break;
          case 's': line = who + " → ?  " + spec + "  — порты служб: только разрешённые правилом с портом отдельно"; break;
          default: line = who + "  " + spec; break;
        }
        c.Say("  " + line);
      }
    }

    string Path(Item it)
    {
      if (it.Owner != mesh.Me || it.State != 'b') return "";
      PathInfo p = mesh.Path(it.Recv);
      return p.Via == Via.Direct ? "  (напрямую)" : p.Via == Via.Relay ? "  (через участника)" : "  (пути нет)";
    }
  }
}
