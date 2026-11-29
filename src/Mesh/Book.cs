using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace TcpWire
{
  public sealed partial class Mesh
  {
    sealed class Card
    {
      public int Slot;
      public string Pid = "", Key = "", Sig = "";
      public string Nick = "";
      public int Port;
      public IPAddress Addr;
      public readonly List<IPAddress> Locals = new List<IPAddress>();
      public readonly Dictionary<string, string> Attrs = new Dictionary<string, string>();
      public bool Said;
      public End End;
    }

    readonly Dictionary<int, Card> book = new Dictionary<int, Card>();
    string regKey = "", regPid = "";
    bool bookDirty;
    long bookAt, bookVer, seenBookVer = -1;
    string bookSess = "", seenBookSess = "";
    Member[] members = new Member[0];
    string membersSig = "";
    HashSet<string> dupNames = new HashSet<string>();
    readonly HashSet<int> wasPresent = new HashSet<int>(), wasReachable = new HashSet<int>();
    bool hubWasPresent, everJoined;

    void RegisterBook()
    {
      notes.Section("mesh", GetNotes, SetNotes);
      ini.Key("net", delegate { return notes.Net; }, delegate(string v) { if (IsNet(v)) notes.Select(v); });
    }

    static string NetOf(string pid) { return pid != null && pid.Length >= 8 ? pid.Substring(0, 8) : ""; }

    static bool IsNet(string v)
    {
      if (v == null || v.Length != 8) return false;
      foreach (char ch in v) if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
      return true;
    }

    bool switching;
    readonly List<Action> afterSwitch = new List<Action>();

    void SwitchNet(string net, Peer keep, Action done)
    {
      string was = notes.Net;
      Dictionary<string, string> oldShared = new Dictionary<string, string>(shared);
      switching = true;
      foreach (Peer q in new List<Peer>(peers)) if (q != keep) q.Link.Close("другая сеть");
      nbr.Clear();
      if (keep != null) { keep.Slot = 0; keep.RegSent = false; }
      log.Print("сеть сервера " + net + " — записи в " + notes.FileOf(net) +
        (was.Length > 0 && was != net ? "; прежняя сеть (" + was + ") осталась в " + notes.FileOf(was) : ""));
      notes.Use(net, delegate
      {
        switching = false;
        FindMe();
        HashSet<string> keys = new HashSet<string>(oldShared.Keys);
        foreach (string k in shared.Keys) keys.Add(k);
        foreach (string k in keys)
        {
          string a, b;
          oldShared.TryGetValue(k, out a); shared.TryGetValue(k, out b);
          if (a != b) RaiseShared(k);
        }
        Recompute();
        if (done != null) done();
        List<Action> l = new List<Action>(afterSwitch);
        afterSwitch.Clear();
        foreach (Action x in l) x();
      });
      book.Clear(); shared.Clear();
      regKey = ""; regPid = ""; me = 0; myPublic = null;
      bookVer = 0; seenBookVer = -1; bookSess = ""; seenBookSess = ""; bookDirty = false;
      cardNext.Clear(); cardFailShown.Clear(); banned.Clear(); noregShown = "";
      everJoined = false; hubWasPresent = false; wasPresent.Clear(); wasReachable.Clear();
      ini.Dirty();
    }

    static byte[] PassportText(int slot, string key) { return Encoding.UTF8.GetBytes("TcpWire passport\t" + slot + "\t" + key); }

    bool CheckPassport(int slot, string key, string sig) { return regKey.Length > 0 && CheckPassportWith(regKey, slot, key, sig); }

    static bool CheckPassportWith(string rkey, int slot, string key, string sig)
    {
      byte[] s;
      try { s = Convert.FromBase64String(sig ?? ""); } catch { return false; }
      return Crypto.Identity.Check(rkey, PassportText(slot, key), s);
    }

    void PinRegistrar(string rkey)
    {
      regKey = rkey;
      regPid = Crypto.Identity.PidOf(rkey) ?? "";
      notes.Changed(true);
    }

    Card Learned(int slot, string pid, string key, string sig)
    {
      Card c;
      if (book.TryGetValue(slot, out c) && c.Key == key) { if (c.Sig != sig) { c.Sig = sig; notes.Changed(true); } return c; }
      c = new Card();
      c.Slot = slot; c.Pid = pid; c.Key = key; c.Sig = sig;
      book[slot] = c;
      cardNext.Remove(slot);
      notes.Changed(true);
      return c;
    }

    void FindMe()
    {
      if (id == null || role == Role.Hub) return;
      foreach (Card c in book.Values) if (c.Pid == myPid && c.Sig.Length > 0) { me = c.Slot; c.Nick = nick; return; }
    }

    void BookIdentity() { FindMe(); }

    void BecomeRegistrar()
    {
      if (regPid != myPid)
      {
        book.Clear();
        shared.Clear();
        PinRegistrar(id.Public);
      }
      foreach (KeyValuePair<int, Card> e in new List<KeyValuePair<int, Card>>(book)) if (e.Value.Pid == myPid && e.Key != Hub) book.Remove(e.Key);
      Card mc = Learned(Hub, myPid, id.Public, Convert.ToBase64String(id.Sign(PassportText(Hub, id.Public))));
      mc.Nick = nick; mc.Said = true;
      me = Hub;
      bookSess = Convert.ToBase64String(Crypto.Random(6));
      bookVer = 0;
      bookDirty = true;
    }

    void Register(string[] a, int at, IPAddress addr, Peer direct, Peer relay)
    {
      string key = a[at], wishS = a[at + 1], name = a[at + 2], seen = a[at + 3];
      string pid = Crypto.Identity.PidOf(key);
      byte[] sig;
      try { sig = Convert.FromBase64String(a[at + 4]); } catch { return; }
      if (pid == null || pid == myPid || !Crypto.Identity.Check(key, Encoding.UTF8.GetBytes("TcpWire reg\t" + key + "\t" + wishS + "\t" + name + "\t" + seen), sig)) return;
      if (direct != null && seen.Length > 0) Learn(seen, direct);
      int slot = 0, wish;
      foreach (Card c in book.Values) if (c.Pid == pid) slot = c.Slot;
      bool fresh = slot == 0;
      if (slot == 0 && int.TryParse(wishS, out wish) && wish >= 2 && wish <= MaxSlot && !book.ContainsKey(wish)) slot = wish;
      for (int i = 2; slot == 0 && i <= MaxSlot; i++) if (!book.ContainsKey(i)) slot = i;
      if (slot == 0) { log.Err("паспорт для " + CleanNick(name) + " не выдан: номера кончились"); return; }
      Card n = Learned(slot, pid, key, Convert.ToBase64String(id.Sign(PassportText(slot, key))));
      if (!n.Said) n.Nick = CleanNick(name);
      if (addr != null) n.Addr = addr;
      Card mc = book[Hub];
      string pass = slot + "\t" + n.Sig + "\t" + id.Public + "\t" + mc.Sig + "\t" + (addr != null ? addr.ToString() : "");
      if (direct != null) Near(direct, "pass\t" + pass);
      else if (relay != null) Near(relay, "fwd\t" + pid + "\t" + pass);
      bookDirty = true;
      if (fresh) log.Print("выдан паспорт: " + (n.Nick.Length > 0 ? n.Nick : pid) + " — номер " + slot);
    }

    void SendCards(Peer p)
    {
      if (regKey.Length == 0) return;
      StringBuilder sb = new StringBuilder("cards\t");
      int n = 0;
      StringBuilder rows = new StringBuilder();
      foreach (Card c in book.Values)
      {
        if (c.Sig.Length == 0) continue;
        n++;
        rows.Append('\t').Append(c.Slot).Append('\t').Append(c.Pid).Append('\t').Append(c.Key).Append('\t').Append(c.Sig).Append('\t')
          .Append(c.Port).Append('\t').Append(c.Port > 0 && c.Addr != null ? c.Addr.ToString() : "");
      }
      sb.Append(n).Append(rows);
      Near(p, sb.ToString());
    }

    void OnCards(string[] a, int at)
    {
      int n;
      if (regKey.Length == 0 || a.Length <= at || !int.TryParse(a[at], out n)) return;
      bool any = false;
      for (int i = 0; i < n && at + 1 + 6 * i + 5 < a.Length; i++)
      {
        int k = at + 1 + 6 * i, slot, port;
        if (!int.TryParse(a[k], out slot) || slot < 1 || slot > MaxSlot || slot == me) continue;
        string key = a[k + 2];
        if (!CheckPassport(slot, key, a[k + 3])) continue;
        Card c = Learned(slot, Crypto.Identity.PidOf(key), key, a[k + 3]);
        if (c.Port == 0 && int.TryParse(a[k + 4], out port) && port > 0 && port < 65536) c.Port = port;
        uint ip;
        if (c.Addr == null && Bytes.ParseIp4(a[k + 5], out ip)) c.Addr = Bytes.UIp(ip);
        any = true;
      }
      if (any) Recompute();
    }

    void BroadcastBook(long now)
    {
      bookDirty = false; bookAt = now; bookVer++;
      foreach (Card c in book.Values) if (c.Slot != me && Reachable(c.Slot)) SayEnd(c.Slot, BookFor(c));
    }

    string BookFor(Card to)
    {
      StringBuilder sb = new StringBuilder("book\t");
      sb.Append(bookSess).Append('\t').Append(bookVer).Append('\t').Append(to.Addr != null ? to.Addr.ToString() : "").Append('\t').Append(shared.Count);
      foreach (KeyValuePair<string, string> e in shared) sb.Append('\t').Append(e.Key).Append('\t').Append(e.Value);
      sb.Append('\t').Append(book.Count);
      foreach (Card c in book.Values)
      {
        bool ip = c.Addr != null && (c.Port > 0 || to.Port > 0 || c == to);
        sb.Append('\t').Append(c.Slot).Append('\t').Append(c.Pid).Append('\t').Append(c.Key).Append('\t').Append(c.Sig).Append('\t')
          .Append(c.Nick).Append('\t').Append(ip ? c.Addr.ToString() : "").Append('\t').Append(c.Port);
      }
      return sb.ToString();
    }

    void OnBook(string[] a)
    {
      long ver;
      int n, m;
      if (a.Length < 5 || !long.TryParse(a[2], out ver) || !int.TryParse(a[4], out n) || n < 0 || a.Length < 6 + 2 * n) return;
      if (a[1] == seenBookSess && ver <= seenBookVer) return;
      seenBookSess = a[1]; seenBookVer = ver;
      uint pub;
      if (Bytes.ParseIp4(a[3], out pub)) myPublic = Bytes.UIp(pub);
      Dictionary<string, string> sh = new Dictionary<string, string>();
      for (int i = 0; i < n; i++) sh[CleanField(a[5 + 2 * i])] = CleanField(a[6 + 2 * i]);
      int at = 5 + 2 * n;
      bool important = false;
      if (!int.TryParse(a[at], out m)) return;
      for (int i = 0; i < m && at + 1 + 7 * i + 6 < a.Length; i++)
      {
        int k = at + 1 + 7 * i, slot, port;
        if (!int.TryParse(a[k], out slot) || slot < 1 || slot > MaxSlot) continue;
        string key = a[k + 2];
        if (!CheckPassport(slot, key, a[k + 3])) continue;
        Card c = Learned(slot, Crypto.Identity.PidOf(key), key, a[k + 3]);
        if (slot == me) continue;
        if (!c.Said) c.Nick = CleanNick(a[k + 4]);
        uint ip;
        if (Bytes.ParseIp4(a[k + 5], out ip) && !Bytes.UIp(ip).Equals(c.Addr)) { c.Addr = Bytes.UIp(ip); important = true; }
        if (int.TryParse(a[k + 6], out port) && port >= 0 && port < 65536 && (!c.Said || slot == Hub) && c.Port != port) { c.Port = port; important = true; }
      }
      List<string> changed = new List<string>();
      foreach (KeyValuePair<string, string> e in sh) if (Get(e.Key) != e.Value) changed.Add(e.Key);
      foreach (string k in shared.Keys) if (!sh.ContainsKey(k)) changed.Add(k);
      shared.Clear();
      foreach (KeyValuePair<string, string> e in sh) shared[e.Key] = e.Value;
      cardNext.Clear();
      notes.Changed(important || changed.Count > 0);
      Recompute();
      foreach (string k in changed) RaiseShared(k);
    }

    string MeText(Card to)
    {
      StringBuilder loc = new StringBuilder();
      if (to.Addr != null && myPublic != null && to.Addr.Equals(myPublic) && !IPAddress.IsLoopback(myPublic))
        foreach (IPAddress l in myLocals) { if (loc.Length > 0) loc.Append(','); loc.Append(l); }
      return "me\t" + nick + "\t" + MyPort + "\t" + EncodeAttrs(mine) + "\t" + loc;
    }

    void SayMe(int slot)
    {
      Card c;
      if (me == 0 || !book.TryGetValue(slot, out c) || slot == me) return;
      SayEnd(slot, MeText(c));
    }

    void SayMeAll()
    {
      Card mc;
      if (me != 0 && book.TryGetValue(me, out mc)) { mc.Nick = nick; mc.Port = MyPort; mc.Attrs.Clear(); foreach (KeyValuePair<string, string> e in mine) mc.Attrs[e.Key] = e.Value; }
      foreach (Card c in book.Values) if (c.Slot != me && Reachable(c.Slot)) SayMe(c.Slot);
      if (role == Role.Hub) bookDirty = true;
    }

    void OnMe(int from, string[] a)
    {
      Card c;
      if (a.Length < 5 || !book.TryGetValue(from, out c)) return;
      int port, was = c.Port;
      c.Nick = CleanNick(a[1]);
      c.Port = int.TryParse(a[2], out port) && port > 0 && port < 65536 ? port : 0;
      DecodeAttrs(a[3], c.Attrs);
      c.Locals.Clear();
      foreach (string s in a[4].Split(','))
      {
        uint ip;
        if (Bytes.ParseIp4(s.Trim(), out ip) && Bytes.IsUnicast(ip) && c.Locals.Count < 4) c.Locals.Add(Bytes.UIp(ip));
      }
      c.Said = true;
      if (role == Role.Hub) bookDirty = true;
      notes.Changed(c.Port != was);
      Recompute();
    }

    void OnEndText(int from, byte[] m, int off, int len)
    {
      string[] a = Encoding.UTF8.GetString(m, off, len).Split('\t');
      switch (a[0])
      {
        case "me": OnMe(from, a); break;
        case "book": if (from == Hub && role != Role.Hub) OnBook(a); break;
        case "propose": if (role == Role.Hub && a.Length >= 3) DecideHere(from, a[1], a[2]); break;
      }
    }

    public Member[] Members { get { return members; } }

    bool Present(int slot)
    {
      foreach (Member m in members) if (m.Slot == slot) return true;
      return false;
    }

    void Recompute()
    {
      List<Card> live = new List<Card>();
      HashSet<int> reach = new HashSet<int>();
      foreach (Card c in book.Values)
      {
        if (c.Slot == me) continue;
        if (!Reachable(c.Slot)) continue;
        reach.Add(c.Slot);
        if (c.Said) live.Add(c);
      }
      foreach (int s in reach) if (!wasReachable.Contains(s)) OnReachable(s);
      wasReachable.Clear();
      foreach (int s in reach) wasReachable.Add(s);
      List<Member> l = new List<Member>();
      if (me != 0 && role != Role.None)
      {
        Member m = new Member();
        m.Slot = me; m.Nick = nick; m.Pid = myPid; m.Public = myPublic; m.DirectPort = MyPort;
        foreach (KeyValuePair<string, string> e in mine) m.Attrs[e.Key] = e.Value;
        l.Add(m);
      }
      if (role != Role.None)
        foreach (Card c in live)
        {
          Member m = new Member();
          m.Slot = c.Slot; m.Nick = c.Nick; m.Pid = c.Pid; m.Public = c.Addr; m.DirectPort = c.Port;
          foreach (KeyValuePair<string, string> e in c.Attrs) m.Attrs[e.Key] = e.Value;
          l.Add(m);
        }
      l.Sort(delegate(Member x, Member y) { return x.Slot - y.Slot; });
      StringBuilder sig = new StringBuilder();
      foreach (Member m in l) sig.Append(m.Slot).Append('|').Append(m.Nick).Append('|').Append(m.DirectPort).Append('|').Append(m.Public).Append('|').Append(EncodeAttrs(m.Attrs)).Append('\n');
      Dictionary<string, int> cnt = new Dictionary<string, int>();
      foreach (Member m in l)
      {
        string k = Skeleton(BaseName(m.Slot));
        int x;
        cnt.TryGetValue(k, out x);
        cnt[k] = x + 1;
      }
      HashSet<string> dup = new HashSet<string>();
      foreach (KeyValuePair<string, int> e in cnt) if (e.Value > 1) dup.Add(e.Key);
      foreach (string d in dup) sig.Append('#').Append(d);
      if (sig.ToString() == membersSig) return;
      membersSig = sig.ToString();
      Member[] old = members;
      members = l.ToArray();
      dupNames = dup;
      SayPresence(old);
      RaiseChanged();
    }

    void OnReachable(int slot)
    {
      Card c;
      if (!book.TryGetValue(slot, out c)) return;
      End e = EndOf(c);
      if (e != null && e.Pair.Ready) SayMe(slot);
    }

    void SayPresence(Member[] old)
    {
      HashSet<int> now = new HashSet<int>();
      foreach (Member m in members) now.Add(m.Slot);
      if (role == Role.Hub)
      {
        foreach (Member m in members)
          if (m.Slot != me && !wasPresent.Contains(m.Slot)) log.Say("подключился " + Name(m.Slot) + (m.Public != null ? " (" + m.Public + ")" : "") + ", номер " + m.Slot);
        foreach (Member m in old)
          if (m.Slot != me && !now.Contains(m.Slot)) log.Say("отключился " + NameOf(m));
      }
      else if (me != 0 && role == Role.Spoke)
      {
        bool hub = now.Contains(Hub);
        if (now.Count > 1 && !everJoined) { everJoined = true; log.Print("в сети: номер " + me + ", участников " + now.Count); }
        else if (hubWasPresent && !hub)
        {
          List<string> l = new List<string>();
          foreach (Member m in members) if (m.Slot != me) l.Add(Name(m.Slot));
          log.Print("сервер недоступен" + (l.Count > 0 ? " — в сети по перемычкам: " + string.Join(", ", l.ToArray()) : " — в сети никого"));
        }
        else if (!hubWasPresent && hub && everJoined) log.Print("сервер снова на связи");
        hubWasPresent = hub;
      }
      wasPresent.Clear();
      foreach (int s in now) wasPresent.Add(s);
    }

    string NameOf(Member m) { return m.Nick.Length > 0 ? m.Nick : m.Public != null ? m.Public.ToString() : "#" + m.Slot; }

    string BaseName(int slot)
    {
      if (slot == me && me != 0) return nick.Length > 0 ? nick : myPublic != null ? myPublic.ToString() : "здесь";
      Card c;
      if (!book.TryGetValue(slot, out c)) return "#" + slot;
      if (c.Nick.Length > 0) return c.Nick;
      if (c.Addr != null) return c.Addr.ToString();
      return slot == Hub ? "сервер" : "#" + slot;
    }

    public string Name(int slot)
    {
      string n = BaseName(slot);
      return dupNames.Contains(Skeleton(n)) ? n + "#" + slot : n;
    }

    public string MyName()
    {
      if (me != 0) return Name(me);
      if (nick.Length > 0) return nick;
      return myPublic != null ? myPublic.ToString() : "здесь";
    }

    int FindSlot(string key)
    {
      int n;
      if (int.TryParse(key, out n) && book.ContainsKey(n)) return n;
      foreach (Card c in book.Values) if (string.Equals(Name(c.Slot), key, StringComparison.OrdinalIgnoreCase)) return c.Slot;
      int found = 0;
      foreach (Card c in book.Values) if (string.Equals(c.Nick, key, StringComparison.OrdinalIgnoreCase)) { if (found != 0) return 0; found = c.Slot; }
      if (found != 0) return found;
      foreach (Card c in book.Values) if (c.Addr != null && c.Addr.ToString() == key) return c.Slot;
      return 0;
    }

    static string CleanNick(string a)
    {
      StringBuilder sb = new StringBuilder();
      bool lat = false, cyr = false;
      foreach (char ch in a ?? "")
      {
        if (sb.Length >= 15) break;
        if (ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.') { sb.Append(ch); continue; }
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) { lat = true; sb.Append(ch); continue; }
        if ((ch >= 'а' && ch <= 'я') || (ch >= 'А' && ch <= 'Я') || ch == 'ё' || ch == 'Ё') { cyr = true; sb.Append(ch); }
      }
      string n = sb.ToString();
      return (lat && cyr) || (!lat && !cyr) || Commands.IsRuleWord(n) || string.Equals(n, "server", StringComparison.OrdinalIgnoreCase) ? "" : n;
    }

    static string Skeleton(string n)
    {
      const string from = "аеорсухкмтнвіј01";
      const string to   = "aeopcyxkmthbijol";
      StringBuilder sb = new StringBuilder();
      foreach (char ch in n.ToLowerInvariant())
      {
        int i = from.IndexOf(ch);
        sb.Append(i >= 0 ? to[i] : ch);
      }
      return sb.ToString();
    }

    List<string> GetNotes()
    {
      List<string> l = new List<string>();
      if (regKey.Length > 0) l.Add("reg\t" + regPid + "\t" + regKey);
      List<int> keys = new List<int>(book.Keys);
      keys.Sort();
      foreach (int k in keys)
      {
        Card c = book[k];
        if (c.Sig.Length == 0) continue;
        l.Add("card\t" + c.Slot + "\t" + c.Pid + "\t" + c.Key + "\t" + c.Sig + "\t" + c.Port + "\t" + (c.Addr != null ? c.Addr.ToString() : "-") + "\t" +
              (c.Nick.Length > 0 ? c.Nick : "-"));
      }
      foreach (KeyValuePair<string, string> e in shared) l.Add("shared\t" + e.Key + "\t" + e.Value);
      List<int> ban = new List<int>(banned);
      ban.Sort();
      foreach (int b in ban) l.Add("noconnect\t" + b);
      foreach (KeyValuePair<string, string> e in doorPids) l.Add("door\t" + e.Key + "\t" + e.Value);
      return l;
    }

    void SetNotes(List<string> lines)
    {
      foreach (string s in lines)
      {
        string[] a = s.Split('\t');
        if (a[0] == "reg" && a.Length >= 3 && Crypto.Identity.PidOf(a[2]) == a[1]) { regKey = a[2]; regPid = a[1]; }
      }
      foreach (string s in lines)
      {
        string[] a = s.Split('\t');
        int slot, port;
        if (a[0] == "shared" && a.Length >= 3) { shared[CleanField(a[1])] = CleanField(a[2]); continue; }
        if (a[0] == "noconnect" && a.Length >= 2 && int.TryParse(a[1], out slot) && slot >= 1 && slot <= MaxSlot) { banned.Add(slot); continue; }
        if (a[0] == "door" && a.Length >= 3 && a[1].Length > 0 && a[1].Length <= 300 && IsPid(a[2])) { doorPids[CleanField(a[1])] = a[2]; continue; }
        if (a[0] != "card" || a.Length < 8 || !int.TryParse(a[1], out slot) || slot < 1 || slot > MaxSlot) continue;
        if (!CheckPassport(slot, a[3], a[4])) continue;
        Card c = new Card();
        c.Slot = slot; c.Pid = Crypto.Identity.PidOf(a[3]); c.Key = a[3]; c.Sig = a[4];
        if (int.TryParse(a[5], out port) && port > 0 && port < 65536) c.Port = port;
        uint ip;
        if (Bytes.ParseIp4(a[6], out ip)) c.Addr = Bytes.UIp(ip);
        c.Nick = a[7] == "-" ? "" : CleanNick(a[7]);
        book[slot] = c;
      }
      FindMe();
    }
  }
}
