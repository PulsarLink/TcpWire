using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace TcpWire
{
  public enum Role { None, Hub, Spoke }
  public enum Hop { Uplink, Client, Direct }
  public enum Via { None, Direct, Relay }
  public enum Visible { None, Talk, Data }

  public struct PathInfo { public Via Via; public int Rtt; }

  public sealed class Member
  {
    public int Slot;
    public string Nick = "";
    public string Pid = "";
    public IPAddress Public;
    public int DirectPort;
    internal readonly Dictionary<string, string> Attrs = new Dictionary<string, string>();

    public string Attr(string key)
    {
      string v;
      return Attrs.TryGetValue(key, out v) ? v : null;
    }
  }

  public delegate bool MeshHandler(int from, byte[] msg, int off, int len);
  public delegate void Decide(int from, string value, Action<string> set);

  public sealed partial class Mesh : IModule, ILinkOwner
  {
    public const int Hub = 1, All = 255, MaxSlot = 250;
    const byte TNear = 0, TBox = 1, THello = 2;
    public const int MaxMessage = Links.MaxMessage - 64;

    readonly Loop loop;
    readonly Jobs jobs;
    readonly Links links;
    readonly Settings ini;
    readonly Notes notes;
    readonly Journal log;
    readonly MeshHandler[] handlers = new MeshHandler[256];
    readonly Visible[] visible = new Visible[256];

    public Action<int, string, Action> Approve;

    public event Action Changed;
    public event Action<string> SharedChanged;
    public event Action<int, Hop, LinkSecond, bool> Second;
    public event Action<int, Hop> Drop;

    public Mesh(Loop loop, Jobs jobs, Links links, Settings ini, Notes notes, Commands cmds, Journal log)
    {
      this.loop = loop; this.jobs = jobs; this.links = links; this.ini = ini; this.notes = notes; this.log = log;
      RegisterPeers(cmds);
      RegisterBook();
      RegisterChannels(cmds);
      links.Who = WhoAt;
      loop.Add(this);
    }

    string WhoAt(IPAddress a)
    {
      foreach (Card c in book.Values) if (c.Slot != me && c.Addr != null && c.Addr.Equals(a)) return Name(c.Slot);
      return null;
    }

    public Role Role { get { return role; } }
    public int Me { get { return me; } }

    public const int MaxAttrs = 8;
    readonly Dictionary<string, string> mine = new Dictionary<string, string>();

    public void Publish(string key, string value)
    {
      key = AttrKey(key); value = AttrValue(value);
      if (key.Length == 0) return;
      string old;
      mine.TryGetValue(key, out old);
      if ((old ?? "") == value) return;
      if (value.Length == 0) mine.Remove(key);
      else if (mine.Count < MaxAttrs || old != null) mine[key] = value;
      else return;
      SayMeAll();
      Recompute();
    }

    static string AttrKey(string k)
    {
      StringBuilder sb = new StringBuilder();
      foreach (char ch in (k ?? "").ToLowerInvariant()) if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) sb.Append(ch);
      return sb.Length > 16 ? sb.ToString(0, 16) : sb.ToString();
    }

    static string AttrValue(string v)
    {
      StringBuilder sb = new StringBuilder();
      foreach (char ch in v ?? "") if (!char.IsControl(ch) && ch != ';' && ch != '=') sb.Append(ch);
      string s = sb.ToString().Trim();
      return s.Length > 512 ? s.Substring(0, 512) : s;
    }

    static string EncodeAttrs(Dictionary<string, string> a)
    {
      StringBuilder sb = new StringBuilder();
      foreach (KeyValuePair<string, string> e in a) { if (sb.Length > 0) sb.Append(';'); sb.Append(e.Key).Append('=').Append(e.Value); }
      return sb.ToString();
    }

    static void DecodeAttrs(string s, Dictionary<string, string> to)
    {
      to.Clear();
      foreach (string part in s.Split(';'))
      {
        int i = part.IndexOf('=');
        if (i <= 0 || to.Count >= MaxAttrs) continue;
        string k = AttrKey(part.Substring(0, i)), v = AttrValue(part.Substring(i + 1));
        if (k.Length > 0 && v.Length > 0) to[k] = v;
      }
    }

    public void Service(byte id, MeshHandler handler, Visible v)
    {
      if (id == 0) throw new ArgumentException("сервис 0 — собственный");
      if (handlers[id] != null) throw new ArgumentException("сервис " + id + " уже есть");
      handlers[id] = handler; visible[id] = v;
    }

    static byte VisBits(Visible v) { return (byte)(v == Visible.Talk ? 1 : v == Visible.Data ? 2 : 0); }

    public bool SendTo(int to, byte svc, byte[] msg, Cls cls) { return SendTo(to, svc, msg, 0, msg.Length, cls); }

    public bool SendTo(int to, byte svc, byte[] msg, int off, int len, Cls cls)
    {
      if (svc == 0 || len > MaxMessage || me == 0 || role == Role.None) return false;
      if (to == me)
      {
        byte[] copy = new byte[len];
        Buffer.BlockCopy(msg, off, copy, 0, len);
        int from = me;
        loop.Post(delegate { Deliver(null, from, svc, copy, 0, copy.Length); });
        return true;
      }
      if (to == All)
      {
        if (cls == Cls.Bulk) return false;
        bool any = false;
        foreach (Member m in Members) if (m.Slot != me) any |= SendEnd(m.Slot, svc, msg, off, len, cls);
        return any;
      }
      return SendEnd(to, svc, msg, off, len, cls);
    }

    void Deliver(Peer p, int from, int svc, byte[] m, int off, int len)
    {
      MeshHandler h = handlers[svc];
      bool ok = false;
      if (h != null)
      {
        try { ok = h(from, m, off, len); }
        catch (Exception ex) { loop.Fault(ex); }
      }
      if (!ok && p != null) NoteDrop(p);
    }

    void NoteDrop(Peer p)
    {
      if (p.Dropped) return;
      p.Dropped = true;
      Action<int, Hop> a = Drop;
      if (a != null && p.Slot != 0) a(p.Slot, HopOf(p));
    }

    readonly Dictionary<string, string> shared = new Dictionary<string, string>();
    readonly Dictionary<string, Decide> deciders = new Dictionary<string, Decide>();

    public void Shared(string key, Decide decide)
    {
      if (deciders.ContainsKey(key)) throw new ArgumentException("ключ общего состояния уже есть: " + key);
      deciders[key] = decide;
    }

    public string Get(string key)
    {
      string v;
      return shared.TryGetValue(key, out v) ? v : null;
    }

    public void Propose(string key, string value)
    {
      value = CleanField(value);
      if (role == Role.Hub) { DecideHere(me, key, value); return; }
      if (role == Role.Spoke && SayEnd(Hub, "propose\t" + key + "\t" + value)) return;
      log.PrintErr("общее меняет сервер, его сейчас нет на связи");
    }

    void DecideHere(int from, string key, string value)
    {
      Decide d;
      if (!deciders.TryGetValue(key, out d)) return;
      d(from, value, delegate(string v) { SetShared(key, CleanField(v), from); });
    }

    void SetShared(string key, string v, int from)
    {
      string old = Get(key);
      string who = from != me ? " (по просьбе " + Name(from) + ")" : "";
      if (old == v || (old == null && v.Length == 0)) { log.Say("общее «" + key + "» уже " + Show(v) + who); return; }
      log.Say("общее «" + key + "»: " + Show(old) + " → " + Show(v) + who);
      if (v.Length == 0) shared.Remove(key); else shared[key] = v;
      bookDirty = true;
      notes.Changed(true);
      RaiseShared(key);
    }

    static string Show(string v) { return string.IsNullOrEmpty(v) ? "по умолчанию" : v; }

    void RaiseShared(string key)
    {
      Action<string> a = SharedChanged;
      if (a != null) a(key);
    }

    void RaiseChanged()
    {
      Action a = Changed;
      if (a != null) a();
    }

    static string CleanField(string s)
    {
      if (s == null) return "";
      StringBuilder sb = new StringBuilder();
      foreach (char ch in s) if (!char.IsControl(ch)) sb.Append(ch);
      return sb.ToString().Trim();
    }

    void Ask(int from, string what, Action run)
    {
      Action<int, string, Action> a = Approve;
      if (a != null) a(from, what, run);
      else log.Err("просьба от " + Name(from) + " отклонена (решать некому): " + what);
    }

    long lastSecond, lastRecompute;

    public void Tick(long now)
    {
      if (!IdentityReady()) return;
      TickPeers(now);
      TickEnds(now);
      if (now - lastSecond >= 1000)
      {
        lastSecond = now;
        TickSecond(now);
      }
      if (bookDirty && role == Role.Hub && now - bookAt >= 300) BroadcastBook(now);
      if (now - lastRecompute >= 300) { lastRecompute = now; Recompute(); }
    }

    public void Status(Action<string> say)
    {
      if (id == null) { say("ключ этого компьютера ещё создаётся"); return; }
      string who = "отпечаток " + id.Pid + (me != 0 ? ", номер " + me : ", паспорта нет");
      string net = notes.Net.Length > 0 ? "; записи сети — " + notes.FileOf(notes.Net) : "";
      if (role == Role.Hub) say("роль: сервер (регистратор), порт " + (hostListener != null ? hostPort.ToString() : "не открыт") + "; " + who + net);
      else if (role == Role.Spoke) say("роль: участник; " + who + "; двери: " + DoorsText() + (regPid.Length > 0 ? "; сервер — отпечаток " + regPid : "") + net);
      else say("роль: не выбрана (host или connect); " + who + net);
      if (directPort > 0) say("  принимаю подключения на порту " + directPort);
      if (banned.Count > 0)
      {
        List<int> bl = new List<int>(banned);
        bl.Sort();
        List<string> names = new List<string>();
        foreach (int b in bl) names.Add(Name(b));
        say("  не подключаюсь (disconnect): " + string.Join(", ", names.ToArray()) + " — снова: connect");
      }
      List<Peer> ps = new List<Peer>(peers);
      ps.Sort(delegate(Peer x, Peer y) { return x.Slot - y.Slot; });
      foreach (Peer p in ps) say("  " + LinkInfo(p));
      say("  участников на связи: " + Math.Max(0, Members.Length - 1) + ", паспортов известно: " + book.Count);
    }

    public void Shutdown()
    {
      if (hostListener != null) hostListener.Close();
      if (directListener != null) directListener.Close();
      foreach (Peer p in new List<Peer>(peers)) p.Link.Close("выход");
    }
  }
}
