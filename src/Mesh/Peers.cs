using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace TcpWire
{
  public sealed partial class Mesh
  {
    public const int DefaultPort = 4444, DefaultDirectPort = 4445, MaxClients = 32;
    const int KindMesh = 0;
    const int HiMs = 10000, PassMs = 60000, PerIp = 4, MaxStrangers = 64;
    const int RelayBurst = 200, RelayPerSec = 50;

    sealed class Peer
    {
      public Links.Link Link;
      public bool Dialed;
      public Door Door;
      public int DialPort;
      public string Pid = "", Key = "";
      public bool Hi;
      public int Slot;
      public bool RegSent;
      public int HiSlot;
      public string HiSig = "";
      public long Born;
      public byte In, Out;
      public bool Dropped;
      public double Tokens = RelayBurst;
      public long TokAt;
      public int Rtt = -1;
      public readonly Dictionary<int, int> Near = new Dictionary<int, int>();
      public long NearAt;
      public long UdpQuiet;
      public bool UdpTold;
    }

    sealed class Door
    {
      public string Host;
      public int Port;
      public int Busy;
      public long Next;
      public bool FailShown;
      public string Pid = "";
      public string Err;
      public bool Any;
      public bool Fresh;
    }

    Role role;
    int me, slotWant;
    string nick = "", modeWant, publicWant = "";
    Crypto.Identity id;
    bool idBusy;
    string myPid = "";

    readonly List<Peer> peers = new List<Peer>();
    readonly Dictionary<int, Peer> nbr = new Dictionary<int, Peer>();
    readonly List<Door> doors = new List<Door>();
    readonly Dictionary<string, string> doorPids = new Dictionary<string, string>();
    readonly HashSet<int> banned = new HashSet<int>();
    readonly Dictionary<int, long> cardNext = new Dictionary<int, long>();
    readonly HashSet<int> cardBusy = new HashSet<int>();
    readonly HashSet<int> cardFailShown = new HashSet<int>();

    Links.Listener hostListener, directListener;
    int hostPort, directPort, directWant;
    long hostRetry, directRetry, localsAt = -100000;
    internal bool TestNoAutoDial;

    public Func<string, int> SlotOfAddress;
    bool hostErrShown;
    IPAddress myPublic;
    readonly List<IPAddress> myLocals = new List<IPAddress>();
    readonly HashSet<uint> selfAddrs = new HashSet<uint>();
    readonly Dictionary<uint, HashSet<uint>> claims = new Dictionary<uint, HashSet<uint>>();
    string noregShown = "";

    void RegisterPeers(Commands cmds)
    {
      ini.Key("identity", delegate { return id != null ? id.ToText() : ""; }, delegate(string v)
      {
        try { SetIdentity(Crypto.Identity.FromText(v)); }
        catch (Exception ex) { log.PrintErr("tcpwire.ini: ключ этого компьютера не читается (" + ex.Message + ") — будет создан новый, и паспорт придётся получить заново"); }
      }, true);
      ini.Key("mode", delegate { return modeWant ?? ""; }, delegate(string v) { modeWant = v; ParseMode(); });
      ini.Key("nickname", delegate { return nick; }, delegate(string v) { nick = CleanNick(v); });
      ini.Key("slot", delegate { return slotWant > 0 ? slotWant.ToString() : ""; }, delegate(string v)
      {
        int t;
        if (int.TryParse(v, out t) && t >= 2 && t <= MaxSlot) slotWant = t;
      });
      ini.Key("direct", delegate { return directWant > 0 ? directWant.ToString() : ""; }, delegate(string v)
      {
        int t;
        if (int.TryParse(v, out t) && t > 0 && t < 65536) directWant = t;
      });
      ini.Key("public", delegate { return publicWant; }, delegate(string v) { publicWant = v; });

      cmds.Add("host", CmdFlags.LocalOnly, CmdHost);
      cmds.Add("stop host", CmdFlags.LocalOnly, delegate(CmdCall c) { StopHost(c); });
      cmds.Add("connect", CmdFlags.LocalOnly, CmdConnect);
      cmds.Add("disconnect", CmdFlags.LocalOnly, CmdDisconnect);
      cmds.Add("stop connect", CmdFlags.LocalOnly, CmdDisconnect);
      cmds.Add("nickname", CmdFlags.LocalOnly, CmdNick);
      cmds.Add("direct", CmdFlags.None, CmdDirect);
      cmds.Add("stop direct", CmdFlags.SafeRemote, CmdStopDirect);
    }

    void SetIdentity(Crypto.Identity i)
    {
      id = i;
      myPid = i.Pid;
    }

    bool IdentityReady()
    {
      if (id != null) return true;
      if (idBusy) return false;
      idBusy = true;
      jobs.Run<Crypto.Identity>(delegate { return Crypto.Identity.New(); }, delegate(Crypto.Identity r, Exception e)
      {
        idBusy = false;
        if (e != null) { log.PrintErr("ключ этого компьютера не создался: " + e.Message); return; }
        SetIdentity(r);
        ini.Dirty();
        log.Print("создан ключ этого компьютера — отпечаток " + r.Pid);
        BookIdentity();
      });
      return false;
    }

    void ParseMode()
    {
      doors.Clear();
      string[] w = Commands.Words(modeWant ?? "");
      if (w.Length == 0) { modeWant = null; return; }
      if (w[0] == "host")
      {
        int port;
        if (w.Length < 2 || !int.TryParse(w[1], out port) || port < 0 || port > 65535) port = DefaultPort;
        hostWant = port; role = Role.Hub; hostRetry = 0;
        return;
      }
      if (w[0] != "connect") { modeWant = null; return; }
      role = Role.Spoke;
      string rest = (modeWant ?? "").Substring((modeWant ?? "").IndexOf("connect", StringComparison.Ordinal) + 7);
      foreach (string part in rest.Split(','))
      {
        string h;
        int port;
        if (ParseDoor(part.Trim(), out h, out port)) AddDoor(h, port);
      }
    }

    static bool ParseDoor(string a, out string host, out int port)
    {
      host = a; port = 0;
      if (a.Length == 0) return false;
      int i = a.LastIndexOf(':');
      if (i > 0)
      {
        host = a.Substring(0, i);
        if (!int.TryParse(a.Substring(i + 1), out port) || port < 1 || port > 65535) return false;
      }
      return host.Length > 0;
    }

    Door AddDoor(string h, int port)
    {
      foreach (Door d in doors) if (string.Equals(d.Host, h, StringComparison.OrdinalIgnoreCase) && d.Port == port) return d;
      Door n = new Door();
      n.Host = h; n.Port = port;
      doors.Add(n);
      return n;
    }

    static string DoorText(Door d) { return d.Host + (d.Port > 0 ? ":" + d.Port : ""); }

    string DoorsText()
    {
      List<string> l = new List<string>();
      foreach (Door d in doors) l.Add(DoorText(d));
      return l.Count > 0 ? string.Join(", ", l.ToArray()) : "нет";
    }

    void SaveMode()
    {
      if (role == Role.Hub) modeWant = "host " + hostWant;
      else if (doors.Count > 0) modeWant = "connect " + DoorsText();
      else if (role == Role.Spoke) modeWant = "connect";
      else modeWant = null;
      ini.Dirty();
    }

    int hostWant = DefaultPort;

    void CmdHost(CmdCall c)
    {
      int port = DefaultPort;
      if (c.Arg(0) != null && (!int.TryParse(c.Arg(0), out port) || port < 0 || port > 65535)) { c.Err("host: неверный порт"); return; }
      if (role == Role.Spoke) { c.Err("host: сейчас это участник чужой сети — сначала disconnect"); return; }
      if (hostListener != null) { c.Err("host: уже жду на порту " + hostPort); return; }
      hostWant = port;
      hostCall = c;
      role = Role.Hub;
      SaveMode();
      hostErrShown = false;
      hostRetry = 0;
    }

    CmdCall hostCall;

    void TryHost()
    {
      hostRetry = loop.Now + 10000;
      if (!links.HasKey)
      {
        if (!hostErrShown) { hostErrShown = true; log.Tell(hostCall, 'r', "host: сначала задайте ключ сети: key new — придумать надёжный, key секрет — свой. Без ключа к порту никто не подключится", true); }
        return;
      }
      if (NetOf(myPid) != notes.Net)
      {
        hostRetry = long.MaxValue;
        if (!switching) SwitchNet(NetOf(myPid), null, delegate { hostRetry = 0; });
        return;
      }
      if (me != Hub) BecomeRegistrar();
      try { hostListener = links.Listen(hostWant, KindMesh, OnAccept); }
      catch (Exception ex)
      {
        if (!hostErrShown) { hostErrShown = true; log.Tell(hostCall, 'r', "host: порт " + hostWant + " не открылся (" + ex.Message + ") — пробую раз в 10 с", true); }
        return;
      }
      hostPort = hostListener.Port;
      hostErrShown = false;
      Card mc;
      if (book.TryGetValue(Hub, out mc)) mc.Port = hostPort;
      bookDirty = true;
      log.Tell(hostCall, 'g', "жду участников на порту " + hostPort + " (паспорта выдаю я)", true);
      hostCall = null;
      Recompute();
    }

    public int HostPort { get { return hostListener != null ? hostPort : 0; } }

    void StopHost(CmdCall c)
    {
      if (role != Role.Hub) { c.Err("host не запущен"); return; }
      role = Role.None;
      SaveMode();
      if (hostListener != null) { hostListener.Close(); hostListener = null; hostPort = 0; }
      foreach (Peer p in new List<Peer>(peers)) p.Link.Close("сервер остановлен");
      c.Say("host остановлен; записи этой сети — в " + notes.FileOf(notes.Net) + " (host — снова сервером, паспорта прежние)");
      Recompute();
    }

    void CmdConnect(CmdCall c)
    {
      string a = c.Arg(0), h;
      int port;
      if (a == null) { c.Err("connect: укажите адрес[:порт]"); return; }
      if (role == Role.Hub) { c.Err("connect: это сервер — сначала disconnect (записи его сети останутся: " + notes.FileOf(notes.Net) + ")"); return; }
      if (!ParseDoor(a, out h, out port)) { c.Err("connect: неверный адрес или порт"); return; }
      Door d = AddDoor(h, port);
      d.Next = 0; d.FailShown = false; d.Fresh = true;
      role = Role.Spoke;
      if (banned.Count > 0) { banned.Clear(); notes.Changed(true); }
      SaveMode();
      c.Say("подключаюсь к " + DoorText(d));
      if (!links.HasKey) c.Err("connect: сначала задайте ключ сети (тот же, что у сервера): key секрет");
    }

    void CmdDisconnect(CmdCall c)
    {
      string a = c.Args.Length > 0 ? string.Join(" ", c.Args) : null;
      if (a == null)
      {
        if (role == Role.Hub) { StopHost(c); return; }
        if (role != Role.Spoke) { c.Err("соединения нет"); return; }
        role = Role.None;
        doors.Clear();
        SaveMode();
        foreach (Peer p in new List<Peer>(peers)) p.Link.Close("отключено командой");
        c.Say("вышел из сети");
        Recompute();
        return;
      }
      foreach (Door d in doors.ToArray())
      {
        string h;
        int port;
        if (!ParseDoor(a, out h, out port) || !string.Equals(d.Host, h, StringComparison.OrdinalIgnoreCase) || (port != 0 && port != d.Port)) continue;
        int owner = DoorSlot(d);
        doors.Remove(d);
        SaveMode();
        foreach (Peer p in new List<Peer>(peers)) if (p.Door == d) p.Link.Close("отключено командой");
        if (owner != 0 && owner != me) { Ban(owner); c.Say("дверь " + DoorText(d) + " убрана; " + Off(owner)); }
        else c.Say("дверь " + DoorText(d) + " убрана");
        return;
      }
      string key = a.StartsWith("@") ? a.Substring(1) : a;
      int slot = string.Equals(key, "server", StringComparison.OrdinalIgnoreCase) ? Hub : FindSlot(key);
      if (slot == 0 && SlotOfAddress != null) slot = SlotOfAddress(key);
      if (slot == 0 || !book.ContainsKey(slot)) { c.Err("disconnect: нет такой двери или участника «" + a + "» (имя, номер, адрес, server; двери — в status)"); return; }
      if (slot == me) { c.Err("disconnect: «" + a + "» — это этот компьютер" + (role == Role.Hub ? "; перестать быть сервером — disconnect без слов" : "")); return; }
      bool was = nbr.ContainsKey(slot);
      List<string> gone = new List<string>(), guessed = new List<string>(), unknown = new List<string>();
      foreach (Door d in doors.ToArray())
      {
        int owner = DoorSlot(d);
        if (owner == slot) { doors.Remove(d); gone.Add(DoorText(d)); }
        else if (owner == 0 && slot == Hub) { doors.Remove(d); guessed.Add(DoorText(d)); }
        else if (owner == 0) unknown.Add(DoorText(d));
      }
      if (gone.Count > 0 || guessed.Count > 0) SaveMode();
      bool fresh = banned.Add(slot);
      if (fresh) notes.Changed(true);
      foreach (Peer p in new List<Peer>(peers))
        if (p.Slot == slot || (p.Door != null && !doors.Contains(p.Door))) p.Link.Close("отключено командой");
      c.Say((was ? "отключился от " + Name(slot) + "; " : "") + (fresh || gone.Count > 0 ? Off(slot) : "к " + Name(slot) + " и так не подключаюсь (снова — connect)")
            + (gone.Count > 0 ? "; дверь убрана: " + string.Join(", ", gone.ToArray()) : ""));
      if (guessed.Count > 0)
        c.Say("за дверью " + string.Join(", ", guessed.ToArray()) + " неизвестно кто (связи через неё ещё не было) — скорее всего, это " + Name(slot) + ": дверь тоже убрана; если нет — connect " + guessed[0]);
      if (unknown.Count > 0)
        c.Say("за дверью " + string.Join(", ", unknown.ToArray()) + " неизвестно кто (связи через неё ещё не было) — если это " + Name(slot) + ": disconnect " + unknown[0]);
    }

    string Off(int slot) { return "к " + Name(slot) + " больше не подключаюсь и его подключения не принимаю (снова — connect)"; }

    void Ban(int slot)
    {
      if (banned.Add(slot)) notes.Changed(true);
    }

    int DoorSlot(Door d)
    {
      foreach (Peer p in peers) if (p.Door == d && p.Slot != 0) return p.Slot;
      foreach (int port in d.Port > 0 ? new int[] { d.Port } : new int[] { DefaultPort, DefaultDirectPort })
      {
        string pid = DoorPid(d, port);
        if (pid.Length == 0) continue;
        foreach (Card c in book.Values) if (c.Pid == pid) return c.Slot;
      }
      foreach (Card c in book.Values)
        if (c.Addr != null && string.Equals(c.Addr.ToString(), d.Host, StringComparison.OrdinalIgnoreCase)) return c.Slot;
      return 0;
    }

    void CmdNick(CmdCall c)
    {
      string a = string.Join(" ", c.Args);
      string n = CleanNick(a);
      if (a.Length > 0 && n.Length == 0)
      {
        c.Err("имя: буквы одного алфавита (латиница или кириллица), цифры, - _ .; хотя бы одна буква; не server и не слово правил firewall (my, me, self, lan, wan, from, udp, tcp, open, close, block, all)");
        return;
      }
      nick = n;
      ini.Dirty();
      Card mc;
      if (me != 0 && book.TryGetValue(me, out mc)) mc.Nick = nick;
      SayMeAll();
      bookDirty = true;
      Recompute();
      c.Say(nick.Length > 0 ? "теперь моё имя — " + nick : "имя сброшено");
    }

    void CmdDirect(CmdCall c)
    {
      int port = DefaultDirectPort;
      if (c.Arg(0) != null && (!int.TryParse(c.Arg(0), out port) || port < 0 || port > 65535)) { c.Err("direct: неверный порт"); return; }
      if (role == Role.Hub) { c.Err("direct: сервер и так принимает подключения на порту " + hostPort); return; }
      if (directListener != null && (port == directPort || port == 0)) { c.Err("direct: уже принимаю на порту " + directPort); return; }
      if (directListener != null) { directListener.Close(); directListener = null; directPort = 0; }
      directWant = port;
      ini.Dirty();
      if (TryDirectListen(c.Out)) c.Say("принимаю подключения участников на порту " + directPort + " (снаружи его надо открыть)");
    }

    bool TryDirectListen(Action<char, string> output)
    {
      directRetry = loop.Now + 10000;
      try { directListener = links.Listen(directWant, KindMesh, OnAccept); }
      catch (Exception ex)
      {
        if (output != null) output('r', "direct: порт " + directWant + " не открылся (" + ex.Message + ")");
        return false;
      }
      directPort = directListener.Port;
      SayMeAll();
      return true;
    }

    void CmdStopDirect(CmdCall c)
    {
      directWant = 0;
      ini.Dirty();
      if (directListener == null) { c.Err("direct не запущен"); return; }
      directListener.Close(); directListener = null; directPort = 0;
      SayMeAll();
      c.Say("подключения участников больше не принимаю (уже установленные связи остаются)");
    }

    int MyPort { get { return role == Role.Hub ? hostPort : directPort; } }

    void TickPeers(long now)
    {
      if (role == Role.Hub && hostListener == null && now >= hostRetry) TryHost();
      if (role == Role.Spoke)
      {
        if (directWant > 0 && directListener == null && now >= directRetry) TryDirectListen(null);
        TryDoors(now);
      }
      for (int i = peers.Count - 1; i >= 0; i--)
      {
        Peer p = peers[i];
        if (!p.Hi && now - p.Born > HiMs) p.Link.Close("не представился за 10 с");
        else if (p.Hi && p.Slot == 0 && now - p.Born > PassMs) p.Link.Close("паспорта нет: сервер не ответил");
      }
    }

    void TryDoors(long now)
    {
      if (!links.HasKey) return;
      foreach (Door d in doors)
      {
        if (d.Busy > 0 || now < d.Next || DoorLive(d)) continue;
        int[] ports = d.Port > 0 ? new int[] { d.Port } : new int[] { DefaultPort, DefaultDirectPort };
        d.Busy = ports.Length; d.Any = false; d.Err = null;
        Door door = d;
        foreach (int port in ports)
        {
          int pt = port;
          links.Dial(d.Host, pt, KindMesh, OptsFor(DoorPid(d, pt)), delegate(Links.Link link, string err)
          {
            door.Busy--;
            if (link != null)
            {
              if (role != Role.Spoke || !doors.Contains(door)) { link.Close("уже не нужна"); }
              else { door.Any = true; door.FailShown = false; Peer np = NewPeer(link, true, door); if (np != null) np.DialPort = pt; }
            }
            else if (door.Err == null) door.Err = err;
            if (door.Busy > 0 || door.Any) return;
            door.Next = loop.Now + 5000;
            if (!door.FailShown && role == Role.Spoke)
            {
              door.FailShown = true;
              log.Print("к " + DoorText(door) + " не подключиться (" + door.Err + ") — повторяю каждые 5 с");
            }
          });
        }
      }
    }

    string DoorPid(Door d, int port)
    {
      if (d.Pid.Length > 0) return d.Pid;
      string was;
      if (doorPids.TryGetValue(DoorText(d) + "|" + port, out was)) return was;
      foreach (Card c in book.Values)
        if (c.Addr != null && c.Port == port && string.Equals(c.Addr.ToString(), d.Host, StringComparison.OrdinalIgnoreCase)) return c.Pid;
      return "";
    }

    bool DoorLive(Door d)
    {
      foreach (Peer p in peers) if (p.Door == d && p.Link.Up) return true;
      return false;
    }

    void TryBook(long now)
    {
      if (!links.HasKey || me == 0 || role == Role.None || TestNoAutoDial) return;
      foreach (Door d in doors) if (d.Busy > 0) return;
      foreach (Card c in book.Values)
      {
        int slot = c.Slot;
        if (slot == me || c.Port <= 0 || nbr.ContainsKey(slot) || cardBusy.Contains(slot) || banned.Contains(slot) || c.Key.Length == 0) continue;
        if (MyPort > 0 && me < slot) continue;
        long nt;
        if (cardNext.TryGetValue(slot, out nt) && now < nt) continue;
        List<IPAddress> to = new List<IPAddress>();
        if (c.Locals.Count > 0 && c.Addr != null && myPublic != null && c.Addr.Equals(myPublic))
          foreach (IPAddress l in c.Locals) if (!myLocals.Contains(l)) to.Add(l);
        if (c.Addr != null && !to.Contains(c.Addr)) to.Add(c.Addr);
        if (to.Count == 0) continue;
        cardBusy.Add(slot);
        int left = to.Count;
        bool any = false;
        string firstErr = null;
        foreach (IPAddress a in to)
        {
          links.Dial(a.ToString(), c.Port, KindMesh, OptsFor(c.Pid), delegate(Links.Link link, string err)
          {
            left--;
            if (link != null) { any = true; NewPeer(link, true, null); }
            else if (firstErr == null) firstErr = err;
            if (left > 0) return;
            cardBusy.Remove(slot);
            if (any) { cardFailShown.Remove(slot); return; }
            cardNext[slot] = loop.Now + 15000;
            if (cardFailShown.Add(slot) && Present(slot))
              log.Print("напрямую к " + Name(slot) + " не подключиться (" + firstErr + ") — связь идёт через других, повторяю раз в 15 с");
          });
        }
      }
    }

    void OnAccept(Links.Link link)
    {
      int same = 0, strangers = 0;
      foreach (Peer x in peers)
      {
        if (x.Slot != 0) continue;
        strangers++;
        if (x.Link.Remote.Equals(link.Remote)) same++;
      }
      if (role == Role.None || id == null || strangers >= MaxStrangers || same >= PerIp) { link.Close("не принято"); return; }
      NewPeer(link, false, null);
    }

    Peer NewPeer(Links.Link link, bool dialed, Door door)
    {
      if (id == null || role == Role.None) { link.Close("уже не нужна"); return null; }
      Peer p = new Peer();
      p.Link = link; p.Dialed = dialed; p.Door = door; p.Born = loop.Now; p.TokAt = p.Born;
      link.Tag = p;
      peers.Add(p);
      link.Start(this);
      if (link.Up) SendHi(p);
      return p;
    }

    static byte[] HiText(byte[] binding)
    {
      byte[] pre = Encoding.ASCII.GetBytes("TcpWire hi\t");
      byte[] m = new byte[pre.Length + binding.Length];
      Buffer.BlockCopy(pre, 0, m, 0, pre.Length);
      Buffer.BlockCopy(binding, 0, m, pre.Length, binding.Length);
      return m;
    }

    void SendHi(Peer p)
    {
      Card mc, rc;
      bool mine = me != 0 && book.TryGetValue(me, out mc) && mc.Sig.Length > 0;
      book.TryGetValue(me, out mc);
      book.TryGetValue(Hub, out rc);
      string sig = Convert.ToBase64String(id.Sign(HiText(p.Link.Binding)));
      Near(p, "hi\t" + id.Public + "\t" + sig + "\t" + (mine ? me.ToString() : "0") + "\t" + (mine ? mc.Sig : "") + "\t" +
        (regKey.Length > 0 ? regKey : "") + "\t" + (rc != null && regKey.Length > 0 ? rc.Sig : "") + "\t" + (p.Dialed ? p.Link.Remote.ToString() : ""));
    }

    void Near(Peer p, string text)
    {
      byte[] b = Encoding.UTF8.GetBytes(text);
      byte[] e = new byte[5 + b.Length];
      e[0] = TNear;
      Buffer.BlockCopy(b, 0, e, 5, b.Length);
      p.Link.Send(e, Cls.Control);
    }

    void OnHi(Peer p, string[] a)
    {
      if (a.Length < 8) { p.Link.Close("неверное знакомство"); return; }
      string key = a[1];
      string pid = Crypto.Identity.PidOf(key);
      byte[] sig;
      try { sig = Convert.FromBase64String(a[2]); } catch { sig = null; }
      if (pid == null || !Crypto.Identity.Check(key, HiText(p.Link.Binding), sig)) { p.Link.Close("ключ соседа не доказан"); return; }
      if (pid == myPid) { p.Link.Close("это я сам"); return; }
      if (switching) { afterSwitch.Add(delegate { if (p.Link.Up) OnHi(p, a); }); return; }
      string rk = a[5], rs = a[6];
      string net = rk.Length > 0 ? NetOf(Crypto.Identity.PidOf(rk)) : "";
      if (role == Role.Spoke && p.Door != null && net.Length > 0 && net != notes.Net && rk != regKey &&
          (p.Door.Fresh || regKey.Length == 0 || Members.Length <= 1) && CheckPassportWith(rk, Hub, rk, rs))
      {
        Door d = p.Door;
        d.Fresh = false;
        List<string> gone = new List<string>();
        foreach (Door x in doors.ToArray()) if (x != d) { gone.Add(DoorText(x)); doors.Remove(x); }
        SaveMode();
        if (gone.Count > 0) log.Print("двери прежней сети убраны: " + string.Join(", ", gone.ToArray()));
        SwitchNet(net, p, delegate
        {
          if (!p.Link.Up) return;
          p.Hi = false;
          SendHi(p);
          OnHi(p, a);
        });
        return;
      }
      bool again = p.Hi;
      p.Hi = true; p.Pid = pid; p.Key = key;
      if (p.Door != null)
      {
        p.Door.Pid = pid;
        string dk = DoorText(p.Door) + "|" + p.DialPort, was;
        if (!doorPids.TryGetValue(dk, out was) || was != pid) { doorPids[dk] = pid; notes.Changed(false); }
      }
      if (role == Role.Hub && a[7].Length > 0) Learn(a[7], p);
      string rkey = a[5], rsig = a[6];
      if (rkey.Length > 0 && regKey.Length > 0 && rkey != regKey && role != Role.Hub)
      {
        string other = Crypto.Identity.PidOf(rkey) ?? "?";
        if (noregShown != other) { noregShown = other; log.PrintErr("у соседа " + p.Link.Remote + " другой сервер (отпечаток " + other + ", мой — " + regPid + "): это не моя сеть. Перейти в ту сеть — connect " + p.Link.Remote); }
      }
      int slot;
      int.TryParse(a[3], out slot);
      p.HiSlot = slot; p.HiSig = a[4];
      if (slot >= 1 && slot <= MaxSlot && regKey.Length > 0 && CheckPassport(slot, key, a[4]))
      {
        Learned(slot, pid, key, a[4]);
        Join(p, slot);
      }
      else if (!again && me == 0 && role == Role.Spoke && rkey.Length > 0 && CheckPassportWith(rkey, Hub, rkey, rsig) && (regKey.Length == 0 || rkey == regKey))
        AskPassport(p);
    }

    void Join(Peer p, int slot)
    {
      if (banned.Contains(slot)) { p.Link.Close("отключено командой"); return; }
      Peer old;
      if (nbr.TryGetValue(slot, out old) && old != p)
      {
        if (old.Pid != p.Pid) { p.Link.Close("номер уже занят другим ключом"); return; }
        if (Twice(old, p) == p) { p.Link.Close("дубль связи"); return; }
        nbr.Remove(slot);
        old.Link.Close("дубль связи");
      }
      bool first = p.Slot == 0;
      p.Slot = slot;
      p.Rtt = p.Link.Stats.Rtt;
      nbr[slot] = p;
      p.Link.Set(OptsFor(p.Pid));
      if (first)
      {
        SendCards(p);
        SendNb(p);
        cardFailShown.Remove(slot);
      }
      Recompute();
    }

    Peer Twice(Peer a, Peer b)
    {
      if (a.Link.IdleMs > 3000) return b;
      if (b.Link.IdleMs > 3000) return a;
      string da = a.Dialed ? myPid : a.Pid, db = b.Dialed ? myPid : b.Pid;
      int c = string.CompareOrdinal(da, db);
      if (c != 0) return c < 0 ? a : b;
      byte[] ba = a.Link.Binding, bb = b.Link.Binding;
      for (int i = 0; i < ba.Length; i++) if (ba[i] != bb[i]) return ba[i] < bb[i] ? a : b;
      return a;
    }

    void AskPassport(Peer p)
    {
      if (p.RegSent) return;
      p.RegSent = true;
      string seen = p.Dialed ? p.Link.Remote.ToString() : "";
      string body = id.Public + "\t" + slotWant + "\t" + nick + "\t" + seen;
      string sig = Convert.ToBase64String(id.Sign(Encoding.UTF8.GetBytes("TcpWire reg\t" + body)));
      Near(p, "reg\t" + body + "\t" + sig);
    }

    void OnPass(Peer p, string[] a, int at)
    {
      if (a.Length < at + 5 || me != 0 || role != Role.Spoke) return;
      int slot;
      if (!int.TryParse(a[at], out slot) || slot < 2 || slot > MaxSlot) return;
      string psig = a[at + 1], rkey = a[at + 2], rsig = a[at + 3];
      if (!CheckPassportWith(rkey, Hub, rkey, rsig) || !CheckPassportWith(rkey, slot, id.Public, psig)) return;
      if (regKey.Length > 0 && regKey != rkey) return;
      if (regKey.Length == 0)
      {
        PinRegistrar(rkey);
        log.Print("сервер: отпечаток " + regPid + " — запомнил (первое знакомство; сверить можно у владельца сервера: status)");
      }
      uint ip;
      if (Bytes.ParseIp4(a[at + 4], out ip)) myPublic = Bytes.UIp(ip);
      Learned(Hub, Crypto.Identity.PidOf(rkey), rkey, rsig);
      Learned(slot, myPid, id.Public, psig);
      me = slot;
      if (slot != slotWant) { slotWant = slot; ini.Dirty(); }
      book[me].Nick = nick;
      notes.Changed(true);
      log.Print("паспорт получен: номер " + me);
      foreach (Peer q in new List<Peer>(peers))
      {
        if (!q.Hi || !q.Link.Up) continue;
        SendHi(q);
        if (q.Slot == 0 && q.HiSlot >= 1 && CheckPassport(q.HiSlot, q.Key, q.HiSig)) { Learned(q.HiSlot, q.Pid, q.Key, q.HiSig); Join(q, q.HiSlot); }
      }
      Recompute();
    }

    void OnNear(Peer p, byte[] m)
    {
      string[] a = Encoding.UTF8.GetString(m, 5, m.Length - 5).Split('\t');
      switch (a[0])
      {
        case "hi": OnHi(p, a); return;
        case "nb": if (p.Slot != 0) OnNb(p, a); return;
        case "cards": if (p.Slot != 0) OnCards(a, 1); return;
        case "reg":
          if (!p.Hi || p.Slot != 0 || a.Length < 6) return;
          if (role == Role.Hub) { Register(a, 1, p.Link.Remote, p, null); return; }
          Peer hub;
          if (me != 0 && nbr.TryGetValue(Hub, out hub)) Near(hub, "rreg\t" + p.Link.Remote + "\t" + string.Join("\t", a, 1, a.Length - 1));
          else Near(p, "noreg");
          return;
        case "rreg":
          if (role != Role.Hub || p.Slot == 0 || a.Length < 7) return;
          uint ip;
          Register(a, 2, Bytes.ParseIp4(a[1], out ip) ? Bytes.UIp(ip) : null, null, p);
          return;
        case "pass": OnPass(p, a, 1); return;
        case "fwd":
          if (p.Slot != Hub || a.Length < 7) return;
          foreach (Peer q in peers)
            if (q.Slot == 0 && q.Pid == a[1]) { Near(q, "pass\t" + string.Join("\t", a, 2, a.Length - 2)); return; }
          return;
        case "noreg":
          if (me == 0 && noregShown != "noreg") { noregShown = "noreg"; log.Print("рядом нет сервера — паспорт выдаёт только он; жду его"); }
          return;
      }
    }

    void ILinkOwner.Received(Links.Link link, byte[] m, Cls cls)
    {
      Peer p = link.Tag as Peer;
      if (p == null || m.Length < 5) return;
      byte t = m[0];
      int to = m[1], from = m[2], hops = m[3];
      byte vis = m[4];
      if (t == TNear) { OnNear(p, m); return; }
      if (p.Slot == 0 || (t != TBox && t != THello)) { NoteDrop(p); return; }
      p.In |= vis;
      if (hops == 0 && from != p.Slot) { NoteDrop(p); return; }
      if (to != me)
      {
        Peer q;
        if (hops != 0 || !nbr.TryGetValue(to, out q) || q == p || (cls == Cls.Control && !Budget(p))) { NoteDrop(p); return; }
        m[3] = 1;
        if (q.Link.Send(m, cls)) q.Out |= vis; else NoteDrop(p);
        return;
      }
      if (t == TBox) OnBox(p, from, m, 5, m.Length - 5);
      else OnHelloMsg(p, from, m, 5, m.Length - 5);
    }

    bool Budget(Peer p)
    {
      long now = loop.Now;
      p.Tokens = Math.Min(RelayBurst, p.Tokens + (now - p.TokAt) * RelayPerSec / 1000.0);
      p.TokAt = now;
      if (p.Tokens < 1) return false;
      p.Tokens -= 1;
      return true;
    }

    void ILinkOwner.Down(Links.Link link, string why)
    {
      Peer p = link.Tag as Peer;
      if (p == null) return;
      peers.Remove(p);
      Peer cur;
      if (p.Slot != 0 && nbr.TryGetValue(p.Slot, out cur) && cur == p)
      {
        nbr.Remove(p.Slot);
        if (p.Slot == Hub && role == Role.Spoke) log.Say("связь с сервером разорвана: " + why);
        else if (role == Role.Hub) { }
        else log.Print("связь с " + Name(p.Slot) + " потеряна (" + why + ")");
        cardNext[p.Slot] = loop.Now + (why == "дубль связи" ? 0 : 3000);
      }
      Recompute();
    }

    void ILinkOwner.Second(Links.Link link, LinkSecond s)
    {
      Peer p = link.Tag as Peer;
      if (p == null || p.Slot == 0) return;
      s.In = p.In; s.Out = p.Out;
      bool dropped = p.Dropped;
      p.In = 0; p.Out = 0; p.Dropped = false;
      UdpWatch(p, link.Stats);
      Action<int, Hop, LinkSecond, bool> a = Second;
      if (a != null) a(p.Slot, HopOf(p), s, dropped);
    }

    const long UdpQuietMs = 15000;

    void UdpWatch(Peer p, LinkStats s)
    {
      if (s.Opts.Udp <= 0) return;
      if (s.UdpUp)
      {
        if (p.UdpTold) log.Print("UDP с " + Name(p.Slot) + " заработал");
        p.UdpQuiet = 0; p.UdpTold = false;
        return;
      }
      if (p.UdpQuiet == 0) { p.UdpQuiet = loop.Now; return; }
      if (p.UdpTold || loop.Now - p.UdpQuiet < UdpQuietMs) return;
      p.UdpTold = true;
      string who = Name(p.Slot);
      if (p.Dialed)
        log.Print("UDP до " + who + " не доходит — данные идут только по TCP. Скорее всего, у " + who + " закрыт входящий UDP" +
                  (p.DialPort > 0 ? "-порт " + p.DialPort : " (тот же порт, что TCP)") + ": брандмауэр Windows или роутер");
      else
        log.Print("UDP от " + who + " не приходит — данные идут только по TCP. Проверьте, открыт ли здесь входящий UDP-порт " +
                  (role == Role.Hub ? hostPort : directPort) + " для TcpWire (брандмауэр Windows, роутер)");
    }

    Hop HopOf(Peer p) { return role == Role.Hub ? Hop.Client : p.Slot == Hub ? Hop.Uplink : Hop.Direct; }

    string LinkInfo(Peer p)
    {
      LinkStats s = p.Link.Stats;
      string who = p.Slot != 0 ? Name(p.Slot) + (HopOf(p) == Hop.Direct ? "*" : "") : "без паспорта " + (p.Pid.Length > 0 ? p.Pid : "?");
      return who + " (" + s.Remote + (p.Dialed ? ", звонили мы" : "") + "): пинг " + (s.Rtt < 0 ? "?" : s.Rtt.ToString()) + " мс, линий " + s.Opts.Lanes +
             " (основная " + (s.Lane + 1) + "), кадров " + s.Sent + ", копий " + s.Copies + ", при замирании " + s.Resent + ", опозданий " + s.Late +
             ", отброшено " + (s.Dropped + s.Stale);
    }

    void Learn(string said, Peer p)
    {
      uint pub;
      if (Bytes.ParseIp4(publicWant, out pub)) { SetMyPublic(Bytes.UIp(pub)); selfAddrs.Add(pub); return; }
      uint a;
      if (!Bytes.ParseIp4(said, out a) || !Bytes.IsUnicast(a)) return;
      if (a == Bytes.IpU(p.Link.Local) || selfAddrs.Contains(a)) { AcceptSelf(a); return; }
      if (Bytes.IsLocalNet(a)) return;
      HashSet<uint> who;
      if (!claims.TryGetValue(a, out who)) { if (claims.Count > 64) claims.Clear(); claims[a] = who = new HashSet<uint>(); }
      who.Add(Bytes.IpU(p.Link.Remote));
      if (who.Count >= 2) AcceptSelf(a);
    }

    void AcceptSelf(uint a)
    {
      selfAddrs.Add(a);
      if (myPublic == null || Bytes.IsLocalNet(Bytes.IpU(myPublic))) SetMyPublic(Bytes.UIp(a));
    }

    void SetMyPublic(IPAddress a)
    {
      if (a.Equals(myPublic)) return;
      myPublic = a;
      Card mc;
      if (role == Role.Hub && book.TryGetValue(Hub, out mc)) { mc.Addr = a; bookDirty = true; }
    }

    public bool IsSelf(uint addr) { return role == Role.Hub ? selfAddrs.Contains(addr) : (myPublic != null && Bytes.IpU(myPublic) == addr); }

    void RefreshLocals(long now)
    {
      if (now - localsAt < 60000) return;
      localsAt = now;
      Func<IPAddress, bool> notThrough = links.NotThrough;
      jobs.Run<List<IPAddress>>(delegate
      {
        List<IPAddress> l = new List<IPAddress>();
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
          try
          {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            foreach (UnicastIPAddressInformation u in ni.GetIPProperties().UnicastAddresses)
            {
              IPAddress ip = u.Address;
              if (ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip)) continue;
              uint v = Bytes.IpU(ip);
              if ((v >> 16) == 0xA9FE) continue;
              if (l.Count < 4) l.Add(ip);
            }
          }
          catch { }
        }
        return l;
      }, delegate(List<IPAddress> l, Exception e)
      {
        if (e != null || l == null) return;
        myLocals.Clear();
        foreach (IPAddress ip in l) if (notThrough == null || !notThrough(ip)) myLocals.Add(ip);
      });
    }
  }
}
