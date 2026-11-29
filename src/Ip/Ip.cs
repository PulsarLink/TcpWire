using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public sealed partial class Ip : IModule
  {
    public const string DefaultNet = "10.4.4.0/24";
    enum Want { Ask, On, Off }

    readonly Loop loop;
    readonly Mesh mesh;
    readonly Tun tun;
    readonly Gate gate;
    readonly Control control;
    readonly Settings ini;
    readonly Journal log;
    readonly Ask ask;
    Want want;
    uint net, mask;
    int plen;
    bool checking, asked;
    string failKey, shownKey;
    long lastSlow;

    public Ip(Loop loop, Jobs jobs, Mesh mesh, Tun tun, Gate gate, Control control, Settings ini, Commands cmds, Journal log, Ask ask, string steamPath)
    {
      this.loop = loop; this.jobs = jobs; this.mesh = mesh; this.tun = tun; this.gate = gate; this.control = control;
      this.ini = ini; this.log = log; this.ask = ask; this.steamPath = steamPath;
      SetNet(null);
      gate.Mine = IsMine;
      tun.OnPacket = OnTunPacket;
      tun.OnFailure = OnTunFailure;
      mesh.Service(SvcIp, OnIpMsg, Visible.Data);
      mesh.Service(SvcProbe, OnProbeMsg, Visible.Talk);
      mesh.Shared("tun", DecideNet);
      mesh.SharedChanged += delegate(string k) { if (k == "tun") { SetNet(mesh.Get("tun")); Apply(); } };
      mesh.Changed += OnMesh;
      ini.Key("tun", delegate { return want == Want.On ? "on" : want == Want.Off ? "off" : ""; }, delegate(string v)
      {
        uint n; int l;
        v = v.Trim().ToLowerInvariant();
        want = v == "on" || v == "1" || Bytes.ParseCidr(v, 24, out n, out l) ? Want.On : v == "off" || v == "0" ? Want.Off : Want.Ask;
      });
      cmds.Add("tun", CmdFlags.None, CmdTun);
      cmds.Add("stop tun", CmdFlags.SafeRemote, CmdStopTun);
      control.Resolver(FindByAddress);
      mesh.SlotOfAddress = delegate(string key)
      {
        uint ad;
        if (!Bytes.ParseIp4(key, out ad) || (ad & mask) != net) return 0;
        uint h = ad & ~mask;
        return h == 0 || h == ~mask ? 0 : (int)h;
      };
      RegisterRoutes(cmds);
      RegisterNat(cmds);
      loop.Add(this);
    }

    void SetNet(string v)
    {
      uint n; int l;
      if (string.IsNullOrEmpty(v) || !ParseNet(v, out n, out l)) ParseNet(DefaultNet, out n, out l);
      net = n; plen = l; mask = Bytes.Mask(l);
      gate.SetNet(net, plen);
    }

    static bool ParseNet(string s, out uint n, out int l)
    {
      if (!Bytes.ParseCidr(s, 24, out n, out l) || l < 8 || l > 30) return false;
      uint last = n | ~Bytes.Mask(l);
      return (Bytes.IsPrivate(n) && Bytes.IsPrivate(last)) || ((n >> 22) == 0x191 && (last >> 22) == 0x191);
    }

    string NetText() { return Bytes.IpS(net) + "/" + plen; }

    uint MyAddress()
    {
      int me = mesh.Me;
      if (me <= 0 || (ulong)me >= (1UL << (32 - plen)) - 1) return 0;
      return net + (uint)me;
    }

    void DecideNet(int from, string value, Action<string> set)
    {
      uint n = 0; int l = 0;
      if (value.Length > 0 && !ParseNet(value, out n, out l))
      {
        log.Err("общая сеть: «" + value + "» не подходит (нужна частная сеть от /8 до /30)" + (from != mesh.Me ? " — просит " + mesh.Name(from) : ""));
        return;
      }
      string v = value.Length == 0 ? "" : Bytes.IpS(n) + "/" + l;
      if (v == DefaultNet) v = "";
      control.Approve(from, "tun " + (v.Length == 0 ? DefaultNet : v), delegate { set(v); });
    }

    int FindByAddress(string key)
    {
      uint a;
      if (!Bytes.ParseIp4(key, out a) || (a & mask) != net) return 0;
      int slot = (int)(a - net);
      foreach (Member m in mesh.Members) if (m.Slot == slot) return slot;
      return 0;
    }

    void CmdTun(CmdCall c)
    {
      string a = c.Arg(0);
      if (c.Args.Length > 1) { c.Err("tun: без слов — открыть у себя; tun ask — спрашивать; tun сеть — сменить общую сеть, например tun 10.5.5.0/24"); return; }
      if (a != null && a.ToLowerInvariant() == "ask")
      {
        want = Want.Ask; asked = false; ini.Dirty();
        if (tun.IsOpen || tun.Busy) CloseTun(null);
        c.Say("tun: спрошу, когда общая сеть откроется у других");
        Apply();
        return;
      }
      if (a != null)
      {
        uint n; int l;
        if (!ParseNet(a, out n, out l)) { c.Err("tun: нужна частная сеть вида 10.4.4.0/24 (маска от /8 до /30)"); return; }
        string cidr = Bytes.IpS(n) + "/" + l;
        if (cidr != NetText()) mesh.Propose("tun", cidr == DefaultNet ? "" : cidr);
        else c.Say("общая сеть и так " + cidr);
      }
      want = Want.On; failKey = null; shownKey = null; ini.Dirty();
      ask.Withdraw("tun", null);
      uint my = MyAddress();
      if (tun.IsOpen && tun.Address == my) c.Say("tun уже открыт: мой адрес " + Bytes.IpS(my) + ", сеть " + NetText());
      else if (mesh.Me == 0) c.Say("tun откроется, когда будет паспорт: адрес — по номеру участника");
      else if (my == 0) c.Err("tun: мой номер " + mesh.Me + " не помещается в сеть " + NetText());
      else { c.Say("открываю tun: мой адрес " + Bytes.IpS(my) + ", сеть " + NetText()); tunCall = c; }
      Apply();
    }

    void CmdStopTun(CmdCall c)
    {
      bool open = tun.IsOpen || tun.Busy, was = want == Want.Off;
      want = Want.Off; ini.Dirty();
      ask.Withdraw("tun", null);
      if (open) CloseTun(null);
      c.Say(open ? "tun здесь закрыт; вопросов о нём больше не будет (открыть: tun)"
                 : was ? "tun и так закрыт" : "tun здесь не открываю и о нём не спрашиваю (открыть: tun)");
    }

    CmdCall tunCall;

    void Apply()
    {
      ApplyNat();
      if (tun.Busy || checking) return;
      uint my = MyAddress();
      bool open = want == Want.On && mesh.Role != Role.None && my != 0;
      if (tun.IsOpen)
      {
        if (!open) CloseTun(null);
        else if (tun.Address != my || tun.Prefix != plen) CloseTun("tun: адрес или сеть сменились — открываю заново: " + Bytes.IpS(my) + ", сеть " + NetText());
        return;
      }
      if (want == Want.Ask) MaybeAsk(my);
      if (!open)
      {
        string k = "slot#" + mesh.Me + "#" + NetText();
        if (want == Want.On && mesh.Me != 0 && my == 0 && shownKey != k) { shownKey = k; log.Err("tun: мой номер " + mesh.Me + " не помещается в сеть " + NetText()); }
        return;
      }
      string key = NetText() + "#" + my, cidr = NetText();
      if (key == failKey) return;
      checking = true;
      tun.Check(net, plen, delegate(string problem)
      {
        checking = false;
        if (problem != null)
        {
          failKey = key;
          if (shownKey != key) { shownKey = key; log.Err("tun: сеть " + cidr + " здесь не открываю — " + problem); }
          return;
        }
        if (want != Want.On || MyAddress() != my || NetText() != cidr || tun.IsOpen || tun.Busy) { Apply(); return; }
        TunSpec s = new TunSpec();
        s.Ip = my; s.Prefix = plen; s.Bare = !gate.AnyService;
        tun.Open(s, delegate(string err, string note)
        {
          if (err != null)
          {
            failKey = key;
            log.Tell(tunCall, 'r', "tun: " + err + " (повторить — команда tun)", true);
            tunCall = null;
            Apply();
            return;
          }
          ResetPlane();
          log.Tell(tunCall, 'g', "tun открыт: мой адрес " + Bytes.IpS(my) + ", сеть " + cidr, true);
          if (note != null) log.Tell(tunCall, 'g', "tun: " + note, false);
          tunCall = null;
          mesh.Publish("tun", "1");
          ApplyRoutes();
          Apply();
        });
      });
    }

    void CloseTun(string reopen)
    {
      bool was = tun.IsOpen;
      mesh.Publish("tun", "");
      tun.Close(delegate
      {
        if (reopen != null) log.Print(reopen);
        else if (was) log.Say("tun закрыт");
        Apply();
      });
    }

    void MaybeAsk(uint my)
    {
      if (asked || my == 0 || mesh.Role == Role.None) return;
      int who = 0;
      foreach (int s in tunOf) if (who == 0 || s < who) who = s;
      if (who == 0) return;
      asked = true;
      string cidr = NetText();
      ask.Question("tun", mesh.Name(who) + " открыл общую сеть " + cidr + " — открыть у себя адаптер TcpWire (ваш адрес будет " + Bytes.IpS(my) + ")?",
        delegate { want = Want.On; failKey = null; ini.Dirty(); Apply(); },
        delegate { want = Want.Off; ini.Dirty(); log.Print("tun здесь не открываю и больше не спрашиваю (открыть: tun)"); },
        delegate { log.Print("о tun спрошу снова при следующем запуске (или сразу: tun — открыть, stop tun — не спрашивать)"); });
    }

    void OnTunFailure(string why)
    {
      failKey = NetText() + "#" + MyAddress();
      mesh.Publish("tun", "");
      log.Err("tun: " + why + " — адаптер закрыт (повторить — команда tun)");
    }

    public void Tick(long now)
    {
      if (now - lastSlow < 1000) return;
      lastSlow = now;
      Expire(now);
      NatTick(now);
      Apply();
    }

    public void Status(Action<string> say)
    {
      StringBuilder who = new StringBuilder();
      List<int> l = new List<int>(tunOf);
      l.Sort();
      foreach (int s in l) { if (who.Length > 0) who.Append(", "); who.Append(mesh.Name(s)).Append(' ').Append(Bytes.IpS(net + (uint)s)); }
      uint my = MyAddress();
      say("tun: " + (tun.IsOpen ? "открыт, мой адрес " + Bytes.IpS(tun.Address) : tun.Busy ? "открывается или закрывается" : "закрыт") +
          "; сеть " + NetText() + (my != 0 && !tun.IsOpen ? " (мой адрес будет " + Bytes.IpS(my) + ")" : "") +
          "; режим " + (want == Want.On ? "tun" : want == Want.Off ? "stop tun" : "tun ask") +
          "; открыт у других: " + (who.Length > 0 ? who.ToString() : "ни у кого"));
      PlaneStatus(say);
      RoutesStatus(say);
      NatStatus(say);
    }

    public void Shutdown()
    {
      StopNatFlows();
      StopNatTcp();
      natIn.Close();
    }
  }
}
