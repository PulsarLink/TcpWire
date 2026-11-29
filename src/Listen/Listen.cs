using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace TcpWire
{
  public sealed partial class Listen : IModule
  {
    const byte SvcUdp = 2, SvcBoard = 7, SvcTcp = 8;
    const int MaxPorts = 1024, MaxWants = 32;

    sealed class Want { public int Mask, Lo, Hi; }

    readonly Loop loop;
    readonly Mesh mesh;
    readonly Gate gate;
    readonly Settings ini;
    readonly Journal log;
    readonly Ask ask;
    readonly List<Want> wants = new List<Want>();
    readonly Dictionary<int, UdpPort> udpPorts = new Dictionary<int, UdpPort>();
    readonly Dictionary<int, TcpPort> tcpPorts = new Dictionary<int, TcpPort>();
    readonly Inbox<Datagram> udpIn;
    readonly Tcp tcp;
    readonly HashSet<int> online = new HashSet<int>();
    bool joined;
    long lastSlow;

    internal IPAddress Here = IPAddress.Loopback, Target = IPAddress.Loopback;

    public Listen(Loop loop, Mesh mesh, Gate gate, Settings ini, Commands cmds, Journal log, Ask ask)
    {
      this.loop = loop; this.mesh = mesh; this.gate = gate; this.ini = ini; this.log = log; this.ask = ask;
      udpIn = new Inbox<Datagram>(loop, 4096, 4 << 20, Full.Drop, delegate(Datagram d) { return d.Data.Length; }, OnDatagram);
      tcp = new Tcp(loop, MaxStreams + 16, OnTcp);
      mesh.Service(SvcUdp, OnUdpMsg, Visible.Data);
      mesh.Service(SvcBoard, OnBoardMsg, Visible.None);
      mesh.Service(SvcTcp, OnTcpMsg, Visible.Data);
      mesh.Changed += OnMesh;
      ini.Key("listen", GetWants, SetWants);
      cmds.Add("listen", CmdFlags.None, CmdListen);
      cmds.Add("stop listen", CmdFlags.SafeRemote, CmdStopListen);
      loop.Add(this);
    }

    string GetWants()
    {
      StringBuilder sb = new StringBuilder();
      foreach (Want w in wants) { if (sb.Length > 0) sb.Append(", "); sb.Append(CmdSpec(w.Mask, w.Lo, w.Hi)); }
      return sb.ToString();
    }

    static string CmdSpec(int mask, int lo, int hi)
    {
      return (mask == Gate.MaskUdp ? "udp " : mask == Gate.MaskTcp ? "tcp " : "") + (lo == hi ? lo.ToString() : lo + "-" + hi);
    }

    void SetWants(string v)
    {
      foreach (string part in v.Split(','))
      {
        int mask, lo, hi;
        if (!Gate.ParseSpec(Commands.Words(part), 0, out mask, out lo, out hi) || hi - lo + 1 > MaxPorts) continue;
        int free = 0, busy = 0;
        foreach (int bit in Bits(mask)) if (!Overlaps(bit, lo, hi)) free |= bit;
        if (free == 0 || (Twin(free, lo, hi) == null && wants.Count >= MaxWants)) continue;
        AddWant(free, lo, hi, ref busy);
        if (busy > 0) log.PrintErr("listen " + Gate.Spec(free, lo, hi) + ": занято портов " + busy + " (там уже что-то слушает)");
      }
    }

    static IEnumerable<int> Bits(int mask)
    {
      if ((mask & Gate.MaskUdp) != 0) yield return Gate.MaskUdp;
      if ((mask & Gate.MaskTcp) != 0) yield return Gate.MaskTcp;
    }

    bool Overlaps(int bit, int lo, int hi)
    {
      foreach (Want w in wants) if ((w.Mask & bit) != 0 && w.Lo <= hi && lo <= w.Hi) return true;
      return false;
    }

    Want Twin(int mask, int lo, int hi)
    {
      foreach (Want w in wants) if (w.Lo == lo && w.Hi == hi && (w.Mask & mask) == 0) return w;
      return null;
    }

    void AddWant(int mask, int lo, int hi, ref int busy)
    {
      Want w = Twin(mask, lo, hi);
      if (w == null) { w = new Want(); w.Lo = lo; w.Hi = hi; wants.Add(w); }
      w.Mask |= mask;
      for (int p = lo; p <= hi; p++)
      {
        if ((mask & Gate.MaskUdp) != 0 && !udpPorts.ContainsKey(p))
          try { udpPorts[p] = UdpPort.Open(Here, p, 65536, udpIn); } catch { busy++; }
        if ((mask & Gate.MaskTcp) != 0 && !tcpPorts.ContainsKey(p))
          try { tcpPorts[p] = tcp.Listen(Here, p); } catch { busy++; }
      }
      SendWant(mask, lo, hi, true);
    }

    void CmdListen(CmdCall c)
    {
      if (c.Args.Length == 0) { ShowBoard(c); return; }
      int mask, lo, hi;
      if (!Gate.ParseSpec(c.Args, 0, out mask, out lo, out hi)) { c.Err("listen: [udp|tcp] порт или диапазон, например listen 27015 или listen udp 23243-23262"); return; }
      if (hi - lo + 1 > MaxPorts) { c.Err("listen: не больше " + MaxPorts + " портов за раз"); return; }
      foreach (int bit in Bits(mask))
        if (Overlaps(bit, lo, hi)) { c.Err("listen: " + Gate.Spec(bit, lo, hi) + " уже пробрасывается (или часть его) — сначала stop listen"); return; }
      if (wants.Count >= MaxWants && Twin(mask, lo, hi) == null) { c.Err("listen: не больше " + MaxWants + " пробросов"); return; }
      string spec = Gate.Spec(mask, lo, hi);
      gate.GameCheck("listen " + spec, "listen " + spec, delegate
      {
        foreach (int bit in Bits(mask)) if (Overlaps(bit, lo, hi)) return;
        int busy = 0;
        AddWant(mask, lo, hi, ref busy);
        ini.Dirty();
        log.Tell(c, 'g', "слушаю 127.0.0.1: " + spec + (busy > 0 ? " (занято портов: " + busy + " — там уже что-то слушает)" : "") +
                " — приёмник: у кого этот порт открыт, иначе спрошу всех", true);
        if (Gate.HasService(lo, hi)) log.Tell(c, 'g', "в диапазоне есть порты служб: принять их сможет только тот, у кого они разрешены правилом с портом отдельно", false);
        if (mesh.Role == Role.None || mesh.Me == 0) log.Tell(c, 'g', "сети пока нет: проброс заработает, когда появится связь", false);
      });
    }

    void CmdStopListen(CmdCall c)
    {
      int mask, lo, hi;
      if (c.Arg(0) != null && c.Arg(0).ToLowerInvariant() == "all" && c.Args.Length == 1) { mask = Gate.MaskBoth; lo = 1; hi = 65535; }
      else if (!Gate.ParseSpec(c.Args, 0, out mask, out lo, out hi)) { c.Err("stop listen: [udp|tcp] порт или диапазон, или all"); return; }
      int removed = 0;
      foreach (Want w in wants.ToArray())
      {
        int hit = mask & w.Mask;
        if (hit == 0 || w.Hi < lo || hi < w.Lo) continue;
        removed++;
        int a = Math.Max(lo, w.Lo), b = Math.Min(hi, w.Hi), busy = 0;
        SendWant(hit, w.Lo, w.Hi, false);
        w.Mask &= ~hit;
        if (w.Mask == 0) wants.Remove(w);
        foreach (int bit in Bits(hit)) for (int p = a; p <= b; p++) ClosePort(bit, p);
        if (w.Lo < a) AddWant(hit, w.Lo, a - 1, ref busy);
        if (b < w.Hi) AddWant(hit, b + 1, w.Hi, ref busy);
      }
      if (removed == 0) { c.Err("stop listen: такого проброса нет"); return; }
      ini.Dirty();
      c.Say("больше не пробрасываю: " + (hi - lo == 65534 ? "всё" : Gate.Spec(mask, lo, hi)));
    }

    void ClosePort(int bit, int p)
    {
      if (bit == Gate.MaskUdp)
      {
        UdpPort u;
        if (udpPorts.TryGetValue(p, out u)) { u.Close(); udpPorts.Remove(p); }
      }
      else
      {
        TcpPort t;
        if (tcpPorts.TryGetValue(p, out t)) { t.Close(); tcpPorts.Remove(p); }
        foreach (Stream s in new List<Stream>(streams.Values)) if (s.Mine && s.Port == p) Kill(s, true);
      }
    }

    void OnMesh()
    {
      HashSet<int> was = new HashSet<int>(online);
      online.Clear();
      foreach (Member m in mesh.Members) online.Add(m.Slot);
      bool now = mesh.Role != Role.None && mesh.Me != 0 && online.Contains(mesh.Me);
      if (now && !joined)
      {
        joined = true;
        foreach (Item it in own) it.Owner = mesh.Me;
      }
      else if (!now && joined) joined = false;
      foreach (int o in new List<int>(theirs.Keys)) if (!online.Contains(o)) theirs.Remove(o);
      DropGone();
      if (joined)
      {
        bool fresh = false;
        foreach (int s in online) if (!was.Contains(s) && s != mesh.Me) { fresh = true; if (own.Count > 0) SendBoard(s, BoardText()); }
        if (!Judge() && fresh) Rebuild();
      }
      Rebuild();
    }

    public void Tick(long now)
    {
      if (stuck.Count > 0) foreach (Stream s in new List<Stream>(stuck)) Flush(s);
      if (now - lastSlow < 1000) return;
      lastSlow = now;
      Judge();
      ExpireFlows(now);
      ResendAcks(now);
    }

    public void Status(Action<string> say)
    {
      int bound = 0;
      foreach (Item it in board) if (it.Owner == mesh.Me && it.State == 'b') bound++;
      say("listen: пробросов здесь " + wants.Count + " (с приёмником " + bound + "); потоков TCP " + streams.Count +
          ", UDP к 127.0.0.1 здесь " + flows.Count + "; на доске сети " + board.Count +
          (udpClosed + udpOut + tcpOut > 0 ? "; не пустил firewall: сюда UDP " + udpClosed + ", отсюда UDP " + udpOut + ", TCP " + tcpOut : ""));
    }

    public void Shutdown()
    {
      foreach (Stream s in new List<Stream>(streams.Values)) Kill(s, true);
      tcp.Close();
      foreach (UdpPort u in udpPorts.Values) u.Close();
      foreach (Flow f in flows.Values) f.Sock.Close();
      udpIn.Close();
    }
  }
}
