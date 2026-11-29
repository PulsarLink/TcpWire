using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace TcpWire
{
  public sealed class TunSpec
  {
    public string Name = Tun.DefaultName;
    public Guid Id = Tun.DefaultId;
    public uint Ip;
    public int Prefix = 24, Mtu = 1500;
    public bool Bare = true;
  }

  public sealed class Tun : IModule
  {
    public const string DefaultName = "TcpWire";
    public static readonly Guid DefaultId = new Guid("7c1a54e0-4b1d-4f0e-9a44-54637057a001");

    sealed class Dev { public IntPtr Adapter, Session; public ulong Luid; public TunPump Pump; public Guid Id; }
    sealed class Opened { public Dev Dev; public string Err, Note; }

    const int Closed = 0, Opening = 1, Up = 2, Closing = 3;

    readonly Loop loop;
    readonly Jobs jobs;
    readonly Inbox<byte[]> inbox;
    readonly List<string> said = new List<string>();
    readonly Wintun.LogFn logFn;
    int state;
    bool cancel;
    Dev dev;
    TunSpec spec;
    uint lastNet, lastMask;

    Dev jobDev;
    bool logSet;

    public Action<byte[]> OnPacket;
    public Action<string> OnFailure;
    long written, read, lostOut;

    public Tun(Loop loop, Jobs jobs)
    {
      this.loop = loop; this.jobs = jobs;
      logFn = OnLog;
      inbox = new Inbox<byte[]>(loop, 8192, 8 << 20, Full.Drop, delegate(byte[] b) { return b.Length; }, delegate(byte[] b)
      {
        if (state != Up) return;
        read++;
        Action<byte[]> h = OnPacket;
        if (h != null) h(b);
      });
      loop.Add(this);
    }

    public bool IsOpen { get { return state == Up; } }
    public bool Busy { get { return state == Opening || state == Closing; } }
    public uint Address { get { return state == Up ? spec.Ip : 0; } }
    public uint Net { get { return state == Up ? spec.Ip & Bytes.Mask(spec.Prefix) : 0; } }
    public int Prefix { get { return state == Up ? spec.Prefix : 0; } }

    public void Open(TunSpec s, Action<string, string> done)
    {
      if (state != Closed) { done(state == Up ? "адаптер уже открыт" : "адаптер ещё открывается или закрывается", null); return; }
      state = Opening; spec = s; cancel = false;
      said.Clear();
      lastMask = Bytes.Mask(s.Prefix); lastNet = s.Ip & lastMask;
      TunSpec sp = s;
      jobs.InOrder<Opened>(delegate { return OpenJob(sp); }, delegate(Opened r, Exception e)
      {
        string err = e != null ? e.Message : r.Err;
        if (err != null)
        {
          if (said.Count > 0) err += "; Wintun: " + string.Join(" | ", said.ToArray());
          if (state == Opening) state = Closed;
          done(err, null);
          return;
        }
        if (cancel) { done("открытие отменено: адаптер уже закрывается", null); return; }
        dev = r.Dev; state = Up;
        done(null, r.Note);
      });
    }

    public void Close(Action done)
    {
      if (state == Opening) cancel = true;
      bool was = state == Up || state == Opening;
      dev = null;
      if (was) state = Closing;
      jobs.InOrder<int>(delegate { CloseJob(); return 0; }, delegate(int r, Exception e)
      {
        if (state == Closing) state = Closed;
        if (done != null) done();
      });
    }

    public void Write(byte[] p, int off, int len)
    {
      Dev d = dev;
      if (state != Up || d == null || len <= 0 || len > 0xFFFF) return;
      IntPtr m = Wintun.WintunAllocateSendPacket(d.Session, (uint)len);
      if (m == IntPtr.Zero) { lostOut++; return; }
      Marshal.Copy(p, off, m, len);
      Wintun.WintunSendPacket(d.Session, m);
      written++;
    }

    public void Route(string[] cidrs, bool add, Action<string> done)
    {
      string[] list = (string[])cidrs.Clone();
      jobs.InOrder<string>(delegate
      {
        Dev d = jobDev;
        if (d == null) return "адаптер закрыт";
        int bad = 0, first = 0;
        foreach (string c in list)
        {
          uint n; int l;
          if (!Bytes.ParseCidr(c, 32, out n, out l)) { bad++; continue; }
          int rc = IpHelper.Route(d.Luid, n, l, add);
          if (rc == 0 || (add && rc == IpHelper.Exists) || (!add && rc == IpHelper.NotFound)) continue;
          if (bad++ == 0) first = rc;
        }
        return bad == 0 ? null : "не удалось " + (add ? "поставить " : "убрать ") + bad + " из " + list.Length + (first != 0 ? ": " + TunSys.WinErr(first) : "");
      }, delegate(string r, Exception e) { if (done != null) done(e != null ? e.Message : r); });
    }

    public void Check(uint net, int len, Action<string> done)
    {
      jobs.Run<string>(delegate { return TunSys.Problem(net, len, DefaultId); }, delegate(string r, Exception e) { done(e != null ? null : r); });
    }

    public void CheckRoutes(string[] cidrs, Action<string[]> done)
    {
      string[] list = (string[])cidrs.Clone();
      jobs.Run<string[]>(delegate { return TunSys.RouteProblems(list, DefaultId); }, delegate(string[] r, Exception e)
      {
        done(r ?? new string[list.Length]);
      });
    }

    public void AllowInbound(uint net, int prefix, Action<string> done)
    {
      jobs.InOrder<string>(delegate
      {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT) return null;
        return TunSys.AllowInbound(net, prefix);
      }, delegate(string r, Exception e) { if (done != null) done(e != null ? e.Message : r); });
    }

    public bool Owns(IPAddress local)
    {
      if (lastMask == 0 || local == null || local.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
      return (Bytes.IpU(local) & lastMask) == lastNet;
    }

    Opened OpenJob(TunSpec s)
    {
      Opened r = new Opened();
      if (Environment.OSVersion.Platform != PlatformID.Win32NT) { r.Err = "адаптер tun есть только в Windows"; return r; }
      if (!TunSys.IsAdmin()) { r.Err = "нужен запуск от администратора"; return r; }
      IntPtr ad = IntPtr.Zero, se = IntPtr.Zero;
      List<string> notes = new List<string>();
      try
      {
        if (!logSet) { logSet = true; try { Wintun.WintunSetLogger(logFn); } catch (EntryPointNotFoundException) { } }
        int tries = 0;
        while (true)
        {
          Guid g = s.Id;
          ad = Wintun.WintunCreateAdapter(s.Name, DefaultName, ref g);
          if (ad != IntPtr.Zero) break;
          int e = Marshal.GetLastWin32Error();
          bool exists = (e & 0xFFFF) == Wintun.AlreadyExists;
          if (!exists || ++tries > 5)
            throw new Exception("не удалось создать адаптер «" + s.Name + "»: " + TunSys.WinErr(e) +
              (exists ? " — в системе остался такой же адаптер и за " + tries + " попыток не убрался: его держит другой запущенный TcpWire или Windows не завершила удаление прежнего (поможет перезагрузка)" : ""));
          Thread.Sleep(tries < 3 ? 700 : 1500);
        }
        if (tries > 0) notes.Add("от прошлого запуска оставался неубранный адаптер — убран, tun открыт с попытки " + (tries + 1));
        se = Wintun.WintunStartSession(ad, 0x400000);
        if (se == IntPtr.Zero) throw new Exception("не удалось запустить сессию адаптера: " + TunSys.WinErr(Marshal.GetLastWin32Error()));
        ulong luid;
        Wintun.WintunGetAdapterLUID(ad, out luid);
        string name = null;
        for (int i = 0; i < 12 && name == null; i++) { name = TunSys.NameOf(s.Id); if (name == null) Thread.Sleep(250); }
        if (name == null) name = s.Name;

        if (s.Bare)
        {
          string why = null;
          for (int i = 0; i < 2; i++)
          {
            if (i > 0) Thread.Sleep(1500);
            why = TunSys.Bare(name, s.Id);
            if (why == null) break;
          }
          if (why != null) notes.Add("службы Windows от адаптера отвязались не полностью (" + why + "); защита остаётся на firewall TcpWire");
        }

        int rc = -1;
        for (int i = 0; i < 24; i++)
        {
          rc = IpHelper.SetAddress(luid, s.Ip, s.Prefix);
          if (rc != IpHelper.NotFound && rc != 2) break;
          Thread.Sleep(250);
        }
        if (rc != 0 && rc != IpHelper.Exists)
        {
          string o = TunSys.Clean(TunSys.Run(TunSys.Netsh(), "interface ipv4 set address name=\"" + name + "\" source=static address=" +
                                             Bytes.IpS(s.Ip) + " mask=" + Bytes.IpS(Bytes.Mask(s.Prefix))));
          Thread.Sleep(500);
          if (!TunSys.HasLocalAddress(s.Ip)) throw new Exception("адрес не назначился: " + TunSys.WinErr(rc) + (o.Length > 0 ? "; netsh: " + o : ""));
        }

        int cur = 0;
        for (int i = 0; i < 8; i++)
        {
          rc = IpHelper.Mtu(luid, s.Mtu, out cur);
          if (rc != IpHelper.NotFound && rc != 2) break;
          Thread.Sleep(250);
        }
        if (rc != 0)
        {
          TunSys.Run(TunSys.Netsh(), "interface ipv4 set subinterface \"" + name + "\" mtu=" + s.Mtu + " store=active");
          int rc2 = IpHelper.Mtu(luid, 0, out cur);
          if (rc2 != 0 || cur != s.Mtu) notes.Add("не удалось задать MTU " + s.Mtu + ": " + TunSys.WinErr(rc) + " — большие пакеты могут не проходить");
        }

        Dev d = new Dev();
        d.Adapter = ad; d.Session = se; d.Luid = luid; d.Id = s.Id;
        d.Pump = new TunPump(loop, se, inbox, OnPumpFailed);
        d.Pump.Start();
        jobDev = d;
        r.Dev = d;
        if (notes.Count > 0) r.Note = string.Join("; ", notes.ToArray());
        return r;
      }
      catch (DllNotFoundException) { r.Err = "рядом с TcpWire.exe нет wintun.dll (нужна amd64-версия с wintun.net)"; }
      catch (BadImageFormatException) { r.Err = "wintun.dll не той разрядности (нужна amd64)"; }
      catch (EntryPointNotFoundException) { r.Err = "wintun.dll слишком старая (нужна 0.14 или новее)"; }
      catch (Exception ex) { r.Err = ex.Message; }
      try { if (se != IntPtr.Zero) Wintun.WintunEndSession(se); if (ad != IntPtr.Zero) Wintun.WintunCloseAdapter(ad); } catch { }
      return r;
    }

    void CloseJob()
    {
      Dev d = jobDev;
      if (d == null) return;
      jobDev = null;
      d.Pump.Stop();
      try { Wintun.WintunEndSession(d.Session); Wintun.WintunCloseAdapter(d.Adapter); } catch { }
      for (int i = 0; i < 30 && TunSys.NameOf(d.Id) != null; i++) Thread.Sleep(100);
      Thread.Sleep(400);
    }

    void OnLog(int level, ulong timestamp, IntPtr message)
    {
      try
      {
        if (level < 1 || message == IntPtr.Zero) return;
        string m = Marshal.PtrToStringUni(message);
        if (m.Length > 200) m = m.Substring(0, 200);
        loop.Post(delegate { said.Add(m); if (said.Count > 6) said.RemoveAt(0); });
      }
      catch { }
    }

    void OnPumpFailed(string why)
    {
      if (state != Up) return;
      Close(null);
      Action<string> f = OnFailure;
      if (f != null) f(why);
    }

    public void Tick(long now) { }

    public void Status(Action<string> say)
    {
      if (state == Closed) return;
      say("адаптер " + DefaultName + ": " + (state == Up ? Bytes.IpS(spec.Ip) + "/" + spec.Prefix : state == Opening ? "открывается" : "закрывается") +
          "; пакетов из адаптера " + read + ", в адаптер " + written + (lostOut > 0 ? ", не влезло в кольцо " + lostOut : ""));
    }

    public void Shutdown()
    {
      if (state == Up || state == Opening) Close(null);
      inbox.Close();
    }
  }
}
