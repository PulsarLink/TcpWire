using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace TcpWire
{
  static class Program
  {
    public static readonly string Version =
      typeof(Program).Assembly.GetName().Version.ToString(3);
    
    static Loop loop;

    static int Main(string[] args)
    {
      string baseDir = AppDomain.CurrentDomain.BaseDirectory;
      bool interactive;
      try { interactive = !Console.IsInputRedirected && !Console.IsOutputRedirected; } catch { interactive = false; }
      try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }

      if (!FirstInstance())
      {
        Console.WriteLine("TcpWire уже запущен на этом компьютере. Второй экземпляр не запускается: он делил бы с первым адаптер, порты и настройки.");
        if (interactive) { Console.WriteLine("Нажмите любую клавишу."); try { Console.ReadKey(true); } catch { } }
        return 1;
      }
      try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }

      loop = new Loop();
      Jobs jobs = new Jobs(loop);
      Journal log = new Journal(loop);
      loop.OnFault = delegate(Exception ex) { log.PrintErr("! " + ex.Message); };
      Settings ini = new Settings(loop, jobs, log, Path.Combine(baseDir, "tcpwire.ini"));
      Notes notes = new Notes(loop, jobs, log, Path.Combine(baseDir, "tcpwire-notes-{0}.txt"));
      Commands cmds = new Commands();
      Ask ask = new Ask(loop, log);
      Links links = new Links(loop, jobs, ini, cmds, log);
      Tun tun = new Tun(loop, jobs);
      Mesh mesh = new Mesh(loop, jobs, links, ini, notes, cmds, log);
      Control control = new Control(loop, mesh, cmds, ask, log, ini);
      Gate gate = new Gate(loop, jobs, mesh, ini, cmds, log, ask, Path.Combine(baseDir, "tcpwire-firewall.txt"));
      new Listen(loop, mesh, gate, ini, cmds, log, ask);
      Ip ipm = new Ip(loop, jobs, mesh, tun, gate, control, ini, cmds, log, ask, Path.Combine(baseDir, "tcpwire-steam.txt"));
      Bars bars = new Bars(loop, mesh);
      new Ping(loop, jobs, mesh, ipm, bars, control, cmds, log);
      new Sound(loop, log, ask, cmds, ini, interactive);
      new Ui(loop, log, ask, bars, control, mesh, interactive);

      mesh.Approve = control.Approve;
      links.NotThrough = tun.Owns;
      log.MyName = mesh.MyName;
      log.MyRole = delegate { return mesh.Role == Role.Hub ? 1 : mesh.Role == Role.Spoke ? 2 : 0; };

      cmds.Add("exit", CmdFlags.LocalOnly, delegate(CmdCall c) { loop.Stop(); });
      cmds.Add("quit", CmdFlags.LocalOnly, delegate(CmdCall c) { loop.Stop(); });

      Console.CancelKeyPress += delegate(object s, ConsoleCancelEventArgs e) { e.Cancel = true; loop.Stop(); };
      if (Environment.OSVersion.Platform == PlatformID.Win32NT) { try { SetConsoleCtrlHandler(ctrlFn, true); } catch { } }

      log.Print("TcpWire " + Version + " — help покажет команды");
      foreach (string e in control.HelpErrors()) log.PrintErr("help.txt: " + e);
      CheckFolder(baseDir, log);
      List<string> startup = ini.Load();
      notes.Load();
      foreach (string l in startup) { string line = l; loop.Post(delegate { control.Submit(line, loop.Now); }); }

      loop.Run();

      jobs.Flush(8000);
      log.FlushLog(1000);
      exited.Set();
      GC.KeepAlive(instance);
      return 0;
    }

    static Mutex instance;

    static bool FirstInstance()
    {
      bool created;
      try { instance = new Mutex(false, @"Global\TcpWire", out created); }
      catch (UnauthorizedAccessException) { created = false; }
      catch { return true; }
      if (created) return true;
      try
      {
        Process me = Process.GetCurrentProcess();
        foreach (Process p in Process.GetProcessesByName(me.ProcessName)) if (p.Id != me.Id) return false;
        foreach (Process p in Process.GetProcessesByName("TcpWire")) if (p.Id != me.Id) return false;
      }
      catch { return false; }
      Console.WriteLine("мьютекс TcpWire занят чужой программой — запускаюсь всё равно");
      return true;
    }

    delegate bool CtrlFn(int type);

    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool SetConsoleCtrlHandler(CtrlFn fn, bool add);

    static readonly CtrlFn ctrlFn = OnConsoleCtrl;
    static readonly ManualResetEvent exited = new ManualResetEvent(false);

    static bool OnConsoleCtrl(int type)
    {
      if (type != 2 && type != 5 && type != 6) return false;
      loop.Stop();
      exited.WaitOne(4500);
      return true;
    }

    static void CheckFolder(string dir, Journal log)
    {
      if (Environment.OSVersion.Platform != PlatformID.Win32NT) return;
      try
      {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) return;
        SecurityIdentifier[] weak = {
          new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
          new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
          new SecurityIdentifier(WellKnownSidType.WorldSid, null) };
        const FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Write |
                                       FileSystemRights.Modify | FileSystemRights.FullControl;
        foreach (FileSystemAccessRule r in Directory.GetAccessControl(dir).GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
          if (r.AccessControlType != AccessControlType.Allow || (r.FileSystemRights & write) == 0) continue;
          foreach (SecurityIdentifier s in weak)
            if (s.Equals(r.IdentityReference))
            {
              log.PrintErr("папку программы может менять любой пользователь компьютера: подменённый TcpWire.exe или wintun.dll запустится с правами администратора. Переложите программу, например, в C:\\Program Files\\TcpWire");
              return;
            }
        }
      }
      catch { }
    }
  }
}
