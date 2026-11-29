using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;

namespace TcpWire
{
  public interface IModule
  {
    void Tick(long now);
    void Status(Action<string> say);
    void Shutdown();
  }

  interface IDrain { int Drain(int max); }

  public sealed class Loop
  {
    readonly Stopwatch clock = Stopwatch.StartNew();
    readonly ConcurrentQueue<Action> posts = new ConcurrentQueue<Action>();
    readonly List<IModule> modules = new List<IModule>();
    readonly AutoResetEvent wake = new AutoResetEvent(false);
    readonly ManualResetEvent stopped = new ManualResetEvent(false);
    IDrain[] boxes = new IDrain[0];
    volatile bool running = true;
    int center = -1;

    public Action<Exception> OnFault;

    public event Action Stopping;

    public long Now { get { return clock.ElapsedMilliseconds; } }

    public bool InCenter { get { return Thread.CurrentThread.ManagedThreadId == center; } }

    public void Post(Action a) { posts.Enqueue(a); wake.Set(); }
    public void Stop() { Post(delegate { running = false; }); }
    public bool WaitStopped(int ms) { return stopped.WaitOne(ms); }

    public void Add(IModule m) { modules.Add(m); }

    public IList<IModule> Modules { get { return modules.AsReadOnly(); } }

    internal void Attach(IDrain d)
    {
      IDrain[] b = new IDrain[boxes.Length + 1];
      Array.Copy(boxes, b, boxes.Length);
      b[boxes.Length] = d;
      boxes = b;
    }

    internal void Detach(IDrain d)
    {
      int i = Array.IndexOf(boxes, d);
      if (i < 0) return;
      IDrain[] b = new IDrain[boxes.Length - 1];
      Array.Copy(boxes, 0, b, 0, i);
      Array.Copy(boxes, i + 1, b, i, boxes.Length - i - 1);
      boxes = b;
    }

    internal void Wake() { wake.Set(); }

    internal void Fault(Exception ex)
    {
      Action<Exception> f = OnFault;
      if (f != null) { try { f(ex); return; } catch { } }
      try { Console.Error.WriteLine("! " + ex); } catch { }
    }

    void Safe(Action a) { try { a(); } catch (Exception ex) { Fault(ex); } }

    public void Run()
    {
      center = Thread.CurrentThread.ManagedThreadId;
      long lastTick = -1000;
      while (running)
      {
        int work = 0;
        Action a;
        while (work < 512 && posts.TryDequeue(out a)) { work++; Safe(a); }
        IDrain[] b = boxes;
        for (int i = 0; i < b.Length; i++) work += b[i].Drain(256);
        long now = Now;
        if (now - lastTick >= 5)
        {
          lastTick = now;
          for (int i = 0; i < modules.Count; i++)
          {
            IModule m = modules[i];
            try { m.Tick(now); } catch (Exception ex) { Fault(ex); }
          }
        }
        if (work == 0 && running)
        {
          long left = 5 - (Now - lastTick);
          if (left > 0) wake.WaitOne((int)left);
        }
      }
      Action st = Stopping;
      if (st != null) Safe(st);
      for (int i = modules.Count - 1; i >= 0; i--)
      {
        IModule m = modules[i];
        try { m.Shutdown(); } catch (Exception ex) { Fault(ex); }
      }
      stopped.Set();
    }
  }
}
