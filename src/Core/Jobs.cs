using System;
using System.Collections.Concurrent;
using System.Threading;

namespace TcpWire
{
  public sealed class Jobs
  {
    readonly Loop loop;
    readonly BlockingCollection<Action> order = new BlockingCollection<Action>();
    Thread orderThread;

    public Jobs(Loop loop) { this.loop = loop; }

    public void Run<T>(Func<T> work, Action<T, Exception> done)
    {
      Thread t = new Thread(delegate() { Exec(work, done); });
      t.IsBackground = true;
      t.Start();
    }

    public void InOrder<T>(Func<T> work, Action<T, Exception> done)
    {
      if (orderThread == null)
      {
        orderThread = new Thread(OrderLoop);
        orderThread.IsBackground = true;
        orderThread.Start();
      }
      try { order.Add(delegate { Exec(work, done); }); } catch (InvalidOperationException) { }
    }

    void Exec<T>(Func<T> work, Action<T, Exception> done)
    {
      T r = default(T);
      Exception err = null;
      try { r = work(); } catch (Exception ex) { err = ex; }
      if (done != null) loop.Post(delegate { done(r, err); });
    }

    void OrderLoop()
    {
      foreach (Action a in order.GetConsumingEnumerable()) { try { a(); } catch { } }
    }

    public bool Flush(int ms)
    {
      if (orderThread == null) return true;
      ManualResetEvent ev = new ManualResetEvent(false);
      try { order.Add(delegate { ev.Set(); }); } catch (InvalidOperationException) { return true; }
      return ev.WaitOne(ms);
    }
  }
}
