using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace TcpWire
{
  sealed class TunPump
  {
    readonly Loop loop;
    readonly IntPtr session;
    readonly Inbox<byte[]> box;
    readonly Action<string> failed;
    readonly ManualResetEvent quit = new ManualResetEvent(false);
    volatile bool stop;
    Thread thread;
    long lost;

    public TunPump(Loop loop, IntPtr session, Inbox<byte[]> box, Action<string> failed)
    {
      this.loop = loop; this.session = session; this.box = box; this.failed = failed;
    }

    public long Lost { get { return Interlocked.Read(ref lost); } }

    public void Start()
    {
      thread = new Thread(Run);
      thread.IsBackground = true; thread.Name = "tun";
      thread.Start();
    }

    public void Stop()
    {
      stop = true;
      quit.Set();
      if (thread != null) thread.Join(3000);
    }

    void Run()
    {
      string why = null;
      try
      {
        IntPtr[] hs = { Wintun.WintunGetReadWaitEvent(session), quit.SafeWaitHandle.DangerousGetHandle() };
        while (!stop)
        {
          uint size;
          IntPtr p = Wintun.WintunReceivePacket(session, out size);
          if (p != IntPtr.Zero)
          {
            byte[] b = new byte[size];
            Marshal.Copy(p, b, 0, (int)size);
            Wintun.WintunReleaseReceivePacket(session, p);
            if (!box.Put(b)) Interlocked.Increment(ref lost);
            continue;
          }
          int err = Marshal.GetLastWin32Error();
          if (err != Wintun.NoMoreItems) { why = "чтение из адаптера: " + TunSys.WinErr(err); break; }
          Wintun.WaitForMultipleObjects(2, hs, false, 0xFFFFFFFF);
        }
      }
      catch (Exception ex) { why = ex.Message; }
      if (why != null && !stop) { string w = why; loop.Post(delegate { failed(w); }); }
    }
  }
}
