using System;
using System.Threading;

namespace TcpWire
{
  
  public sealed partial class Ui
  {
    ConsoleColor baseBack = ConsoleColor.Black;
    Inbox<ConsoleKeyInfo> keys;
    Inbox<string> lines;
    Outbox<string> output;
    Thread outThread;
    volatile bool stopping;
    volatile string drawErr;
    int drawErrAt;

    void StartConsole()
    {
      try { uiW = Console.WindowWidth - 1; uiH = Console.WindowHeight; } catch { }
      try { ConsoleColor bc = Console.BackgroundColor; if ((int)bc >= 0 && (int)bc <= 15) baseBack = bc; } catch { }
      keys = new Inbox<ConsoleKeyInfo>(loop, 4096, 0, Full.Wait, null, OnKey);
      log.Added += delegate(Line l) { if (scroll > 0) scroll++; dirty = true; };
      log.Replaced += delegate(Line l) { dirty = true; };
      Start("TcpWire: экран", ScreenLoop);
      Start("TcpWire: клавиатура", KeysLoop);
    }

    void StopConsole()
    {
      stopping = true;
      try
      {
        Console.ResetColor();
        Console.CursorVisible = true;
        Console.SetCursorPosition(0, Console.WindowTop + Math.Max(0, uiH - 1));
        Console.WriteLine();
      }
      catch { }
    }

    static Thread Start(string name, ThreadStart f)
    {
      Thread t = new Thread(f);
      t.IsBackground = true; t.Name = name;
      t.Start();
      return t;
    }

    void ScreenLoop()
    {
      string[] drawnT = null, drawnA = null, drawnB = null;
      int dw = 0, dh = 0, dtop = 0;
      string title = null;
      bool fastOk = FastPaint.Available;
      FastPaint fast = null;
      while (!stopping)
      {
        Frame f = frames.Take(250);
        int w, h;
        try { w = Console.WindowWidth - 1; h = Console.WindowHeight; } catch { continue; }
        if (w != uiW || h != uiH) { uiW = w; uiH = h; loop.Post(delegate { dirty = true; }); }
        if (f == null || f.W != w || f.H != h || stopping) continue;
        bool hidden = false;
        try
        {
          if (drawnT == null || dw != w || dh != h)
          {
            Console.ForegroundColor = ConsoleColor.Gray; Console.BackgroundColor = baseBack;
            Console.Clear();
            drawnT = new string[h]; drawnA = new string[h]; drawnB = new string[h]; dw = w; dh = h; dtop = Console.WindowTop;
            fast = null;
            if (fastOk) { try { fast = new FastPaint(w, h, baseBack); } catch { fastOk = false; } }
          }
          int top = Console.WindowTop;
          if (top != dtop) { drawnT = new string[h]; drawnA = new string[h]; drawnB = new string[h]; dtop = top; }
          if (f.Title != title) { title = f.Title; Console.Title = title; }
          int cf = -1, cb = -1;
          for (int r = 0; r < h; r++)
          {
            string s = f.Rows[r] ?? "", a = f.Attrs[r] ?? "", b = f.Backs[r] ?? "";
            if (s.Length > w) { s = s.Substring(0, w); a = a.Substring(0, w); }
            else if (s.Length < w) { a = a.PadRight(w, a.Length > 0 ? a[a.Length - 1] : 'g'); s = s.PadRight(w); }
            b = b.Length > w ? b.Substring(0, w) : b.PadRight(w);
            if (s == drawnT[r] && a == drawnA[r] && b == drawnB[r]) continue;
            if (fast != null && !AnyOdd(s)) fast.Row(r, s, a, b);
            else
            {
              if (!hidden) { Console.CursorVisible = false; hidden = true; }
              Console.SetCursorPosition(0, top + r);
              for (int i = 0; i < w; )
              {
                int j = i + 1;
                while (j < w && a[j] == a[i] && b[j] == b[i]) j++;
                int nf = (int)Color(a[i]), nk = (int)(b[i] == ' ' ? baseBack : Color(b[i]));
                if (nf != cf) { Console.ForegroundColor = (ConsoleColor)nf; cf = nf; }
                if (nk != cb) { Console.BackgroundColor = (ConsoleColor)nk; cb = nk; }
                Console.Write(s.Substring(i, j - i));
                i = j;
              }
            }
            drawnT[r] = s; drawnA[r] = a; drawnB[r] = b;
          }
          if (fast != null && !fast.Flush(top)) { fastOk = false; fast = null; drawnT = null; }
          if (cb >= 0 && cb != (int)baseBack) Console.BackgroundColor = baseBack;
          Console.SetCursorPosition(f.Cx, top + h - 1);
          if (hidden) { Console.CursorVisible = true; hidden = false; }
        }
        catch (Exception ex)
        {
          drawnT = null;
          if (hidden) { try { Console.CursorVisible = true; } catch { } }
          if (!stopping)
          {
            string m = ex.GetType().Name + ": " + ex.Message;
            int nl = m.IndexOfAny(new char[] { '\r', '\n' });
            if (nl >= 0) m = m.Substring(0, nl);
            bool isNew = m != drawErr;
            drawErr = m; drawErrAt = Environment.TickCount;
            if (isNew) loop.Post(delegate { dirty = true; });
          }
        }
      }
    }

    void KeysLoop()
    {
      while (!stopping)
      {
        ConsoleKeyInfo k;
        try { k = Console.ReadKey(true); } catch { Thread.Sleep(200); continue; }
        if (!keys.Put(k)) return;
      }
    }

    void StartPlain()
    {
      try { Console.InputEncoding = new System.Text.UTF8Encoding(false); } catch { }
      lines = new Inbox<string>(loop, 1000, 0, Full.Wait, null, delegate(string l) { control.Submit(l, loop.Now); });
      output = new Outbox<string>(loop, 20000, 16 << 20);
      log.Added += delegate(Line l) { string s = Journal.Plain(l); output.Put(s, s.Length * 2); };
      log.Replaced += delegate(Line l) { string s = Journal.Plain(l); output.Put(s, s.Length * 2); };
      outThread = Start("TcpWire: вывод", OutLoop);
      Start("TcpWire: ввод", InLoop);
    }

    void StopPlain()
    {
      output.Close();
      outThread.Join(1500);
    }

    void InLoop()
    {
      try
      {
        string l;
        while ((l = Console.ReadLine()) != null) if (!lines.Put(l)) return;
      }
      catch { }
      loop.Stop();
    }

    void OutLoop()
    {
      string s;
      long born;
      while (true)
      {
        if (!output.Take(out s, out born, -1)) { if (output.Closed) break; continue; }
        try { Console.WriteLine(s); if (output.Count == 0) Console.Out.Flush(); } catch { }
      }
      try { Console.Out.Flush(); } catch { }
    }
  }
}
