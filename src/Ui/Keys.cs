using System;
using System.Collections.Generic;
using System.Text;

namespace TcpWire
{
  public sealed partial class Ui : IModule
  {
    readonly Loop loop;
    readonly Journal log;
    readonly Ask ask;
    readonly Bars bars;
    readonly Control control;
    readonly Mesh mesh;
    readonly bool interactive;

    readonly Edit input = new Edit();
    readonly List<string> history = new List<string>();
    int histPos;
    long lineStarted = -1;

    public Ui(Loop loop, Journal log, Ask ask, Bars bars, Control control, Mesh mesh, bool interactive)
    {
      this.loop = loop; this.log = log; this.ask = ask; this.bars = bars; this.control = control; this.mesh = mesh;
      this.interactive = interactive;
      if (interactive) StartConsole(); else StartPlain();
      loop.Add(this);
    }

    void OnKey(ConsoleKeyInfo k)
    {
      int page = Math.Max(1, uiH - 3);
      bool ctrl = (k.Modifiers & ConsoleModifiers.Control) != 0;
      switch (k.Key)
      {
        case ConsoleKey.Enter:
          string l = input.Text;
          long started = lineStarted >= 0 ? lineStarted : loop.Now;
          input.Clear(); scroll = 0; lineStarted = -1;
          bool real = l.Trim().Length > 0;
          if (real)
          {
            if (history.Count == 0 || history[history.Count - 1] != l) history.Add(l);
            if (history.Count > 200) history.RemoveAt(0);
          }
          histPos = history.Count;
          if (real) control.Submit(l, started);
          break;
        case ConsoleKey.Backspace: if (ctrl) input.BackWord(); else input.Back(); break;
        case ConsoleKey.Delete: if (ctrl) input.DelWord(); else input.Del(); break;
        case ConsoleKey.LeftArrow: if (ctrl) input.WordLeft(); else input.Left(); break;
        case ConsoleKey.RightArrow: if (ctrl) input.WordRight(); else input.Right(); break;
        case ConsoleKey.Home: input.Home(); break;
        case ConsoleKey.End: input.End(); break;
        case ConsoleKey.Tab:
          if (input.SetHead(Complete(input.Head)) && lineStarted < 0) lineStarted = loop.Now;
          break;
        case ConsoleKey.Escape: input.Clear(); break;
        case ConsoleKey.UpArrow:
          if (histPos > 0) { histPos--; input.Set(history[histPos]); lineStarted = loop.Now; }
          break;
        case ConsoleKey.DownArrow:
          if (histPos < history.Count)
          {
            histPos++;
            if (histPos < history.Count) { input.Set(history[histPos]); lineStarted = loop.Now; } else input.Clear();
          }
          break;
        case ConsoleKey.PageUp: scroll += page; break;
        case ConsoleKey.PageDown: scroll = Math.Max(0, scroll - page); break;
        default:
          if (k.KeyChar >= ' ' && !char.IsControl(k.KeyChar))
          {
            if (input.Length == 0) lineStarted = loop.Now;
            input.Insert(k.KeyChar);
          }
          break;
      }
      if (input.Length == 0) lineStarted = -1;
      dirty = true;
    }

    public void Tick(long now)
    {
      if (!interactive) return;
      if (now - lastSecond >= 1000) { lastSecond = now; dirty = true; }
      if (dirty && now - lastFrame >= 40) BuildFrame(now);
    }

    public void Status(Action<string> say) { }

    public void Shutdown()
    {
      if (interactive) StopConsole(); else StopPlain();
    }
  }
}
