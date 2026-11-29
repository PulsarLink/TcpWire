using System;
using System.IO;
using System.Text;
using System.Threading;

namespace TcpWire
{
  public sealed class LogFile
  {
    const long Limit = 64L << 20;
    readonly Outbox<string> q;
    readonly Loop loop;
    readonly Thread pump;
    public readonly string Path;

    public LogFile(Loop loop, string path, Action<string> onStop)
    {
      this.loop = loop; Path = path;
      q = new Outbox<string>(loop, 10000, 8 << 20);
      pump = new Thread(delegate() { Pump(onStop); });
      pump.IsBackground = true;
      pump.Start();
    }

    public bool Write(string line) { return q.Put(line, line.Length * 2); }

    public void Close() { q.Close(); }

    public bool Wait(int ms) { return pump.Join(ms); }

    void Pump(Action<string> onStop)
    {
      string why = null;
      try
      {
        using (StreamWriter w = new StreamWriter(Path, true, new UTF8Encoding(true)))
        {
          long size = w.BaseStream.Length;
          string s;
          long born;
          while (true)
          {
            if (!q.Take(out s, out born, -1)) { if (q.Closed) break; continue; }
            w.WriteLine(s);
            size += Encoding.UTF8.GetByteCount(s) + 2;
            if (q.Count == 0) w.Flush();
            if (size > Limit) { why = "лог остановлен: файл достиг 64 МБ"; break; }
          }
        }
      }
      catch (Exception ex) { why = "лог: " + ex.Message; }
      if (why != null) loop.Post(delegate { onStop(why); });
    }
  }
}
