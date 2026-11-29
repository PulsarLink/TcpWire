using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace TcpWire
{
  public sealed class Sound : IModule
  {
    [Flags] public enum Tag { None = 0, Notify = 1, Question = 2, Blink = 4, SilentMinimized = 8, SilentActive = 16 }
    static readonly string[] TagNames = { "notify", "question", "blink", "silentminimized", "silentactive" };
    public const Tag Defaults = Tag.Notify | Tag.Question | Tag.Blink | Tag.SilentActive;
    public const int DefaultVolume = 5;
    const Tag Sounds = Tag.Notify | Tag.Question;

    public int Gap = 3000;

    readonly Loop loop;
    readonly Journal log;
    readonly Settings ini;
    readonly bool native;
    Tag tags = Defaults;
    int volume = DefaultVolume;
    long lastAt = long.MinValue / 2;
    char last;
    bool askWaits;
    readonly byte[] rawNotify, rawAsk;
    Pinned bufNotify, bufAsk;
    int bufVolume = -1;
    bool canPlay = true;

    public event Action<char> Played;
    public event Action Blinked;
    public Func<bool> Minimized;
    public Func<bool> Foreground;

    public Tag Tags { get { return tags; } }
    public int Volume { get { return volume; } }

    public Sound(Loop loop, Journal log, Ask ask, Commands cmds, Settings ini, bool interactive)
    {
      this.loop = loop; this.log = log; this.ini = ini; native = interactive && Environment.OSVersion.Platform == PlatformID.Win32NT;
      rawNotify = Resource("TcpWire.notify.wav");
      rawAsk = Resource("TcpWire.ask.wav");
      if (native)
      {
        Minimized = delegate { IntPtr w = Win.Console(); return w != IntPtr.Zero && Win.IsIconic(w); };
        Foreground = delegate { IntPtr w = Win.Console(); return w != IntPtr.Zero && Win.GetForegroundWindow() == w; };
      }
      else { Minimized = delegate { return false; }; Foreground = delegate { return false; }; }

      log.Added += OnLine;
      ask.Asked += OnAsk;
      ini.Key("sound", delegate { return tags == Defaults && volume == DefaultVolume ? "" : Canon(tags, volume); }, delegate(string v)
      {
        Tag t; int vol;
        string err = Parse(Commands.Words(v), out t, out vol);
        if (err != null) { log.PrintErr("tcpwire.ini: sound=" + v + ": " + err + " — звук по умолчанию"); return; }
        tags = t; volume = vol;
      });
      cmds.Add("sound", CmdFlags.LocalOnly, CmdSound);
      cmds.Add("stop sound", CmdFlags.LocalOnly, delegate(CmdCall c) { Set(c, Tag.None, volume); });
      loop.Add(this);
    }

    static byte[] Resource(string name)
    {
      try
      {
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
        {
          if (s == null) return null;
          MemoryStream m = new MemoryStream();
          s.CopyTo(m);
          return m.ToArray();
        }
      }
      catch { return null; }
    }

    void OnLine(Line l)
    {
      if (!l.Head || l.By == 0 || l.Sep != '>' || l.Col != 'c') return;
      Blink();
      if ((tags & Tag.Notify) != 0) Want('n');
    }

    void OnAsk()
    {
      Blink();
      if ((tags & Tag.Question) != 0) Want('q');
    }

    void Want(char k)
    {
      long now = loop.Now;
      if (now - lastAt >= Gap) { Play(k, now); return; }
      if (k == 'q' && last == 'n') askWaits = true;
    }

    void Play(char k, long now)
    {
      if ((tags & Tag.SilentMinimized) != 0 && Minimized()) return;
      if ((tags & Tag.SilentActive) != 0 && Foreground()) return;
      lastAt = now; last = k; askWaits = false;
      if (native) PlayNative(k);
      Action<char> a = Played;
      if (a != null) a(k);
    }

    void Blink()
    {
      if ((tags & Tag.Blink) == 0 || Foreground()) return;
      if (native) { IntPtr w = Win.Console(); if (w != IntPtr.Zero) Win.Flash(w); }
      Action a = Blinked;
      if (a != null) a();
    }

    public void Tick(long now)
    {
      if (askWaits && now - lastAt >= Gap)
      {
        askWaits = false;
        if ((tags & Tag.Question) != 0) Play('q', now);
      }
    }

    void CmdSound(CmdCall c)
    {
      if (c.Args.Length == 0) { c.Note(Describe()); return; }
      Tag t; int v;
      string err = Parse(c.Args, out t, out v);
      if (err != null) { c.NoteErr("sound: " + err); return; }
      Set(c, t, v);
    }

    void Set(CmdCall c, Tag t, int v)
    {
      tags = t; volume = v;
      ini.Dirty();
      c.Note(Describe());
    }

    public string Parse(string[] words, out Tag t, out int v)
    {
      t = tags; v = volume;
      Tag named = Tag.None;
      bool anyTag = false, off = false;
      int num = -1;
      foreach (string w in words)
      {
        string x = w.ToLowerInvariant();
        if (x.Length == 1 && x[0] >= '0' && x[0] <= '9')
        {
          if (num >= 0) return "громкость — одно число (0–9)";
          num = x[0] - '0';
          if (num == 0) { off = true; anyTag = true; }
          continue;
        }
        if (x == "off") { off = true; anyTag = true; continue; }
        int i = Array.IndexOf(TagNames, x);
        if (i < 0) return "«" + w + "» — не тег; можно: notify, question, blink, silentminimized, silentactive, off, громкость 0–9";
        named |= (Tag)(1 << i);
        anyTag = true;
      }
      if (off && (named & Sounds) != 0) return "off (или 0) и notify или question вместе — что-то одно";
      if (anyTag) t = named;
      if (num >= 1) v = num;
      return null;
    }

    public static string Canon(Tag t, int v)
    {
      List<string> w = new List<string>();
      if ((t & Sounds) == 0) w.Add("off");
      for (int i = 0; i < TagNames.Length; i++) if ((t & (Tag)(1 << i)) != 0) w.Add(TagNames[i]);
      w.Add(v.ToString());
      return string.Join(" ", w.ToArray());
    }

    string Describe()
    {
      StringBuilder sb = new StringBuilder("звук: ");
      bool n = (tags & Tag.Notify) != 0, q = (tags & Tag.Question) != 0;
      if (n || q) sb.Append(n && q ? "реплики и вопросы" : n ? "только реплики" : "только вопросы").Append(", громкость ").Append(volume);
      else sb.Append("нет");
      if ((tags & Tag.SilentMinimized) != 0 && (n || q)) sb.Append("; свёрнуто — без звука");
      if ((tags & Tag.SilentActive) != 0 && (n || q)) sb.Append("; окно выбрано — без звука");
      sb.Append((tags & Tag.Blink) != 0 ? "; мигает в панели задач" : "; не мигает");
      sb.Append(" (sound ").Append(Canon(tags, volume)).Append(")");
      return sb.ToString();
    }

    sealed class Pinned
    {
      public byte[] Data; public GCHandle H;
      public Pinned(byte[] d) { Data = d; H = GCHandle.Alloc(d, GCHandleType.Pinned); }
      public IntPtr Ptr { get { return H.AddrOfPinnedObject(); } }
      public void Free() { if (H.IsAllocated) H.Free(); }
    }

    void PlayNative(char k)
    {
      try
      {
        if (!canPlay) return;
        if (bufVolume != volume) Rebuild();
        Pinned b = k == 'q' ? bufAsk : bufNotify;
        if (b != null) Win.PlaySound(b.Ptr, IntPtr.Zero, Win.SndMemory | Win.SndAsync | Win.SndNoDefault);
      }
      catch { canPlay = false; }
    }

    void Rebuild()
    {
      if (!canPlay) return;
      Win.PlaySound(IntPtr.Zero, IntPtr.Zero, 0);
      if (bufNotify != null) bufNotify.Free();
      if (bufAsk != null) bufAsk.Free();
      bufNotify = rawNotify != null ? new Pinned(Scale(rawNotify, volume)) : null;
      bufAsk = rawAsk != null ? new Pinned(Scale(rawAsk, volume)) : null;
      bufVolume = volume;
    }

    public static double Gain(int v) { return Math.Pow(10, (Math.Max(1, Math.Min(9, v)) - 9) * 2.5 / 20); }

    public static byte[] Scale(byte[] wav, int v)
    {
      byte[] r = (byte[])wav.Clone();
      if (wav.Length < 12 || Encoding.ASCII.GetString(wav, 0, 4) != "RIFF" || Encoding.ASCII.GetString(wav, 8, 4) != "WAVE") return r;
      int fmt = 0, bits = 0, at = 12;
      double g = Gain(v);
      while (at + 8 <= wav.Length)
      {
        string id = Encoding.ASCII.GetString(wav, at, 4);
        int len = BitConverter.ToInt32(wav, at + 4), d = at + 8;
        if (len < 0 || d + len > wav.Length) len = wav.Length - d;
        if (id == "fmt " && len >= 16) { fmt = BitConverter.ToUInt16(wav, d); bits = BitConverter.ToUInt16(wav, d + 14); }
        else if (id == "data" && fmt == 1)
        {
          if (bits == 16)
            for (int i = d; i + 1 < d + len; i += 2)
            {
              int s = (int)Math.Round((short)(wav[i] | wav[i + 1] << 8) * g);
              s = Math.Max(-32768, Math.Min(32767, s));
              r[i] = (byte)s; r[i + 1] = (byte)(s >> 8);
            }
          else if (bits == 8)
            for (int i = d; i < d + len; i++) r[i] = (byte)Math.Max(0, Math.Min(255, (int)Math.Round((wav[i] - 128) * g) + 128));
        }
        at = d + len + (len & 1);
      }
      return r;
    }

    public void Status(Action<string> say) { }

    public void Shutdown()
    {
      if (!native || !canPlay) return;
      try { Win.PlaySound(IntPtr.Zero, IntPtr.Zero, 0); } catch { }
      if (bufNotify != null) bufNotify.Free();
      if (bufAsk != null) bufAsk.Free();
    }

    static class Win
    {
      public const uint SndAsync = 0x0001, SndNoDefault = 0x0002, SndMemory = 0x0004;
      const uint FlashTray = 0x2, FlashUntilFront = 0xC;

      [DllImport("winmm.dll")] public static extern bool PlaySound(IntPtr sound, IntPtr hmod, uint flags);
      [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
      [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr w);
      [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
      [DllImport("user32.dll")] static extern bool FlashWindowEx(ref FlashInfo f);

      [StructLayout(LayoutKind.Sequential)]
      struct FlashInfo { public uint Size; public IntPtr Window; public uint Flags, Count, Timeout; }

      public static IntPtr Console() { try { return GetConsoleWindow(); } catch { return IntPtr.Zero; } }

      public static void Flash(IntPtr w)
      {
        try
        {
          FlashInfo f = new FlashInfo();
          f.Size = (uint)Marshal.SizeOf(typeof(FlashInfo)); f.Window = w; f.Flags = FlashTray | FlashUntilFront;
          FlashWindowEx(ref f);
        }
        catch { }
      }
    }
  }
}
