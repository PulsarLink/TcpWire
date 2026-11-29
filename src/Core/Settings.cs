using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace TcpWire
{
  public sealed class Settings : IModule
  {
    sealed class KeyDef { public string Name; public Func<string> Get; public Action<string> Set; public bool Secret; }

    const string SealPrefix = "dpapi:";
    readonly Loop loop;
    readonly Jobs jobs;
    readonly Journal log;
    readonly List<KeyDef> keys = new List<KeyDef>();
    readonly Dictionary<string, KeyValuePair<string, string>> sealedCache = new Dictionary<string, KeyValuePair<string, string>>();
    bool dirty, saving = true;
    long lastSave = -100000;

    public readonly string Path;

    public Settings(Loop loop, Jobs jobs, Journal log, string path)
    {
      this.loop = loop; this.jobs = jobs; this.log = log; Path = path;
      loop.Add(this);
      loop.Stopping += delegate { if (saving) Save(true); saving = false; };
    }

    public void Key(string name, Func<string> get, Action<string> set) { Key(name, get, set, false); }

    public void Key(string name, Func<string> get, Action<string> set, bool secret)
    {
      string n = name.ToLowerInvariant();
      if (Find(n) != null) throw new ArgumentException("ключ уже есть: " + name);
      KeyDef d = new KeyDef();
      d.Name = n; d.Get = get; d.Set = set; d.Secret = secret;
      keys.Add(d);
    }

    public void Dirty() { dirty = true; }

    KeyDef Find(string name)
    {
      foreach (KeyDef d in keys) if (d.Name == name) return d;
      return null;
    }

    public List<string> Load()
    {
      List<string> startup = new List<string>();
      if (!File.Exists(Path)) return startup;
      bool main = true, inStartup = false;
      string[] raw;
      try { raw = File.ReadAllLines(Path, Encoding.UTF8); }
      catch (Exception ex) { log.PrintErr("tcpwire.ini не прочитался: " + ex.Message); return startup; }
      foreach (string r in raw)
      {
        string l = r.Trim();
        if (l.Length == 0 || l[0] == ';' || l[0] == '#') continue;
        if (l[0] == '[') { main = false; inStartup = l.ToLowerInvariant() == "[startup]"; continue; }
        if (inStartup) { startup.Add(l); continue; }
        if (!main) continue;
        int i = l.IndexOf('=');
        if (i <= 0) continue;
        string k = l.Substring(0, i).Trim().ToLowerInvariant(), v = l.Substring(i + 1).Trim();
        KeyDef d = Find(k);
        if (d == null || v.Length == 0) continue;
        if (d.Secret)
        {
          string plain;
          if (!Unseal(v, out plain))
          {
            log.PrintErr("tcpwire.ini: «" + k + "» не расшифровался — файл с другого компьютера или от другого пользователя Windows; задайте значение заново");
            continue;
          }
          if (IsWindows && !v.StartsWith(SealPrefix)) dirty = true;
          v = plain;
        }
        try { d.Set(v); } catch (Exception ex) { log.PrintErr("tcpwire.ini: " + k + ": " + ex.Message); }
      }
      return startup;
    }

    void Save(bool now)
    {
      dirty = false; lastSave = loop.Now;
      List<KeyValuePair<string, string>> vals = new List<KeyValuePair<string, string>>();
      foreach (KeyDef d in keys)
      {
        string v = "";
        try { v = d.Get() ?? ""; } catch (Exception ex) { log.PrintErr("tcpwire.ini: " + d.Name + ": " + ex.Message); continue; }
        if (d.Secret && v.Length > 0)
        {
          try { v = Seal(d.Name, v); }
          catch (Exception ex) { log.PrintErr("tcpwire.ini: «" + d.Name + "» не записан — не удалось защитить (" + ex.Message + ")"); continue; }
        }
        vals.Add(new KeyValuePair<string, string>(d.Name, v));
      }
      string path = Path;
      if (now) { try { Write(path, vals); } catch { } return; }
      jobs.InOrder<int>(delegate { Write(path, vals); return 0; }, delegate(int r, Exception e)
      {
        if (e != null) log.PrintErr("tcpwire.ini не записался: " + e.Message);
      });
    }

    static void Write(string path, List<KeyValuePair<string, string>> vals)
    {
      HashSet<string> known = new HashSet<string>();
      foreach (KeyValuePair<string, string> kv in vals) known.Add(kv.Key);
      List<string> old = File.Exists(path) ? new List<string>(File.ReadAllLines(path, Encoding.UTF8)) : new List<string>();
      List<string> lines = new List<string>();
      int i = 0;
      for (; i < old.Count && !old[i].Trim().StartsWith("["); i++)
      {
        string l = old[i].Trim();
        int eq = l.IndexOf('=');
        string k = eq > 0 && l[0] != ';' && l[0] != '#' ? l.Substring(0, eq).Trim().ToLowerInvariant() : null;
        if (k != null && known.Contains(k)) continue;
        if (l.Length == 0 && i + 1 < old.Count && old[i + 1].Trim().StartsWith("[")) continue;
        lines.Add(old[i]);
      }
      foreach (KeyValuePair<string, string> kv in vals) if (kv.Value.Length > 0) lines.Add(kv.Key + "=" + kv.Value);
      if (i < old.Count) lines.Add("");
      for (; i < old.Count; i++) lines.Add(old[i]);
      bool same = lines.Count == old.Count;
      for (int j = 0; same && j < lines.Count; j++) same = lines[j] == old[j];
      if (!same) File.WriteAllLines(path, lines.ToArray(), new UTF8Encoding(false));
    }

    public void Tick(long now)
    {
      if (dirty && saving && now - lastSave >= 1000) Save(false);
    }

    public void Status(Action<string> say) { }
    public void Shutdown() { }

    static bool IsWindows { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

    string Seal(string name, string plain)
    {
      if (!IsWindows) return plain;
      KeyValuePair<string, string> c;
      if (sealedCache.TryGetValue(name, out c) && c.Key == plain) return c.Value;
      string s = SealPrefix + Convert.ToBase64String(Dpapi(Encoding.UTF8.GetBytes(plain), true));
      sealedCache[name] = new KeyValuePair<string, string>(plain, s);
      return s;
    }

    bool Unseal(string v, out string plain)
    {
      plain = v;
      if (!v.StartsWith(SealPrefix)) return true;
      if (!IsWindows) return false;
      try
      {
        plain = Encoding.UTF8.GetString(Dpapi(Convert.FromBase64String(v.Substring(SealPrefix.Length)), false));
        return true;
      }
      catch { return false; }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Blob { public int Size; public IntPtr Data; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool CryptProtectData(ref Blob input, string desc, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref Blob output);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern bool CryptUnprotectData(ref Blob input, IntPtr desc, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, ref Blob output);

    [DllImport("kernel32.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern IntPtr LocalFree(IntPtr p);

    const int UiForbidden = 1;

    static byte[] Dpapi(byte[] data, bool protect)
    {
      Blob i = new Blob(), o = new Blob();
      GCHandle h = GCHandle.Alloc(data, GCHandleType.Pinned);
      try
      {
        i.Size = data.Length; i.Data = h.AddrOfPinnedObject();
        bool ok = protect
          ? CryptProtectData(ref i, "TcpWire", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, ref o)
          : CryptUnprotectData(ref i, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, ref o);
        if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
        byte[] r = new byte[o.Size];
        Marshal.Copy(o.Data, r, 0, o.Size);
        return r;
      }
      finally
      {
        h.Free();
        if (o.Data != IntPtr.Zero) LocalFree(o.Data);
      }
    }
  }
}
