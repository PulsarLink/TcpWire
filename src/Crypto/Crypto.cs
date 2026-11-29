using System;
using System.Security.Cryptography;
using System.Text;

namespace TcpWire
{
  public static partial class Crypto
  {
    const int KeyIters = 100000;

    static readonly RandomNumberGenerator rng = RandomNumberGenerator.Create();

    public static byte[] Random(int n)
    {
      byte[] b = new byte[n];
      lock (rng) rng.GetBytes(b);
      return b;
    }

    public static byte[] NetKey(string k)
    {
      byte[] salt = Encoding.ASCII.GetBytes("TcpWire key v4....");
      for (int i = 1; i <= 4; i++) salt[salt.Length - i] = (byte)(i == 1 ? 1 : 0);
      using (HMACSHA256 h = new HMACSHA256(Encoding.UTF8.GetBytes("TcpWire:" + k)))
      {
        byte[] u = h.ComputeHash(salt), r = (byte[])u.Clone();
        for (int i = 1; i < KeyIters; i++)
        {
          u = h.ComputeHash(u);
          for (int j = 0; j < 32; j++) r[j] ^= u[j];
        }
        return r;
      }
    }

    public static byte[] Mac(byte[] key, byte[] data)
    {
      using (HMACSHA256 h = new HMACSHA256(key)) return h.ComputeHash(data);
    }

    public static byte[] Hash(byte[] data)
    {
      using (SHA256 h = SHA256.Create()) return h.ComputeHash(data);
    }

    public static bool Same(byte[] a, int ao, byte[] b, int bo, int n)
    {
      if (a == null || b == null || ao + n > a.Length || bo + n > b.Length) return false;
      int d = 0;
      for (int i = 0; i < n; i++) d |= a[ao + i] ^ b[bo + i];
      return d == 0;
    }

    static void W64(byte[] b, int o, ulong v) { for (int i = 7; i >= 0; i--) { b[o + i] = (byte)v; v >>= 8; } }
    static ulong R64(byte[] b, int o) { ulong v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | b[o + i]; return v; }
    static void W32(byte[] b, int o, uint v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }

    static byte[] Join(params byte[][] parts)
    {
      int n = 0;
      foreach (byte[] p in parts) n += p.Length;
      byte[] r = new byte[n];
      int at = 0;
      foreach (byte[] p in parts) { Buffer.BlockCopy(p, 0, r, at, p.Length); at += p.Length; }
      return r;
    }

    static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s); }

    sealed class Ctr
    {
      readonly ICryptoTransform ecb;
      readonly HMACSHA256 mac;
      byte[] blk = new byte[2048], ks = new byte[2048], sc = new byte[2048];

      public Ctr(byte[] encKey, byte[] macKey)
      {
        Aes a = Aes.Create();
        a.Mode = CipherMode.ECB; a.Padding = PaddingMode.None; a.Key = encKey;
        ecb = a.CreateEncryptor();
        mac = new HMACSHA256(macKey);
      }

      public void Xor(ulong n, byte[] b, int off, int len)
      {
        int need = (len + 15) / 16 * 16;
        if (need == 0) return;
        if (blk.Length < need) { blk = new byte[need + 1024]; ks = new byte[need + 1024]; }
        for (int i = 0; i < need; i += 16) { W64(blk, i, n); W32(blk, i + 8, (uint)(i >> 4)); W32(blk, i + 12, 0); }
        ecb.TransformBlock(blk, 0, need, ks, 0);
        for (int i = 0; i < len; i++) b[off + i] ^= ks[i];
      }

      public byte[] Tag(ulong n, byte[] head, int ho, int hn, byte[] c, int co, int len)
      {
        if (sc.Length < 8 + hn + len) sc = new byte[8 + hn + len + 1024];
        W64(sc, 0, n);
        if (hn > 0) Buffer.BlockCopy(head, ho, sc, 8, hn);
        Buffer.BlockCopy(c, co, sc, 8 + hn, len);
        return mac.ComputeHash(sc, 0, 8 + hn + len);
      }
    }

    public sealed class Line
    {
      readonly Ctr c;
      ulong n;

      public Line(byte[] encKey, byte[] macKey) { c = new Ctr(encKey, macKey); }

      public int Seal(byte[] f, byte[] dst, int at)
      {
        int body = f.Length - 2;
        dst[at] = (byte)((body + 16) >> 8); dst[at + 1] = (byte)(body + 16);
        Buffer.BlockCopy(f, 2, dst, at + 2, body);
        c.Xor(n, dst, at + 2, body);
        Buffer.BlockCopy(c.Tag(n, dst, at, 2, dst, at + 2, body), 0, dst, at + 2 + body, 16);
        n++;
        return body + 18;
      }

      public bool Open(byte[] hdr, byte[] body, byte[] tag)
      {
        if (!Same(c.Tag(n, hdr, 0, 2, body, 0, body.Length), 0, tag, 0, 16)) return false;
        c.Xor(n, body, 0, body.Length);
        n++;
        return true;
      }
    }

    public sealed class Packet
    {
      public const int Overhead = 8 + 16;
      readonly Ctr c;

      public Packet(byte[] encKey, byte[] macKey) { c = new Ctr(encKey, macKey); }

      public byte[] Seal(byte[] head, ulong n, byte[] m, int off, int len)
      {
        int hn = head.Length;
        byte[] b = new byte[hn + 8 + len + 16];
        Buffer.BlockCopy(head, 0, b, 0, hn);
        W64(b, hn, n);
        Buffer.BlockCopy(m, off, b, hn + 8, len);
        c.Xor(n, b, hn + 8, len);
        Buffer.BlockCopy(c.Tag(n, b, 0, hn, b, hn + 8, len), 0, b, hn + 8 + len, 16);
        return b;
      }

      public byte[] Open(byte[] b, int hn, out ulong n)
      {
        n = 0;
        if (b == null || b.Length < hn + Overhead) return null;
        int len = b.Length - hn - Overhead;
        ulong k = R64(b, hn);
        if (k == 0 || !Same(c.Tag(k, b, 0, hn, b, hn + 8, len), 0, b, hn + 8 + len, 16)) return null;
        byte[] m = new byte[len];
        Buffer.BlockCopy(b, hn + 8, m, 0, len);
        c.Xor(k, m, 0, len);
        n = k;
        return m;
      }
    }
  }
}
