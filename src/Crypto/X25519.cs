using System;

namespace TcpWire
{
  public static partial class Crypto
  {
    public static class X25519
    {
      public const int Size = 32;
      static readonly long[] K121665 = { 0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
      static readonly byte[] Nine = Base();

      static byte[] Base() { byte[] b = new byte[32]; b[0] = 9; return b; }

      public static byte[] NewSecret() { return Random(Size); }

      public static byte[] Public(byte[] secret) { return Mult(secret, Nine); }

      public static byte[] Shared(byte[] secret, byte[] hisPublic)
      {
        if (secret == null || secret.Length != Size || hisPublic == null || hisPublic.Length != Size) return null;
        byte[] s = Mult(secret, hisPublic);
        int or = 0;
        for (int i = 0; i < Size; i++) or |= s[i];
        return or == 0 ? null : s;
      }

      public static byte[] Mult(byte[] n, byte[] p)
      {
        if (n == null || n.Length != Size || p == null || p.Length != Size) throw new ArgumentException("X25519: нужно 32 байта");
        byte[] z = new byte[32];
        Buffer.BlockCopy(n, 0, z, 0, 32);
        z[31] = (byte)((n[31] & 127) | 64);
        z[0] &= 248;
        long[] x = Unpack(p);
        long[] a = new long[16], b = new long[16], c = new long[16], d = new long[16], e = new long[16], f = new long[16];
        Array.Copy(x, b, 16);
        a[0] = 1; d[0] = 1;
        for (int i = 254; i >= 0; i--)
        {
          long r = (z[i >> 3] >> (i & 7)) & 1;
          Sel(a, b, r); Sel(c, d, r);
          Add(e, a, c); Sub(a, a, c); Add(c, b, d); Sub(b, b, d);
          Mul(d, e, e); Mul(f, a, a); Mul(a, c, a); Mul(c, b, e);
          Add(e, a, c); Sub(a, a, c); Mul(b, a, a); Sub(c, d, f);
          Mul(a, c, K121665); Add(a, a, d); Mul(c, c, a); Mul(a, d, f);
          Mul(d, b, x); Mul(b, e, e);
          Sel(a, b, r); Sel(c, d, r);
        }
        Inv(c, c);
        Mul(a, a, c);
        return Pack(a);
      }

      static long[] Unpack(byte[] n)
      {
        long[] o = new long[16];
        for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((long)n[2 * i + 1] << 8);
        o[15] &= 0x7fff;
        return o;
      }

      static byte[] Pack(long[] n)
      {
        long[] t = new long[16], m = new long[16];
        Array.Copy(n, t, 16);
        Carry(t); Carry(t); Carry(t);
        for (int j = 0; j < 2; j++)
        {
          m[0] = t[0] - 0xffed;
          for (int i = 1; i < 15; i++)
          {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
          }
          m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
          long bit = (m[15] >> 16) & 1;
          m[14] &= 0xffff;
          Sel(t, m, 1 - bit);
        }
        byte[] o = new byte[32];
        for (int i = 0; i < 16; i++) { o[2 * i] = (byte)(t[i] & 0xff); o[2 * i + 1] = (byte)(t[i] >> 8); }
        return o;
      }

      static void Carry(long[] o)
      {
        for (int i = 0; i < 16; i++)
        {
          o[i] += 1L << 16;
          long c = o[i] >> 16;
          if (i < 15) o[i + 1] += c - 1;
          else o[0] += 38 * (c - 1);
          o[i] -= c << 16;
        }
      }

      static void Sel(long[] p, long[] q, long b)
      {
        long c = ~(b - 1);
        for (int i = 0; i < 16; i++)
        {
          long t = c & (p[i] ^ q[i]);
          p[i] ^= t; q[i] ^= t;
        }
      }

      static void Add(long[] o, long[] a, long[] b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
      static void Sub(long[] o, long[] a, long[] b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

      static void Mul(long[] o, long[] a, long[] b)
      {
        long[] t = new long[31];
        for (int i = 0; i < 16; i++)
          for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
        for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
        Array.Copy(t, o, 16);
        Carry(o); Carry(o);
      }

      static void Inv(long[] o, long[] i)
      {
        long[] c = new long[16];
        Array.Copy(i, c, 16);
        for (int a = 253; a >= 0; a--)
        {
          Mul(c, c, c);
          if (a != 2 && a != 4) Mul(c, c, i);
        }
        Array.Copy(c, o, 16);
      }
    }
  }
}
