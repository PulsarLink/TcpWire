using System;
using System.Security.Cryptography;
using System.Text;

namespace TcpWire
{
  public static partial class Crypto
  {
    public sealed class Identity
    {
      readonly RSACryptoServiceProvider rsa;
      public readonly string Public;
      public readonly string Pid;

      Identity(RSACryptoServiceProvider r)
      {
        rsa = r;
        RSAParameters p = r.ExportParameters(false);
        if (p.Exponent.Length != 3 || p.Exponent[0] != 1 || p.Exponent[1] != 0 || p.Exponent[2] != 1 || p.Modulus.Length != 256)
          throw new CryptographicException("ключ пира: нужен RSA-2048 с показателем 65537");
        Public = Convert.ToBase64String(p.Modulus);
        Pid = PidOf(Public);
      }

      static RSACryptoServiceProvider Fresh()
      {
        CspParameters cp = new CspParameters();
        cp.Flags = CspProviderFlags.CreateEphemeralKey;
        try { return new RSACryptoServiceProvider(2048, cp); }
        catch { return new RSACryptoServiceProvider(2048); }
      }

      public static Identity New()
      {
        RSACryptoServiceProvider r = Fresh();
        r.PersistKeyInCsp = false;
        r.ExportParameters(true);
        return new Identity(r);
      }

      public static Identity FromText(string s)
      {
        RSACryptoServiceProvider r = Fresh();
        r.PersistKeyInCsp = false;
        r.ImportCspBlob(Convert.FromBase64String(s.Trim()));
        if (r.PublicOnly) throw new CryptographicException("ключ пира: в тексте нет закрытой части");
        return new Identity(r);
      }

      public string ToText() { return Convert.ToBase64String(rsa.ExportCspBlob(true)); }

      public byte[] Sign(byte[] what) { return rsa.SignData(what, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); }

      public static bool Check(string pub, byte[] what, byte[] sig)
      {
        if (sig == null || sig.Length != 256) return false;
        try { using (RSACryptoServiceProvider r = PublicRsa(pub)) return r.VerifyData(what, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); }
        catch { return false; }
      }

      static RSACryptoServiceProvider PublicRsa(string pub)
      {
        byte[] m = Convert.FromBase64String(pub);
        if (m.Length != 256) throw new CryptographicException("не ключ пира");
        RSAParameters p = new RSAParameters();
        p.Modulus = m; p.Exponent = new byte[] { 1, 0, 1 };
        RSACryptoServiceProvider r = Fresh();
        r.PersistKeyInCsp = false;
        r.ImportParameters(p);
        return r;
      }

      public static string PidOf(string pub)
      {
        byte[] m;
        try { m = Convert.FromBase64String(pub ?? ""); } catch { return null; }
        if (m.Length != 256) return null;
        byte[] h = Hash(Join(Utf8("TcpWire pid\t"), m));
        return BitConverter.ToString(h, 0, 8).Replace("-", "").ToLowerInvariant();
      }
    }

    public sealed class Pair
    {
      const byte Ver = 2;
      const int Body = 1 + 8 + 8 + 8 + X25519.Size;
      public const int HelloSize = Body + 256;
      const int Window = 65536;

      readonly Identity me;
      readonly string hisPub;
      readonly byte[] myId, hisId, mySecret = X25519.NewSecret(), mySess = Random(8);
      readonly bool low;
      byte[] myEph, hello, hisEph, hisSess, shared;
      Ctr tx, rx;
      ulong sent;
      ulong high;
      readonly bool[] seen = new bool[Window];

      public readonly string His;

      public Pair(Identity me, string hisPublic)
      {
        this.me = me; hisPub = hisPublic;
        His = Identity.PidOf(hisPublic);
        if (His == null) throw new ArgumentException("не ключ пира");
        myId = IdBytes(me.Pid); hisId = IdBytes(His);
        low = string.CompareOrdinal(me.Pid, His) < 0;
      }

      static byte[] IdBytes(string pid)
      {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = Convert.ToByte(pid.Substring(2 * i, 2), 16);
        return b;
      }

      public bool Ready { get { return tx != null; } }

      byte[] MyEph { get { if (myEph == null) myEph = X25519.Public(mySecret); return myEph; } }

      public byte[] Hello
      {
        get
        {
          if (hello != null) return hello;
          byte[] h = new byte[HelloSize];
          h[0] = Ver;
          Buffer.BlockCopy(myId, 0, h, 1, 8); Buffer.BlockCopy(hisId, 0, h, 9, 8); Buffer.BlockCopy(mySess, 0, h, 17, 8);
          Buffer.BlockCopy(MyEph, 0, h, 25, X25519.Size);
          byte[] body = new byte[Body];
          Buffer.BlockCopy(h, 0, body, 0, Body);
          Buffer.BlockCopy(me.Sign(Join(Utf8("TcpWire pair\t"), body)), 0, h, Body, 256);
          hello = h;
          return h;
        }
      }

      public int Take(byte[] h)
      {
        if (h == null || h.Length != HelloSize || h[0] != Ver) return -1;
        if (!Same(h, 1, hisId, 0, 8) || !Same(h, 9, myId, 0, 8)) return -1;
        byte[] body = new byte[Body];
        Buffer.BlockCopy(h, 0, body, 0, Body);
        byte[] sig = new byte[256];
        Buffer.BlockCopy(h, Body, sig, 0, 256);
        if (!Identity.Check(hisPub, Join(Utf8("TcpWire pair\t"), body), sig)) return -1;
        if (hisSess != null && Same(h, 17, hisSess, 0, 8) && Ready) return 0;
        byte[] eph = new byte[X25519.Size];
        Buffer.BlockCopy(h, 25, eph, 0, X25519.Size);
        byte[] sh = X25519.Shared(mySecret, eph);
        if (sh == null) return -1;
        hisEph = eph; shared = sh;
        hisSess = new byte[8];
        Buffer.BlockCopy(h, 17, hisSess, 0, 8);
        Derive();
        return 1;
      }

      void Derive()
      {
        byte[] a = low ? Join(myId, mySess, MyEph) : Join(hisId, hisSess, hisEph);
        byte[] b = low ? Join(hisId, hisSess, hisEph) : Join(myId, mySess, MyEph);
        byte[] k = Hash(Join(Utf8("TcpWire pair key\t"), a, b, shared));
        byte[] eAB = Mac(k, Utf8("enc a>b")), mAB = Mac(k, Utf8("mac a>b")), eBA = Mac(k, Utf8("enc b>a")), mBA = Mac(k, Utf8("mac b>a"));
        tx = low ? new Ctr(eAB, mAB) : new Ctr(eBA, mBA);
        rx = low ? new Ctr(eBA, mBA) : new Ctr(eAB, mAB);
        sent = 0; high = 0;
        Array.Clear(seen, 0, seen.Length);
      }

      public byte[] Seal(byte[] m, int off, int len)
      {
        if (!Ready) throw new InvalidOperationException("канал ещё не готов");
        ulong n = ++sent;
        byte[] b = new byte[8 + len + 16];
        W64(b, 0, n);
        Buffer.BlockCopy(m, off, b, 8, len);
        tx.Xor(n, b, 8, len);
        Buffer.BlockCopy(tx.Tag(n, null, 0, 0, b, 8, len), 0, b, 8 + len, 16);
        return b;
      }

      public byte[] Open(byte[] b, int off, int len, out bool repeat)
      {
        repeat = false;
        if (!Ready || len < 24) return null;
        ulong n = R64(b, off);
        int body = len - 24;
        if (n == 0 || !Same(rx.Tag(n, null, 0, 0, b, off + 8, body), 0, b, off + 8 + body, 16)) return null;
        if (!Accept(n)) { repeat = true; return null; }
        byte[] m = new byte[body];
        Buffer.BlockCopy(b, off + 8, m, 0, body);
        rx.Xor(n, m, 0, body);
        return m;
      }

      bool Accept(ulong n)
      {
        if (n > high)
        {
          if (n - high >= Window) Array.Clear(seen, 0, Window);
          else for (ulong i = high + 1; i < n; i++) seen[i % Window] = false;
          seen[n % Window] = true;
          high = n;
          return true;
        }
        if (high - n >= Window || seen[n % Window]) return false;
        seen[n % Window] = true;
        return true;
      }
    }
  }
}
