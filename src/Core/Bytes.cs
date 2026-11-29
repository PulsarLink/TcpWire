using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace TcpWire
{
  public static class Bytes
  {
    public static void W16(byte[] b, int o, int v) { b[o] = (byte)(v >> 8); b[o + 1] = (byte)v; }
    public static void W32(byte[] b, int o, uint v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }
    public static void W64(byte[] b, int o, ulong v) { W32(b, o, (uint)(v >> 32)); W32(b, o + 4, (uint)v); }
    public static int R16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }
    public static uint R32(byte[] b, int o) { return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3]; }
    public static ulong R64(byte[] b, int o) { return ((ulong)R32(b, o) << 32) | R32(b, o + 4); }

    public static byte[] Random(int n)
    {
      byte[] b = new byte[n];
      using (RNGCryptoServiceProvider r = new RNGCryptoServiceProvider()) r.GetBytes(b);
      return b;
    }

    public static uint IpU(IPAddress a) { return R32(a.GetAddressBytes(), 0); }
    public static IPAddress UIp(uint v) { return new IPAddress(new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v }); }
    public static string IpS(uint v) { return UIp(v).ToString(); }
    public static uint Mask(int len) { return len == 0 ? 0u : 0xFFFFFFFFu << (32 - len); }

    public static bool IsPrivate(uint a) { return (a >> 24) == 10 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8; }
    public static bool IsLocalNet(uint a) { return IsPrivate(a) || (a >> 22) == 0x191 || (a >> 16) == 0xA9FE; }
    public static bool IsUnicast(uint a) { uint b0 = a >> 24; return b0 != 0 && b0 != 127 && b0 < 224; }

    public static bool ParseIp4(string s, out uint ip)
    {
      ip = 0;
      IPAddress a;
      if (s == null || s.Split('.').Length != 4 || !IPAddress.TryParse(s, out a) || a.AddressFamily != AddressFamily.InterNetwork) return false;
      ip = IpU(a);
      return true;
    }

    public static bool ParseCidr(string s, int defLen, out uint net, out int len)
    {
      net = 0; len = defLen;
      if (s == null) return false;
      string ip = s;
      int i = s.IndexOf('/');
      if (i >= 0)
      {
        ip = s.Substring(0, i);
        if (!int.TryParse(s.Substring(i + 1), out len) || len < 0 || len > 32) return false;
      }
      uint a;
      if (!ParseIp4(ip, out a)) return false;
      net = a & Mask(len);
      return true;
    }

    public static bool ParsePorts(string s, out int a, out int b)
    {
      a = b = 0;
      if (s == null) return false;
      string[] p = s.Split('-');
      if (p.Length == 1) { if (!int.TryParse(p[0], out a)) return false; b = a; }
      else if (p.Length == 2) { if (!int.TryParse(p[0], out a) || !int.TryParse(p[1], out b)) return false; }
      else return false;
      return a >= 1 && b <= 65535 && a <= b;
    }

    public static string PortRanges(IEnumerable<int> ports)
    {
      List<int> l = new List<int>(ports);
      l.Sort();
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < l.Count; i++)
      {
        int j = i;
        while (j + 1 < l.Count && l[j + 1] == l[j] + 1) j++;
        if (sb.Length > 0) sb.Append(", ");
        sb.Append(l[i]);
        if (j > i) sb.Append('-').Append(l[j]);
        i = j;
      }
      return sb.Length == 0 ? "нет" : sb.ToString();
    }

    public static ushort Csum(byte[] b, int off, int len, uint sum)
    {
      int i = off, end = off + len;
      while (i + 1 < end) { sum += (uint)((b[i] << 8) | b[i + 1]); i += 2; }
      if (i < end) sum += (uint)(b[i] << 8);
      while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
      return (ushort)~sum;
    }

    public static int IpLen(byte[] p, int off, int len)
    {
      if (len < 20 || (p[off] >> 4) != 4) return -1;
      int ihl = (p[off] & 15) * 4, tot = R16(p, off + 2);
      return ihl >= 20 && tot >= ihl && tot <= len ? tot : -1;
    }

    public static int DstPort(byte[] p, int off, int len)
    {
      int proto = p[off + 9];
      if ((proto != 6 && proto != 17) || (p[off + 6] & 0x1F) != 0 || p[off + 7] != 0) return -1;
      int ihl = (p[off] & 15) * 4;
      return len < ihl + 4 ? -2 : R16(p, off + ihl + 2);
    }

    public static byte[] BuildUdp(int id, uint src, int sport, uint dst, int dport, byte[] data, int off, int n)
    {
      int tot = 28 + n;
      byte[] p = new byte[tot];
      p[0] = 0x45; W16(p, 2, tot); W16(p, 4, id & 0xFFFF); p[8] = 64; p[9] = 17;
      W32(p, 12, src); W32(p, 16, dst);
      W16(p, 10, Csum(p, 0, 20, 0));
      W16(p, 20, sport); W16(p, 22, dport); W16(p, 24, 8 + n);
      Buffer.BlockCopy(data, off, p, 28, n);
      uint pseudo = (src >> 16) + (src & 0xFFFF) + (dst >> 16) + (dst & 0xFFFF) + 17 + (uint)(8 + n);
      ushort c = Csum(p, 20, 8 + n, pseudo);
      W16(p, 26, c == 0 ? 0xFFFF : c);
      return p;
    }

    public static byte[] BuildIcmp(int id, uint src, uint dst, int ttl, int type, int code, uint word, byte[] data, int off, int n)
    {
      byte[] p = new byte[28 + n];
      p[0] = 0x45; W16(p, 2, p.Length); W16(p, 4, id & 0xFFFF); p[8] = (byte)ttl; p[9] = 1;
      W32(p, 12, src); W32(p, 16, dst);
      W16(p, 10, Csum(p, 0, 20, 0));
      p[20] = (byte)type; p[21] = (byte)code; W32(p, 24, word);
      Buffer.BlockCopy(data, off, p, 28, n);
      W16(p, 22, Csum(p, 20, 8 + n, 0));
      return p;
    }
  }
}
