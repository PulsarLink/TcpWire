using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace TcpWire
{
  public struct Datagram
  {
    public UdpPort Port;
    public byte[] Data;
    public IPEndPoint From;
  }

  public sealed class UdpPort
  {
    readonly Socket sock;
    readonly byte[] buf;
    readonly Inbox<Datagram> to;
    volatile bool closed;

    public object Tag;
    public int Port { get; private set; }
    public bool Closed { get { return closed; } }

    UdpPort(Socket s, int bufSize, Inbox<Datagram> to)
    {
      sock = s; buf = new byte[bufSize]; this.to = to;
      Port = ((IPEndPoint)s.LocalEndPoint).Port;
    }

    public static UdpPort Open(IPAddress ip, int port, int bufSize, Inbox<Datagram> to)
    {
      Socket s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
      try { s.IOControl(unchecked((int)0x9800000C), new byte[4], null); } catch { }
      try { s.ReceiveBufferSize = 1 << 20; } catch { }
      try { s.Bind(new IPEndPoint(ip, port)); } catch { s.Close(); throw; }
      UdpPort u = new UdpPort(s, bufSize, to);
      u.Begin();
      return u;
    }

    public void Unicast(int ifIndex)
    {
      if (ifIndex <= 0 || Environment.OSVersion.Platform != PlatformID.Win32NT) return;
      try { sock.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(ifIndex)); } catch { }
    }

    public void SendTo(byte[] b, int off, int n, IPEndPoint ep)
    {
      if (closed) return;
      try { sock.SendTo(b, off, n, SocketFlags.None, ep); } catch { }
    }

    public void Close()
    {
      closed = true;
      try { sock.Close(); } catch { }
    }

    void Begin()
    {
      if (closed) return;
      try
      {
        EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
        sock.BeginReceiveFrom(buf, 0, buf.Length, SocketFlags.None, ref ep, Done, null);
      }
      catch (ObjectDisposedException) { }
      catch (Exception) { if (!closed) ThreadPool.QueueUserWorkItem(delegate { Thread.Sleep(50); Begin(); }); }
    }

    void Done(IAsyncResult ar)
    {
      try
      {
        EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
        int n = sock.EndReceiveFrom(ar, ref ep);
        Datagram d;
        d.Port = this; d.Data = new byte[n]; d.From = (IPEndPoint)ep;
        Buffer.BlockCopy(buf, 0, d.Data, 0, n);
        to.Put(d);
      }
      catch (ObjectDisposedException) { return; }
      catch (Exception) { }
      if (ar.CompletedSynchronously) ThreadPool.QueueUserWorkItem(delegate { Begin(); });
      else Begin();
    }
  }
}
