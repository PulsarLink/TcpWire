using System;
using System.Collections.Concurrent;
using System.Threading;

namespace TcpWire
{
  public enum Full { Wait, Drop }

  public sealed class Inbox<T> : IDrain
  {
    struct Item { public T X; public int Size; }

    readonly Loop loop;
    readonly Action<T> onItem;
    readonly Func<T, int> sizeOf;
    readonly int cap;
    readonly long capBytes;
    readonly Full full;
    readonly ConcurrentQueue<Item> q = new ConcurrentQueue<Item>();
    readonly object gate = new object();
    int count;
    long bytes, dropped;
    volatile bool closed;

    public Inbox(Loop loop, int cap, long capBytes, Full full, Func<T, int> sizeOf, Action<T> onItem)
    {
      this.loop = loop; this.cap = cap; this.capBytes = capBytes; this.full = full;
      this.sizeOf = sizeOf; this.onItem = onItem;
      loop.Attach(this);
    }

    public long Dropped { get { return Interlocked.Read(ref dropped); } }
    public int Count { get { return Volatile.Read(ref count); } }

    bool IsFull()
    {
      return Volatile.Read(ref count) >= cap || (capBytes > 0 && Interlocked.Read(ref bytes) >= capBytes);
    }

    public bool Put(T x)
    {
      if (closed) return false;
      int size = sizeOf != null ? sizeOf(x) : 0;
      if (IsFull())
      {
        if (full == Full.Drop) { Interlocked.Increment(ref dropped); return false; }
        lock (gate) { while (IsFull() && !closed) Monitor.Wait(gate, 100); }
        if (closed) return false;
      }
      Interlocked.Increment(ref count);
      if (size > 0) Interlocked.Add(ref bytes, size);
      Item it; it.X = x; it.Size = size;
      q.Enqueue(it);
      loop.Wake();
      return true;
    }

    int IDrain.Drain(int max)
    {
      int n = 0;
      Item it;
      while (n < max && q.TryDequeue(out it))
      {
        n++;
        Interlocked.Decrement(ref count);
        if (it.Size > 0) Interlocked.Add(ref bytes, -it.Size);
        if (closed) continue;
        try { onItem(it.X); } catch (Exception ex) { loop.Fault(ex); }
      }
      if (n > 0 && full == Full.Wait) lock (gate) Monitor.PulseAll(gate);
      return n;
    }

    public void Close()
    {
      if (closed) return;
      closed = true;
      lock (gate) Monitor.PulseAll(gate);
      loop.Detach(this);
    }
  }

  public sealed class Outbox<T>
  {
    struct Item { public T X; public long Born; public int Size; }

    readonly Loop loop;
    readonly int cap;
    readonly long capBytes;
    readonly ConcurrentQueue<Item> q = new ConcurrentQueue<Item>(), urgentQ = new ConcurrentQueue<Item>();
    readonly SemaphoreSlim ready = new SemaphoreSlim(0);
    int count;
    long bytes, taken;
    volatile bool closed;

    public Outbox(Loop loop, int cap, long capBytes)
    {
      this.loop = loop; this.cap = cap; this.capBytes = capBytes;
    }

    public int Count { get { return Volatile.Read(ref count); } }
    public long Bytes { get { return Interlocked.Read(ref bytes); } }
    public long Taken { get { return Interlocked.Read(ref taken); } }
    public bool Closed { get { return closed; } }

    public long OldestAge(long now)
    {
      Item it;
      return q.TryPeek(out it) ? now - it.Born : 0;
    }

    public bool Put(T x, int size) { return Put(x, size, false); }

    public bool Put(T x, int size, bool urgent)
    {
      if (closed || Volatile.Read(ref count) >= cap) return false;
      if (capBytes > 0 && Interlocked.Read(ref bytes) + size > capBytes) return false;
      Item it; it.X = x; it.Born = loop.Now; it.Size = size;
      Interlocked.Increment(ref count);
      Interlocked.Add(ref bytes, size);
      (urgent ? urgentQ : q).Enqueue(it);
      ready.Release();
      return true;
    }

    public bool Take(out T x, out long born, int ms)
    {
      x = default(T); born = 0;
      if (!ready.Wait(ms)) return false;
      Item it;
      if (!urgentQ.TryDequeue(out it))
      {
        if (!q.TryDequeue(out it)) return false;
        Interlocked.Increment(ref taken);
      }
      Interlocked.Decrement(ref count);
      Interlocked.Add(ref bytes, -it.Size);
      x = it.X; born = it.Born;
      return true;
    }

    public void Close()
    {
      if (closed) return;
      closed = true;
      ready.Release();
    }
  }

  public sealed class Latest<T> where T : class
  {
    T value;
    readonly AutoResetEvent ready = new AutoResetEvent(false);

    public void Set(T v)
    {
      Interlocked.Exchange(ref value, v);
      ready.Set();
    }

    public T Take(int ms)
    {
      ready.WaitOne(ms);
      return Interlocked.Exchange(ref value, null);
    }
  }
}
