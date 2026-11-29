using System;
using System.Text;

namespace TcpWire
{
  public sealed partial class Ui
  {
    public sealed class Edit
    {
      public const int Max = 2000;

      readonly StringBuilder t = new StringBuilder();
      int pos;

      public string Text { get { return t.ToString(); } }
      public int Length { get { return t.Length; } }
      public int Pos { get { return pos; } }
      public string Head { get { return t.ToString(0, pos); } }

      public void Set(string s)
      {
        t.Length = 0;
        if (s != null) t.Append(s.Length > Max ? s.Substring(0, Max) : s);
        pos = t.Length;
      }

      public void Clear() { t.Length = 0; pos = 0; }

      public bool Insert(char c)
      {
        if (t.Length >= Max) return false;
        t.Insert(pos, c);
        pos++;
        return true;
      }

      bool PairBefore(int p) { return p >= 2 && char.IsLowSurrogate(t[p - 1]) && char.IsHighSurrogate(t[p - 2]); }
      bool PairAt(int p) { return p + 1 < t.Length && char.IsHighSurrogate(t[p]) && char.IsLowSurrogate(t[p + 1]); }

      public bool Back() { if (pos == 0) return false; int n = PairBefore(pos) ? 2 : 1; pos -= n; t.Remove(pos, n); return true; }
      public bool Del() { if (pos >= t.Length) return false; t.Remove(pos, PairAt(pos) ? 2 : 1); return true; }

      public void Left() { if (pos > 0) pos -= PairBefore(pos) ? 2 : 1; }
      public void Right() { if (pos < t.Length) pos += PairAt(pos) ? 2 : 1; }

      public bool BackWord()
      {
        int end = pos;
        WordLeft();
        if (pos == end) return false;
        t.Remove(pos, end - pos);
        return true;
      }

      public bool DelWord()
      {
        int start = pos;
        WordRight();
        int end = pos;
        pos = start;
        if (end == start) return false;
        t.Remove(start, end - start);
        return true;
      }

      public void Home() { pos = 0; }
      public void End() { pos = t.Length; }

      public void WordLeft()
      {
        while (pos > 0 && t[pos - 1] == ' ') pos--;
        while (pos > 0 && t[pos - 1] != ' ') pos--;
      }

      public void WordRight()
      {
        while (pos < t.Length && t[pos] != ' ') pos++;
        while (pos < t.Length && t[pos] == ' ') pos++;
      }

      public bool SetHead(string head)
      {
        if (head == null || head == Head) return false;
        string tail = t.ToString(pos, t.Length - pos);
        if (head.Length + tail.Length > Max) head = head.Substring(0, Math.Max(0, Max - tail.Length));
        t.Length = 0; t.Append(head).Append(tail);
        pos = head.Length;
        return true;
      }

      public int View(int view, int room)
      {
        room = Math.Max(1, room);
        if (pos < view) view = pos;
        if (pos > view + room - 1) view = pos - room + 1;
        view = Math.Min(view, Math.Max(0, t.Length - room + 1));
        view = Math.Max(0, view);
        if (view < t.Length && PairBefore(view + 1)) view++;
        return view;
      }
    }
  }
}
