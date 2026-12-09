using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

// TCP relay: 127.0.0.1:<lport> -> <host>:<rport>, logs every chunk as hex to <logfile>.
static class Relay
{
    static readonly object Lk = new object();
    static StreamWriter Log;

    static void Dump(string dir, int conn, byte[] b, int n)
    {
        var sb = new StringBuilder();
        sb.AppendFormat("{0:HH:mm:ss.fff} c{1} {2} len={3}\n", DateTime.Now, conn, dir, n);
        for (int i = 0; i < n; i += 16)
        {
            sb.AppendFormat("  {0:X4}: ", i);
            for (int j = 0; j < 16; j++) sb.Append(i + j < n ? b[i + j].ToString("X2") + " " : "   ");
            sb.Append(" ");
            for (int j = 0; j < 16 && i + j < n; j++) { byte c = b[i + j]; sb.Append(c >= 32 && c < 127 ? (char)c : '.'); }
            sb.Append('\n');
        }
        lock (Lk) { Log.Write(sb.ToString()); Log.Flush(); }
    }

    static void Pump(NetworkStream src, NetworkStream dst, string dir, int conn)
    {
        var buf = new byte[65536];
        try
        {
            int n;
            while ((n = src.Read(buf, 0, buf.Length)) > 0) { Dump(dir, conn, buf, n); dst.Write(buf, 0, n); }
        }
        catch (Exception) { }
        try { dst.Close(); } catch { }
        try { src.Close(); } catch { }
    }

    static int Main(string[] a)
    {
        string host = a[0]; int rport = int.Parse(a[1]); int lport = int.Parse(a[2]);
        Log = new StreamWriter(a[3], true);
        var l = new TcpListener(IPAddress.Loopback, lport); l.Start();
        Console.WriteLine("relay listening " + lport);
        int id = 0;
        while (true)
        {
            var c = l.AcceptTcpClient(); int conn = ++id;
            var s = new TcpClient(host, rport);
            lock (Lk) { Log.WriteLine("=== conn {0} open", conn); Log.Flush(); }
            var cs = c.GetStream(); var ss = s.GetStream();
            new Thread(() => Pump(cs, ss, "C->S", conn)) { IsBackground = true }.Start();
            new Thread(() => Pump(ss, cs, "S->C", conn)) { IsBackground = true }.Start();
        }
    }
}
