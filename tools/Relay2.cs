using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

// TCP relay that logs raw chunks as: <utc ticks> <conn> <C|S> <hex>
static class Relay2
{
    static readonly object Lk = new object();
    static StreamWriter Log;

    static void Pump(NetworkStream src, NetworkStream dst, char dir, int conn)
    {
        var buf = new byte[65536];
        try
        {
            int n;
            while ((n = src.Read(buf, 0, buf.Length)) > 0)
            {
                long t = DateTime.UtcNow.Ticks;
                lock (Lk) { Log.WriteLine("{0} {1} {2} {3}", t, conn, dir, BitConverter.ToString(buf, 0, n).Replace("-", "")); Log.Flush(); }
                dst.Write(buf, 0, n);
            }
        }
        catch (Exception) { }
        try { dst.Close(); } catch { }
        try { src.Close(); } catch { }
    }

    static int Main(string[] a)
    {
        Log = new StreamWriter(a[3], true);
        var l = new TcpListener(IPAddress.Loopback, int.Parse(a[2])); l.Start();
        int id = 0;
        while (true)
        {
            var c = l.AcceptTcpClient(); int conn = ++id;
            var s = new TcpClient(a[0], int.Parse(a[1]));
            var cs = c.GetStream(); var ss = s.GetStream();
            new Thread(() => Pump(cs, ss, 'C', conn)) { IsBackground = true }.Start();
            new Thread(() => Pump(ss, cs, 'S', conn)) { IsBackground = true }.Start();
        }
    }
}
