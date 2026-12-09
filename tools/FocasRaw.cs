using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Text;

// Minimal FOCAS/Ethernet client WITHOUT Fwlib32/FWLIBE1, built from the reverse-engineered framing.
// Read-only commands only.
//
// Packet  : A0 A0 A0 A0 | ver u16 | func u8 | dir u8 | bodylen u16 | body       (all big-endian)
//           func 01=open 02=close 21=data ; dir 01=request 02=response 03=error
// Request body : count u16 | count x { len u16(=28+extra) | class u16 | path u16 | cmd u16 | arg1..arg5 i32 | extra }
// Response body: count u16 | count x { len u16 | class u16 | path u16 | cmd u16 | rc i16 | detail i32 | dlen u16 | data }
//                offsets in sub-block:  +0         +2          +4         +6        +8       +10          +14       +16
class FocasRaw : IDisposable
{
    readonly TcpClient tcp; readonly NetworkStream ns;

    public FocasRaw(string host, int port, ushort socketNo)
    {
        tcp = new TcpClient(host, port) { ReceiveTimeout = 10000, SendTimeout = 10000 };
        ns = tcp.GetStream();
        byte[] resp = Exchange(0x01, new byte[] { 0x00, 0x02, (byte)(socketNo >> 8), (byte)socketNo });
        Console.WriteLine("  open(sock {0}) -> server body {1} bytes", socketNo, resp.Length);
    }

    static void W16(List<byte> b, int v) { b.Add((byte)(v >> 8)); b.Add((byte)v); }
    static void W32(List<byte> b, int v) { W16(b, v >> 16); W16(b, v); }
    static int R16(byte[] b, int o) { return (short)((b[o] << 8) | b[o + 1]); }
    static int R32(byte[] b, int o) { return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]; }

    byte[] ReadN(int n)
    {
        var buf = new byte[n]; int got = 0;
        while (got < n) { int k = ns.Read(buf, got, n - got); if (k <= 0) throw new Exception("socket closed"); got += k; }
        return buf;
    }

    byte[] Exchange(byte func, byte[] body)
    {
        var p = new List<byte> { 0xA0, 0xA0, 0xA0, 0xA0 };
        W16(p, 1); p.Add(func); p.Add(0x01); W16(p, body.Length); p.AddRange(body);
        ns.Write(p.ToArray(), 0, p.Count);
        byte[] h = ReadN(10);
        if (R32(h, 0) != unchecked((int)0xA0A0A0A0)) throw new Exception("bad magic (EW_PROTOCOL)");
        if (h[6] != func) throw new Exception("unexpected func " + h[6]);
        if (h[7] == 3) throw new Exception("server error packet");
        return ReadN((ushort)R16(h, 8));
    }

    public class Sub { public int Rc, Detail; public byte[] Data; }

    // One data packet carrying several sub-requests (like cnc_statinfo does).
    public List<Sub> Request(params int[][] subs) // each: { class, cmd, a1..a5 }
    {
        var b = new List<byte>(); W16(b, subs.Length);
        foreach (var s in subs)
        {
            W16(b, 28); W16(b, s[0]); W16(b, 1); W16(b, s[1]);
            for (int i = 0; i < 5; i++) W32(b, i + 2 < s.Length ? s[i + 2] : 0);
        }
        byte[] r = Exchange(0x21, b.ToArray());
        var list = new List<Sub>(); int cnt = R16(r, 0), o = 2;
        for (int i = 0; i < cnt; i++)
        {
            int len = (ushort)R16(r, o), dlen = (ushort)R16(r, o + 14);
            var d = new byte[dlen]; Array.Copy(r, o + 16, d, 0, dlen);
            list.Add(new Sub { Rc = R16(r, o + 8), Detail = R32(r, o + 10), Data = d });
            o += len;
        }
        return list;
    }

    public void Dispose() { try { Exchange(0x02, new byte[0]); } catch { } tcp.Close(); }

    static string Asc(byte[] d, int o, int n) { return Encoding.ASCII.GetString(d, o, n); }

    static int Main(string[] a)
    {
        string host = a.Length > 0 ? a[0] : "192.0.2.10";
        using (var c = new FocasRaw(host, 8193, 2))
        {
            var sys = c.Request(new[] { 1, 0x18 })[0].Data;
            Console.WriteLine("sysinfo  : addinfo=0x{0:X} max_axis={1} cnc_type='{2}' mt='{3}' series='{4}' ver='{5}' axes='{6}'",
                R16(sys, 0), R16(sys, 2), Asc(sys, 4, 2), Asc(sys, 6, 2), Asc(sys, 8, 4), Asc(sys, 12, 4), Asc(sys, 16, 2));

            var ax = c.Request(new[] { 1, 0x89 })[0].Data;
            var names = new StringBuilder();
            for (int i = 0; i + 4 <= ax.Length; i += 4) names.Append((char)ax[i]).Append(' ');
            Console.WriteLine("axisname : " + names);

            // multi-request in ONE packet: what cnc_statinfo sends (0x19, 0xE1, 0x98)
            var st = c.Request(new[] { 1, 0x19 }, new[] { 1, 0xE1 }, new[] { 1, 0x98 });
            Console.WriteLine("statinfo : 3 sub-responses rc={0},{1},{2} raw0={3}", st[0].Rc, st[1].Rc, st[2].Rc, BitConverter.ToString(st[0].Data));

            var cid = c.Request(new[] { 1, 0xE8 })[0];
            Console.WriteLine("rdcncid  : rc={0} (1 = EW_FUNC, same as DLL)", cid.Rc);

            // parameter 1020 (axis names), all axes: args = start, end, axis(-1)
            var prm = c.Request(new[] { 1, 0x8D, 1020, 1020, -1 })[0].Data;
            var pv = new StringBuilder();
            for (int i = 0; i < 3; i++) pv.Append((char)R32(prm, 8 + i * 8)).Append(' ');
            Console.WriteLine("param1020: no={0} axis={1} values(first 3 axes)= {2}", R32(prm, 0), R16(prm, 4), pv);

            // macro #100: args = start, end ; value = i32 mantissa, i16 base?, i16 decimals (-1 = vacant)
            var m = c.Request(new[] { 1, 0x15, 100, 100 })[0].Data;
            Console.WriteLine("macro#100: mant={0} f1={1} dec={2}", R32(m, 0), R16(m, 4), R16(m, 6));

            // PMC D0..D9 bytes: class 2, cmd 0x8001, args = start, end, adr_type(9=D), data_type(0=byte)
            var pmc = c.Request(new[] { 2, 0x8001, 0, 9, 9, 0 })[0].Data;
            Console.WriteLine("pmc D0-D9: " + BitConverter.ToString(pmc));
        }
        return 0;
    }
}
