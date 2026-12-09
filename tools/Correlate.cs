using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

// Joins ProbeAll call log with Relay2 raw log; prints per-API wire mapping as Markdown + TSV.
static class Correlate
{
    class Pkt { public long T; public int Conn; public char Dir; public byte[] B; }
    class CallRec { public long T0, T1; public string Name; public string Ret; public List<Pkt> P = new List<Pkt>(); }

    static int U16(byte[] b, int o) { return (b[o] << 8) | b[o + 1]; }
    static int S16(byte[] b, int o) { return (short)U16(b, o); }
    static int S32(byte[] b, int o) { return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]; }
    static byte[] Hex(string s) { var r = new byte[s.Length / 2]; for (int i = 0; i < r.Length; i++) r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16); return r; }

    static List<Pkt> Packets(string relayLog)
    {
        var streams = new Dictionary<string, List<Tuple<long, byte[]>>>();
        foreach (var line in File.ReadAllLines(relayLog))
        {
            var f = line.Split(' '); if (f.Length < 4) continue;
            string k = f[1] + f[2];
            if (!streams.ContainsKey(k)) streams[k] = new List<Tuple<long, byte[]>>();
            streams[k].Add(Tuple.Create(long.Parse(f[0]), Hex(f[3])));
        }
        var res = new List<Pkt>();
        foreach (var kv in streams)
        {
            var buf = new List<byte>(); var times = new List<long>();
            foreach (var ch in kv.Value) foreach (var x in ch.Item2) { buf.Add(x); times.Add(ch.Item1); }
            int o = 0;
            while (o + 10 <= buf.Count)
            {
                int len = (buf[o + 8] << 8) | buf[o + 9];
                if (o + 10 + len > buf.Count) break;
                res.Add(new Pkt { T = times[o], Conn = int.Parse(kv.Key.Substring(0, kv.Key.Length - 1)), Dir = kv.Key[kv.Key.Length - 1], B = buf.GetRange(o, 10 + len).ToArray() });
                o += 10 + len;
            }
        }
        return res.OrderBy(p => p.T).ToList();
    }

    static string DescReq(byte[] p)
    {
        if (p[6] != 0x21) return string.Format("func{0:X2}/{1:X2} blen={2} body={3}", p[6], p[7], p.Length - 10, BitConverter.ToString(p, 10, Math.Min(48, p.Length - 10)).Replace("-", "") + (p.Length - 10 > 48 ? ".." : ""));
        var sb = new StringBuilder(); int cnt = U16(p, 10), o = 12;
        for (int i = 0; i < cnt; i++)
        {
            int len = U16(p, o);
            var args = new int[5]; for (int a = 0; a < 5; a++) args[a] = S32(p, o + 8 + 4 * a);
            sb.AppendFormat("{0}{1}:{2:X4}({3})", i > 0 ? " + " : "", U16(p, o + 2), U16(p, o + 6), string.Join(",", args));
            if (len > 28 && o + 28 < p.Length) sb.AppendFormat("+extra[{0}]={1}", len - 28, BitConverter.ToString(p, o + 28, Math.Min(Math.Min(24, len - 28), p.Length - o - 28)).Replace("-", ""));
            if (U16(p, o + 4) != 1) sb.AppendFormat(" path={0}", U16(p, o + 4));
            o += len;
        }
        return sb.ToString();
    }

    static string DescResp(byte[] p)
    {
        if (p[6] != 0x21) return string.Format("func{0:X2}/{1:X2} blen={2} body={3}", p[6], p[7], p.Length - 10, BitConverter.ToString(p, 10, Math.Min(48, p.Length - 10)).Replace("-", "") + (p.Length - 10 > 48 ? ".." : ""));
        var sb = new StringBuilder(); int cnt = U16(p, 10), o = 12;
        for (int i = 0; i < cnt; i++)
        {
            int len = U16(p, o), rc = S16(p, o + 8), dl = U16(p, o + 14);
            sb.AppendFormat("{0}rc={1} dlen={2}", i > 0 ? " + " : "", rc, dl);
            if (dl > 0 && o + 16 + Math.Min(dl, 16) <= p.Length) sb.Append(" " + BitConverter.ToString(p, o + 16, Math.Min(dl, 16)).Replace("-", "") + (dl > 16 ? ".." : ""));
            o += len;
        }
        return sb.ToString();
    }

    static string Safe(Func<byte[], string> f, byte[] b) { try { return f(b); } catch { return "RAW " + BitConverter.ToString(b, 0, Math.Min(64, b.Length)).Replace("-", ""); } }

    static int Main(string[] a)
    {
        var pk = Packets(a[0]);
        var calls = File.ReadAllLines(a[1]).Select(l => l.Split(' ')).Where(f => f.Length >= 4)
            .Select(f => new CallRec { T0 = long.Parse(f[0]), T1 = long.Parse(f[1]), Name = f[2], Ret = f[3] }).ToList();
        foreach (var p in pk)
        {
            var c = calls.FirstOrDefault(x => p.T >= x.T0 - 20000 && p.T <= x.T1 + 20000); // ±2 ms slack
            if (c != null) c.P.Add(p);
        }
        using (var md = new StreamWriter(a[2]))
        {
            md.WriteLine("| API | ret | conn | request sub-blocks class:cmd(arg1..arg5) | response |");
            md.WriteLine("|---|---|---|---|---|");
            foreach (var c in calls)
            {
                var reqs = c.P.Where(p => p.Dir == 'C').ToList();
                var resps = c.P.Where(p => p.Dir == 'S').ToList();
                if (reqs.Count == 0) { md.WriteLine("| {0} | {1} | - | (no packet: decided locally) | |", c.Name, c.Ret); continue; }
                for (int i = 0; i < reqs.Count; i++)
                {
                    var rs = resps.FirstOrDefault(r => r.Conn == reqs[i].Conn && r.T >= reqs[i].T);
                    if (rs != null) resps.Remove(rs);
                    md.WriteLine("| {0} | {1} | {2} | `{3}` | `{4}` |", i == 0 ? c.Name : "  ↳", i == 0 ? c.Ret : "", reqs[i].Conn,
                        Safe(DescReq, reqs[i].B), rs == null ? "-" : Safe(DescResp, rs.B));
                }
            }
        }
        Console.WriteLine("packets={0} calls={1} unmatched={2}", pk.Count, calls.Count, pk.Count - calls.Sum(c => c.P.Count));
        return 0;
    }
}
