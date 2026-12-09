using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// Read-only capture of FOCAS functions used by a client application that were not yet decoded.
// Same log format as ProbeAll/ProbeWrite ("t0 t1 name ret hex") for Correlate.exe.
static class PP
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] static extern short cnc_settimeout(ushort h, int t);
    [DllImport(L)] static extern short cnc_pdf_rdmain(ushort h, byte[] path);
    [DllImport(L)] static extern short cnc_rdpdf_curdir(ushort h, short type, byte[] path);
    [DllImport(L)] static extern short cnc_rdpdf_subdirn(ushort h, byte[] inp, byte[] outp);
    [DllImport(L)] static extern short cnc_rdpdf_subdir(ushort h, ref short n, byte[] inp, byte[] outp);
    [DllImport(L)] static extern short cnc_rdpdf_alldir(ushort h, ref short n, byte[] inp, byte[] outp);
    [DllImport(L)] static extern short cnc_upstart4(ushort h, short type, string path);
    [DllImport(L)] static extern short cnc_upstart3(ushort h, short type, int s, int e);
    [DllImport(L)] static extern short cnc_upload3(ushort h, ref int len, byte[] b);
    [DllImport(L)] static extern short cnc_upend3(ushort h);
    [DllImport(L)] static extern short cnc_getfigure(ushort h, short type, out short valid, short[] din, short[] dout);
    [DllImport(L)] static extern short cnc_rdopmode(ushort h, short[] mode);
    [DllImport(L)] static extern short cnc_rdmdiprgstat(ushort h, short[] st);
    [DllImport(L)] static extern short cnc_rdtofsinfo2(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdtool(ushort h, short s, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdtool_f2(ushort h, short s, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdmagazine(ushort h, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdtoolgrp(ushort h, short grp, short len, byte[] b);
    [DllImport(L)] static extern short cnc_toolnum(ushort h, short grp, short tool, byte[] b);
    [DllImport(L)] static extern short pmc_rdcntldata(ushort h, short type, short s, short e, byte[] b);

    static StreamWriter Log;

    static short C(string name, Func<byte[], short> f, byte[] buf = null)
    {
        buf = buf ?? new byte[8192];
        long t0 = DateTime.UtcNow.Ticks; short r = f(buf); long t1 = DateTime.UtcNow.Ticks;
        Log.WriteLine("{0} {1} {2} {3} {4}", t0, t1, name, r, BitConverter.ToString(buf, 0, Math.Min(48, buf.Length)).Replace("-", "")); Log.Flush();
        Console.WriteLine("  {0,-40} ret={1,-4} {2:F1}ms", name, r, (t1 - t0) / 10000.0);
        System.Threading.Thread.Sleep(30);
        return r;
    }
    static byte[] PathIn(string p, int size, short reqNum)
    {
        var b = new byte[size]; Encoding.ASCII.GetBytes(p).CopyTo(b, 0); BitConverter.GetBytes(reqNum).CopyTo(b, 212); return b;
    }
    static string Z(byte[] b, int o, int n) { var s = Encoding.ASCII.GetString(b, o, n); int z = s.IndexOf('\0'); return z >= 0 ? s.Substring(0, z) : s; }

    static string Upload(ushort h, string label, Func<short> start)
    {
        if (C(label, b => start()) != 0) return null;
        var sb = new StringBuilder(); int calls = 0, waits = 0;
        var deadline = DateTime.Now.AddSeconds(10);
        while (DateTime.Now < deadline)
        {
            var buf = new byte[1280]; int len = 1280;
            short r = cnc_upload3(h, ref len, buf); calls++;
            if (r == 10) { waits++; System.Threading.Thread.Sleep(20); continue; } // EW_BUFFER: data not here yet
            if (r != 0) { Console.WriteLine("    upload3 rc=" + r); break; }
            sb.Append(Encoding.ASCII.GetString(buf, 0, len));
            if (sb.ToString().TrimEnd().EndsWith("%") && sb.Length > 1) break;
        }
        Log.WriteLine("{0} {1} cnc_upload3(loop,{2}calls,{3}EW_BUFFER) 0 -", DateTime.UtcNow.Ticks - 1, DateTime.UtcNow.Ticks, calls, waits); Log.Flush();
        Console.WriteLine("    upload3 loop: {0} calls, {1} x EW_BUFFER, {2} chars", calls, waits, sb.Length);
        C("cnc_upend3", b => cnc_upend3(h));
        return sb.ToString();
    }

    static short[] Sent() { var m = new short[64]; for (int i = 0; i < 64; i++) m[i] = 0x5A5A; return m; }
    static void Report(string n, short[] m)
    {
        int last = -1; for (int i = 0; i < 64; i++) if (m[i] != 0x5A5A) last = i;
        Console.WriteLine("    {0}: DLL wrote {1} bytes (shorts[0..{2}]) = {3}", n, (last + 1) * 2, last, string.Join(",", m, 0, Math.Max(1, last + 1)));
    }

    static int Main(string[] a)
    {
        Log = new StreamWriter(a[1], false);
        ushort h; short ro = cnc_allclibhndl3(a[0], 8193, 10, out h);
        if (ro != 0) { Console.WriteLine("open " + ro); return 1; }

        C("cnc_settimeout(10)", b => cnc_settimeout(h, 10));
        if (a.Length > 2 && a[2] == "misc") goto MISC;

        Console.WriteLine("[Program Folder]");
        var main = new byte[256];
        C("cnc_pdf_rdmain", b => cnc_pdf_rdmain(h, b), main); Console.WriteLine("    main = '" + Z(main, 0, 256) + "'");
        var cur = new byte[216];
        C("cnc_rdpdf_curdir(1=FG)", b => cnc_rdpdf_curdir(h, 1, b), cur); Console.WriteLine("    fg dir = '" + Z(cur, 0, 212) + "'");
        C("cnc_rdpdf_curdir(2=BG)", b => cnc_rdpdf_curdir(h, 2, b), cur); Console.WriteLine("    bg dir = '" + Z(cur, 0, 212) + "'");
        string root = "//CNC_MEM/USER/PATH1/";
        var nf = new byte[4];
        C("cnc_rdpdf_subdirn(PATH1)", b => cnc_rdpdf_subdirn(h, PathIn(root, 216, 0), b), nf);
        short dirs = BitConverter.ToInt16(nf, 0), files = BitConverter.ToInt16(nf, 2);
        Console.WriteLine("    dirs={0} files={1}", dirs, files);
        var sd = new byte[40];
        C("cnc_rdpdf_subdir(PATH1,0)", b => { short n = 1; return cnc_rdpdf_subdir(h, ref n, PathIn(root, 216, 0), b); }, sd);
        Console.WriteLine("    subdir0 exist={0} name='{1}'", BitConverter.ToInt16(sd, 0), Z(sd, 4, 36));
        string firstFile = null;
        for (short i = 0; i < Math.Min(dirs + files, 4); i++)
        {
            short ii = i; var ad = new byte[256];
            var inp = PathIn(root, 220, ii);
            C("cnc_rdpdf_alldir(PATH1," + ii + ")", b => { short n = 1; return cnc_rdpdf_alldir(h, ref n, inp, b); }, ad);
            string name = Z(ad, 28, 36);
            Console.WriteLine("    [{0}] kind={1} size={2} name='{3}'", ii, BitConverter.ToInt16(ad, 0), BitConverter.ToInt32(ad, 20), name);
            if (BitConverter.ToInt16(ad, 0) == 1 && firstFile == null) firstFile = name;
        }

        Console.WriteLine("[Upload by path / by number, with EW_BUFFER wait]");
        string target = root + (firstFile ?? "O8500");
        var t4 = Upload(h, "cnc_upstart4(" + target + ")", () => cnc_upstart4(h, 0, target));
        if (t4 != null) Console.WriteLine("    text: " + t4.Substring(0, Math.Min(80, t4.Length)).Replace("\n", "|"));
        var t3 = Upload(h, "cnc_upstart3(0,8500,8500)", () => cnc_upstart3(h, 0, 8500, 8500));
        if (t3 != null) Console.WriteLine("    text: " + t3.Substring(0, Math.Min(80, t3.Length)).Replace("\n", "|"));

        MISC:
        Console.WriteLine("[Status / misc]");
        C("cnc_getfigure(0)", b => { short v; var di = new short[32]; var dO = new short[32]; var r = cnc_getfigure(h, 0, out v, di, dO); Console.WriteLine("    valid={0} in={1},{2},{3}", v, di[0], di[1], di[2]); return r; });
        C("cnc_rdopmode(sentinel)", b => { var m = Sent(); var r = cnc_rdopmode(h, m); Report("rdopmode", m); return r; });
        C("cnc_rdmdiprgstat(sentinel)", b => { var m = Sent(); var r = cnc_rdmdiprgstat(h, m); Report("rdmdiprgstat", m); return r; });
        C("cnc_rdtofsinfo2", b => cnc_rdtofsinfo2(h, b));
        C("pmc_rdcntldata(0,0,0)", b => pmc_rdcntldata(h, 0, 0, 0, b));

        Console.WriteLine("[Tool management (option)]");
        C("cnc_rdtool(1,n1)", b => { short n = 1; return cnc_rdtool(h, 1, ref n, b); });
        C("cnc_rdtool_f2(1,n1)", b => { short n = 1; return cnc_rdtool_f2(h, 1, ref n, b); });
        C("cnc_rdmagazine(n1)", b => { short n = 1; BitConverter.GetBytes((short)1).CopyTo(b, 0); BitConverter.GetBytes((short)1).CopyTo(b, 2); return cnc_rdmagazine(h, ref n, b); });
        C("cnc_rdtoolgrp(1)", b => cnc_rdtoolgrp(h, 1, 4096, b));
        C("cnc_toolnum(1,1)", b => cnc_toolnum(h, 1, 1, b));

        cnc_freelibhndl(h); Log.Close();
        return 0;
    }
}
