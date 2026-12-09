using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

// Control-command capture on the TEST VM only. Saves original state, runs harmless G04 dwell programs,
// and restores mode / main program / deletes the test program in a finally block.
static class PC
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] static extern short cnc_statinfo(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdopnlsgnl(ushort h, short slct, byte[] b);
    [DllImport(L)] static extern short cnc_wropnlsgnl(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_wrmdiprog(ushort h, short len, string data);
    [DllImport(L)] static extern short cnc_rdmdipntr(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_wrmdipntr(ushort h, int p);
    [DllImport(L)] static extern short cnc_start(ushort h);
    [DllImport(L)] static extern short cnc_reset(ushort h);
    [DllImport(L)] static extern short cnc_reset2(ushort h);
    [DllImport(L)] static extern short cnc_clralm(ushort h, short id);
    [DllImport(L)] static extern short cnc_search(ushort h, short no);
    [DllImport(L)] static extern short cnc_pdf_rdmain(ushort h, byte[] path);
    [DllImport(L)] static extern short cnc_pdf_slctmain(ushort h, string path);
    [DllImport(L)] static extern short cnc_rdpdf_curdir(ushort h, short type, byte[] path);
    [DllImport(L)] static extern short cnc_wrpdf_curdir(ushort h, short type, byte[] path);
    [DllImport(L)] static extern short cnc_dwnstart4(ushort h, short type, string folder);
    [DllImport(L)] static extern short cnc_download3(ushort h, ref int len, string data);
    [DllImport(L)] static extern short cnc_dwnend3(ushort h);
    [DllImport(L)] static extern short cnc_delete(ushort h, short no);
    [DllImport(L)] static extern short cnc_rdprgnum(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_getdtailerr(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_wrtool(ushort h, short no, byte[] b);
    [DllImport(L)] static extern short cnc_wrtool2(ushort h, short no, byte[] b);
    [DllImport(L)] static extern short cnc_regtool(ushort h, short s, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_deltool(ushort h, short s, ref short n);
    [DllImport(L)] static extern short cnc_wrmagazine(ushort h, short mag, short pot, short tool);

    static StreamWriter Log; static ushort H;

    static short C(string name, Func<short> f)
    {
        long t0 = DateTime.UtcNow.Ticks; short r = f(); long t1 = DateTime.UtcNow.Ticks;
        Log.WriteLine("{0} {1} {2} {3} -", t0, t1, name, r); Log.Flush();
        string extra = "";
        if (r != 0) { var e = new byte[8]; cnc_getdtailerr(H, e); extra = string.Format(" dtail={0}/{1}", BitConverter.ToInt16(e, 0), BitConverter.ToInt16(e, 2)); }
        Console.WriteLine("  {0,-44} ret={1,-4} {2,6:F1}ms{3}", name, r, (t1 - t0) / 10000.0, extra);
        Thread.Sleep(40);
        return r;
    }
    // quiet helpers (also logged so Correlate attributes their packets)
    static byte[] Stat() { var b = new byte[32]; C("cnc_statinfo", () => cnc_statinfo(H, b)); return b; }
    static int Aut(byte[] s) { return BitConverter.ToInt16(s, 4); }
    static int Run(byte[] s) { return BitConverter.ToInt16(s, 6); }
    static void Show(string tag) { var s = Stat(); Console.WriteLine("    [{0}] aut={1} run={2} motion={3} alarm={4}", tag, Aut(s), Run(s), BitConverter.ToInt16(s, 8), BitConverter.ToInt16(s, 14)); }
    static string MainPath() { var b = new byte[256]; C("cnc_pdf_rdmain", () => cnc_pdf_rdmain(H, b)); var s = Encoding.ASCII.GetString(b); return s.Substring(0, s.IndexOf('\0') < 0 ? s.Length : s.IndexOf('\0')); }
    static short SetMode(short mode)
    {
        var b = new byte[36]; BitConverter.GetBytes((short)0x0001).CopyTo(b, 2); BitConverter.GetBytes(mode).CopyTo(b, 4);
        return C("cnc_wropnlsgnl(mode=" + mode + ")", () => cnc_wropnlsgnl(H, b));
    }
    static short FeedHold(short v)
    {
        var b = new byte[36]; BitConverter.GetBytes((short)0x1000).CopyTo(b, 2); BitConverter.GetBytes(v).CopyTo(b, 28);
        return C("cnc_wropnlsgnl(feed_hold=" + v + ")", () => cnc_wropnlsgnl(H, b));
    }
    static bool WaitIdle(int ms)
    {
        var end = DateTime.Now.AddMilliseconds(ms);
        while (DateTime.Now < end) { var s = new byte[32]; cnc_statinfo(H, s); if (Run(s) == 0) return true; Thread.Sleep(150); }
        return false;
    }
    static byte[] PathBuf(string p) { var b = new byte[216]; Encoding.ASCII.GetBytes(p).CopyTo(b, 0); return b; }

    static int Main(string[] a)
    {
        Log = new StreamWriter(a[1], false);
        if (cnc_allclibhndl3(a[0], 8193, 10, out H) != 0) { Console.WriteLine("open failed"); return 1; }

        Console.WriteLine("[0] Original state");
        Show("orig");
        var sg = new byte[36]; C("cnc_rdopnlsgnl(0x1FFF)", () => cnc_rdopnlsgnl(H, 0x1FFF, sg));
        short origMode = BitConverter.ToInt16(sg, 4);
        Console.WriteLine("    panel mode={0} feed_hold={1}", origMode, BitConverter.ToInt16(sg, 28));
        string origMain = MainPath(); Console.WriteLine("    main = " + origMain);
        var cur = new byte[216]; C("cnc_rdpdf_curdir(1)", () => cnc_rdpdf_curdir(H, 1, cur));
        string curDir = Encoding.ASCII.GetString(cur, 0, 212).Split('\0')[0]; Console.WriteLine("    fg dir = " + curDir);
        bool downloaded = false;
        try
        {
            Console.WriteLine("[1] MDI: mode, wrmdiprog, mdipntr, start, reset");
            SetMode(0); Show("after mode=MDI");
            string mdi = "G04 X0.5;\n";
            C("cnc_wrmdiprog(G04 X0.5)", () => cnc_wrmdiprog(H, (short)mdi.Length, mdi));
            var mp = new byte[16]; C("cnc_rdmdipntr", () => cnc_rdmdipntr(H, mp));
            int pntr = BitConverter.ToInt32(mp, 8); Console.WriteLine("    mdi pntr raw=" + BitConverter.ToString(mp));
            C("cnc_wrmdipntr(" + pntr + ")", () => cnc_wrmdipntr(H, pntr));
            C("cnc_start(MDI)", () => cnc_start(H));
            Thread.Sleep(150); Show("during MDI run");
            FeedHold(1); Thread.Sleep(200); Show("after feed_hold=1");
            FeedHold(0);
            C("cnc_start(resume)", () => cnc_start(H));
            Console.WriteLine("    idle: " + WaitIdle(5000)); Show("after MDI");
            C("cnc_reset", () => cnc_reset(H));
            C("cnc_reset2", () => cnc_reset2(H));
            C("cnc_clralm(0)", () => cnc_clralm(H, 0));
            Show("after reset");

            Console.WriteLine("[2] Program folder: wrpdf_curdir, dwnstart4, select, AUTO run");
            C("cnc_wrpdf_curdir(1,same)", () => cnc_wrpdf_curdir(H, 1, PathBuf(curDir)));
            C("cnc_wrpdf_curdir(0,same)", () => cnc_wrpdf_curdir(H, 0, PathBuf(curDir)));
            SetMode(3); Show("after mode=EDIT");
            string prg = "\nO7997(FOCAS RE DWN4)\nG04X0.3\nM30\n%";
            if (C("cnc_dwnstart4(0,PATH1)", () => cnc_dwnstart4(H, 0, "//CNC_MEM/USER/PATH1/")) == 0)
            {
                int len = prg.Length; C("cnc_download3", () => cnc_download3(H, ref len, prg));
                downloaded = C("cnc_dwnend3", () => cnc_dwnend3(H)) == 0;
            }
            SetMode(1); Show("after mode=MEM");
            C("cnc_pdf_slctmain(O7997)", () => cnc_pdf_slctmain(H, "//CNC_MEM/USER/PATH1/O7997"));
            Console.WriteLine("    main now = " + MainPath());
            C("cnc_start(AUTO O7997)", () => cnc_start(H));
            Thread.Sleep(150); Show("during AUTO");
            Console.WriteLine("    idle: " + WaitIdle(5000)); Show("after AUTO");
            var pn = new byte[12]; C("cnc_rdprgnum", () => cnc_rdprgnum(H, pn));
            C("cnc_search(8500)", () => cnc_search(H, 8500));
            Console.WriteLine("    main after search = " + MainPath());
            C("cnc_search(1111 nonexist)", () => cnc_search(H, 1111));
            SetMode(0);
            C("cnc_pdf_slctmain(in MDI, expect EW_MODE)", () => cnc_pdf_slctmain(H, "//CNC_MEM/USER/PATH1/O7997"));

            Console.WriteLine("[3] Tool management writes (VM has no option)");
            var tb = new byte[2048]; BitConverter.GetBytes(1).CopyTo(tb, 0);
            C("cnc_regtool(1,n1)", () => { short n = 1; return cnc_regtool(H, 1, ref n, tb); });
            C("cnc_wrtool(1)", () => cnc_wrtool(H, 1, tb));
            C("cnc_wrtool2(1)", () => cnc_wrtool2(H, 1, tb));
            C("cnc_wrmagazine(1,1,1)", () => cnc_wrmagazine(H, 1, 1, 1));
            C("cnc_deltool(1,n1)", () => { short n = 1; return cnc_deltool(H, 1, ref n); });
        }
        finally
        {
            Console.WriteLine("[R] Restore");
            C("cnc_reset(restore)", () => cnc_reset(H));
            SetMode(1);
            if (!string.IsNullOrEmpty(origMain)) C("cnc_pdf_slctmain(restore " + origMain + ")", () => cnc_pdf_slctmain(H, origMain));
            if (downloaded) { SetMode(3); C("cnc_delete(7997)", () => cnc_delete(H, 7997)); }
            SetMode(origMode);
            Show("final");
            var sg2 = new byte[36]; C("cnc_rdopnlsgnl(0x1FFF)final", () => cnc_rdopnlsgnl(H, 0x1FFF, sg2));
            Console.WriteLine("    panel mode={0} (orig {1}), main = {2} (orig {3})", BitConverter.ToInt16(sg2, 4), origMode, MainPath(), origMain);
            cnc_freelibhndl(H); Log.Close();
        }
        return 0;
    }
}
