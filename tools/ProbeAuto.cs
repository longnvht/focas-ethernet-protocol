using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

// VM only: switch mode through PMC G43 (MD1/MD2/MD4), run AUTO on a test program, restore everything.
static class PAU
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] static extern short cnc_statinfo(ushort h, byte[] b);
    [DllImport(L)] static extern short pmc_rdpmcrng(ushort h, short adr, short dt, ushort s, ushort e, ushort len, byte[] b);
    [DllImport(L)] static extern short pmc_wrpmcrng(ushort h, ushort len, byte[] b);
    [DllImport(L)] static extern short cnc_start(ushort h);
    [DllImport(L)] static extern short cnc_reset(ushort h);
    [DllImport(L)] static extern short cnc_search(ushort h, short no);
    [DllImport(L)] static extern short cnc_pdf_rdmain(ushort h, byte[] path);
    [DllImport(L)] static extern short cnc_pdf_slctmain(ushort h, string path);
    [DllImport(L)] static extern short cnc_wrpdf_curdir(ushort h, short type, byte[] path);
    [DllImport(L)] static extern short cnc_dwnstart4(ushort h, short type, string folder);
    [DllImport(L)] static extern short cnc_download3(ushort h, ref int len, string data);
    [DllImport(L)] static extern short cnc_dwnend3(ushort h);
    [DllImport(L)] static extern short cnc_delete(ushort h, short no);
    [DllImport(L)] static extern short cnc_rdprgnum(ushort h, byte[] b);

    static StreamWriter Log; static ushort H;
    static short C(string name, Func<short> f)
    {
        long t0 = DateTime.UtcNow.Ticks; short r = f(); long t1 = DateTime.UtcNow.Ticks;
        Log.WriteLine("{0} {1} {2} {3} -", t0, t1, name.Replace(' ', '_'), r); Log.Flush();
        Console.WriteLine("  {0,-46} ret={1,-4} {2,6:F1}ms", name, r, (t1 - t0) / 10000.0); Thread.Sleep(40); return r;
    }
    static byte[] St() { var b = new byte[32]; cnc_statinfo(H, b); return b; }
    static int Aut() { return BitConverter.ToInt16(St(), 4); }
    static int Run() { return BitConverter.ToInt16(St(), 6); }
    static string Main_() { var b = new byte[256]; cnc_pdf_rdmain(H, b); var s = Encoding.ASCII.GetString(b); int z = s.IndexOf('\0'); return z < 0 ? s : s.Substring(0, z); }
    static byte G43() { var b = new byte[9]; pmc_rdpmcrng(H, 0, 0, 43, 43, 9, b); return b[8]; }
    static bool SetG43(byte v, int wantAut)
    {
        var b = new byte[9]; b[0] = 0; b[2] = 0; BitConverter.GetBytes((ushort)43).CopyTo(b, 4); BitConverter.GetBytes((ushort)43).CopyTo(b, 6); b[8] = v;
        C("pmc_wrpmcrng(G43=0x" + v.ToString("X2") + ")", () => pmc_wrpmcrng(H, 9, b));
        for (int i = 0; i < 10; i++) { Thread.Sleep(100); if (Aut() == wantAut) break; }
        int a = Aut(); Console.WriteLine("    G43 now 0x{0:X2}, aut={1} (want {2})", G43(), a, wantAut); return a == wantAut;
    }
    static bool WaitIdle(int ms) { var end = DateTime.Now.AddMilliseconds(ms); while (DateTime.Now < end) { if (Run() == 0) return true; Thread.Sleep(150); } return false; }

    static int Main(string[] a)
    {
        Log = new StreamWriter(a[1], false);
        if (cnc_allclibhndl3(a[0], 8193, 10, out H) != 0) return 1;
        byte g43 = G43(); int aut0 = Aut(); string main0 = Main_();
        Console.WriteLine("orig G43=0x{0:X2} aut={1} main={2}", g43, aut0, main0);
        bool dl = false;
        try
        {
            // Operator switched the VM to MEM by hand; mode is NOT touched by this probe.
            if (aut0 != 1) { Console.WriteLine("VM is not in MEM (aut=" + aut0 + ") - abort"); return 2; }
            if (Run() != 0) { Console.WriteLine("VM is running - abort"); return 2; }
            if (C("cnc_dwnstart4(0,PATH1) in MEM", () => cnc_dwnstart4(H, 0, "//CNC_MEM/USER/PATH1/")) == 0)
            {
                string prg = "\nO7997(FOCAS RE AUTO)\nG04X0.3\nM30\n%"; int len = prg.Length;
                C("cnc_download3", () => cnc_download3(H, ref len, prg));
                dl = C("cnc_dwnend3", () => cnc_dwnend3(H)) == 0;
            }
            var pb = new byte[216]; Encoding.ASCII.GetBytes("//CNC_MEM/USER/PATH1/").CopyTo(pb, 0);
            C("cnc_wrpdf_curdir(1) in MEM", () => cnc_wrpdf_curdir(H, 1, pb));
            C("cnc_pdf_slctmain(O7997) in MEM", () => cnc_pdf_slctmain(H, "//CNC_MEM/USER/PATH1/O7997"));
            Console.WriteLine("    main = " + Main_());
            C("cnc_start(AUTO)", () => cnc_start(H));
            Thread.Sleep(100); Console.WriteLine("    run during = " + Run());
            Console.WriteLine("    idle = " + WaitIdle(5000) + ", run = " + Run());
            C("cnc_search(8500) in MEM", () => cnc_search(H, 8500));
            Console.WriteLine("    main after search = " + Main_());
            var pn = new byte[12]; C("cnc_rdprgnum", () => cnc_rdprgnum(H, pn)); Console.WriteLine("    prgnum run={0} main={1}", BitConverter.ToInt32(pn, 4), BitConverter.ToInt32(pn, 8));
        }
        finally
        {
            C("cnc_reset", () => cnc_reset(H));
            if (aut0 == 1)
            {
                C("cnc_pdf_slctmain(restore)", () => cnc_pdf_slctmain(H, main0));
                if (dl) C("cnc_delete(7997)", () => cnc_delete(H, 7997));
            }
            Console.WriteLine("final G43=0x{0:X2} aut={1} main={2}", G43(), Aut(), Main_());
            cnc_freelibhndl(H); Log.Close();
        }
        return 0;
    }
}
