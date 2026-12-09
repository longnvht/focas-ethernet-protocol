using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// Write-API capture on a TEST VM. Every test: read original -> write -> read back -> restore -> verify.
// Log format matches ProbeAll ("t0 t1 name ret hex") so Correlate.exe can join it with Relay2's raw log.
static class PW
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] static extern short cnc_rdmacro(ushort h, short no, short len, byte[] b);
    [DllImport(L)] static extern short cnc_wrmacro(ushort h, short no, short len, int val, short dec);
    [DllImport(L)] static extern short cnc_rdmacror(ushort h, short s, short e, short len, byte[] b);
    [DllImport(L)] static extern short cnc_wrmacror(ushort h, short len, byte[] b);
    [DllImport(L)] static extern short cnc_rdmacror2(ushort h, int s, ref int n, double[] b);
    [DllImport(L)] static extern short cnc_wrmacror2(ushort h, int s, ref int n, double[] b);
    [DllImport(L)] static extern short cnc_rdparam(ushort h, short no, short axis, short len, byte[] b);
    [DllImport(L)] static extern short cnc_wrparam(ushort h, short len, byte[] b);
    [DllImport(L)] static extern short cnc_rdtofs(ushort h, short no, short type, short len, byte[] b);
    [DllImport(L)] static extern short cnc_wrtofs(ushort h, short no, short type, short len, int data);
    [DllImport(L)] static extern short cnc_rdzofs(ushort h, short no, short axis, short len, byte[] b);
    [DllImport(L)] static extern short cnc_wrzofs(ushort h, short len, byte[] b);
    [DllImport(L)] static extern short pmc_rdpmcrng(ushort h, short adr, short dt, ushort s, ushort e, ushort len, byte[] b);
    [DllImport(L)] static extern short pmc_wrpmcrng(ushort h, ushort len, byte[] b);
    [DllImport(L)] static extern short cnc_rdprogdir2(ushort h, short type, ref short top, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_dwnstart3(ushort h, short type);
    [DllImport(L)] static extern short cnc_download3(ushort h, ref int len, string data);
    [DllImport(L)] static extern short cnc_dwnend3(ushort h);
    [DllImport(L)] static extern short cnc_dwnstart(ushort h);
    [DllImport(L)] static extern short cnc_download(ushort h, string data, short len);
    [DllImport(L)] static extern short cnc_dwnend(ushort h);
    [DllImport(L)] static extern short cnc_upstart3(ushort h, short type, int s, int e);
    [DllImport(L)] static extern short cnc_upload3(ushort h, ref int len, byte[] b);
    [DllImport(L)] static extern short cnc_upend3(ushort h);
    [DllImport(L)] static extern short cnc_delete(ushort h, short no);
    [DllImport(L)] static extern short cnc_getdtailerr(ushort h, byte[] b);

    static StreamWriter Log; static ushort H;

    static short C(string name, Func<byte[], short> f, byte[] buf = null)
    {
        buf = buf ?? new byte[4096];
        long t0 = DateTime.UtcNow.Ticks; short r = f(buf); long t1 = DateTime.UtcNow.Ticks;
        Log.WriteLine("{0} {1} {2} {3} {4}", t0, t1, name, r, BitConverter.ToString(buf, 0, Math.Min(48, buf.Length)).Replace("-", "")); Log.Flush();
        if (r != 0)
        {
            var e = new byte[8]; cnc_getdtailerr(H, e);
            Console.WriteLine("  {0,-36} ret={1}  dtail err_no={2} err_dtno={3}", name, r, BitConverter.ToInt16(e, 0), BitConverter.ToInt16(e, 2));
        }
        else Console.WriteLine("  {0,-36} ret=0", name);
        System.Threading.Thread.Sleep(30);
        return r;
    }
    static int I32(byte[] b, int o) { return BitConverter.ToInt32(b, o); }
    static short I16(byte[] b, int o) { return BitConverter.ToInt16(b, o); }

    static int Main(string[] a)
    {
        Log = new StreamWriter(a[1], false);
        short ro = cnc_allclibhndl3(a[0], 8193, 10, out H);
        if (ro != 0) { Console.WriteLine("open " + ro); return 1; }
        var ok = true; var b = new byte[4096];

        Console.WriteLine("[1] cnc_wrmacro #100");
        C("cnc_rdmacro(#100)orig", x => cnc_rdmacro(H, 100, 10, x), b);
        int m0 = I32(b, 4); short d0 = I16(b, 8); Console.WriteLine("    orig val={0} dec={1}", m0, d0);
        C("cnc_wrmacro(#100=12.345)", x => cnc_wrmacro(H, 100, 10, 12345, 3));
        C("cnc_rdmacro(#100)after", x => cnc_rdmacro(H, 100, 10, x), b); Console.WriteLine("    after val={0} dec={1}", I32(b, 4), I16(b, 8));
        C("cnc_wrmacro(#100=restore)", x => cnc_wrmacro(H, 100, 10, m0, d0));
        C("cnc_rdmacro(#100)final", x => cnc_rdmacro(H, 100, 10, x), b); Console.WriteLine("    final val={0} dec={1}", I32(b, 4), I16(b, 8));

        Console.WriteLine("[2] cnc_wrmacror #101-#103");
        var mr = new byte[8 + 8 * 3];
        C("cnc_rdmacror(101-103)orig", x => cnc_rdmacror(H, 101, 103, (short)mr.Length, x), mr);
        var mrOrig = (byte[])mr.Clone();
        var mw = (byte[])mr.Clone();
        for (int i = 0; i < 3; i++) { BitConverter.GetBytes(1000 * (i + 1)).CopyTo(mw, 8 + 8 * i); BitConverter.GetBytes((short)1).CopyTo(mw, 12 + 8 * i); }
        C("cnc_wrmacror(101-103)", x => cnc_wrmacror(H, (short)mw.Length, mw));
        C("cnc_rdmacror(101-103)after", x => cnc_rdmacror(H, 101, 103, (short)mr.Length, x), mr); Console.WriteLine("    after " + BitConverter.ToString(mr, 8));
        C("cnc_wrmacror(101-103)restore", x => cnc_wrmacror(H, (short)mrOrig.Length, mrOrig));

        Console.WriteLine("[3] cnc_wrmacror2 #104-#105 (double)");
        int n2 = 2; var dd = new double[2];
        C("cnc_rdmacror2(104,n2)orig", x => cnc_rdmacror2(H, 104, ref n2, dd));
        var ddOrig = (double[])dd.Clone(); Console.WriteLine("    orig {0} {1}", dd[0], dd[1]);
        n2 = 2; var dw = new double[] { 3.14159, -2.5 };
        C("cnc_wrmacror2(104,n2)", x => cnc_wrmacror2(H, 104, ref n2, dw));
        n2 = 2; C("cnc_rdmacror2(104,n2)after", x => cnc_rdmacror2(H, 104, ref n2, dd)); Console.WriteLine("    after {0} {1}", dd[0], dd[1]);
        n2 = 2; C("cnc_wrmacror2(104,n2)restore", x => cnc_wrmacror2(H, 104, ref n2, ddOrig));

        Console.WriteLine("[4] cnc_wrparam 6711");
        var p = new byte[8];
        if (C("cnc_rdparam(6711)orig", x => cnc_rdparam(H, 6711, 0, 8, x), p) == 0)
        {
            var pOrig = (byte[])p.Clone(); Console.WriteLine("    orig ldata={0}", I32(p, 4));
            var pw = (byte[])p.Clone(); BitConverter.GetBytes(I32(p, 4) + 7).CopyTo(pw, 4);
            C("cnc_wrparam(6711=orig+7)", x => cnc_wrparam(H, 8, pw));
            C("cnc_rdparam(6711)after", x => cnc_rdparam(H, 6711, 0, 8, x), p); Console.WriteLine("    after ldata={0}", I32(p, 4));
            C("cnc_wrparam(6711)restore", x => cnc_wrparam(H, 8, pOrig));
            C("cnc_rdparam(6711)final", x => cnc_rdparam(H, 6711, 0, 8, x), p); Console.WriteLine("    final ldata={0}", I32(p, 4));
        }

        Console.WriteLine("[5] cnc_wrtofs offset 1 type 0");
        var t = new byte[8];
        if (C("cnc_rdtofs(1,0)orig", x => cnc_rdtofs(H, 1, 0, 8, x), t) == 0)
        {
            int tOrig = I32(t, 4); Console.WriteLine("    orig={0}", tOrig);
            C("cnc_wrtofs(1,0,=1234)", x => cnc_wrtofs(H, 1, 0, 8, 1234));
            C("cnc_rdtofs(1,0)after", x => cnc_rdtofs(H, 1, 0, 8, x), t); Console.WriteLine("    after={0}", I32(t, 4));
            C("cnc_wrtofs(1,0)restore", x => cnc_wrtofs(H, 1, 0, 8, tOrig));
            C("cnc_rdtofs(1,0)final", x => cnc_rdtofs(H, 1, 0, 8, x), t); Console.WriteLine("    final={0}", I32(t, 4));
        }

        Console.WriteLine("[6] cnc_wrzofs G54 X");
        var z = new byte[8];
        if (C("cnc_rdzofs(1,X)orig", x => cnc_rdzofs(H, 1, 1, 8, x), z) == 0)
        {
            var zOrig = (byte[])z.Clone(); Console.WriteLine("    orig={0} (datano={1} axis={2})", I32(z, 4), I16(z, 0), I16(z, 2));
            var zw = (byte[])z.Clone(); BitConverter.GetBytes(5678).CopyTo(zw, 4);
            C("cnc_wrzofs(G54X=5678)", x => cnc_wrzofs(H, 8, zw));
            C("cnc_rdzofs(1,X)after", x => cnc_rdzofs(H, 1, 1, 8, x), z); Console.WriteLine("    after={0}", I32(z, 4));
            C("cnc_wrzofs(G54X)restore", x => cnc_wrzofs(H, 8, zOrig));
            C("cnc_rdzofs(1,X)final", x => cnc_rdzofs(H, 1, 1, 8, x), z); Console.WriteLine("    final={0}", I32(z, 4));
        }

        Console.WriteLine("[7] pmc_wrpmcrng R100-R103 byte, D100-D101 word");
        var pr = new byte[8 + 4];
        if (C("pmc_rdpmcrng(R100-103)orig", x => pmc_rdpmcrng(H, 5, 0, 100, 103, 12, x), pr) == 0)
        {
            var prOrig = (byte[])pr.Clone(); Console.WriteLine("    orig " + BitConverter.ToString(pr, 8));
            var pwb = (byte[])pr.Clone(); pwb[8] = 0x11; pwb[9] = 0x22; pwb[10] = 0x33; pwb[11] = 0x44;
            C("pmc_wrpmcrng(R100-103,byte)", x => pmc_wrpmcrng(H, 12, pwb));
            C("pmc_rdpmcrng(R100-103)after", x => pmc_rdpmcrng(H, 5, 0, 100, 103, 12, x), pr); Console.WriteLine("    after " + BitConverter.ToString(pr, 8));
            C("pmc_wrpmcrng(R100-103)restore", x => pmc_wrpmcrng(H, 12, prOrig));
            C("pmc_rdpmcrng(R100-103)final", x => pmc_rdpmcrng(H, 5, 0, 100, 103, 12, x), pr); Console.WriteLine("    final " + BitConverter.ToString(pr, 8));
        }
        var pd = new byte[8 + 4];
        if (C("pmc_rdpmcrng(D100-103,word)orig", x => pmc_rdpmcrng(H, 9, 1, 100, 103, 12, x), pd) == 0)
        {
            var pdOrig = (byte[])pd.Clone(); Console.WriteLine("    orig " + BitConverter.ToString(pd, 8));
            var pwd = (byte[])pd.Clone(); BitConverter.GetBytes((short)0x1234).CopyTo(pwd, 8); BitConverter.GetBytes((short)0x5678).CopyTo(pwd, 10);
            C("pmc_wrpmcrng(D100-103,word)", x => pmc_wrpmcrng(H, 12, pwd));
            C("pmc_rdpmcrng(D100-103,word)after", x => pmc_rdpmcrng(H, 9, 1, 100, 103, 12, x), pd); Console.WriteLine("    after " + BitConverter.ToString(pd, 8));
            C("pmc_wrpmcrng(D100-103)restore", x => pmc_wrpmcrng(H, 12, pdOrig));
            C("pmc_rdpmcrng(D100-103,word)final", x => pmc_rdpmcrng(H, 9, 1, 100, 103, 12, x), pd); Console.WriteLine("    final " + BitConverter.ToString(pd, 8));
        }

        Console.WriteLine("[8] download O7999 / O7998, verify, delete");
        short top = 7990, n = 10; var dir = new byte[60 * 10];
        C("cnc_rdprogdir2(7990..)check", x => cnc_rdprogdir2(H, 1, ref top, ref n, x), dir);
        bool exists = false;
        for (int i = 0; i < n; i++) { short no = I16(dir, i * 60); if (no == 7999 || no == 7998) exists = true; }
        Console.WriteLine("    O7998/O7999 already exist: " + exists);
        if (!exists)
        {
            string prg = "\nO7999(FOCAS RE TEST)\nG04X1.\nM30\n%";
            C("cnc_dwnstart3(0)", x => cnc_dwnstart3(H, 0));
            int len = prg.Length;
            short r = C("cnc_download3", x => cnc_download3(H, ref len, prg));
            Console.WriteLine("    download3 sent {0} chars", len);
            C("cnc_dwnend3", x => cnc_dwnend3(H));

            C("cnc_upstart3(O7999)", x => cnc_upstart3(H, 0, 7999, 7999));
            var up = new byte[1024]; int ul = 1024;
            C("cnc_upload3(O7999)", x => cnc_upload3(H, ref ul, x), up);
            Console.WriteLine("    uploaded: " + Encoding.ASCII.GetString(up, 0, Math.Max(0, ul)).Replace("\n", "|"));
            C("cnc_upend3", x => cnc_upend3(H));

            string prg2 = "%\nO7998(FOCAS RE OLD API)\nM30\n%";
            C("cnc_dwnstart", x => cnc_dwnstart(H));
            C("cnc_download(old)", x => cnc_download(H, prg2, (short)prg2.Length));
            C("cnc_dwnend", x => cnc_dwnend(H));

            top = 7990; n = 10;
            C("cnc_rdprogdir2(7990..)after", x => cnc_rdprogdir2(H, 1, ref top, ref n, x), dir);
            for (int i = 0; i < n; i++) Console.WriteLine("    dir O{0}", I16(dir, i * 60));
            C("cnc_delete(7999)", x => cnc_delete(H, 7999));
            C("cnc_delete(7998)", x => cnc_delete(H, 7998));
            top = 7990; n = 10;
            C("cnc_rdprogdir2(7990..)final", x => cnc_rdprogdir2(H, 1, ref top, ref n, x), dir);
            Console.WriteLine("    remaining in range: " + n);
        }

        cnc_freelibhndl(H); Log.Close();
        return ok ? 0 : 2;
    }
}
