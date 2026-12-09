using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

// Read-only sweep of FOCAS read APIs. Logs "<t0> <t1> <name> <ret> <hex of first 48 out bytes>" per call.
// Struct outputs are passed as oversized byte[] buffers; no write/modify API is called.
static class PA
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] static extern short cnc_actf(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_acts(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_acts2(ushort h, short a, byte[] b);
    [DllImport(L)] static extern short cnc_alarm(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_absolute(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_machine(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_relative(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_distance(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_relative2(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_machine2(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_distance2(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rddynamic(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rddynamic2(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdposition(ushort h, short a, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdspeed(ushort h, short a, byte[] b);
    [DllImport(L)] static extern short cnc_rdsvmeter(ushort h, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdspmeter(ushort h, short a, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdspload(ushort h, short a, byte[] b);
    [DllImport(L)] static extern short cnc_rdspgear(ushort h, short a, byte[] b);
    [DllImport(L)] static extern short cnc_rdspmaxrpm(ushort h, short a, byte[] b);
    [DllImport(L)] static extern short cnc_rdnspdl(ushort h, out short a);
    [DllImport(L)] static extern short cnc_rdspdlname(ushort h, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdcurrent(ushort h, out short a);
    [DllImport(L)] static extern short cnc_rdalmmsg(ushort h, short a, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdalmmsg2(ushort h, short a, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdalmhistry(ushort h, ushort s, ushort e, ushort l, byte[] b);
    [DllImport(L)] static extern short cnc_rdopmsg(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdopmsg3(ushort h, short a, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_exeprgname(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_exeprgname2(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdseqnum(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdblkcount(ushort h, out int a);
    [DllImport(L)] static extern short cnc_rdactpt(ushort h, out int a, out int b);
    [DllImport(L)] static extern short cnc_rdmdipntr(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdexecpt(ushort h, byte[] a, byte[] b);
    [DllImport(L)] static extern short cnc_modal(ushort h, short a, short b, byte[] c);
    [DllImport(L)] static extern short cnc_rdgcode(ushort h, short a, short b, ref short n, byte[] c);
    [DllImport(L)] static extern short cnc_rdcommand(ushort h, short a, short b, ref short n, byte[] c);
    [DllImport(L)] static extern short cnc_rdprogdir(ushort h, short a, short s, short e, ushort l, byte[] b);
    [DllImport(L)] static extern short cnc_rdprogdir2(ushort h, short a, ref short top, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdprogdir3(ushort h, short a, ref int top, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_rdproginfo(ushort h, short a, short l, byte[] b);
    [DllImport(L)] static extern short cnc_upstart(ushort h, short no);
    [DllImport(L)] static extern short cnc_upload(ushort h, byte[] b, ref ushort l);
    [DllImport(L)] static extern short cnc_upend(ushort h);
    [DllImport(L)] static extern short cnc_upstart3(ushort h, short type, int s, int e);
    [DllImport(L)] static extern short cnc_upload3(ushort h, ref int l, byte[] b);
    [DllImport(L)] static extern short cnc_upend3(ushort h);
    [DllImport(L)] static extern short cnc_rdtofs(ushort h, short no, short type, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdtofsr(ushort h, short s, short e, short type, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdtofsinfo(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdzofs(ushort h, short no, short axis, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdzofsr(ushort h, short s, short axis, short e, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdzofsinfo(ushort h, out short a);
    [DllImport(L)] static extern short cnc_rdmacror(ushort h, short s, short e, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdmacror2(ushort h, int s, ref int n, double[] b);
    [DllImport(L)] static extern short cnc_rdmacroinfo(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdpmacro(ushort h, int no, byte[] b);
    [DllImport(L)] static extern short cnc_rdparar(ushort h, ref short s, short axis, ref short e, ref short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdparanum(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdparainfo(ushort h, short s, ushort n, byte[] b);
    [DllImport(L)] static extern short cnc_rdset(ushort h, short no, short axis, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdsetinfo(ushort h, short s, ushort n, byte[] b);
    [DllImport(L)] static extern short cnc_diagnoss(ushort h, short no, short axis, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rddiagnum(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rddiaginfo(ushort h, short s, ushort n, byte[] b);
    [DllImport(L)] static extern short cnc_rdpitchr(ushort h, short s, short e, short l, byte[] b);
    [DllImport(L)] static extern short cnc_rdtimer(ushort h, short type, byte[] b);
    [DllImport(L)] static extern short cnc_rdopnlsgnl(ushort h, short slct, byte[] b);
    [DllImport(L)] static extern short cnc_rdsyssoft(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdsyssoft2(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_sysconfig(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdsyshard(ushort h, short s, ref short n, byte[] b);
    [DllImport(L)] static extern short cnc_getpath(ushort h, out short a, out short b);
    [DllImport(L)] static extern short cnc_rdetherinfo(ushort h, out short a, out short b);
    [DllImport(L)] static extern short cnc_rdaxisdata(ushort h, short cls, short[] type, short n, ref short len, byte[] b);
    [DllImport(L)] static extern short cnc_rdtlinfo(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdtlusegrp(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdmaxgrp(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdmaxtool(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdngrp(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_rdntool(ushort h, short g, byte[] b);
    [DllImport(L)] static extern short cnc_rdlife(ushort h, short g, byte[] b);
    [DllImport(L)] static extern short cnc_rdcount(ushort h, short g, byte[] b);
    [DllImport(L)] static extern short cnc_rdusegrpid(ushort h, byte[] b);
    [DllImport(L)] static extern short cnc_getdtailerr(ushort h, byte[] b);
    [DllImport(L)] static extern short pmc_rdpmcrng(ushort h, short adr, short dt, ushort s, ushort e, ushort l, byte[] b);
    [DllImport(L)] static extern short pmc_rdpmcinfo(ushort h, short adr, byte[] b);
    [DllImport(L)] static extern short pmc_rdpmctitle(ushort h, byte[] b);
    [DllImport(L)] static extern short pmc_getdtailerr(ushort h, byte[] b);

    static StreamWriter Log;
    static byte[] B() { return new byte[16384]; }

    static readonly System.Collections.Generic.List<Tuple<string, Func<byte[], short>>> Q = new System.Collections.Generic.List<Tuple<string, Func<byte[], short>>>();
    static short FirstPrg;
    static void Call(string name, Func<byte[], short> f) { Q.Add(Tuple.Create(name, f)); }

    static void Exec(int idx, string name, Func<byte[], short> f)
    {
        File.AppendAllText(Prog, "BEGIN " + idx + " " + name + Environment.NewLine);
        var buf = B();
        long t0 = DateTime.UtcNow.Ticks;
        short r;
        try { r = f(buf); } catch (Exception ex) { r = -9999; Console.WriteLine(name + " threw " + ex.GetType().Name); }
        long t1 = DateTime.UtcNow.Ticks;
        Log.WriteLine("{0} {1} {2} {3} {4}", t0, t1, name, r, BitConverter.ToString(buf, 0, 48).Replace("-", ""));
        Log.Flush();
        Console.WriteLine("{0,-34} ret={1}", name, r);
        System.Threading.Thread.Sleep(30); // keep packets of different calls apart in time
    }

    static string Prog;

    static int Main(string[] a)
    {
        int start = a.Length > 2 ? int.Parse(a[2]) : 0;
        FirstPrg = a.Length > 3 ? short.Parse(a[3]) : (short)0;
        Prog = a[1] + ".progress";
        Log = new StreamWriter(a[1], true);
        ushort h;
        long t0 = DateTime.UtcNow.Ticks;
        short ro = cnc_allclibhndl3(a[0], 8193, 10, out h);
        Log.WriteLine("{0} {1} cnc_allclibhndl3 {2} {3:X4}", t0, DateTime.UtcNow.Ticks, ro, h);
        if (ro != 0) { Console.WriteLine("open failed " + ro); return 1; }
        const short AX = 32;
        short n;

        // --- position / motion ---
        Call("cnc_absolute(-1)", b => cnc_absolute(h, -1, 4 + 4 * AX, b));
        Call("cnc_machine(-1)", b => cnc_machine(h, -1, 4 + 4 * AX, b));
        Call("cnc_relative(-1)", b => cnc_relative(h, -1, 4 + 4 * AX, b));
        Call("cnc_distance(-1)", b => cnc_distance(h, -1, 4 + 4 * AX, b));
        Call("cnc_machine2(-1)", b => cnc_machine2(h, -1, 4 + 4 * AX, b));
        Call("cnc_relative2(-1)", b => cnc_relative2(h, -1, 4 + 4 * AX, b));
        Call("cnc_distance2(-1)", b => cnc_distance2(h, -1, 4 + 4 * AX, b));
        Call("cnc_absolute(1)", b => cnc_absolute(h, 1, 8, b));
        Call("cnc_rddynamic(-1)", b => cnc_rddynamic(h, -1, 22 + 16 * AX, b));
        Call("cnc_rddynamic2(-1)", b => cnc_rddynamic2(h, -1, 28 + 16 * AX, b));
        Call("cnc_rddynamic2(1)", b => cnc_rddynamic2(h, 1, 28 + 16, b));
        Call("cnc_rdposition(-1)", b => { short k = AX; return cnc_rdposition(h, -1, ref k, b); });
        Call("cnc_rdaxisdata(cls1,types0-3)", b => { short len = AX; return cnc_rdaxisdata(h, 1, new short[] { 0, 1, 2, 3 }, 4, ref len, b); });
        Call("cnc_actf", b => cnc_actf(h, b));
        Call("cnc_rdspeed(-1)", b => cnc_rdspeed(h, -1, b));
        Call("cnc_rdsvmeter", b => { short k = AX; return cnc_rdsvmeter(h, ref k, b); });
        Call("cnc_rdcurrent", b => { short x; var r = cnc_rdcurrent(h, out x); BitConverter.GetBytes(x).CopyTo(b, 0); return r; });

        // --- spindle ---
        Call("cnc_acts", b => cnc_acts(h, b));
        Call("cnc_acts2(-1)", b => cnc_acts2(h, -1, b));
        Call("cnc_rdnspdl", b => { short x; var r = cnc_rdnspdl(h, out x); BitConverter.GetBytes(x).CopyTo(b, 0); return r; });
        Call("cnc_rdspdlname", b => { short k = 8; return cnc_rdspdlname(h, ref k, b); });
        Call("cnc_rdspmeter(0)", b => { short k = 8; return cnc_rdspmeter(h, 0, ref k, b); });
        Call("cnc_rdspload(-1)", b => cnc_rdspload(h, -1, b));
        Call("cnc_rdspgear(-1)", b => cnc_rdspgear(h, -1, b));
        Call("cnc_rdspmaxrpm(-1)", b => cnc_rdspmaxrpm(h, -1, b));

        // --- alarm / messages ---
        Call("cnc_alarm", b => cnc_alarm(h, b));
        Call("cnc_rdalmmsg(-1)", b => { short k = 10; return cnc_rdalmmsg(h, -1, ref k, b); });
        Call("cnc_rdalmmsg2(-1)", b => { short k = 10; return cnc_rdalmmsg2(h, -1, ref k, b); });
        Call("cnc_rdalmhistry(1-5)", b => cnc_rdalmhistry(h, 1, 5, 4096, b));
        Call("cnc_rdopmsg(0)", b => cnc_rdopmsg(h, 0, 6 + 256, b));
        Call("cnc_rdopmsg3(-1)", b => { short k = 5; return cnc_rdopmsg3(h, -1, ref k, b); });

        // --- program execution state ---
        Call("cnc_exeprgname", b => cnc_exeprgname(h, b));
        Call("cnc_exeprgname2", b => cnc_exeprgname2(h, b));
        Call("cnc_rdseqnum", b => cnc_rdseqnum(h, b));
        Call("cnc_rdblkcount", b => { int x; var r = cnc_rdblkcount(h, out x); BitConverter.GetBytes(x).CopyTo(b, 0); return r; });
        Call("cnc_rdactpt", b => { int x, y; var r = cnc_rdactpt(h, out x, out y); BitConverter.GetBytes(x).CopyTo(b, 0); BitConverter.GetBytes(y).CopyTo(b, 4); return r; });
        Call("cnc_rdmdipntr", b => cnc_rdmdipntr(h, b));
        Call("cnc_rdexecpt", b => cnc_rdexecpt(h, b, new byte[64]));
        Call("cnc_modal(-1,0)", b => cnc_modal(h, -1, 0, b));
        Call("cnc_modal(0,0)", b => cnc_modal(h, 0, 0, b));
        Call("cnc_modal(-2,0)", b => cnc_modal(h, -2, 0, b));
        Call("cnc_rdgcode(-1,1)", b => { short k = 32; return cnc_rdgcode(h, -1, 1, ref k, b); });
        Call("cnc_rdcommand(-1,1)", b => { short k = 32; return cnc_rdcommand(h, -1, 1, ref k, b); });

        // --- program directory / upload (read program text) ---
        Call("cnc_rdproginfo(0)", b => cnc_rdproginfo(h, 0, 12, b));
        Call("cnc_rdprogdir(0,1-9999)", b => cnc_rdprogdir(h, 0, 1, 9999, 1024, b));
        Call("cnc_rdprogdir2(1,top1,n10)", b => { short top = 1; short k = 10; var r = cnc_rdprogdir2(h, 1, ref top, ref k, b); if (r == 0 && k > 0) { FirstPrg = BitConverter.ToInt16(b, 0); File.AppendAllText(Prog, "PRG " + FirstPrg + Environment.NewLine); } return r; });
        Call("cnc_rdprogdir3(2,top1,n10)", b => { int top = 1; short k = 10; return cnc_rdprogdir3(h, 2, ref top, ref k, b); });
        Call("cnc_upstart(first)", b => FirstPrg > 0 ? cnc_upstart(h, FirstPrg) : (short)-9998);
        Call("cnc_upload", b => { ushort l = 256; return FirstPrg > 0 ? cnc_upload(h, b, ref l) : (short)-9998; });
        Call("cnc_upend", b => FirstPrg > 0 ? cnc_upend(h) : (short)-9998);
        Call("cnc_upstart3(0,first)", b => FirstPrg > 0 ? cnc_upstart3(h, 0, FirstPrg, FirstPrg) : (short)-9998);
        Call("cnc_upload3", b => { int l = 1024; return FirstPrg > 0 ? cnc_upload3(h, ref l, b) : (short)-9998; });
        Call("cnc_upend3", b => FirstPrg > 0 ? cnc_upend3(h) : (short)-9998);

        // --- offsets ---
        Call("cnc_rdtofsinfo", b => cnc_rdtofsinfo(h, b));
        Call("cnc_rdtofs(1,type0)", b => cnc_rdtofs(h, 1, 0, 8, b));
        Call("cnc_rdtofs(1,type1)", b => cnc_rdtofs(h, 1, 1, 8, b));
        Call("cnc_rdtofsr(1-5,type0)", b => cnc_rdtofsr(h, 1, 5, 0, 6 + 4 * 5, b));
        Call("cnc_rdtofsr(1-5,type-1)", b => cnc_rdtofsr(h, 1, 5, -1, 6 + 16 * 5, b));
        Call("cnc_rdzofsinfo", b => { short x; var r = cnc_rdzofsinfo(h, out x); BitConverter.GetBytes(x).CopyTo(b, 0); return r; });
        Call("cnc_rdzofs(G54=1,-1)", b => cnc_rdzofs(h, 1, -1, 4 + 4 * AX, b));
        Call("cnc_rdzofsr(0-6,-1)", b => cnc_rdzofsr(h, 0, -1, 6, 6 + 4 * AX * 7, b));

        // --- macro variables ---
        Call("cnc_rdmacroinfo", b => cnc_rdmacroinfo(h, b));
        Call("cnc_rdmacror(100-105)", b => cnc_rdmacror(h, 100, 105, 8 + 8 * 6, b));
        Call("cnc_rdmacror2(100,n5)", b => { int k = 5; var d = new double[5]; var r = cnc_rdmacror2(h, 100, ref k, d); Buffer.BlockCopy(d, 0, b, 0, 40); return r; });
        Call("cnc_rdmacror2(#1,n3)", b => { int k = 3; var d = new double[3]; var r = cnc_rdmacror2(h, 1, ref k, d); Buffer.BlockCopy(d, 0, b, 0, 24); return r; });
        Call("cnc_rdpmacro(10000)", b => cnc_rdpmacro(h, 10000, b));

        // --- parameters / settings / diagnosis / pitch ---
        Call("cnc_rdparanum", b => cnc_rdparanum(h, b));
        Call("cnc_rdparainfo(0,n10)", b => cnc_rdparainfo(h, 0, 10, b));
        Call("cnc_rdparar(1020..1023,-1)", b => { short s = 1020, e = 1023, l = 4096; return cnc_rdparar(h, ref s, -1, ref e, ref l, b); });
        Call("cnc_rdset(0,0)", b => cnc_rdset(h, 0, 0, 8, b));
        Call("cnc_rdsetinfo(0,n10)", b => cnc_rdsetinfo(h, 0, 10, b));
        Call("cnc_rddiagnum", b => cnc_rddiagnum(h, b));
        Call("cnc_rddiaginfo(0,n10)", b => cnc_rddiaginfo(h, 0, 10, b));
        Call("cnc_diagnoss(300,-1)", b => cnc_diagnoss(h, 300, -1, 4 + 4 * AX, b));
        Call("cnc_diagnoss(1000,0)", b => cnc_diagnoss(h, 1000, 0, 8, b));
        Call("cnc_rdpitchr(0-9)", b => cnc_rdpitchr(h, 0, 9, 6 + 10, b));

        // --- timers / system ---
        for (short t = 0; t <= 3; t++) { short tt = t; Call("cnc_rdtimer(" + tt + ")", b => cnc_rdtimer(h, tt, b)); }
        Call("cnc_rdsyssoft", b => cnc_rdsyssoft(h, b));
        Call("cnc_rdsyssoft2", b => cnc_rdsyssoft2(h, b));
        Call("cnc_sysconfig", b => cnc_sysconfig(h, b));
        Call("cnc_rdsyshard(1,n10)", b => { short k = 10; return cnc_rdsyshard(h, 1, ref k, b); });
        Call("cnc_getpath", b => { short x, y; var r = cnc_getpath(h, out x, out y); BitConverter.GetBytes(x).CopyTo(b, 0); BitConverter.GetBytes(y).CopyTo(b, 2); return r; });
        Call("cnc_rdetherinfo", b => { short x, y; var r = cnc_rdetherinfo(h, out x, out y); BitConverter.GetBytes(x).CopyTo(b, 0); BitConverter.GetBytes(y).CopyTo(b, 2); return r; });
        Call("cnc_rdopnlsgnl(0x3F)", b => cnc_rdopnlsgnl(h, 0x3F, b));

        // --- tool life ---
        Call("cnc_rdtlinfo", b => cnc_rdtlinfo(h, b));
        Call("cnc_rdmaxgrp", b => cnc_rdmaxgrp(h, b));
        Call("cnc_rdmaxtool", b => cnc_rdmaxtool(h, b));
        Call("cnc_rdngrp", b => cnc_rdngrp(h, b));
        Call("cnc_rdntool(1)", b => cnc_rdntool(h, 1, b));
        Call("cnc_rdlife(1)", b => cnc_rdlife(h, 1, b));
        Call("cnc_rdcount(1)", b => cnc_rdcount(h, 1, b));
        Call("cnc_rdtlusegrp", b => cnc_rdtlusegrp(h, b));
        Call("cnc_rdusegrpid", b => cnc_rdusegrpid(h, b));

        // --- PMC ---
        Call("pmc_rdpmcinfo(-1)", b => pmc_rdpmcinfo(h, -1, b));
        Call("pmc_rdpmctitle", b => pmc_rdpmctitle(h, b));
        string[] area = { "G", "F", "Y", "X", "A", "R", "T", "K", "C", "D" };
        for (short at = 0; at <= 9; at++) { short aa = at; Call("pmc_rdpmcrng(" + area[aa] + "0-3,byte)", b => pmc_rdpmcrng(h, aa, 0, 0, 3, 8 + 4, b)); }
        Call("pmc_rdpmcrng(D0-3,word)", b => pmc_rdpmcrng(h, 9, 1, 0, 3, 8 + 4, b));
        Call("pmc_rdpmcrng(D0-7,long)", b => pmc_rdpmcrng(h, 9, 2, 0, 7, 8 + 8, b));
        Call("pmc_rdpmcrng(R100-199,byte)", b => pmc_rdpmcrng(h, 5, 0, 100, 199, 8 + 100, b));
        Call("pmc_getdtailerr", b => pmc_getdtailerr(h, b));
        Call("cnc_getdtailerr", b => cnc_getdtailerr(h, b));

        for (int i = start; i < Q.Count; i++) Exec(i, Q[i].Item1, Q[i].Item2);
        File.AppendAllText(Prog, "DONE" + Environment.NewLine);

        t0 = DateTime.UtcNow.Ticks;
        short rc = cnc_freelibhndl(h);
        Log.WriteLine("{0} {1} cnc_freelibhndl {2} -", t0, DateTime.UtcNow.Ticks, rc);
        Log.Close();
        return 0;
    }
}
