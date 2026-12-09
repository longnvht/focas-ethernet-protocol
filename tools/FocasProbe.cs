using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

// Read-only FOCAS probe. Build x86: Fwlib32.dll is a 32-bit DLL.
static class F
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] public static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] public static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] public static extern short cnc_sysinfo(ushort h, byte[] odbsys);          // ODBSYS 18 bytes
    [DllImport(L)] public static extern short cnc_statinfo(ushort h, byte[] odbst);          // ODBST
    [DllImport(L)] public static extern short cnc_rdcncid(ushort h, uint[] id);              // 4 x uint
    [DllImport(L)] public static extern short cnc_rdprgnum(ushort h, byte[] odbpro);
    [DllImport(L)] public static extern short cnc_absolute2(ushort h, short axis, short len, byte[] odbaxis);
    [DllImport(L)] public static extern short cnc_rdaxisname(ushort h, ref short num, byte[] odbaxisname);
    [DllImport(L)] public static extern short cnc_alarm2(ushort h, out int alarm);
    [DllImport(L)] public static extern short cnc_rdexecprog(ushort h, ref ushort len, out short blknum, byte[] data);
}

static class P
{
    static short S(byte[] b, int o) { return BitConverter.ToInt16(b, o); }
    static int I(byte[] b, int o) { return BitConverter.ToInt32(b, o); }
    static string A(byte[] b, int o, int n) { return Encoding.ASCII.GetString(b, o, n).Replace('\0', ' '); }

    static int Main(string[] args)
    {
        string ip = args.Length > 0 ? args[0] : "192.0.2.10";
        ushort port = 8193; ushort h;
        Console.WriteLine("Process is " + (IntPtr.Size * 8) + "-bit");
        short r = F.cnc_allclibhndl3(ip, port, 10, out h);
        Console.WriteLine("cnc_allclibhndl3 -> ret={0} handle=0x{1:X4} (bit15 ethernet={2})", r, h, (h & 0x8000) != 0);
        if (r != 0) return 1;
        try
        {
            var sys = new byte[18];
            r = F.cnc_sysinfo(h, sys);
            Console.WriteLine("cnc_sysinfo ret={0} addinfo=0x{1:X} max_axis={2} cnc_type='{3}' mt_type='{4}' series='{5}' version='{6}' axes='{7}'",
                r, S(sys,0), S(sys,2), A(sys,4,2), A(sys,6,2), A(sys,8,4), A(sys,12,4), A(sys,16,2));

            var id = new uint[4];
            r = F.cnc_rdcncid(h, id);
            Console.WriteLine("cnc_rdcncid ret={0} id={1:X8}-{2:X8}-{3:X8}-{4:X8}", r, id[0], id[1], id[2], id[3]);

            var st = new byte[32];
            r = F.cnc_statinfo(h, st);
            Console.WriteLine("cnc_statinfo ret={0} hdck={1} tmmode={2} aut={3} run={4} motion={5} mstb={6} emergency={7} alarm={8} edit={9}",
                r, S(st,0), S(st,2), S(st,4), S(st,6), S(st,8), S(st,10), S(st,12), S(st,14), S(st,16));

            int alm; r = F.cnc_alarm2(h, out alm);
            Console.WriteLine("cnc_alarm2 ret={0} alarm bits=0x{1:X8}", r, alm);

            var pro = new byte[12];
            r = F.cnc_rdprgnum(h, pro);
            Console.WriteLine("cnc_rdprgnum ret={0} running O{1} main O{2}", r, I(pro,4), I(pro,8));

            short n = 32; var an = new byte[4 * 32];
            r = F.cnc_rdaxisname(h, ref n, an);
            var names = new StringBuilder();
            for (int i = 0; i < n; i++) names.Append((char)an[i*2]).Append(an[i*2+1] > 32 ? ((char)an[i*2+1]).ToString() : "").Append(' ');
            Console.WriteLine("cnc_rdaxisname ret={0} n={1} axes={2}", r, n, names);

            var ax = new byte[4 + 4 * 32];
            r = F.cnc_absolute2(h, -1, (short)(4 + 4 * 32), ax);
            var pos = new StringBuilder();
            for (int i = 0; i < n; i++) pos.Append(I(ax, 4 + 4*i)).Append(' ');
            Console.WriteLine("cnc_absolute2 ret={0} raw abs (increment units)= {1}", r, pos);

            ushort len = 256; short blk; var ex = new byte[256];
            r = F.cnc_rdexecprog(h, ref len, out blk, ex);
            Console.WriteLine("cnc_rdexecprog ret={0} blk={1} text='{2}'", r, blk, A(ex,0,len).Replace('\n','|'));

            Console.WriteLine("--- FANUC modules loaded in process ---");
            foreach (ProcessModule m in Process.GetCurrentProcess().Modules)
                if (m.ModuleName.ToLower().StartsWith("fwlib")) Console.WriteLine("  " + m.ModuleName + "  " + m.FileName);
        }
        finally { Console.WriteLine("cnc_freelibhndl ret={0}", F.cnc_freelibhndl(h)); }
        return 0;
    }
}
