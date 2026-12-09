using System;
using System.Runtime.InteropServices;

// Read-only probe #2: PMC, parameter, macro reads to identify sub-request class/arg fields.
static class P2
{
    const string L = "Fwlib32.dll";
    [DllImport(L)] static extern short cnc_allclibhndl3(string ip, ushort port, int timeout, out ushort h);
    [DllImport(L)] static extern short cnc_freelibhndl(ushort h);
    [DllImport(L)] static extern short pmc_rdpmcrng(ushort h, short adr_type, short data_type, ushort s, ushort e, ushort length, byte[] buf);
    [DllImport(L)] static extern short cnc_rdparam(ushort h, short number, short axis, short length, byte[] buf);
    [DllImport(L)] static extern short cnc_rdmacro(ushort h, short number, short length, byte[] buf);

    static int Main(string[] a)
    {
        ushort h;
        short r = cnc_allclibhndl3(a.Length > 0 ? a[0] : "127.0.0.1", 8193, 10, out h);
        Console.WriteLine("open " + r);
        if (r != 0) return 1;
        var pmc = new byte[8 + 10];
        Console.WriteLine("pmc_rdpmcrng D0-D9 byte ret=" + pmc_rdpmcrng(h, 9, 0, 0, 9, (ushort)pmc.Length, pmc) + " " + BitConverter.ToString(pmc));
        var prm = new byte[4 + 4 * 32];
        Console.WriteLine("cnc_rdparam 1020 axis=-1 ret=" + cnc_rdparam(h, 1020, -1, (short)(4 + 4 * 32), prm) + " " + BitConverter.ToString(prm, 0, 16));
        var p2 = new byte[8];
        Console.WriteLine("cnc_rdparam 6711 axis=0 ret=" + cnc_rdparam(h, 6711, 0, 8, p2) + " " + BitConverter.ToString(p2));
        var m = new byte[10];
        Console.WriteLine("cnc_rdmacro #100 ret=" + cnc_rdmacro(h, 100, 10, m) + " " + BitConverter.ToString(m));
        cnc_freelibhndl(h);
        return 0;
    }
}
