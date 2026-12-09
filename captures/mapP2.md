| API | ret | conn | request sub-blocks class:cmd(arg1..arg5) | response |
|---|---|---|---|---|
| cnc_settimeout(10) | 0 | 2 | `1:0018(0,0,0,0,0)` | `func01/02 blen=360 body=00110005000300200008000A00030003000300030001000100010000000106000000000000000000204D000100000003..` |
| cnc_getfigure(0) | 0 | 2 | `1:001B(0,0,0,0,0)` | `rc=0 dlen=132 00000009000300030003000300030003..` |
| cnc_rdopmode(sentinel) | 0 | 2 | `1:0057(0,0,0,0,0)` | `rc=0 dlen=16 00010900030003000300030003000300` |
| cnc_rdmdiprgstat(sentinel) | -7 | - | (no packet: decided locally) | |
| cnc_rdtofsinfo2 | 0 | 2 | `1:000A(0,0,0,0,0)` | `rc=0 dlen=8 0000019000020000` |
| pmc_rdcntldata(0,0,0) | 3 | 2 | `2:8004(0,0,0,0,0)` | `rc=3 dlen=0` |
| cnc_rdtool(1,n1) | 6 | 2 | `1:014B(1,1,0,0,0)` | `rc=6 dlen=4 00000000` |
| cnc_rdtool_f2(1,n1) | 6 | 2 | `1:0186(1,1,0,0,0)` | `rc=6 dlen=0` |
| cnc_rdmagazine(n1) | 6 | 2 | `1:0150(0,0,0,0,12)+extra[12]=000000010000000100000000` | `rc=6 dlen=4 00000000` |
| cnc_rdtoolgrp(1) | 6 | 2 | `1:008B(1,1,0,0,0)` | `rc=6 dlen=0` |
| cnc_toolnum(1,1) | 6 | 2 | `1:004D(1,1,1,0,0)` | `rc=6 dlen=0` |
