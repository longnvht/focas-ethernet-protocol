| API | ret | conn | request sub-blocks class:cmd(arg1..arg5) | response |
|---|---|---|---|---|
| cnc_dwnstart4(0,PATH1)_in_MEM | 0 | 1 | `func11/01 blen=516 body=000000014E3A2F2F434E435F4D454D2F555345522F50415448312F000000000000000000000000000000000000000000..` | `func11/02 blen=256 body=000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000..` |
| cnc_download3 | 0 | 1 | `func12/04 blen=35 body=0A4F3739393728464F434153205245204155544F290A47303458302E330A4D33300A25` | `-` |
| cnc_dwnend3 | 0 | 1 | `RAW A0A0A0A0000113010000` | `RAW A0A0A0A0000313020000` |
| cnc_wrpdf_curdir(1)_in_MEM | 4 | 2 | `1:00B1(1,0,0,0,256)+extra[256]=2F2F434E435F4D454D2F555345522F50415448312F000000` | `rc=4 dlen=0` |
| cnc_pdf_slctmain(O7997)_in_MEM | 0 | 2 | `1:00BA(0,0,0,0,256)+extra[256]=2F2F434E435F4D454D2F555345522F50415448312F4F3739` | `rc=0 dlen=0` |
| cnc_start(AUTO) | 0 | 2 | `1:0001(0,0,0,0,0)` | `rc=0 dlen=0` |
| cnc_search(8500)_in_MEM | -1 | 2 | `1:0003(8500,0,0,0,0)` | `rc=-1 dlen=0` |
| cnc_rdprgnum | 0 | 2 | `1:001C(0,0,0,0,0)` | `rc=0 dlen=8 00001F3D00001F3D` |
| cnc_reset | 0 | 2 | `1:0002(0,0,0,0,0)` | `rc=0 dlen=0` |
| cnc_pdf_slctmain(restore) | 0 | 2 | `1:00BA(0,0,0,0,256)+extra[256]=2F2F434E435F4D454D2F555345522F50415448312F53414D` | `rc=0 dlen=0` |
| cnc_delete(7997) | 0 | 2 | `1:0005(7997,0,0,0,0)` | `rc=0 dlen=0` |
