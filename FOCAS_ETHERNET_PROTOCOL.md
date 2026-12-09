# Giao thức FOCAS/Ethernet (TCP 8193) – kết quả dịch ngược

Nguồn bằng chứng:
- Phân tích tĩnh `Fwlib32.dll` và `FWLIBE1.DLL` (bản FANUC_API2013) bằng Ghidra.
- Bắt gói thật qua relay giữa ứng dụng và CNC (`captures/raw.log`, `captures/calls.log`).
- Client tự viết không dùng DLL (`tools/FocasRaw.cs`), cho kết quả trùng với Fwlib32.

Máy thử: VM 192.0.2.10, `cnc_sysinfo` trả về cnc_type `" 0"`, mt `" M"`, 3 trục, server protocol version 3.

Mức độ tin cậy:
- **[QS]** quan sát trực tiếp trên dây hoặc trong code.
- **[SL]** suy luận, chưa kiểm chứng.

---

## 1. Header (10 byte, big-endian)

| Offset | Kích thước | Trường | Giá trị |
|---|---|---|---|
| 0 | 4 | magic | `A0 A0 A0 A0` [QS], sai thì DLL báo `EW_PROTOCOL` (-17) |
| 4 | 2 | version | client `0001`, server `0003` [QS] |
| 6 | 1 | func | xem bảng dưới |
| 7 | 1 | dir | `01` yêu cầu, `02` phản hồi, `03` lỗi, `04` gửi một chiều, không có phản hồi (thấy ở `0x12`, `0x18`) |
| 8 | 2 | body_len | tối đa 1450 / 2910 / 3470 byte khi server version <3 / =3 / >3 [QS, code nhận] |

| func | Ý nghĩa | Socket |
|---|---|---|
| `01` | mở phiên, body = `00 01` hoặc `00 02` (số socket) | cả hai |
| `02` | đóng phiên, body rỗng | cả hai |
| `21` | yêu cầu/phản hồi dữ liệu (mọi lệnh đọc `cnc_*`/`pmc_*`) | socket 2 |
| `11` | bắt đầu download chương trình (`cnc_dwnstart`/`dwnstart3`), body 516 byte = `00 00 00 01` + 0; server trả 256 byte | socket 1 |
| `12` | client đẩy văn bản chương trình (dir **04**, server không trả lời) (`cnc_download`/`download3`) | socket 1 |
| `13` | kết thúc download (dir 01), server xác nhận (dir 02) (`cnc_dwnend`/`dwnend3`) | socket 1 |
| `15` | bắt đầu upload chương trình (`cnc_upstart`/`upstart3`) | socket 1 |
| `16` | server đẩy dữ liệu chương trình (ASCII, có `%` đầu/cuối) | socket 1 |
| `17` | server báo hết dữ liệu (dir 01); client xác nhận (dir 02, `cnc_upend`) | socket 1 |
| `18` | client kết thúc upload kiểu 3 (dir 04, body 8 byte 0, `cnc_upend3`) | socket 1 |

**Hai socket [QS]:** `cnc_allclibhndl3` mở 2 kết nối TCP, mỗi kết nối gửi func `01` với số socket 1 và 2. Lệnh `0x21` chạy trên socket 2. Truyền chương trình (func `15`–`18`) chạy trên socket 1. Client chỉ đọc dữ liệu thì một socket (số 2) là đủ, đã kiểm chứng bằng `FocasRaw.cs`.

Phản hồi của func `01` có body 360 byte = 10 × 32 + 40 (code nhận kiểm tra đúng công thức này). Trong đó có max_axis = 32 và chuỗi `" M"`; các trường còn lại chưa giải mã.

## 2. Body của func `0x21`

```
Yêu cầu : count u16 | count × [ len u16 (=28) | class u16 | path u16 | cmd u16 | a1 i32 | a2 i32 | a3 i32 | a4 i32 | a5 i32 ]
Phản hồi: count u16 | count × [ len u16 | class u16 | path u16 | cmd u16 | rc i16 | detail i32 | dlen u16 | data[dlen] ]
           offset:    +0         +2          +4         +6        +8       +10          +14       +16
```

- **class:** 1 = CNC, 2 = PMC [QS].
- **path:** luôn = 1 trong các lần bắt (máy 1 path); đây có lẽ là số path [SL].
- **rc:** chính là mã trả về của hàm API (1 = `EW_FUNC`, 3 = `EW_NUMBER`, 6 = `EW_NOOPT`…) [QS].
- Một hàm API có thể gửi **nhiều sub-request trong một gói**, ví dụ `cnc_rddynamic2` gửi 9 lệnh [QS].
- Khi kết quả vượt giới hạn body, DLL tự **chia trang**. Ví dụ `cnc_rdzofsr(0-6)` gửi `(0..4)` rồi `(5..6)`; `cnc_rdprogdir` gửi `(1,19)` rồi `(8501,19)` [QS].

**Kiểu giá trị số** (vị trí, offset, tham số, macro): `i32 giá trị | i16 (=10) | i16 số chữ số thập phân` [QS]. Ô macro trống có số thập phân = `-1` [QS]. Việc 10 là cơ số chỉ là suy luận [SL].

## 3. Bảng lệnh (class:cmd và đối số a1..a5)

Ký hiệu `(s,e)` = số bắt đầu, số kết thúc. "Cục bộ" = DLL tự trả kết quả, không gửi gói nào.

### Vị trí và chuyển động
| API | Gói gửi |
|---|---|
| cnc_absolute(axis) | `1:0026(4, axis)` |
| cnc_machine(axis) | `1:0026(1, axis)` |
| cnc_relative(axis) | `1:0026(6, axis)` |
| cnc_distance(axis) | `1:0026(7, axis)` |
| cnc_relative2 | `1:0026(2, axis)` |
| cnc_absolute2 | `1:0026(0, axis)` |
| cnc_machine2 / cnc_distance2 | cục bộ, ret 4 / -7 trên VM này |
| cnc_rddynamic2(axis) | `001A + 001C + 001D + 0024 + 0025 + 0026(4,ax) + 0026(1,ax) + 0026(6,ax) + 0026(7,ax)` |
| cnc_rdposition(-1) / cnc_rdaxisdata(cls 1) | `00A4(0) + 0089(-1) + 0088(1) + 0088(2) + 00A3(0,-1) + 0026(0..3,-1) + 00A4(0)` |
| cnc_actf | `1:0024` |
| cnc_rdspeed(-1) | `00A4(3) + 008A(1) + 0088(3) + 0088(4) + 0024 + 0025 + 00A4(3)` |
| cnc_rdsvmeter | `00A4(2) + 0089(0) + 0056(1) + 00A4(2)` |
| cnc_rdaxisname | `1:0089` |

Lệnh `0x00A4(k)` trả về một số đếm (k=0 cho 3 trục, k=1 cho 1 spindle). DLL thường gửi nó ở **đầu và cuối** một gói ghép; tôi đoán để kiểm tra số trục không đổi giữa chừng [SL].

Mã loại vị trí của `0x0026` đã thấy: 0, 1, 2, 3, 4, 6, 7. Ý nghĩa tương ứng với từng API ghi ở bảng trên [QS]; ý nghĩa chung của từng mã chưa xác định.

### Spindle
| API | Gói gửi |
|---|---|
| cnc_acts | `1:0025` |
| cnc_acts2(sp) | `00A4(1) + 0040(3, sp) + 00A4(1)` |
| cnc_rdspload(sp) | `… 0040(0, sp) …` |
| cnc_rdspmaxrpm(sp) | `… 0040(1, sp) …` |
| cnc_rdspgear(sp) | `… 0040(2, sp) …` |
| cnc_rdspmeter | `00A4(1) + 008A(-1) + 0040(4,-1) + 00A4(1)` |
| cnc_rdspdlname | `1:008A(0)` |
| cnc_rdnspdl | `1:00A4(1)` |

### Alarm và thông báo
| API | Gói gửi |
|---|---|
| cnc_alarm / cnc_alarm2 | `1:001A` |
| cnc_rdalmmsg(type, n) | `1:0023(type, n, 2, 32)` |
| cnc_rdalmmsg2(type, n) | `1:0023(type, n, 2, 64)` (a4 = độ dài message) |
| cnc_rdalmhistry(s, e) | `1:006C(s, e, 1)`, VM trả rc 1 |
| cnc_rdopmsg(type) | `1:0034(type)` |
| cnc_rdopmsg3(type, n) | `1:00D0(0, type, n)` |

### Trạng thái chạy chương trình
| API | Gói gửi |
|---|---|
| cnc_statinfo | `1:0019 + 1:00E1 + 1:0098` |
| cnc_rdprgnum | `1:001C` |
| cnc_rdseqnum | `1:001D` |
| cnc_exeprgname | `1:00CF` |
| cnc_exeprgname2 | `1:00FC` (256 byte; bắt đầu bằng `"O0\0NC_MEM/USER/P…"`, mới xem 16 byte đầu) |
| cnc_rdexecprog(len) | `1:0020(len)` |
| cnc_rdblkcount | `1:0035` |
| cnc_rdactpt | `1:0162` |
| cnc_rdmdipntr | `1:0038` |
| cnc_modal(type, blk) | `1:0021(type, blk)`; riêng type -2 → `1:0022(-1, blk)` |
| cnc_rdgcode(type, blk) | `1:0096(type, blk)` |
| cnc_rdcommand(type, blk) | `1:0097(type, blk)` |
| cnc_rdexecpt | cục bộ, -7 |

### Chương trình
| API | Gói gửi |
|---|---|
| cnc_rdproginfo | `1:0007` |
| cnc_rdprogdir(type 0) | `1:0006(start, 19)`, tự chia trang |
| cnc_rdprogdir2(type, top, n) | `1:0006(top, n, 1)` |
| cnc_rdprogdir3(type, top, n) | `1:0006(top, n, 3)` |
| cnc_upstart / cnc_upstart3 | socket 1: func `15`. Body 516 byte = `00 00 00 01` + chuỗi ASCII `"O8500-O8500"` + phần đệm 0 |
| (server) | func `16`: văn bản chương trình; rồi func `17` dir 01: hết dữ liệu |
| cnc_upload / cnc_upload3 | cục bộ (đọc từ buffer đã nhận) |
| cnc_upend | socket 1: func `17` dir 02 |
| cnc_upend3 | socket 1: func `18` dir 04, body 8 byte 0 |

### Offset
| API | Gói gửi |
|---|---|
| cnc_rdtofsinfo | `1:000A` |
| cnc_rdtofs(no, type) | `1:0008(no, no, 1000+type)` |
| cnc_rdzofsinfo | `1:000D` |
| cnc_rdzofs(no, axis) | `1:000B(no, no, axis)` |
| cnc_rdzofsr(s, axis, e) | `1:000B(s, e, axis)`, tự chia trang |

### Biến macro
| API | Gói gửi |
|---|---|
| cnc_rdmacro(no) / cnc_rdmacror(s, e) | `1:0015(s, e)` |
| cnc_rdmacror2(s, n) | `1:00A7(s, n)` (trả về double) |
| cnc_rdmacroinfo | `1:0017` |
| cnc_rdpmacro(no) | `1:002D(no, no)`, VM trả rc 6 (`EW_NOOPT`) |

### Tham số, setting, chẩn đoán
| API | Gói gửi |
|---|---|
| cnc_rdparam / cnc_rdparar(s, e, axis) | `1:008D(s, e, axis)` |
| cnc_rdparanum | `1:0011` |
| cnc_rdparainfo(s, n) | `1:0010(s, n)` |
| cnc_rdset | `1:0090` |
| cnc_rdsetinfo(s, n) | `1:002B(s, n)` |
| cnc_diagnoss(no, axis) | `1:0093(no, no, axis)` |
| cnc_rddiagnum | `1:0032` |
| cnc_rddiaginfo(s, n) | `1:0031(s, n)` |
| cnc_rdpitchr(s, e) | `1:0012(s, e)`, VM trả rc 6 |

### Hệ thống, timer, panel
| API | Gói gửi |
|---|---|
| cnc_sysinfo | `1:0018` |
| cnc_rdcncid | `1:00E8`, VM trả rc 1 |
| cnc_rdsyssoft / cnc_rdsyssoft2 | `1:0041`, VM trả rc 1 |
| cnc_rdsyshard(s, n) | `1:01B9(s, n)` |
| cnc_rdtimer(type) | `1:0120(type)` |
| cnc_rdetherinfo | `1:0159` |
| cnc_rdopnlsgnl(slct) | `1:005D(slct)` |
| cnc_getpath / cnc_getdtailerr / pmc_getdtailerr | cục bộ |
| cnc_sysconfig | cục bộ, -7 |

### Tool life (VM chưa bật option, mọi lệnh trả rc 6)
| API | Gói gửi |
|---|---|
| cnc_rdtlinfo | `1:01C4` |
| cnc_rdmaxgrp / cnc_rdmaxtool / cnc_rdngrp | `1:004A` (cùng một lệnh) |
| cnc_rdntool / cnc_rdlife / cnc_rdcount (grp) | `1:008B(grp, grp)` |
| cnc_rdtlusegrp / cnc_rdusegrpid | `1:0048` |

### PMC (class 2)
| API | Gói gửi |
|---|---|
| pmc_rdpmcrng(adr, type, s, e) | `2:8001(s, e, adr, type)`. adr: G=0 F=1 Y=2 X=3 A=4 R=5 T=6 K=7 C=8 D=9; type: 0 byte, 1 word, 2 long |
| pmc_rdpmcinfo(-1) | `2:8003(-1)` |
| pmc_rdpmctitle | `2:800B` (trả `"FANUC LTD…"`) |

### Program Folder (đã kiểm chứng trên VM; VM có `//CNC_MEM/USER/PATH1/` với SAMPLE, O8500)
| API | Gói gửi |
|---|---|
| cnc_pdf_rdmain | `1:00B9`. Phản hồi 256 byte = đường dẫn ASCII (`//CNC_MEM/USER/PATH1/SAMPLE`) |
| cnc_rdpdf_curdir(type) | `1:00B0(type)`, type 1 = foreground, 2 = background. Phản hồi 256 byte = đường dẫn |
| cnc_rdpdf_subdirn(path) | `1:00B4(0, 0, 0, 0, 256)` + 256 byte đường dẫn. Phản hồi `i32 dir_num, i32 file_num` |
| cnc_rdpdf_subdir(path, idx, n) | `1:00B2(idx, n, 0, 0, 256)` + đường dẫn |
| cnc_rdpdf_alldir(path, idx, n) | `1:00B3(idx, n, 0, 0, 256)` + đường dẫn. Phản hồi 128 byte/mục (kiểu, ngày giờ, kích thước, tên…) |
| cnc_upstart4(type, path) | socket 1: func `15`, body = `00 00 00 01` + **`"N:"` + đường dẫn** (`N://CNC_MEM/USER/PATH1/SAMPLE`). cnc_upstart3 thì gửi `"O8500-O8500"` |

Trong khối 256 byte đường dẫn mà DLL gửi kèm, phần sau ký tự NUL chứa **byte rác từ bộ nhớ** (`…00 AA 60…`), giống trường hợp `cnc_wrparam`.

### Khác
| API | Gói gửi | Ghi chú |
|---|---|---|
| cnc_getfigure(type) | `1:001B(type)` | 132 byte: `i32 valid` + 32 × 2 bảng số lẻ |
| cnc_rdopmode | `1:0057` | **Phản hồi 16 byte; DLL chép đủ 16 byte vào tham số ra** (xem mục 4) |
| cnc_rdtofsinfo2 | `1:000A` | dùng chung lệnh với cnc_rdtofsinfo |
| pmc_rdcntldata(type, s, e) | `2:8004(…)` | VM trả rc 3 với (0, 0, 0) |
| cnc_rdtool / cnc_rdtool_f2 | `1:014B(s, n)` / `1:0186(s, n)` | tool management, VM trả rc 6 |
| cnc_rdmagazine | `1:0150(0, 0, 0, 0, 12)` + 12 byte điểm bắt đầu | VM trả rc 6. Dữ liệu `00000001 00000001 00000000`: hai giá trị đầu trong struct (magazine/pot) **có được gửi đi**. Vì vậy wrapper C# phải khai báo tham số này là `[In, Out]` |
| cnc_rdtoolgrp(grp) | `1:008B(grp, grp)` | dùng chung lệnh với rdntool/rdlife/rdcount |
| cnc_toolnum(grp, tool) | `1:004D(grp, tool, 1)` | VM trả rc 6 |
| cnc_settimeout | cục bộ | không gửi gói |
| cnc_rdmdiprgstat | cục bộ, -7 trên VM | |

## 3b. Lệnh ghi (đã thử trên VM; mỗi phép thử ghi → đọc lại → khôi phục → đọc kiểm tra)

**Dạng chung của sub-request ghi [QS]:** `len = 28 + n`. a5 = **n**, tức số byte dữ liệu nối thêm sau 5 đối số. Dữ liệu ở dạng big-endian, cùng kiểu với phản hồi của lệnh đọc tương ứng. Phản hồi thường là `rc` kèm `dlen = 0`.

| API | Gói gửi | Dữ liệu nối thêm |
|---|---|---|
| cnc_wrmacro(no, val, dec) / cnc_wrmacror(s..e) | `1:0016(s, e, 0, 0, n)` | `i32 val | i16 000A | i16 dec` cho mỗi biến; dec = `FFFF` nghĩa là để trống |
| cnc_wrmacror2(s, n, double[]) | `1:00A8(s, 0, 0, 0, 8n)` | IEEE-754 double big-endian; trống = `FF…FF`. Phản hồi dlen 4 = số biến đã ghi |
| cnc_wrparam | **2 bước:** `1:00A0(no, 1)` để hỏi thuộc tính/kiểu tham số, rồi `1:008E(0, 0, 0, 0, 264)` | khối IODBPSD đầy đủ cho 32 trục (`i32 no | i16 0 | i16 type | 32 × 8 byte`) |
| cnc_wrtofs(no, type, val) | `1:0009(no, no, 1000+type, 0, 8)` | `i32 val | 0000 | FFFF` |
| cnc_wrzofs(no, axis) | `1:000C(no, no, axis, 0, 8)` | `i32 val | 0000 | FFFF` |
| pmc_wrpmcrng(adr, type, s, e) | `2:8002(s, e, adr, type, n)` | byte thô; word/long được đảo sang big-endian (`0x1234` → `12 34`) |
| cnc_delete(no) | `1:0005(no)` | không |
| cnc_dwnstart(3) / cnc_download(3) / cnc_dwnend(3) | socket 1: func `11` → `12` (dir 04) → `13` | văn bản chương trình ASCII nguyên dạng (`\nO7999(…)\n…%`) |

Quan sát thêm [QS]:
- Ghi #100 = 12.345 (`12345`, dec 3) rồi đọc lại thì nhận `123450000`, dec 7. CNC tự chuẩn hóa phần định trị, giá trị không đổi.
- Trong dữ liệu `cnc_wrparam`, các ô trục không dùng chứa **byte rác từ bộ nhớ của DLL** (`1C245301 C0E0D900…`). DLL không xóa buffer trước khi gửi.
- Phản hồi 256 byte của func `11` và `15` cũng chứa **dữ liệu cũ của server**: phản hồi `dwnstart` chứa nguyên văn chương trình O7999 vừa tải xuống trước đó. Server không xóa buffer.
- Chế độ máy trên VM không cản các lệnh ghi trên: ghi tham số 6711 thành công mà không cần bật PWE. Máy thật có thể khác.
- `cnc_upload3` trả 10 = **`EW_BUFFER`** (bản trước ghi nhầm là `EW_REJECT`). Nguyên nhân [QS, đối chiếu log một máy thật]: server trả func `15` dir 02 trước, rồi **40–60 ms sau** mới đẩy dữ liệu func `16`. Trong khoảng đó DLL trả `EW_BUFFER` ngay lập tức. Gọi lặp, nghỉ 20 ms mỗi lần gặp `EW_BUFFER`: đọc đủ O8500 (463 ký tự, 2 lần chờ) và SAMPLE (26981 ký tự, 37 lần chờ).

## 3c. Lệnh điều khiển (đã thử trên VM, chế độ MDI)

| API | Gói gửi | Kết quả trên VM |
|---|---|---|
| cnc_start | `1:0001` | MDI: máy vào `run=3 motion=2` |
| cnc_reset | `1:0002` | về `run=0` |
| cnc_reset2 | cục bộ, -7 | DLL tự từ chối, giống quan sát trên máy thật |
| cnc_search(no) | `1:0003(no)` | O1111 không tồn tại thì rc 5, err_no 2 |
| cnc_clralm(id) | `1:0087(id)` | rc 0 (khoảng 280 ms) |
| cnc_wrmdiprog(len, text) | `1:0037(0, 0, 0, 0, len)` + văn bản ASCII | rc 0 |
| cnc_rdmdipntr / cnc_wrmdipntr(p) | `1:0038` / `1:0039(p)` | rc 0 |
| cnc_wropnlsgnl | `1:005E(type_mask, 0, 0, 0, 32)` + 16 × i16 big-endian (mode … feed_hold, các trường bắt đầu từ `mode`) | rc 0 **nhưng không có tác dụng**: không đổi được chế độ, không vào Feed Hold. Giống quan sát trên một máy thật |
| cnc_rdopnlsgnl(slct) | `1:005D(slct)` | – |
| cnc_wrpdf_curdir(type, path) | `1:00B1(type, 0, 0, 0, 256)` + đường dẫn | rc 4 với cả type 0 và 1 ở chế độ MDI (máy thật: type 1 rc 0) |
| cnc_pdf_slctmain(path) | `1:00BA(0, 0, 0, 0, 256)` + đường dẫn | rc 12 EW_MODE ở MDI, giống log máy thật |
| cnc_dwnstart4(type, folder) | socket 1, func `11`, body `00 00 00 01` + `"N:"` + thư mục | rc 0; O7997 được nạp vào PATH1 rồi xóa |
| cnc_regtool / cnc_deltool | `1:0149(s, 0, 0, 0, 156)` + 156 byte / `1:014A(s, n)` | rc 6 (không có option) |
| cnc_wrtool / cnc_wrtool2 | `1:014C(no, …, 156)` / `1:014D(no, …, 8)` | rc 6 |
| cnc_wrmagazine(mag, pot, tool) | `1:0151(mag, pot, tool)` | rc 6 |

VM không đổi được chế độ qua FOCAS: panel phần mềm không có tác dụng, còn ghi PMC G43 thì ladder ghi đè ngay. Người vận hành đã chuyển VM sang **MEM bằng tay** rồi chạy `ProbeAuto` (`captures/mapA.md`). Kết quả [QS]:

| Bước (chế độ MEM) | Gói gửi | Kết quả |
|---|---|---|
| cnc_dwnstart4 + download3 + dwnend3 (O7997) | socket 1, func `11` / `12` / `13` | rc 0. **Nạp được ở chế độ MEM**, không cần chuyển sang EDIT |
| cnc_wrpdf_curdir(1, `//CNC_MEM/USER/PATH1/`) | `1:00B1(1, …, 256)` | rc 4 (VM trả rc 4 ở cả MDI lẫn MEM) |
| cnc_pdf_slctmain(`…/O7997`) | `1:00BA + đường dẫn` | **rc 0**; `pdf_rdmain` sau đó trả `…/O7997` |
| cnc_start (AUTO) | `1:0001` | rc 0; `run = 3` (START). Sau 5 s vẫn `run = 3` dù chương trình chỉ có `G04X0.3 M30`, có lẽ vì M30 chờ tín hiệu FIN từ ladder của VM [SL]; kết thúc bằng `cnc_reset` |
| cnc_search(8500) khi đang chạy | `1:0003(8500)` | **rc -1 = `EW_BUSY`**, do CNC trả trong sub-response |
| cnc_rdprgnum | `1:001C` | trên dây: `i32 7997, i32 7997` |
| khôi phục pdf_slctmain(SAMPLE), cnc_delete(7997) | `00BA` / `0005` | rc 0 |

**`cnc_rdprgnum` [QS]:** trên dây là 2 giá trị i32, nhưng DLL ghi vào buffer theo bố cục **short**: `dummy[2]`, rồi `short data` ở offset 4, `short mdata` ở offset 6. Bố cục này khớp với `ODBPRO` khi không định nghĩa `ONO8D`. Đọc kiểu int sẽ ra `0x1F3D1F3D`. Khi nào DLL dùng bố cục 8 chữ số (int) thì chưa xác định [SL: phụ thuộc option số chương trình 8 chữ số].

## 4. Giới hạn đã biết

- `cnc_rdcurrent` làm process crash (AccessViolation) trước khi gửi gói. Có lẽ chữ ký trong `fwlib32.cs` không khớp DLL thật [SL].
- **`cnc_rdopmode` ghi 16 byte (8 × short) vào tham số ra** [QS, đo bằng buffer có giá trị đánh dấu]. Khai báo `out short` trong fwlib32.cs/Focas1.cs chỉ cấp 2 byte, nên 14 byte còn lại tràn ra stack. Probe đã crash ngay sau lời gọi này. Cách sửa: khai báo `short[] a` với 8 phần tử.
- Các lệnh trả "cục bộ" kèm mã lỗi (`cnc_rddynamic`, `cnc_rdtofsr`, `cnc_machine2`…) có thể do tham số length của probe chưa đúng, nên chưa thấy lệnh dây của chúng.
- Chưa thử các lệnh ghi khác: `cnc_wrset`, `cnc_wrtofsr`, `cnc_wrzofsr`, `cnc_wrparas`, `cnc_search`, xóa alarm, timer, các lệnh điều khiển chạy máy.
- Mới thử trên một VM 0i-M, protocol version 3. Máy 30i hoặc nhiều path có thể có trường path ≠ 1 và giới hạn body khác.

## 5. Công cụ (`tools/`)

| File | Công dụng |
|---|---|
| `Relay2.cs` | Relay TCP 127.0.0.1:8193 → CNC, ghi `ticks conn dir hex` |
| `ProbeAll.cs` | Gọi khoảng 110 API đọc (x86), ghi thời gian từng lời gọi; tự chạy tiếp được khi crash |
| `Correlate.cs` | Ghép hai log thành bảng `captures/map.md` |
| `FocasRaw.cs` | Client tối thiểu không dùng DLL (sysinfo, axis, statinfo, param, macro, PMC) |
| `Relay.cs`, `FocasProbe.cs`, `Probe2.cs` | Bản đầu tiên (hexdump dạng đọc được) |

Build bằng `C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe`. Probe phải build `/platform:x86` và đặt cạnh `Fwlib32.dll` + `fwlibe1.dll`.
