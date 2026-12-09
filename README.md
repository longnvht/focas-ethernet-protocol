# FOCAS/Ethernet protocol notes (TCP 8193)

Independent notes on the wire protocol used by FANUC's FOCAS Ethernet library
(`Fwlib32.dll` → `fwlibe1.dll`) to talk to a CNC on TCP port 8193, obtained by
observing traffic between the library and a CNC and by reading the library's
behaviour. The goal is interoperability: talking to a CNC from code that cannot
load the 32-bit native DLL (x64, Linux, containers).

> **Not affiliated with FANUC.** FANUC and FOCAS are trademarks of FANUC
> CORPORATION. This repository contains **no FANUC code, binaries, headers or
> manuals** — only independently written notes, packet captures taken from a
> test controller, and small tools written from scratch. Use at your own risk;
> nothing here is endorsed or verified by FANUC.

## Contents

| Path | What |
|---|---|
| `FOCAS_ETHERNET_PROTOCOL.md` | The protocol write-up (Vietnamese): framing, the two sockets, data sub-requests, value encoding, command codes for ~100 API calls (read, write, control, program transfer, Program Folder), client-side checks the library performs, known pitfalls. Every claim is tagged **[QS]** observed or **[SL]** inferred. |
| `captures/` | Packet captures (`raw*.log`: `<ticks> <conn> <C\|S> <hex>`), per-call logs (`calls*.log`) and the joined API→packet tables (`map*.md`). |
| `tools/` | C# sources: a logging TCP relay (`Relay2.cs`), probes that call the API through the relay (`Probe*.cs`), the log correlator (`Correlate.cs`), and `FocasRaw.cs`, a minimal client that talks the protocol directly with no DLL. |

## Scope and limits

- Observed on **one** controller: a FANUC 0i-D NC Guide test VM (server protocol
  version 3, 3 axes, Program Folder enabled). Other series (30i, multi-path,
  protocol version > 3) may differ.
- Tool-management data layouts and several error-reply shapes were never seen
  with real data; they are marked as unverified in the write-up.
- Captures were sanitised: NC program text and comments inside the packets were
  overwritten with `x` (same length), and the controller's address was replaced
  with `192.0.2.10` (documentation range). Protocol structure is unchanged.
- **Safety:** write and control commands (cycle start, reset, PMC/macro/offset
  writes, program download/delete) act on a real machine. Never point the probes
  at a production CNC.

## Building the tools

The probes P/Invoke `Fwlib32.dll` (not included — it comes with FANUC's FOCAS
library) and must be built as x86, e.g. with the .NET Framework compiler:

```
csc /platform:x86 /out:ProbeAll.exe tools\ProbeAll.cs
csc /out:Relay2.exe tools\Relay2.cs
csc /out:FocasRaw.exe tools\FocasRaw.cs   # no DLL needed
```

---

## Tiếng Việt (tóm tắt)

Ghi chép độc lập về giao thức TCP 8193 mà thư viện FOCAS Ethernet của FANUC dùng,
có được bằng cách quan sát gói tin giữa thư viện và CNC, nhằm mục đích tương thích
(giao tiếp CNC mà không cần DLL 32-bit). **Không liên quan đến FANUC**; repo không
chứa code, DLL, header hay tài liệu nào của FANUC. Dữ liệu bắt gói từ một VM 0i-D
NC Guide dùng để thử; văn bản chương trình NC trong gói tin đã được che bằng `x`.
Không chạy các probe ghi/điều khiển trên máy đang sản xuất.

## License

MIT — see `LICENSE`.
