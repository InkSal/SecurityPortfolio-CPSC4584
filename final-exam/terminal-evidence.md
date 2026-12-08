# Terminal Evidence

Exam ID: MHS-F26-J6T9H4P8

Commands and execution output transcribed from the supplied CyLab Webshell session.

```text
echo "========== WEEK 08: WEB TRAFFIC =========="
cat evidence/http.txt
grep -iE 'HTTP/|Set-Cookie:|Location:' evidence/http.txt

echo "========== WEEK 09: SQL EVIDENCE =========="
cat evidence/access.log

python3 - <<'PY'
import urllib.parse

with open("evidence/access.log") as f:
    for line in f:
        parts = line.strip().split()
        event_id, source_ip = parts[0], parts[1]
        request = parts[3]
        params = urllib.parse.parse_qs(
            urllib.parse.urlparse(request).query
        )
        print("Event:", event_id)
        print("Source:", source_ip)
        print("Decoded input:", params.get("last_name", [""])[0])
PY

echo "========== WEEK 10: BINARY INSPECTION =========="
file evidence/monitor.elf
readelf -h evidence/monitor.elf
strings evidence/monitor.elf
xxd -l 64 evidence/monitor.elf
sha256sum evidence/monitor.elf

echo "========== WEEK 11: MEMORY EVIDENCE =========="
cat evidence/memory-layout.txt
cat evidence/memory.hex

python3 - <<'PY'
import struct

with open("evidence/memory.hex") as f:
    data = bytes.fromhex(f.read())

boundary = 48
return_offset = boundary + 4

nops = 0
for b in data:
    if b == 0x90:
        nops += 1
    else:
        break

print("Captured bytes:", len(data))
print("Boundary:", boundary)
print("Saved return address:",
      hex(struct.unpack("<I", data[return_offset:return_offset+4])[0]))
print("Consecutive NOPs:", nops)
print("Bytes outside buffer:", len(data) - boundary)
print("Final eight bytes:", data[-8:].decode("ascii"))
PY

echo "========== WEEK 12: REVERSE ENGINEERING =========="
file evidence/pharma.elf
strings evidence/pharma.elf
xxd -l 64 evidence/pharma.elf
strings evidence/pharma.elf | grep -E 'https://|/tmp/|ENC:'
echo 'TUhTLVJFVi0xOWYxODAxMTgzZGVlODJi' | base64 -d
echo
sha256sum evidence/pharma.elf

echo "========== WEEK 13: LEDGER EVIDENCE =========="
cat evidence/wallet_history.csv
cat evidence/ledger-tip.txt
sha256sum evidence/wallet_history.csv

python3 - <<'PY'
import csv

with open("evidence/wallet_history.csv") as f:
    rows = list(csv.DictReader(f))

receipts = [r for r in rows if r["type"] == "receipt"]
transfers = [r for r in rows if r["type"] == "transfer"]

print("Total incoming:",
      sum(int(r["amount_sats"]) for r in receipts))

referenced = {r["receipt_ref"] for r in transfers}
unmatched = [r for r in receipts if r["id"] not in referenced]

with open("evidence/ledger-tip.txt") as f:
    tip = int(f.read().strip())

for r in unmatched:
    print("Unmatched receipt:", r["id"])
    print("Confirmations:", tip - int(r["height"]))

print("First onward transfer fee:", transfers[0]["fee_sats"])
PY
========== WEEK 08: WEB TRAFFIC ==========
GET /portal HTTP/1.1
Host: portal.example.invalid

HTTP/1.1 200 OK
Content-Type: text/html

POST /login HTTP/1.1
Host: portal.example.invalid

HTTP/1.1 302 Found
Location: /portal/j6t9h4p8
Set-Cookie: MHS_J6T9=5e0ae2acf5fe801760828f92; Secure; HttpOnly
GET /portal HTTP/1.1
HTTP/1.1 200 OK
POST /login HTTP/1.1
HTTP/1.1 302 Found
Location: /portal/j6t9h4p8
Set-Cookie: MHS_J6T9=5e0ae2acf5fe801760828f92; Secure; HttpOnly
========== WEEK 09: SQL EVIDENCE ==========
190741 192.0.2.199 GET /appointments?last_name=%27%20OR%20%271%27%3D%271 HTTP/1.1
127016 192.0.2.93 GET /appointments?last_name=Jones%27%20-- HTTP/1.1
438675 192.0.2.202 GET /appointments?last_name=%27%20UNION%20SELECT%20NULL%2C6341%2CNULL%20-- HTTP/1.1
970151 192.0.2.174 GET /appointments?last_name=Smith HTTP/1.1
Event: 190741
Source: 192.0.2.199
Decoded input: ' OR '1'='1
Event: 127016
Source: 192.0.2.93
Decoded input: Jones' --
Event: 438675
Source: 192.0.2.202
Decoded input: ' UNION SELECT NULL,6341,NULL --
Event: 970151
Source: 192.0.2.174
Decoded input: Smith
========== WEEK 10: BINARY INSPECTION ==========
evidence/monitor.elf: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=81d2d23edaa257424bd6197ed640f9892dae43eb, for GNU/Linux 3.2.0, not stripped
ELF Header:
  Magic:   7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 
  Class:                             ELF64
  Data:                              2's complement, little endian
  Version:                           1 (current)
  OS/ABI:                            UNIX - System V
  ABI Version:                       0
  Type:                              EXEC (Executable file)
  Machine:                           Advanced Micro Devices X86-64
  Version:                           0x1
  Entry point address:               0x401020
  Start of program headers:          64 (bytes into file)
  Start of section headers:          13832 (bytes into file)
  Flags:                             0x0
  Size of this header:               64 (bytes)
  Size of program headers:           56 (bytes)
  Number of program headers:         14
  Size of section headers:           64 (bytes)
  Number of section headers:         28
  Section header string table index: 27
/lib64/ld-linux-x86-64.so.2
__libc_start_main
libc.so.6
GLIBC_2.34
__gmon_start__
PTE1
MHS-BIN-241511750b47c838
GCC: (Debian 14.2.0-19) 14.2.0
crt1.o
__abi_tag
crtstuff.c
deregister_tm_clones
__do_global_dtors_aux
completed.0
__do_global_dtors_aux_fini_array_entry
frame_dummy
__frame_dummy_init_array_entry
sample.c
__FRAME_END__
_DYNAMIC
__GNU_EH_FRAME_HDR
_GLOBAL_OFFSET_TABLE_
__libc_start_main@GLIBC_2.34
_edata
_fini
__data_start
__gmon_start__
__dso_handle
_IO_stdin_used
_end
_dl_relocate_static_pie
__bss_start
main
evidence
__TMC_END__
_init
.symtab
.strtab
.shstrtab
.note.gnu.property
.note.gnu.build-id
.interp
.gnu.hash
.dynsym
.dynstr
.gnu.version
.gnu.version_r
.rela.dyn
.init
.text
.fini
.rodata
.eh_frame_hdr
.eh_frame
.note.ABI-tag
.init_array
.fini_array
.dynamic
.got
.got.plt
.data
.bss
.comment
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
00000010: 0200 3e00 0100 0000 2010 4000 0000 0000  ..>..... .@.....
00000020: 4000 0000 0000 0000 0836 0000 0000 0000  @........6......
00000030: 0000 0000 4000 3800 0e00 4000 1c00 1b00  ....@.8...@.....
22a7f73281a5f386d81135e30c2908538b11bfa515ad2695582ca5e11ca166f9  evidence/monitor.elf
========== WEEK 11: MEMORY EVIDENCE ==========
Buffer starts at offset 0, capacity 48 bytes. Four saved frame bytes follow buffer. Next four bytes are saved return address, little endian. Remaining bytes are captured evidence. Do not execute bytes.
90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 42 42 42 42 40 e3 c2 19 62 61 31 61 63 39 34 31
Captured bytes: 64
Boundary: 48
Saved return address: 0x19c2e340
Consecutive NOPs: 16
Bytes outside buffer: 16
Final eight bytes: ba1ac941
========== WEEK 12: REVERSE ENGINEERING ==========
evidence/pharma.elf: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=d56ebb20abe4333cad2aaab98455e484bf3a6aba, for GNU/Linux 3.2.0, not stripped
/lib64/ld-linux-x86-64.so.2
__libc_start_main
libc.so.6
GLIBC_2.34
__gmon_start__
PTE1
https://node-j6t9h4p8.example.invalid/update
/tmp/.j6t9h4p8.pid
ENC:TUhTLVJFVi0xOWYxODAxMTgzZGVlODJi
GCC: (Debian 14.2.0-19) 14.2.0
crt1.o
__abi_tag
crtstuff.c
deregister_tm_clones
__do_global_dtors_aux
completed.0
__do_global_dtors_aux_fini_array_entry
frame_dummy
__frame_dummy_init_array_entry
sample.c
__FRAME_END__
_DYNAMIC
__GNU_EH_FRAME_HDR
_GLOBAL_OFFSET_TABLE_
__libc_start_main@GLIBC_2.34
_edata
_fini
__data_start
__gmon_start__
__dso_handle
_IO_stdin_used
_end
_dl_relocate_static_pie
__bss_start
main
evidence
__TMC_END__
_init
.symtab
.strtab
.shstrtab
.note.gnu.property
.note.gnu.build-id
.interp
.gnu.hash
.dynsym
.dynstr
.gnu.version
.gnu.version_r
.rela.dyn
.init
.text
.fini
.rodata
.eh_frame_hdr
.eh_frame
.note.ABI-tag
.init_array
.fini_array
.dynamic
.got
.got.plt
.data
.bss
.comment
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
00000010: 0200 3e00 0100 0000 2010 4000 0000 0000  ..>..... .@.....
00000020: 4000 0000 0000 0000 0836 0000 0000 0000  @........6......
00000030: 0000 0000 4000 3800 0e00 4000 1c00 1b00  ....@.8...@.....
https://node-j6t9h4p8.example.invalid/update
/tmp/.j6t9h4p8.pid
ENC:TUhTLVJFVi0xOWYxODAxMTgzZGVlODJi
MHS-REV-19f1801183dee82b
04ec9500a59468e237b19f58933ceeb5073fb33cc75295604af31a2dd3269ee1  evidence/pharma.elf
========== WEEK 13: LEDGER EVIDENCE ==========
id,type,amount_sats,height,receipt_ref,fee_sats
RJ6T91,receipt,23835,901090,,0
RJ6T92,receipt,39809,901091,,0
RJ6T93,receipt,48936,901092,,0
TJ6T91,transfer,23538,901095,RJ6T91,297
TJ6T92,transfer,39609,901096,RJ6T92,200
901100
262d655ddd4f87ae4917d05e3c432028b19c95fc70fe7a06f35c7d6bdde9ba59  evidence/wallet_history.csv
Total incoming: 112580
Unmatched receipt: RJ6T93
Confirmations: 8
First onward transfer fee: 297
```
