
# Maplewood SOC Analyst Final Examination

Exam ID: MHS-F26-J6T9H4P8

## 08 Web traffic
08.status: 302
08.cookie: MHS_J6T9
08.token: 5e0ae2acf5fe801760828f92
08.redirect: /portal/j6t9h4p8
08.missing: SameSite

## 09 SQL evidence
09.event: 438675
09.input: ' UNION SELECT NULL,6341,NULL --
09.source: 192.0.2.202
09.tautology: 190741
09.normal: 970151

## 10 Binary inspection
10.magic: 7f454c46
10.entry: 0x401020
10.machine: Advanced Micro Devices X86-64
10.marker: MHS-BIN-241511750b47c838
10.hash: 22a7f732

## 11 Memory evidence
11.boundary: 48
11.return: 0x19c2e340
11.nops: 16
11.outside: 16
11.marker: ba1ac941

## 12 Reverse engineering
12.magic: 7f454c46
12.network: https://node-j6t9h4p8.example.invalid/update
12.path: /tmp/.j6t9h4p8.pid
12.decoded: MHS-REV-19f1801183dee82b
12.hash: 04ec9500

## 13 Ledger evidence
13.hash: 262d655d
13.total: 112580
13.unmatched: RJ6T93
13.confirmations: 8
13.fee: 297
