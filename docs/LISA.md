# Riptide for the Apple Lisa: the network card's program

Written 14 December 2026. State: the card's program builds for a PC and for the Pi's ARM; on a
PC it has been tested against a real network interface, and both have run under the Lisa's own
terminal, the ARM image in Aurora68's kernel on QEMU's model of a Pi 3 (below, "What was
tested"). On 15 December 2026 the ARM image, with its FujiNet, ran on a Raspberry Pi 3 over its
WiFi (below, "The FujiNet on Serial B").

## What this is

Aurora68 (github.com/farsonic/Aurora68) can be an Apple Lisa as well as a Macintosh. Its owner
asked for "a basic TCP stack based on Riptide working in this system, telnet, ping etc."

Riptide does not run on the Lisa's processor. It was written for a 68020 and is about 400 KB of
code; the Lisa has a 68000, programs made of segments of 128 KiB at most, and an operating
system with no place for a network stack. The Lisa's own time had the same trouble with TCP/IP
and one common answer: a card with a processor of its own that ran the protocols, and the
computer talked to the card. This is that card.

- **The card** is this program: Riptide's core (`src/core`, unchanged), a small OS layer for it,
  a console and a few commands, all in `src/lisa`. On the Pi it is an ARM image the kernel loads
  for the Lisa through Aurora68's native call; on a PC it is a process.
- **The terminal** is a Lisa program in Aurora68's tree. It has a window, sends what is typed and
  shows what comes back. It knows nothing about networks.
- **The host** is the Pi's kernel or Aurora68's PC emulator. It runs the card and moves Ethernet
  frames between the card and the network.

They share one block of memory, 7264 bytes, described in `src/lisa/lisacard.h` (a copy of the
file in Aurora68's tree, under its MPL-2.0 line; keep the two the same). The work goes in turns:
the terminal puts in the keys typed, the host the frames received, the card works for a moment
and puts in the bytes for the screen and the frames to send, and stops until the next turn. The
prompt, the echo and the line editing are the card's, so the terminal stays small.

## Building

One source, two builds, both from `Makefile.lisa`:

    make -f Makefile.lisa host
    make -f Makefile.lisa arm AURORA68=/path/to/Aurora68

`host` makes `build/lisa/riptide-lisacard` with the PC's C compiler. This is the card for
Aurora68's PC emulator (`lisarun --card build/lisa/riptide-lisacard`) and for the tests here.
`SAN=1` builds it with the address and undefined-behaviour sanitizers.

Both builds (15 December 2026) take the FujiNet's HTTP and HTTPS client (`src/lisa/fuji_http.c`),
which needs BearSSL 0.6: `sh tools/lisa/get-bearssl.sh` downloads it into `deps/bearssl-0.6` (not
kept in the repository; its SHA-256 is checked), or give `BEARSSL=DIR`. The certificate authorities
the card trusts are made at build time from `CA_BUNDLE` (default `/etc/ssl/certs/ca-certificates.crt`)
with BearSSL's `brssl` and `tools/lisa/mkta.py` into `build/lisa/fuji_ta.c`; their time is also the
earliest the card's certificate checks will believe. That default is Debian's and Ubuntu's; on macOS
give `CA_BUNDLE=/etc/ssl/cert.pem` (the system's roots) or Homebrew's
`$(brew --prefix)/etc/ca-certificates/cert.pem`.

`FUJI=0` (16 December 2026, either build) leaves the FujiNet out: no responder, no HTTP client, no
BearSSL and no `CA_BUNDLE` (the sources are compiled with `-DCARD_NO_FUJI`, into `build/lisa/host-nofuji`
and `arm-nofuji`). The card is then the terminal, LisaTCP's provider and Lagoon's file service as
before; Aurora68 should be told `lisa.serialb=off`, as nothing answers on Serial B. `make -f
Makefile.lisa check FUJI=0` runs the tests that do not need the FujiNet.

`arm` makes `build/lisa/lisa-net.a68`, the image for the Pi's SD card. It needs:

- an Aurora68 source tree: its `sdk/native` has `a68arm.h` (the native call's interface),
  `a68arm.ld` (the link script) and `mkblob.py` (which turns the linked program into an image);
- a GCC for AArch64 that takes `-mbig-endian` (the Pi's kernel is big-endian). The Makefile uses
  `ARMCC` and `ARMLD` if they are set, otherwise the first of `aarch64-linux-gnu-`,
  `aarch64_be-none-linux-gnu-`, `aarch64-elf-`, `aarch64-none-elf-` and
  `aarch64-unknown-linux-gnu-` it finds. Built here with Ubuntu's `gcc-aarch64-linux-gnu` 13 and
  with Arm's GNU toolchain 15.2 for `aarch64_be-none-linux-gnu`; neither gave a warning.

The image is freestanding. Its C library is Riptide's own (`src/amiga/libc.c` with the headers
in `src/amiga/include`, the same the Amiga build uses), so Aurora68's `a68arm_rt.c` is not
linked: both define `memcpy` and its relatives.

Size of the image (14 December 2026, GCC 13, `-O2`):

| Part | Bytes |
|---|---|
| Code and constant data | 384,252 |
| Initialised data | 588 |
| Zeroed data (bss) | 1,170,768 |
| of that: the heap (`CARD_HEAP_BYTES` in `card_os.c`) | 1,048,576 |
| of that: frames waiting to be sent | 49,152 |
| of that: screen bytes waiting to be shown | 8,192 |
| In memory, all of it | 1,555,608 (1.48 MiB) |
| The file `lisa-net.a68` | 388,044 |

The kernel keeps 4 MiB for all loaded images and gives an image 256 KiB of stack. The largest
stack frame in `src/lisa` is under 1 KB.

### With Lagoon

Either build takes `LAGOON=DIR`, a Lagoon source tree (github.com/farsonic/Lagoon, branch
`lisa-port`):

    make -f Makefile.lisa arm AURORA68=/path/to/Aurora68 LAGOON=/path/to/Lagoon

The card then also has Lagoon's file service, which the Lisa's Lagoon tool (Aurora68's tool 72)
uses for SMB, AFP and NFS shares: Lagoon's portable core and its `src/lisa` are compiled into the
same image, and the heap is 2.5 MiB in place of 1 MiB. On 15 December 2026, with GCC 13 and
LisaTCP's provider in it too: 582,088 bytes of code and data, 2,780,392 of bss, 3.21 MiB in
memory, which leaves the kernel's 4 MiB room for the Mandelbrot's ARM half and others. Without `LAGOON` nothing changes, and a Lagoon tool
that opens the card is told on its screen that the card has no file service.

## The commands

The card greets with one line and a `> ` prompt. Backspace erases, Control-U erases the line,
Control-P brings the last line back.

| Command | What it does |
|---|---|
| `help` or `?` | The list. |
| `ping HOST [COUNT]` | ICMP echo, once a second, 56 data bytes. COUNT is 4 unless given; 0 goes on until stopped. Each answer with its time, then a summary. |
| `telnet HOST [PORT]` | A terminal session (port 23 unless given). Control-] leaves. |
| `host NAME` or `host ADDRESS` | The name's IPv4 addresses, or the address's name. |
| `ifconfig` | The interfaces: addresses (IPv4 and IPv6), the link, the DHCP lease, the frame counts. |
| `status` | The same with the routes, the name servers and the free memory. |
| `route`, `arp`, `netstat` | The routes, the neighbours, the connections. |

Apple-period on the Lisa (the terminal's break) or Control-C stops a running command.

Any other line goes to Riptide's configuration language, the one `riptide.conf` is written in
(docs/AMIGA.md), and its answer is shown. The card asks for an address by DHCP as soon as the
link is up; to set one by hand:

    dhcp en0 stop
    ifconfig en0 192.168.1.50/24
    route add default 192.168.1.1
    nameserver 192.168.1.1

`sysctl NAME`, `sysctl NAME=VALUE` and `sysctl -a` read and set the stack's tunables.
`host NAME ADDRESS`, with both, is the configuration's line for a name the card should know
without asking a server. Nothing is saved: the card has no disk, and it starts from DHCP each
time its program is loaded.

When the address changes while the prompt is empty, the card says so (`en0: the address is ...`).

### Telnet

The card is a dumb terminal and says so:

- It accepts the server's ECHO and SUPPRESS-GO-AHEAD. With the server echoing, each key goes as
  typed (Return as CR NUL). Without it, the card echoes and edits the line itself and sends it
  whole with CR LF.
- It answers TERMINAL-TYPE with `DUMB` and NAWS with the terminal window's columns and rows.
- It refuses every other option.
- Escape sequences (colours, cursor movement, window titles) are kept off the screen. A
  clear-screen sequence becomes a form feed, which the terminal takes as "clear". A line feed
  alone becomes a new line. Letters outside ASCII are shown as `?`.
- Control-] ends the session. So does Apple-period. Control-C goes to the server.

Full-screen programs (editors, `top`) will not work: there is no cursor addressing. A shell, a
BBS in plain mode, a router's console, a MUD do.

## How it works

`card_os.c` is the layer `rt_os.h` asks for, on the pattern of the Mac's (`src/mac/os_mac.c`):
one thread, no interrupts. The commands are written as plain blocking code. Wherever one would
wait (a sleep, a socket with nothing to read, a full screen buffer), `card_turn()` ends the
turn: it lets the stack do its work, moves waiting screen bytes and frames into the block, hands
the block over and comes back when the next turn starts, with the new keys and frames taken in.
When the card has more to show or is waiting for an answer from the network it sets
`LISACARD_C_MORE`, and the terminal comes back at once.

The two ports are thin. `port_arm.c`: the image's entry, the turn's end as the native call's ask,
the clock from the kernel's microsecond counter, the log through the kernel's. `port_host.c`:
the block read from standard input at a turn's start and written to standard output at its end,
the log on standard error (`-v` for more of it), the end when the input ends.

The heap is a fixed megabyte inside the image; the stack's buffers, sockets and tables come from
it. `status` shows what is free.

A terminal block of version 2 (`lisacard.h`, "The file service") carries two mailboxes after the
terminal's bytes, one for the tool's asks and one for the card's says. With such a block,
`card_os.c` runs Lagoon's `files_main()` in the commands' place: the same turns, the same stack,
the same blocking style. On the ARM the image maps the longer block itself (`port_arm.c` takes the
size from the native call's second argument), so the kernel moves only the frames as before; on
a PC `lisarun` hands the process the longer block.

How Lisa programs are to reach the network themselves, through this card, through a native
Riptide running on the Lisa's own 68000, or through any other card (an FPGA Lisa's included), is
written down in [LISATCP.md](LISATCP.md) (draft, 15 December 2026). The card is LisaTCP's first
provider (`ltcp.c`, the exchange's codec; `ltcp_prov.c`, the provider). Aurora68's kernel keeps
the card running itself and carries LisaTCP's exchanges for any number of Lisa programs (LISATCP.md,
section 15.3); to the card that is a version-3 block, whose extension holds one exchange
(section 15.2), and `card_os.c` then runs `ltcp_main()` in the commands' place. Aurora68 Network
uses it through the LisaTCP unit (section 15.4) and no longer shows this card's terminal; the
terminal's commands are still here for a tool that loads the card with a version-1 block.

## The FujiNet on Serial B

Written 15 December 2026. The owner asked that Lisa Store, LisaFuji and the other Lisa programs that
talk FujiBus to a FujiNet on Serial B work on Aurora68's Lisa with nothing on the serial port. The
FujiNet is this card: Aurora68's kernel is the wire (its docs/28-lisa.md, section 61), and the card
answers as a FujiNet in the turns `ltcp_main()` already has, beside LisaTCP's exchanges.

- `src/lisa/fujibus.c` and `fujibus.h` are the FujiBus responder, the protocol Tim O'Connor's Lisa
  tools speak to an RS-232 FujiNet: the `N:` network device (OPEN, READ, STATUS, CLOSE over HTTP and
  HTTPS), the clock and the `M:` device that mounts a diskette image (MOUNT, EJECT, STATUS). They are
  the owner's own work, contributed from their LisaEm `fuji-media` fork under GPL-2.0-only, and are
  kept in their imported style (two-space indents) so that the two copies can still be compared; the
  LisaEm names left in them (the
  `LISAEM_FUJINET_ALLOW_LOCAL` variable, the stand-in adapter's `lisaem-host`) are that fork's.
- `src/lisa/fuji_http.c` is the HTTP and HTTPS client the responder asks for: one request at a time on
  Riptide's sockets, TLS 1.2 only through BearSSL with the anchors built in (above), the host's clock
  for the certificates' dates, redirects followed to https only, no local or private address by name,
  literal or redirect (the test build alone allows them, with `FUJI_ALLOW_LOCAL`), and a first request
  that waits up to 10 s for DHCP to have given a name server.
- `src/lisa/fuji_card.c` is the glue: each turn it takes the Lisa's bytes from the block, feeds them
  to the responder, polls the client, and gives back as many of the responder's bytes as the host
  has room for. The responder's `M:` callbacks are synchronous, so each sends one operation to the
  host and takes card turns (answering LisaTCP's exchanges meanwhile) until the host acknowledges it,
  10 s at most. The card asks for turns at once while a request's body is coming (the last poll gave
  bytes), while the Lisa's bytes wait, or while bytes wait for the Lisa and the host gave a whole
  turn's room; not when the host has no room, nor while the window is full or the request waits for
  the network (16 December 2026).
- The block is `struct lisacard_serial` in `src/lisa/lisacard.h`, in the version-3 block's extension
  after LisaTCP's exchange: a header of 32 bytes, 512 bytes each way, 2048 for a piece of an image.
  The file says what the host keeps between turns and what it sets each turn; the result codes of
  the `M:` operations are its own (`LISACARD_MEDIA_*`), so that the MPL-2.0 kernel uses nothing of
  the responder's.

N: answers stream (16 December 2026). Lisa Store installs programs by downloading bundles of 300 to
400 KB over `N:`, and the card used to collect a whole answer in its pool first, 128 KiB at most
(beyond that the Lisa saw 207). Now the responder keeps at most `FUJI_N_WINDOW` bytes of an answer
(32,767: STATUS's count then stays below 32,768 for programs that read it as a 16-bit integer), and
answers of any size go through:

- Flow control: each turn the client is polled with `fuji_http_poll_max(&http,
  fujibus_http_room(&fb))`, so `on_body` is given no more than the window has room for. What it
  cannot take stays with the connection (over TLS unacknowledged in BearSSL's buffer, over plain
  TCP in the socket), the TCP window closes and the server waits; time held back like this does not
  count toward the client's 30 s idle limit, but 3 minutes held back with nothing
  delivered at all (nobody reads: a Lisa reset in the middle of a download) end the request (207);
  a slow reader that keeps reading is never cut off, however long the download. Memory, whatever the answer's size: the
  window (grown as needed, 32 KiB at most), the client's 8 KiB, BearSSL's 40 KiB, and the socket's
  TCP receive queue, which fills while the window is full: 64 KiB by default (`SO_RCVBUF`), more if
  Riptide's auto-tuning has raised it toward `net.inet.tcp.rmem_max` (256 KiB). About 145 KiB per
  https request at worst in the usual case.
- What the Lisa sees: the OPEN's reply (or a POST's first STATUS) is held, as before, until the
  answer is whole or the window is full, so an answer that fits the window looks exactly as it did.
  Then the Lisa READs while the rest arrives. STATUS says what is in the window now, with byte 2
  (connected) 1 while more may come. Lisa Store (`LSTORE-FETCH.TEXT`, `FtStep`) takes "0 waiting"
  as the end of the download whatever the status says, so a STATUS that would say "0 waiting" while
  more may come is not answered until bytes (or the end) arrive, 3 s at most
  (`FUJI_STATUS_HOLD_MS`, below the 5 s the Lisa programs wait for a reply): then it says "0 waiting,
  connected 1, status 1", which a streaming client such as LisaChat takes as "ask again" (Lisa Store
  then ends, finds the bundle short and closes, as its own time-out would have made it do). If the
  Lisa gives up and sends something else, that is answered instead. The end (136) comes when the request has finished and
  the window is drained, and stays. A failure mid-stream drops what is in the window: STATUS says 0
  waiting, 207, and a READ is NAKed. Lisa Store is nearly always in the middle of what its last
  STATUS said was waiting, so its next READ is NAKed and it says "The download stopped half way."
- Why a request failed (16 December 2026, after a 267,776-byte bundle stopped at 65% on the owner's
  Pi 3 over WiFi, and never on a PC): the client logs it at WARN, so it reaches the Pi's kernel log
  (`[RIPTIDE]` lines; `mac.logsave=30` in `cmdline.txt` saves the log to `aurora68.log` on the SD
  card every 30 s), two lines: `fuji_http: failed: REASON; N body bytes delivered, M to come`
  (REASON: `receive failed (error 54)` for a reset, `closed without TLS's close_notify`,
  `TLS error N`, `HTTP 500`, `nothing sent or received for 30 s`, ...), then the connection's
  state (TCP state, its error, bytes received, the window, zero windows, RTOs, the pool's free
  bytes). The responder adds `HTTP done: status 207 in the middle of the answer: N unread bytes
  dropped`.
- Resuming (16 December 2026, for that failure): a GET whose answer was 200 with a Content-Length
  is not failed when its connection ends before the body's end: an RST, a close without TLS's
  close_notify or before the length's end, a TLS error on the established connection in the middle
  of the body (not a certificate refused nor a fatal alert, and never in a resume's own handshake),
  or 8 s with nothing received while the body has room to go (a stall: WiFi gone without an RST; the
  30 s idle limit is too late for Lisa Store). The client (`fuji_http.c`, `fail_or_resume`) waits
  0.1 s (then 1 s, then 2 s), connects again to the same final URL after any redirects (3 s for each
  address, not 10), with the first request's address checks made again on the new lookup, and asks
  for the rest: `Range: bytes=N-` with N the bytes already given to the responder, and `If-Range:`
  the first answer's strong ETag, else its Last-Modified. It takes the answer only if it is a 206
  whose `Content-Range` is exactly `bytes N-(length-1)/length` with the first answer's length, whose
  Content-Length matches, and whose ETag is the first answer's (or, without an ETag, whose
  Last-Modified is not another). Anything else, a 200 with the whole body again (the server ignored
  the Range, or the file changed and If-Range did not match), a 206 without a Content-Range, a
  redirect, another range, another ETag, fails the request as before (207): no bytes are skipped or
  delivered twice, and nothing of another file is mixed in. Validators: an answer with a weak ETag
  (`W/"..."`, as Cloudflare makes them for what it compresses) and no Last-Modified is never resumed
  (nothing could tell a changed file); an answer with no ETag and no Last-Modified at all is resumed
  on its length alone. Three tries per request at most, counted over the whole request: a resume
  whose name lookup or connection fails uses one up as well, and a fourth cut fails it. Each try is
  one line at WARN: `fuji_http: resuming (try N of 3) after: REASON; N body bytes delivered, M to
  come; tcp state ...` (REASON as above, or `nothing received for 8 s`). Not resumed: POST and PUT
  (never sent twice), chunked bodies and bodies that run to the close (no length to check the rest
  against). An `M:` mount's download is a GET through the same client, and is resumed the same way.
  The responder hears nothing of it: its window goes on serving the Lisa's READs, and the client is
  polled with the window's room as before. The risk left: Lisa Store takes a STATUS that says "0
  waiting" as the end, and a held STATUS says so after 3 s. A cut is found only when the client
  reads past what it had (while the window is full the client does not read), so a resume normally
  starts with the window nearly full, which lasts about 17 s at 19,200 baud (about 3 s at 115,200):
  a resume that takes longer than that plus 3 s (a slow name lookup, connections that time out)
  still ends Lisa Store's download, and it says "The download did not arrive whole." rather than
  "stopped half way". A stall is noticed only after 8 s, so at high speeds it is usually too late.
- The request's receive buffer (16 December 2026): 64 KiB (`SO_RCVBUF`, `FH_RCVBUF`), not auto-tuned
  to `net.inet.tcp.rmem_max` (256 KB): the reader is the Lisa behind a 32 KiB window, and a 256 KB
  queue put the card's 1 MiB pool under memory pressure on every pause. Riptide's TCP also no longer
  offers a window that socket memory cannot hold below `net.inet.tcp.mem_high`: it used to drop the
  segments inside it, the sender's retransmission timer backed off while the reader was held, and
  after the pause the sender stayed silent for 8 s and more (2 runs in 4 of the 2 MiB test with a 32 s
  pause; the 8 s stall rule then resumed it). That was a likely cause of the Pi 3's download that
  stopped at 65%. Any `SO_RCVBUF` fixes the buffer, even to the size it had (as in Linux); before, 64 KiB,
  the default, left it auto-tuned.
- The responder's log (16 December 2026): a line per packet (`<- dev .. cmd ..`), per STATUS answer
  (`STATUS -> ...`) and per poll of the clock, adapter or WiFi only when it is asked for: the host
  build's `-v` (`riptide-lisacard -v`; lisarun's card at INFO), or a card built with
  `make -f Makefile.lisa arm ... FUJI_VERBOSE=1` (the Pi's card has no `-v`). Without it a download
  leaves only its OPEN, its end (`HTTP done: ...`), failures, resumes and mounts, so the Pi's 64 KiB
  kernel log keeps hours of them instead of the last thousand packets.
- CLOSE, a new OPEN or an `M:` MOUNT while an answer is still coming cancel its request (the
  responder's `http_cancel`, which the card has); after a MOUNT the `N:` unit says 207. The card asks
  for hurried turns for the request only while its body is coming (the last poll gave bytes): not
  while it waits for a name, a connection or a slow server, nor while the window is full.
- POST and PUT bodies the Lisa WRITEs are still collected whole before they are sent, 128 KiB at
  most (`FUJI_N_MAX`).

With `-DCARD_NO_FUJI` (`FUJI=0`, and always in LisaTCP's native image) none of it is compiled.

## Limits

- `ping`, `telnet` and `host` use IPv4 only. IPv6 runs in the stack (the interface takes its
  addresses and answers pings and neighbour discovery; `ifconfig` shows them), but the commands
  do not connect over it yet.
- One command at a time, one telnet session.
- The card does not wrap long lines; the terminal wraps or clips at its right edge.
- The card's clock moves only when the terminal gives it turns. If the Lisa program is not
  running or is held up (a menu held down), nothing is answered meanwhile, pings included.
  Ping times cannot be finer than the turns are.
- The time of day is unknown to the card (no NTP is configured at the start; `ntp SERVER` sets
  it). Nothing here needs it.
- On the Pi the only randomness the card has is the microsecond clock and the arrival times of
  frames. That is enough for port numbers and DHCP, and no secret depends on it: telnet has
  none.
- Telnet sends everything in the clear, passwords included, as it always did.
- The card answers mDNS as `lisa.local` (the host name is `lisa` until `hostname` changes it).

## What was tested

On a PC (14 December 2026), `make -f Makefile.lisa check`, which runs `tests/lisa/run.sh`. It
needs to be root: it makes a TAP interface with addresses from the range kept for tests
(198.18.0.0/15), starts `testpeer.py` on it (a DHCP server, a DNS server, a telnet server and a
plain line service) and runs the card with `cardterm.py`, a terminal and host in one, from
`card.script`. It exits 77 where a TAP cannot be made. Passed, also with `SAN=1`:

- the address by DHCP, the notice, `ifconfig` and `status` with the route and name server;
- `ping` of the PC's end by address and by name; of an address that is not there, stopped by the
  terminal's break and by Control-C;
- `host` for a name that exists and one that does not;
- a telnet session: the server saw TERMINAL-TYPE `DUMB`, NAWS 80x24, its ECHO and
  SUPPRESS-GO-AHEAD accepted and NEW-ENVIRON refused; the banner's escape sequences and window
  title stayed off the screen; typed text came back by the server's echo; Control-] left and the
  server saw the connection close;
- the plain service in line mode: local echo, Backspace, the line sent whole, break closes;
- a refused connection;
- DHCP stopped and an address set by hand; a static host name; `arp`, `netstat`;
- the link taken down and brought back; a word that is no command.

`cardterm.py` also works by hand: `python3 tests/lisa/cardterm.py build/lisa/riptide-lisacard
--tap NAME` gives the card's prompt in a terminal (Control-\ ends), with the card on that TAP.

With Aurora68 the same day (its docs/28-lisa.md, section 33), under the Lisa's own terminal
program in the Lisa Office System:

- the PC process in Aurora68's PC emulator (`lisarun --card build/lisa/riptide-lisacard --net
  BASE`, the frames joined to a TAP by Aurora68's `tools/lisa/lisanet.py`): the address by DHCP,
  `ifconfig`, `ping` of the PC (4 of 4), a telnet session to a line server on the PC;
- the ARM image `lisa-net.a68` in Aurora68's kernel on QEMU's Pi 3, on the SD card image, with
  the kernel's test Ethernet: loaded (792 relocations applied), the greeting in the Lisa's
  window, the address by DHCP, `ping` of the PC (4 of 4), the same telnet session, and the Lisa
  shut down with the terminal open.

Not tested: a real Pi, with its WiFi or Ethernet under the card (but see the FujiNet's run on a Pi
3's WiFi, at the end).

With Lagoon (15 December 2026): `sh tests/lisa/files_run.sh LAGOON_DIR`, root, a TAP with the
PC's end at 192.168.78.1, Lagoon's private Samba on port 4459 and `filesterm.py` in the tool's
place: a share opened with a name and password, its rows, a text file copied to "the Lisa" and
one back, a larger one as it is. Then in Aurora68's `lisarun` with Lisa OS and the Lagoon tool
itself (Aurora68's docs/28-lisa.md, section 51): connect, list, both copies each way, byte for
byte.

LisaTCP's provider (15 December 2026): `sh tests/lisa/ltcp_run.sh`, also run by `make -f
Makefile.lisa check`. It first checks the codec against LISATCP.md itself (`t_ltcp.c`), then, as
root, makes a TAP with the PC's end at 198.18.84.1, starts `testpeer.py` (with its TCP echo on
port 2327 and UDP echo on 2328) and runs `ltcpterm.py`, a Lisa program's side of LisaTCP, through
a version-3 block: every operation but SECURE and WAIT, the list in LISATCP.md section 15.1. All
passed, also with `SAN=1` and in the build with Lagoon (whose `files_run.sh` passed too). The PC
had no IPv6, so IPv6 was tried inside the card (`::1`) only. Not yet run: the provider in the ARM
image on QEMU or a Pi. A Lisa program using it, Aurora68 Network on the LisaTCP unit through the
kernel's card, was run in Aurora68's `lisarun` with this card as a process (LISATCP.md, section 15.4).

The FujiNet's HTTP and HTTPS client (15 December 2026): `sh tests/lisa/fuji_http_run.sh`, also run
by `make -f Makefile.lisa check`. As root it makes a test CA, a leaf it signs and a rogue CA's leaf
with openssl, a TAP with the PC's end at 198.18.85.1 (private to the client) and 203.0.113.1 (public
to it), starts `https_peer.py` (DHCP, names, HTTP on 8080, HTTPS on 8443 and the rogue one on 8444)
and runs `t_fuji_http.c`, the card's objects with a port of its own and the test CA's anchors, which
calls `fuji_http_poll()` and `card_turn()` as the card will: plain and TLS GETs, 100,000 chunked
bytes, a body to the close, POST, 404, redirects (to a path, a loop, to http://), an untrusted
certificate, an expired one by `fuji_http_set_time`, cancelling, and the refusal of local and private
addresses (by name, literal, IPv6 and redirect). All passed, also with `SAN=1`. The client in the ARM
image ran on the Pi 3 (next). On 16 December 2026 the delivery limit: 2 MiB over https and http (with
Content-Length, chunked, and to the close) read through a 32 KiB window that drains at 2 MB/s, never
more than the room in a poll, byte-exact, one of them with a 32 s pause (past the idle limit); a body
cut short by a bare close over TLS still NOCONN; `/big` through a 1,000-byte window. On 16 December
2026 resuming: `https_peer.py`'s `/cut-*` paths cut a 200,000-byte answer after 30,000 bytes (an RST,
or a close) and honour a Range; one, two and three resumes over http and https, through a 32 KiB
window, after a redirect, with only a Last-Modified, all byte-exact; four cuts fail (207); a resume
answered 200, with a Content-Range a byte late or with another ETag fails with nothing more
delivered; a POST cut half way is not sent again; the script checks the Range and If-Range the
server saw. Then (fix round 1): a reset after 120,000 bytes while the reader has stopped and the body
is held (over https and http), a cut in the middle of a TLS record (port 8445, where `https_peer.py`
does TLS by hand) with the body held and twice with a fast reader, all byte-exact; a server silent
mid-body (no RST, no close) resumed after 8 s; a certificate refused on the resume's connection fails
at once with no second try; a cancel during the pause before a resume is quiet; a 206 without a
Content-Range fails; a weak ETag without a Last-Modified is never resumed. The 2 MiB bodies (one with a
32 s pause) are never resumed (the script fails a Range on `/huge`), no segment is dropped for memory,
and the card's socket memory never comes under pressure.

The FujiNet (15 December 2026): `t_fujibus.c` (also built with `-DFB_NO_INET`) and `t_fujibus_media.c`
test the responder alone, with a stand-in host; `sh tests/lisa/fuji_run.sh`, as root, tests the card's
FujiNet through the block alone. It builds a card of its own (`build/lisa-fuji`, the test CA as its
only anchor, `FUJI_ALLOW_LOCAL`), starts `https_peer.py` on a TAP and runs `fujiterm.py`, which plays
Aurora68's kernel: FujiBus frames into `to_card`, the replies out of `to_lisa`, and the `M:`
operations acknowledged as the kernel does. Checked: `N:` OPEN, STATUS and READ with only 3 bytes of
room a turn, an answer with no room at all (it waits, with no hurried turns), more bytes than the card
can hold while it waits for an acknowledgement, an 800 KB image mounted (BEGIN, DATA..., END), a
LisaTCP exchange answered during the download, refusals at BEGIN, DATA and END, the FujiNet switched
off in the middle of a mount, and a block with the FujiNet off left untouched. All four run in `make
-f Makefile.lisa check` and pass. Streaming (16 December 2026): `t_fujibus_stream.c` reads a 1 MiB
answer (and 300 KB from a slow network, and one just over the window) as Lisa Store does, fed in
random pieces never larger than the room, byte-exact, the window never over 32,767, STATUS held
rather than "0 waiting", the end once; and a failure mid-stream (207, nothing stale after it), CLOSE,
OPEN and MOUNT mid-stream, a POST's long answer, and a host that ignores the room. `fujiterm.py`
fetches 600,000 bytes over https through the block, read at about 40 KB/s, byte-exact, with no
hurried turns while the window is full and the Lisa is not reading, and a CLOSE half way; and
(fix round 1) `/slow`, which pauses 4.5 s in the middle, read as LisaChat reads: the held STATUS
answered after 3.0 s with "0 waiting, connected, 1", no hurried turns during the wait, byte-exact.
`t_fuji_http.c` also checks the hold limit (5 s in the test): held that long with nothing read, https
and http end NOCONN; and (fix round 2) a slow steady reader, 600,000 bytes over 12 s past a 2 s limit,
completes byte-exact. Resuming (16 December 2026): `t_fujibus_stream.c` reads a 267,776-byte answer at
Lisa Store's pace at 19,200 baud (140 ms a READ) with the network silent for 4 s after 174,000 bytes (a
resume): byte-exact, no "0 waiting" before the end; with 25 s of silence it does say "0 waiting" first
(the risk above); and the log has no line per packet or STATUS unless `verbose` is set. `fujiterm.py`
reads `https://peer/cut-rst/fujiterm/2` (reset twice) through the block as Lisa Store does, byte-exact,
and `fuji_run.sh` checks the card's log for the two resumes and for no line per packet.

With Aurora68 (its docs/28-lisa.md, section 61): `tools/lisa/fujinet-check.sh` in its PC emulator, the
card as a process on a TAP, LisaFuji's three tests passed and Lisa Store listed 14 programs from
`https://lisa-feed.wottle.com` with the production card's anchors; and on the owner's Raspberry Pi 3
over WiFi, the ARM image `lisa-net.a68` in Aurora68's kernel: LisaFuji's tests, Lisa Store's catalog
and a diskette mounted through `M:`. Not yet run on a Pi: the changes of 16 December 2026 (TLS 1.2
only, the card's turns when the host has no room).
