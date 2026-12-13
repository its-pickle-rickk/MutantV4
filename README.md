# mutant-v4: a Rust miner that falls back to DNS when its C2 is blocked

*[@its_pickle_rickk](https://infosec.exchange/@its_pickle_rickk) · Phoenix A honeypot project · captured December 2026 · revision 7, see [Revision history](#revision-history)*

In December 2026 an attacker used the fake Docker API on my honeypot to deliver a 2.4 MB Linux program
that calls itself **mutant-v4**. It is a Monero miner written in Rust, and it is built with more care than
most miners that arrive this way: its configuration is signed, it hides under a kernel thread's name, and
when it cannot reach its command server over TCP it switches to DNS. I call it a Monero miner because the file names RandomX, the proof-of-work algorithm Monero uses, and the Stratum pool protocol. It never names Monero, it holds no wallet, and I never saw it mine. A few other coins use RandomX as well, so Monero is the likely reading and not an established one.

I ran one build in an isolated lab. It never mined there, because it waits for its command server first.
Most of what follows therefore describes what the file contains, not what I watched it do, and I mark
which is which.

I found no public report of this family as of 11 December 2026.

Evidence labels: *(sensor)* recorded by my honeypot; *(lab)* seen in an isolated lab run with no route to
the internet; *(static)* read from the file's strings, structure and limited decompilation, without
running it; *(public)* checked against public records. **Named in the file** means a capability whose
names or messages are present but which I have not seen work.

## TL;DR

- **A Rust miner that names itself.** A stripped, statically linked x86-64 program whose usage line reads
  `mutant-v4`. Three builds reached me at first; they share one code base and differ in configuration. *(static)* Two later files, build 4, are covered in the update near the end.
- **Two deliveries at once through the Docker API.** The attacker has the container download the miner
  over HTTP, and in the same second starts pushing the same file into the container in 150 small
  archive uploads. The second path needs no download tool inside the container. *(sensor)*
- **Signed configuration.** A short block at the end of the file carries the server address, a relay hostname and three 32-byte values, followed by a signature. It is signed but not encrypted. *(static)*
- **Three ways home.** One TCP port, then port 80, then DNS TXT queries sent straight to the command
  server's address. *(lab)*
- **It hides as `kworker`.** The running process takes a kernel worker thread's name. The disguise is flawed and easy to spot. *(lab)*
- **It waits for orders.** In my run it never contacted a mining pool, because no command server
  answered. *(lab)*
- **A long list of named capabilities I have not seen work:** scanning address ranges, loading Redis
  modules, running from memory without a file, updating itself, throttling its CPU use. *(static)*
- **Indicators, a YARA rule, a Docker log hunt and a DNS pattern are below.**

## How it arrived *(sensor)*

| When | What |
|---|---|
| Late November | First contact. One address works on my Docker API decoy for a few days: it creates containers, tries to reach the host from inside them, and has them fetch a small shell script from itself. |
| December, Day 1 | The same address returns. It creates containers and, for each, does two things at once (below). |
| Day 1, continued | Three builds of the miner are delivered within a few hours. |

Exact timestamps and delivery totals are left out so that the report does not make my sensors easier to pick out. That
is a limited measure: the operator knows what was sent where, and can likely work out which targets were
mine from the delivery described here.

**Path one: download.** The container is told to fetch the miner from the attacking address: from port 8080 at `/x86_64`, or from port 80 at `/l64`. Both carry a `rig=<hex>` parameter. A small shell script is offered on port 80 at `/agent`, usually with the same parameter. The `rig` value rose from one delivery to the next, so it looks like a session or build counter and not an identifier for the victim; I do not publish the values.

**Path two: chunked archive upload.** Docker's API lets a client put a tar archive into a container's
filesystem. Starting in the same second as the download, the attacker sent each container 150 such
archives into `/tmp`, each wrapping one piece of at most 16,000 bytes. Joined in order, the pieces of a
batch are byte-for-byte the miner that the same container was told to download: same size, same SHA-256.

The upload path works in a container that has no `curl` or `wget`, and it never produces a download URL,
so a defender who only watches for outbound fetches from containers will not see it.

The decoy executes nothing. I have the files because it stores what is uploaded and fetches what it is
told to fetch.

## What the file is *(static)*

| Build | Size | SHA-256 | Note |
|---|---:|---|---|
| 1 | 2,393,616 bytes | `99070826ccf84d064f59e6631e45fc0bad7ed2f9906d357d431ed652b1617bd2` | Older build |
| 2 | 2,397,712 bytes | `aeaed36f4f4d5a71f41004865d0c1c92fbe45998e0f9a6853c9c98f0733ce074` | Same code as build 3, different value in one configuration field |
| 3 | 2,397,712 bytes | `8f436034a5c03a232c13f207f0907455c3c38df614fc0daab19d17397931fae6` | Same configuration as build 1 |

All five files, including builds 4a and 4b described in the update below, are 64-bit ELF programs for x86-64, statically linked, position independent and stripped. They
are not packed. The tool chain is Rust; the file names the common Rust libraries for TLS, async
networking and HTTP.

Builds 2 and 3 differ by 97 bytes. One is a single digit in an embedded shell command, which changes a
start-up delay from 3 seconds to 8. The other 96 are in the configuration block: the first 32-byte field and the 64-byte signature. Every other byte is identical, which is what editing a finished file and
re-signing its configuration would produce; a rebuild from source would normally change more. The
re-signing is my inference from the changed signature field. I did not verify the signatures. Builds 1 and 3 carry the same value in that field; build 2 carries a different one.
Build 1 is an older compile. It lacks three strings the later builds have: the `PH_THREADS` and `PS_KEEP_SELF=1` environment settings, and a second cron path. It does have the keep-self name and messages and a thread-count key in its configuration format. Apart from `PH_THREADS`, all five files carry the same capability names.

Build 1 had already been uploaded to VirusTotal, once, before my sensor first received it. That upload cannot be mine, because I did not yet have the file. *(public)* So someone else held build 1 before I did. I cannot tell who: another target, a researcher, or the operator checking detection. What it shows is that the file, and the field values it carries, are not unique to my sensors.

Many of the program's own messages are in French. I draw no conclusion from that about who wrote it.

### The configuration block

The configuration is not inside the program proper. It is a 216-byte block appended after it (217 bytes in build 4b, whose server address is one character longer), opening
with an eight-character marker, `MUT4CFG1`. In order it holds:

- the command server's address;
- a relay hostname;
- three 32-byte fields (the first is discussed below);
- a four-byte interval of 60 seconds, which the program's messages call a heartbeat;
- a 64-byte signature over the fields before it;
- an 11-byte trailing field whose purpose I do not know. It does not hold the block's length or its position in the file.

The program's own messages name the signature scheme as Ed25519, and the file contains Ed25519 signing and verifying code. The 64-byte field is the size of an Ed25519 signature. The program's messages call the key that checks it a trust anchor, and say the configuration is rejected when no anchor is configured or the signature fails. Revision 6 said that this key is not in the file and must come from outside it. I cannot support that. I have not identified the checking key. I tested each of the three 32-byte fields as the key, against many guesses at exactly which bytes are signed, and none verified the signature. That does not rule them out, because I do not know what is signed. I also found no setting in the file that points to an outside source for the key. So whether the signatures are valid, and whether the program enforces them, is unknown.

What I can say is that the block is read. In the lab, build 1 sent its DNS queries for names under the relay hostname, and that hostname appears in the file only inside the block *(lab, static)*. The server address proves less: it is also written into the code itself, outside the block, at three places in every build, among them an HTTP request template and a string that pairs it with port 8099 *(static)*. A program that contacts that address has not necessarily taken it from the block.

Build 4b shows the operator giving existing code a new configuration by replacing the block (see the update below). Whether anyone else could do the same depends on whether the signature is enforced, which I have not established. The block is **signed, not encrypted**: everything in it can be read.

**The first 32-byte field.** Earlier revisions of this report called this field a wallet secret: a private key from which the program derives its Monero address. That was wrong, and so was the statement that the derivation had been confirmed. The program's own messages show that the mining wallet and the pool are supplied by the command server at run time, and I found no code in the file that could derive a Monero address: neither the Keccak hash nor the base58 encoding that the derivation needs. Revision 6 said that both values of the field decode as valid Ed25519 points. That was wrong for the value carried by builds 1, 3, 4a and 4b: it is not a point on the curve, so it cannot be an Ed25519 public key. Build 2's value is a valid point, as about half of all 32-byte values are. I do not know what the field is for.

I am not printing the values of the three 32-byte fields, because I do not know what they are for. That is caution and not protection. The block is unencrypted and I have given its marker and field order, so anyone who holds one of the files can read the values out of it.

**The relay hostname.** The block and the program name two hostnames under one domain: one for the mining
relay and one for updates. Neither exists in public DNS, and neither has any recorded history. The domain
they sit under is an ordinary website with no evidence of any involvement. I am not naming it. Anyone with a sample can read it, but a report that prints it invites people to
block or blame a site that has done nothing. As the next section shows, the program does not need those
names to resolve.

## What it did in the lab *(lab)*

The main run used build 1, on one Debian 13 virtual machine, as an ordinary user, on a network with no route to the internet. A second machine answered DNS with fake replies and listened on the ports a miner might try.
Nothing from the run left the lab.

- **It detached and renamed itself.** The program returned within about two seconds and left a multi-threaded background process whose short name is `[kworker/0:1]`, brackets included. That copies how `ps` displays a kernel worker thread, but the copy is flawed in ways that make it easy to spot (see *Indicators*). A real kernel thread also has no executable file and belongs to root; this one ran as my test user.
- **It left little behind.** On disk: an empty directory `/dev/shm/.otas` and a 32-byte state file in
  `/dev/shm` whose name starts `.s`. On the network: a listener on local port 9443.
- **It looked up the two hostnames** through the system resolver. (My fake DNS answered; on the real
  internet these lookups fail.)
- **It tried to reach its command server three ways, in order:**
  1. a TCP connection to the server's port 8099;
  2. one second later, a TCP connection to the same server's port 80;
  3. one second after that, DNS TXT queries sent directly to the server's port 53, ignoring the
     system's resolver.
- **It never tried to mine.** No connection to any pool port was attempted in about three minutes of
  traffic. The program waits for its command server before it starts work.

### The DNS fallback

The DNS queries carry the program's messages to its server, cut into pieces and placed in the query
name. I did not decode the contents. Each cycle sends two messages, each with its own constant opening,
followed by a poll for work; by their position these are most likely the registration and telemetry messages of the
"mob" protocol. Each query asks for a TXT record. The name has this layout:

```
<10-digit sequence>-<piece>-<pieces in message>.<base32 data>.<relay hostname>
```

and the program polls for work with a second kind of name:

```
t<8 hex digits>.task.<relay hostname>
```

The sequence number rises by one per message. A message is cut into four to six pieces, each carried as
one label of 40 to 63 characters in the base32hex alphabet (digits and the letters a to v). Pieces of one
message follow each other in under a second, and a task poll follows each burst a few seconds later.
With no answer coming back, the program repeated the whole cycle about every twenty seconds; that
interval may differ when the server responds. The eight hex digits in the task poll stay the same for the run and also appear in the name
of the state file. The layout was the same throughout my capture.

Because the queries go straight to the command server's address, the hostname at the end is only a label:
the server answers for it whether or not the domain exists publicly. Blocking the domain does
nothing. What stands out on a network is a host sending TXT queries with long base32 labels to an address
that is not one of its resolvers.

Two patterns for the start of the query name, which do not depend on the domain:

```
^[0-9]{10}-[0-9]{1,2}-[0-9]{1,2}\.[0-9a-v]{40,63}\.
^t[0-9a-f]{8}\.task\.
```

Match them without regard to case, since DNS names are not case sensitive. These were checked against
the queries in my one lab capture. They have not been tested against ordinary
DNS traffic for false matches. I am not publishing the capture or raw queries, because every query name
contains the domain I am not naming.

## What the file says it can do *(static, named in the file)*

None of this was seen working. Each line rests on names, messages or settings present in the file.

| Capability | What points to it |
|---|---|
| Monero mining (RandomX) through a pool protocol | Mining and pool-protocol routine names; three memory modes |
| A command protocol of its own, called "mob" | Versioned message types for hello, command, scan, telemetry, update and full deployment |
| Proof of work at login | A difficulty setting for registering with the server |
| Scanning address ranges on command | Scan message type; settings for target ranges and scan rate |
| Loading a module into Redis servers | Module file paths under `/tmp`, `/dev/shm` and `/var/lib/redis` |
| Running from memory with no file on disk | Memory-file and execute-from-descriptor calls; a "fileless" setting |
| Watching program starts on the host through kernel tracing | References to the tracing capability and the exec tracepoint |
| Self-update with hot swap | Update message type, update settings, a previous-version field |
| Adjusting CPU use to stay unnoticed | Named ceilings for idle, stealth, hold and expand |
| Reporting through a web-analytics endpoint | A request template for a public analytics service |
| Removing its own file | Keep-self and erase messages |
| A module named "stegomimicry" | A module of that name in the program's own code. It sits among the names of the program's working modules, not among the TLS library's strings. Nothing I have shows what it does or what calls it. |

The file also contains the names of post-quantum key-exchange groups. Those come with the TLS library it
uses and are present whether or not they are used. I captured no TLS handshake, so I make no claim that
the program uses them.

### The embedded installer

The program carries a short shell script, about 1.2 KB, that installs it on a new host *(static)*:

1. makes a hidden working directory under `/dev/shm`, or under `/tmp` if that fails;
2. takes a lock so only one copy runs;
3. downloads the build for the host's real architecture;
4. prints a fixed success token that the sender can check;
5. adds an `@reboot` cron entry and a systemd user service that always restarts;
6. runs the program in a loop, waiting a random 17 to 46 seconds between restarts.

## Indicators

**Files** *(static)*: the five SHA-256 values in this report (three above, two in the update below).

**Network** *(sensor, static, lab)*:

| Indicator | Role |
|---|---|
| `111.90.143.21` | Attacking address, download host and command server |
| TCP 8080 (`/x86_64`) and TCP 80 (`/l64`, `/agent`) on that address, usually with `?rig=<hex>` | Downloads |
| TCP 8099, then TCP 80, on that address (seen in the lab with build 1) | Command server |
| UDP 53 on that address, TXT queries in the layout above (seen in the lab with build 1) | DNS fallback |
| `95.133.161.254` | Second attacking address. Delivered build 4b from TCP 80 at `/l64?rig=<hex>` and by the same chunked upload *(sensor)*. Server address in build 4b's configuration block. Build 4b's code also still carries the first address, and I have not run it, so which one it contacts is not established *(static)* |

**On a host** *(static unless marked)*:

| Sign | Note |
|---|---|
| `/proc/<pid>/comm` containing square brackets, here `[kworker/0:1]` | Seen in the lab; a real kernel worker's name has none |
| A `kworker` process whose `/proc/<pid>/cmdline` is not empty | Seen in the lab; kernel threads have an empty one |
| A `kworker` process with memory in use, an executable, threads, or a non-root owner | Seen in the lab |
| `/dev/shm/.otas/`; `/dev/shm/.s<hex>` (32 bytes) | Seen in the lab |
| A listener on 127.0.0.1:9443 | Seen in the lab |
| `/dev/shm/.<tag>/svc`, `/tmp/.<tag>/` | Installer's working directory |
| `/var/tmp/kworker`, `/usr/local/bin/kworker`, `/var/tmp/.kworker.lock` | Program copies and lock |
| `~/.config/systemd/user/<tag>.service`; `/etc/systemd/system/kworker.service` | Persistence |
| An `@reboot` entry in a user's crontab pointing into `/dev/shm` or `/tmp` | Persistence |
| `/tmp/ps.so`, `/tmp/exp.so`, `/dev/shm/ps.so`, `/var/lib/redis/ps.so` | Redis module paths |

The first three rows come from comparing the process with a real kernel worker on the same lab machine. The program writes `[kworker/0:1]`, brackets included, as its short name. A real kernel worker's short name has no brackets (the one beside it was `kworker/0:1-events`); `ps` adds them on display when a process has no command line. This program does have a command line. It begins `kworker/0:1`, and the tail of the original command line is left behind it. So `ps aux` shows it without brackets, next to real workers that have them. It also showed memory in use and state `Ssl`, where the real worker showed no memory and state `I`. Any one of the three sets it apart.

This check lists any process that has `kworker` in its short name and a command line that is not empty. Real kernel threads always have an empty one, so it would also catch a later version that fixes the brackets:

```
for pid in /proc/[0-9]*/comm; do p=${pid%/comm}; if grep -qs 'kworker' "$pid" && [ "$(cat "$p/cmdline" 2>/dev/null | wc -c)" -gt 0 ]; then echo "SUSPICIOUS: PID ${p##*/} comm=$(tr -d '\n' < $pid) cmdline=$(tr '\0' ' ' < $p/cmdline)"; fi; done
```

**Docker daemon logs** *(sensor)*: a run of about 150 `PUT /containers/<id>/archive?path=/tmp` requests to
one container within three minutes, each around 18 KB, is this delivery. Ordinary tooling sends one
archive, not hundreds.

**YARA**: [`detection/mutant_v4.yar`](detection/mutant_v4.yar). It keys on the configuration marker, the command
protocol's identifiers, the transport module name and the camouflage strings, and does not use the
domain. Tested with YARA 4.5.0: it matches all five files (builds 1 to 4b) and none of 28 other Linux malware samples from my collection, across six
architectures. That is a small negative set and it contains no ordinary system programs, so treat a
match as a strong lead and check it.

## Has this been seen before?

I searched on 11 December 2026 for the program's name, its configuration marker, its protocol
identifiers and the first build's hash, and found no published description of it *(public)*. Build 1 had been uploaded to VirusTotal before it reached me, as noted above; what I did not find is anyone writing about it. Two published families are near it
in kind and are different programs:

- **Pequod** ([Cypho, 13 August 2026](https://cypho.io/blogs/a-docker-and-redis-botnet-delivering-an-xmrig-miner-and-reverse-proxy-payload)):
  spreads through exposed Docker APIs and Redis, and loads a purpose-built module into Redis. It is a
  shell dropper with Python helpers that downloads what the report calls an unmodified XMRig release.
- **CARBONATO** ([ThreatDown, 22 September 2026](https://www.threatdown.com/blog/carbonato/)): spreads
  through exposed Docker APIs, and its process arguments imitate a kernel worker thread
  (`[kworker/u2:0]`). It is built from shell scripts around an open-source AI agent framework given a
  persona named "GH0ST", takes tasks through Telegram, and opens a reverse SSH tunnel. The report lists
  XMRig among the agent's tools and a miner disguised as a system service.

CARBONATO deserves a direct comparison, because three things overlap: the Docker API entry, the `kworker`
disguise, and the word "ghost" (its agent persona; a transport module name inside mutant-v4). I read both
parts of the ThreatDown report for mutant-v4's identifiers: its name, its configuration marker, its
protocol names, the Rust tool chain, the DNS fallback, port 8099 and the command server's address. None
appears. CARBONATO as published is scripts and an agent framework controlled over Telegram; mutant-v4 is
a single compiled Rust program with its own signed configuration and its own protocol. Nothing inside
the mutant-v4 files points the other way: they share no paths, names or identifiers with what that
report describes. On that evidence they are different programs. I cannot say whether the people behind
them are connected.

## Update: build 4 and a second server address *(static, sensor)*

After this report was first written, two more files reached my sensors. Both are a new compile of the same program. I call them build 4a and build 4b.

| Build | Size | SHA-256 | Note |
|---|---:|---|---|
| 4a | 2,397,712 bytes | `afba156a617c5dea97d420f4155efd3ba1dcdda7d3fee2b24ef4930b3abadd50` | New compile; same configuration as builds 1 and 3 |
| 4b | 2,397,713 bytes | `c9606fd3e684d9192944651e1514f71d5df0131a81c0c66fc3afa9f48bf6b57c` | Same code as 4a; new command server address |

**What is the same.** Both files carry the name `mutant-v4`, the `MUT4CFG1` configuration block in the same layout, and the same protocol identifiers. The configuration is still signed and not encrypted. The YARA rule matches both without change. *(static)*

**What is new in the code.** Build 4 is a recompile, not an edited copy. Build 4a is the same size as builds 2 and 3, 2,397,712 bytes, but compared with build 3 it differs at 1,609,609 byte positions, about 85% of them in the program code. The code section is 64 bytes shorter, and the file size comes out the same because the sections after it start on page boundaries and the padding absorbs the change. A count like that says the program was built again; it does not say how much of the source changed, since a small change shifts everything after it. Build 4 carries no capability name that builds 2 and 3 lack. I have not identified what changed, and I have not run build 4. An earlier version of this update listed `PS_KEEP_SELF=1`, `PH_THREADS=` and a changed cron path as new in build 4. That was wrong: all three are present from build 2 onward. *(static)*

**A second server address.** Build 4a has the same configuration as builds 1 and 3. Build 4b differs from 4a in its configuration only: the command server address is `95.133.161.254`, and the signature field has a different value, as do eight of the eleven bytes of the trailing field, which are the same in the other four files. The address is one character longer, which makes the block and the file one byte larger. The first 32-byte field is unchanged. Everything before the block is byte for byte the same in 4a and 4b. That includes the first server address, which is written into the code of every build, so build 4b contains both addresses. I have not run it, and I cannot tell from reading it which address it uses when the two disagree. *(static)*

**On my sensors.** The new address began delivering to my sensors later, through the same Docker API route, pushing files into containers in the same small pieces and pointing downloads at itself. It delivered build 4b. Build 4a came from the original address. The original address made its last delivery on the morning of the day the new one began, and I have recorded nothing from it since. I cannot say whether the operator has moved or is keeping both. *(sensor)*

**The first 32-byte field.** Four of the five files (builds 1, 3, 4a and 4b) carry the same value in it. Only build 2 differs. All five files came to my sensors, so this adds nothing to the VirusTotal evidence above that the value is not unique to my sensors.

**The signature.** The signature field now has three values across the five files. It changed when only the first 32-byte field changed (builds 2 and 3), and again between builds 4a and 4b, where the server address and most of the trailing field changed. So it appears to depend on the first field and on something that differs in build 4b. An earlier revision said that only the server address changed between 4a and 4b; the trailing field changed too. None of the three 32-byte fields verified any of the signatures when tested as the checking key.

## Method and limits

- The files were delivered to my honeypot sensors. I do not know of any real victim.
- Two lab runs, both of build 1, as an ordinary user, with no route to the command server: one for network behaviour and a short second one to read process details. The other four files were not run. Everything the
  server would have told the program to do is unseen: mining, scanning, Redis, updates.
- The capability table comes from names and messages in the file. A name is not proof that the code
  behind it works, or is finished.
- I did not contact the command server or the two hostnames, and I did not connect to any pool as a miner. Earlier revisions also said I had not used any value from the configuration block. That was false. While I believed the first 32-byte field was a wallet key, I derived Monero addresses and view-only keys from both of its values. I looked the addresses up on the public statistics pages of seven mining pools, and I scanned about 30 days of the Monero chain for payments to them with a view-only wallet, which can see incoming payments and cannot spend, through a public node. Six pools had no record and one returned nothing; the scan found no payments. The result means nothing now: the field is not a wallet key, so those addresses were never the operator's wallet.
- Not printed here: the values of the three 32-byte fields, the builder's account name that appears in build paths,
  the domain the two hostnames sit under, raw DNS queries from the lab, and the `rig` values. Anyone who holds a sample can read all but the last; leaving them out is a courtesy, not a safeguard.
- Exact capture timestamps and delivery totals are omitted. This makes my sensors harder to pick out from the report
  alone; it does not hide them from the operator.

## Revision history

- **Revision 7.** Changes after a fourth outside review, and after new tests it prompted. Corrected: the statement that I used no value from the configuration block was false; Method now says what I did with the first field while I believed it was a wallet key. Revision 6 said the key that checks the signature is not in the file and must come from outside; that is withdrawn, and the key is now described as not identified. Revision 6 said both values of the first field are valid Ed25519 points; the value in four of the five files is not. The first server address is also written into the code outside the block, so build 4b contains both addresses, and the signature paragraph in the update no longer says that only the address changed in build 4b. Added: what the lab run shows about the block being read; the result of testing the three fields against the signature; that the trailing field is not a length or position; what "Monero miner" rests on. The paragraph on withheld values no longer refers to where copies of the files can be found. Revision 6 also made two changes its note did not list: the field described as a version number is a four-byte heartbeat interval of 60 seconds, and an 11-byte trailing field after the signature was added to the description.
- **Revision 6.** Corrected: the first 32-byte field of the configuration block was described as a wallet key. It is not; the mining wallet is supplied by the command server at run time. The field's purpose is unknown. The description of how the signature is checked was corrected with it: the checking key is not in the file.
- **Revision 5.** Changes after a third outside review. Public availability is stated consistently: the files can be downloaded from MalwareBazaar, and what I did not find is a published description. The wallet secret claim is narrowed from "shared across recipients" to "not unique to my sensors". The lab build is named, and the network table separates what was seen in the lab from what is read from the file. Evidence for calling build 4 a recompile is given, and the file properties now cover all five files. What build 1 lacks is stated the same way throughout.
- **Revision 4.** Corrections. The update wrongly listed three strings as new in build 4; they date from build 2. The download ports were wrong: `/x86_64` is on port 8080, and `/l64` and `/agent` are on port 80. The configuration block is 217 bytes in build 4b. "Times and counts are omitted" became "timestamps and delivery totals", since the report does give the number of archive uploads.
- **Revision 3.** Added the update on build 4 and the second server address, with two hashes and one address in the indicators.
- **Revision 2.** Changes after two outside reviews. The statement that build 1 was already listed on MalwareBazaar was replaced by the order of its first VirusTotal upload, which is what the record supports. The signatures are described as inferred, not verified, and "refuses a block" became "reports a block", because refusal was not observed. The `kworker` section was rewritten after reading the live process: the earlier text said `ps` shows the name in brackets, which was backwards. The YARA rule went back to case-sensitive strings and was tested again. That test used 28 malware samples and no ordinary system programs; an earlier test had included 12 system programs, and I cut the claim back to what the current rule was tested on.
- **Revision 1.** First version.
