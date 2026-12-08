# Responding module (nt-responder)

Answers to inbound TCP SYN packets (TCP 3-way handshakes) and resets each connection after 5 seconds in the TCP session. dumpcap records everything that arrives; the responder logs what it sends. 

It answers in two styles, per branch:
- **r-irregular** (`R_IRREGULAR_ADDRS`): **simple crafted replies.** One minimal SYN-ACK that no common operating system sends (no TCP options, random ISN and IP ID), and nothing more. It shows who continues after any answer at all.
- **r-regular** (`R_REGULAR_ADDRS`): **Linux-like replies.** What a Linux host with a listening service sends, within the same safety limits. It shows who continues when the host looks more real.

## On the capture node
The node runs it as `nt-responder.service`. **You don't need to build anything by hand:**
1. `sudo scripts/setup.sh`
   - builds the binary from `responder/src` into `responder/bin/nt-responder` with the node's compiler (`g++`, `cmake`, installed by the setup);
   - builds only when the binary is missing or older than the sources (rebuilds on its own after a `git pull`);
   - runs the build on the management CPUs at the lowest priority, so a running capture is not disturbed;
   - writes the compiler output to `/var/log/nt-setup.log`;
   - installs the unit, adds the settings below to the env file (if they are missing), and enables the unit.
2. `sudo scripts/start.sh` starts and checks it.

If the build fails, the setup does not enable the responder and says so in its summary.

Settings (`/etc/network-telescope/capturing-node.env`):

| Setting | Default | |
|---|---|---|
| `RESPONDER_MODE` | `dry-run` | `off` (not running: the answered addresses are silent like passive ones), `dry-run` (decides and logs, sends nothing), `live`  (full responding mode)|
| `RESPONDER_MAX_PPS` | 2000 | cap on everything sent, packets per second (per IP) |
| `RESPONDER_MAX_CONNS` | 250000 | cap on the connection table |

The responder reads them only when it starts. After a change, run `sudo scripts/start.sh`, which restarts it when the env file is newer than the running service, or manually with `sudo systemctl restart nt-responder`.

- **What the unit does:**
  - runs `firewall.sh start` before the responder and `firewall.sh stop` after it stops, as root;
    - keeps the node's kernel out of the answered addresses;
  - runs `run.sh`, which turns the settings into flags, as `nt-capture` with `CAP_NET_RAW` and `CAP_NET_ADMIN`;
  - puts it on the capture CPUs, with a 512 MB memory limit.
- **The event logs** `responder_*.tsv` go to `DATA_DIR` next to the PCAPs. The file detector sends each one when it is closed at its rotation (every `DURATION`). 
- **The metrics** go to `/run/nt-metrics/nt_responder.prom` (node-exporter's textfile directory) and are removed when the responder stops. `nt_unit_active{unit="nt-responder.service"}` is in `nt.prom` unless `RESPONDER_MODE=off`.

## Build elsewhere (development, replay)
```
./build.sh          # Docker (alpine), static binary -> bin/nt-responder
```

## Live by hand
We recommend just changing the `RESPONDER_MODE` to `live` in `/etc/network-telescope/capturing-node.env` and run `sudo scripts/start.sh`.
```
sudo responder/firewall.sh start "<R_IRREGULAR_ADDRS>,<R_REGULAR_ADDRS>" 20052
sudo bin/nt-responder live --interface ens4 --out-dir <DATA_DIR> --irregular <list> --regular <list> \
     --mark 20052 --max-pps 2000 --metrics-file <dir>/nt_responder.prom [--dry-run]
sudo responder/firewall.sh stop
```

## Replay (offline, nothing is sent)
Example for a replay, meant for checking the responder's behavior (198.51.100.1 and .2 are our real darknet addresses):
```
bin/nt-responder replay --irregular 198.51.100.1 --regular 198.51.100.2 --out-dir /tmp/out capture_*.pcap
```
Writes `active_<seq>_<ts>.pcap` (inbound packets and the replies that would have been sent) and the TSV log, then prints
the counters. Give the files in time order: the replay clock never goes back. `nt-responder` without arguments lists
all options.

## Rules
| | r-irregular (crafted) | r-regular (Linux-like) |
|---|---|---|
| SYN | one SYN-ACK: random ISN, ack = seq + payload + 1, window 65535, no options, no DF, random IP ID | one SYN-ACK: ISN = SipHash + 64 ns clock, ack = seq + 1, Linux options, window and ECN, DF, IP ID 0 |
| data / FIN | not acknowledged | acknowledged as Linux does, only on connections whose ACK number proves our SYN-ACK |
| any ACK | 2 RSTs after 5 s, once per peer (IP, port) | 1 RST after 5 s per connection (RST+ACK on proven connections, as Linux closing abortively) |
| bad TCP checksum | answered (not checked) | ignored, as Linux; kernel checksum flags respected |
| RST from the peer | cancels our RST | cancels our RST |
| anything else | ignored | ignored |

Limits for both branches:
- **Gate:** no new SYN-ACK or RST to a source while one to it is still queued. The gate is keyed by:
  - the source;
  - the branch (so one branch never takes the other's turn);
  - whether the SYN looks scanner-made (IP ID 54321, TTL > 200 or no options). RSTs count as not scanner-made.
- **Global cap:** `--max-pps`, at most 1.1 × the cap in any second.
- **Table cap:** `--max-conns` on the connection table.
- **Never answered:** bogon sources and our own addresses.
