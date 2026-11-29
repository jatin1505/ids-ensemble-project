# Lab Setup: Single-Machine Linux Lab

**Purpose:** produce labeled packet captures of a web server under normal and attack-style traffic, for the live-capture extension (`docs/LIVE_CAPTURE_HANDOFF.md`, tasks G1 and G2).
**Where this lives:** `docs/LAB_SETUP.md`. The scripts are in the `lab/` folder at the repo root.
**Runs on:** native Ubuntu (22.04 or 24.04). No virtual machines are needed.
**Time needed:** about 15 minutes for the one-time setup, about 3 minutes for a dry run, about 15 minutes for a full session.

The scripts were tested end to end on Ubuntu 24.04: lab up, a full dry run of every phase with capture, tear down, and a second bring-up.

---

## 0. What you are building, and the safety rules

```
 your Ubuntu machine
 ┌───────────────────────────────────────────────────────────────────┐
 │  namespace lab-t                         namespace lab-s           │
 │  traffic generator                       "our website"             │
 │  192.168.77.20 ── veth-t ═══════ veth-s ── 192.168.77.10           │
 │  Locust, hping3, nmap                    nginx (ports 80 and 443)  │
 │  writes phases_<time>.csv                tcpdump -> session.pcap   │
 └───────────────────────────────────────────────────────────────────┘
```

A **network namespace** is a separate copy of the Linux network stack: its own interfaces, addresses and routing table. We create two of them and join them with a **veth pair**, a virtual Ethernet cable. Traffic between them goes through the real kernel TCP/IP stack, so the packets are real Ethernet frames, but nothing touches a physical network card.

- **lab-s** is "our website". We capture what it sees, which is what a web server operator could capture.
- **lab-t** generates the traffic and writes a **phase log**: which traffic ran from when to when. That log is the ground truth for the live evaluation. Both namespaces share one clock, so there is no clock-skew problem.

**Safety**
1. **The lab is isolated by construction.** Each namespace has exactly one route: the `192.168.77.0/24` cable between them. Nothing sent in the lab can reach your real network, the college network, or the internet. (This was checked: a request from lab-t to a public address fails.)
2. `run_phases.sh` adds a second guard: it refuses any target outside the lab prefix and any address ending in `.1`.
3. Keep the attack rates as shipped (about 2000 packets per second for the hping3 phases). Do not use `hping3 --flood`.
4. Only run the lab on your own machine.

**Limitation to state in the report.** The lab link is virtual: near-zero latency, effectively unlimited bandwidth, no physical network card. Rates and timings therefore differ from a real network. The floods are paced (a few thousand packets per second) and the traffic is synthetic. The lab demonstrates that the pipeline works on captured packets. It does not measure real-world detection accuracy.

---

## 1. Requirements

- Ubuntu 22.04 or 24.04 on the machine itself (your dual-boot Ubuntu is fine), with `sudo`.
- Internet access for the one-time setup (`apt` and `pip`).
- About 2 GB of free disk space per full session.
- The repo, with the `lab/` folder.

---

## 2. One-time setup

From the repo root, as your normal user (**without** `sudo`; it asks for `sudo` itself, so the Python environment belongs to you):

```
bash lab/lab_setup.sh
```

This installs nginx, tcpdump, ethtool, hping3, nmap and Locust; creates a self-signed certificate and a small test website under `/opt/ids-lab`; and **disables the system-wide nginx service** so no web server listens on your real network interfaces. The lab runs its own copy of nginx, inside the lab-s namespace.

If the repo was copied from Windows and the scripts fail with `bash\r: No such file`, fix the line endings once:

```
sed -i 's/\r$//' lab/*.sh lab/locustfile.py
```

---

## 3. Bring the lab up

```
sudo bash lab/lab_up.sh
```

Expected last lines: `Lab is up. HTTPS from lab-t to 192.168.77.10 returned 200.`

By default the virtual cable has TCP segmentation offloading switched **off**, so captured packets are at most 1514 bytes, like a normal Ethernet network. With offloading on, the virtual cable would merge packets into 64 KB "super-packets", which would distort the packet-length features. To test that deliberately, run `sudo OFFLOADS=on bash lab/lab_up.sh` (after `lab_down.sh`) and record which setting each session used. Each capture saves its offload settings in a notes file.

**Optional checks**
```
sudo ip netns exec lab-t curl -k -s -o /dev/null -w "%{http_code}\n" https://192.168.77.10/   # expect 200
sudo ip netns exec lab-t curl -s -m 3 -o /dev/null -w "%{http_code}\n" http://8.8.8.8/        # expect 000: no route out
```

---

## 4. Run a capture session

Use two terminals. **Always do a dry run first** (about 3 minutes).

**Dry run**

1. Terminal 1, start the capture:
   ```
   sudo bash lab/capture.sh dryrun
   ```
2. Terminal 2, run the phases in quick mode:
   ```
   sudo QUICK=1 bash lab/run_phases.sh
   ```
3. When terminal 2 prints `All phases finished.`, press **Ctrl+C** in terminal 1.

If terminal 2 prints a `WARNING` about a phase, or ends with "phase(s) failed", that session is unusable. Read the log file it names and fix the problem first.

**Full session** (about 15 minutes): the same two commands without `QUICK=1`, with a new name such as `session1`.

| Phase | Traffic | Length | Packets (typical) |
|---|---|---|---|
| `normal_light` | Locust, 10 users, HTTPS | 5 min | about 600 per second |
| `normal_busy` | Locust, 40 users, HTTPS | 2 min | about 2,000 per second (many large downloads) |
| `http_flood` | Locust, up to 500 requests per second, a new connection each, port 80 | 1 min | about 6,000 per second |
| `syn_flood` | hping3 SYN to port 80, about 2000 per second | 1 min | about 5,000 per second (includes replies) |
| `udp_flood` | hping3 UDP, 64-byte payload, port 8080 | 1 min | about 2,000 per second |
| `icmp_flood` | hping3 ICMP echo | 1 min | about 4,000 per second |
| `port_scan` | nmap SYN scan, ports 1 to 10000, at most 1000 per second | about 10 s | about 2,000 per second |

Phases are separated by 15 seconds of idle time. A full session captures roughly 1.5 million packets, about 0.5 to 1 GB. The dry run captures about 250,000 packets, about 90 MB.

**Order matters:** start `capture.sh` first, and stop it only after `run_phases.sh` has finished.

**One run at a time.** `run_phases.sh` and `capture.sh` each refuse to start while another copy is running. Never start a second `run_phases.sh` to "retry": two runs at once mix their traffic and ruin the phase labels of both (this happened once, when two full runs overlapped for six minutes). If a run looks stuck, run `sudo bash lab/lab_down.sh && sudo bash lab/lab_up.sh`, which stops every tool in the lab, and start again.

---

## 5. Where the results are

Everything is written to `~/lab-captures/` (for the user who ran `sudo`):

- `<name>_<time>.pcap`: the capture,
- `<name>_<time>.notes.txt`: interface and offload settings,
- `phases_<time>.csv`: start time, end time, phase name, tool, exit code and parameters of every phase,
- `phases_<time>/`: each tool's own output.

Copy a session into the repo's git-ignored data folder:

```
mkdir -p data/live/session1
cp ~/lab-captures/session1_* data/live/session1/
cp -r ~/lab-captures/phases_* data/live/session1/
```

If `~/lab-captures/` holds several sessions, copy only the files of the one you want.

---

## 6. Check a session

Run the checker from the repo root on the capture and the phase log of the session. It needs only `tcpdump` and Python, and no `sudo`:

```
python3 lab/check_session.py ~/lab-captures/dryrun_*.pcap ~/lab-captures/phases_*.csv
```

If `~/lab-captures/` holds several sessions, give the exact two files of the session you want instead of using `*`.

It prints, for every phase, the exit code, the number of packets the capture holds between the phase's start and end time, and the mean and largest Ethernet frame. A good session looks like this (a dry run):

```
phase          seconds  exit    packets   pkts/s  mean frame  max frame
normal_light      21.9     0      8,501      389        1172       1514
normal_busy       20.3     0     55,054    2,706        1186       1514
http_flood        10.3     0     60,000    5,814         128        410
syn_flood         10.0   124     54,636    5,455          55         58
udp_flood         10.0   124     18,591    1,856         106        134
icmp_flood        10.0   124     37,250    3,720          42         42
port_scan         10.0   124     19,342    1,931          56         58

No frame is larger than 1514 bytes (offloading off, as intended).
OK: every phase ran and produced traffic.
```

- An `exit` of `0` is a normal finish. `124` means "stopped by the time limit", which is how the flood and scan phases normally end. Any other code means the phase failed.
- The packet counts will differ from run to run, but every phase should have thousands of packets. The checker reports a problem for any phase with fewer than 100 and exits with an error, so you can also use it in scripts.
- The checker also fails a session when a large share of the capture falls **outside every phase** of the log (more than 5,000 packets and more than 1% of the capture). That means another run was active, or the phase log belongs to a different capture. A clean session shows 0 or a handful.
- Give it the capture and phase log of the **same** session. With several sessions in `~/lab-captures/`, a `*` pattern can match more than one file; the checker then asks for exactly two files.
- The ICMP, SYN and UDP frames are tiny (about 42 to 106 bytes). That is expected: bare flood packets with little or no payload.
- Open the `.notes.txt` file as well and confirm the offload lines say `off` (unless you chose otherwise).

---

## 7. Tear down

```
sudo bash lab/lab_down.sh
```

Safe to run at any time and more than once. Your captures are not touched. After a reboot the lab is gone and must be brought up again with `lab_up.sh`.

---

## 8. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `Namespace lab-s is missing or broken` | The lab was lost (reboot or crash) or half-created. Run `sudo bash lab/lab_down.sh && sudo bash lab/lab_up.sh`. |
| `Run this WITHOUT sudo` | `lab_setup.sh` must be run as your normal user, so the Python environment is yours. |
| `bash\r: No such file or directory` | Windows line endings. Run the `sed` command in §2. |
| `Missing /opt/ids-lab/nginx.conf` | Run `bash lab/lab_setup.sh` first. |
| `Lab namespaces are up, but the web server did not answer` | Read `/var/log/ids-lab-nginx-error.log`. Then `lab_down.sh` and `lab_up.sh` again. |
| `WARNING: ... exited with code N` | That phase did not run. Read `~/lab-captures/phases_<time>/<phase>.log`. The session is unusable. |
| `hping3: socket: Operation not permitted` | Run the script with `sudo`. |
| `Locust not found in ...` | Run `bash lab/lab_setup.sh` first. |
| Capture file is tiny | The capture was started late or stopped early. Start it before the phases and stop it after. |
| Capture file is very large | Normal for `normal_busy` (many large downloads). Shorten it by editing `NORMAL_BUSY_SECS` in `run_phases.sh`. |
| Packet lengths look wrong in the later range check | Offloading. Rebuild with `sudo OFFLOADS=on bash lab/lab_up.sh` (after `lab_down.sh`), capture again, and record which setting each session used. |
| `Another run_phases.sh is already running` | A run is active, or a tool from an earlier run is still alive. Wait for it, or run `sudo bash lab/lab_down.sh && sudo bash lab/lab_up.sh`, then start again. |
| `Another capture.sh is already running` | Stop the earlier capture with Ctrl+C in its terminal. |
| Checker: "packets fall outside every phase" | Another run was active during the capture, or the phase log is from a different session. Do not use the session; run a clean one. |
| Checker: "Expected exactly two files" | A `*` pattern matched several files. Run `ls ~/lab-captures/` and give the pcap and the phases CSV of the same session. |

---

## 9. Using real virtual machines instead (optional)

`capture.sh` and `run_phases.sh` also work inside real VMs. Install the same tools yourself, set `NS=` (empty) so they skip the namespace, set `IFACE` to the VM's network interface, and set `LAB_NET_PREFIX` to the lab's address prefix. The namespace lab is the supported route: it is faster, uses no hypervisor, and is isolated by construction.

---

## 10. What happens next

The packet extractor (task A2) reads `session1_<time>.pcap`, builds feature rows from windows of 10 packets, and labels each window from `phases_<time>.csv` by timestamp, skipping windows within about a second of a phase boundary. Everything is on one clock, so no larger safety margin is needed. The live range check (A5) then compares those rows against the benign ranges.

Keep a short log of each session in your notes: date, session name, offload setting, and anything unusual. It makes the later results explainable.
