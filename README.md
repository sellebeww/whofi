# WHOFi

<img src="docs/assets/whofi-logo.jpg" alt="WHOFi project logo" width="420">

WHOFi is a C17 terminal tool for network monitoring and anomaly detection. It summarizes traffic by protocol and observed IP address, flags unusual activity with configurable rules, and exports session data for review.

## Features

- **Traffic analysis** with per-second bandwidth, protocol counts, observed hosts, and flow tracking.
- **Anomaly detection** for bandwidth spikes, connection bursts, unusual destinations, and watched ports.
- **Local simulation (verified)** with six repeatable scenarios. Synthetic packet metadata exercises the same analysis pipeline as live capture.
- **Live monitoring (verified, except wired Ethernet hardware)** through optional libpcap on a selected interface. Checked on macOS loopback and Wi-Fi, and on Linux loopback and container Ethernet. A physical Ethernet port is **not yet verified**. See [Live mode verification status](#live-mode-verification-status).
- **Session reporting** through an interactive dashboard, text summaries, CSV exports, and JSONL logs.

## Dashboard

Both images show the simulated `mixed` scenario, not real network traffic. They were rendered from the program's actual terminal output at 120 columns. Narrower terminals cut off the right side of long rows.

![Overview view with packet totals, bandwidth history, protocol breakdown, and alert counts](docs/assets/dashboard-overview.png)

![Alerts view listing simulated anomalies by severity, category, source, and destination](docs/assets/dashboard-alerts.png)

## Quick start

Build from the repository root with a C17 compiler and CMake 3.16 or later.

```sh
cmake -S . -B build
cmake --build build
./build/whofi --simulate mixed --duration 15
```

In an interactive terminal, use **1–6** to switch views, **E** to export CSV, **R** to save a report, and **Q** to end the session. Use `--no-tui` for plain terminal output.

## Building with or without libpcap

libpcap is optional. Only live monitoring (`--monitor`) needs it. Simulation, reports, and exports work without it.

**With libpcap** (the default when it is found), install the headers first:

- Debian or Ubuntu: `sudo apt-get install libpcap-dev`
- macOS: already included in the SDK of the Xcode Command Line Tools (`xcode-select --install`)

```sh
cmake -S . -B build
cmake --build build
```

If CMake cannot find libpcap, it prints `libpcap NOT FOUND` and builds in simulation-only mode instead of failing.

**Without libpcap**, turn it off explicitly:

```sh
cmake -S . -B build -DWITH_LIBPCAP=OFF
cmake --build build
```

CMake remembers this option in the build directory. Pass `-DWITH_LIBPCAP=ON` to turn it back on.

Run `./build/whofi --version` to see which build you have. Live capture is listed as `[COMPILED]` or `[NOT AVAILABLE]`.

## Simulation and live monitoring

The simulator accepts `normal`, `bandwidth_spike`, `connection_burst`, `unusual_destination`, `unusual_port`, and `mixed`. Use `--seed` for a repeatable input sequence and `--events` to stop after a set number of events.

```sh
./build/whofi --simulate normal --seed 42 --events 20 --no-tui
```

For authorized live monitoring, list interfaces and choose one by name. Substitute the interface name for `en0` as needed.

```sh
./build/whofi --interfaces
./build/whofi --monitor --interface en0 --duration 30
```

Live capture requires libpcap and operating-system capture permissions. WHOFi opens the selected interface in non-promiscuous mode and stores packet metadata and alerts. What it observes depends on which traffic reaches that interface.

### Live mode verification status

Last checked on 2026-12-22. These results come from manual runs. CI also captures `ping` traffic on the loopback interface of its Linux and macOS runners.

| Environment | Status | Result |
| --- | --- | --- |
| Linux loopback (`lo`), Debian 12 arm64 container, libpcap 1.10.3 | Verified | With `ping` and `curl` traffic, WHOFi and a simultaneous `tcpdump` counted the same packets in two runs: 46 (10 ICMP, 36 TCP) and 48 (10 ICMP, 38 TCP). |
| Linux without capture privileges | Verified | Exits with status 1 and a `Permission denied` message. |
| macOS loopback (`lo0`), without root | Permission check only | libpcap is compiled in, but capture is refused because `/dev/bpf*` is accessible only to root. Exits with status 1. |
| macOS 14.8.9 loopback (`lo0`) with root, libpcap 1.10.1 | Verified | WHOFi counted 152 packets (10 ICMP, 142 TCP). `tcpdump` recorded the same numbers in the same 15 seconds. |
| macOS 14.8.9 Wi-Fi (`en0`) with root, libpcap 1.10.1 | Verified | WHOFi counted 290 packets (259 TCP including HTTPS, 21 UDP, 10 ICMP). `tcpdump` recorded the same numbers in the same 15 seconds. |
| Linux container Ethernet (`eth0`, a virtual interface) | Verified | WHOFi and `tcpdump` both counted 70 packets (50 HTTPS, 10 ICMP, 8 DNS, 2 ARP). |
| Physical Ethernet port | Not yet verified | No cable was connected on the test machine. |
| Interactive dashboard during live capture, Linux and macOS loopback | Verified | Five pings showed as 10 ICMP packets in the Overview view. The other runs used `--no-tui`. |

Capture privileges are required on both systems: root or `CAP_NET_RAW` on Linux, and access to `/dev/bpf*` (for example through `sudo`) on macOS.

### Test live mode manually

This test stays on the loopback interface and needs `python3`, `ping`, and `curl`. Build with libpcap first and check that `./build/whofi --version` shows `[COMPILED]`.

1. In terminal A, start a local web server from an empty directory, because it serves the files in the current directory to other local programs:

   ```sh
   cd "$(mktemp -d)"
   python3 -m http.server 8000 --bind 127.0.0.1
   ```

2. In terminal B, start a 20-second capture from the repository root. Use `lo0` on macOS or `lo` on Linux:

   ```sh
   sudo ./build/whofi --monitor --interface lo0 --duration 20 --no-tui --output /tmp/whofi-live
   ```

3. In terminal C, generate traffic while the capture is running:

   ```sh
   ping -c 5 127.0.0.1
   curl -s -o /dev/null http://127.0.0.1:8000/
   ```

4. When the capture ends, check the summary in terminal B:
   - `Data Source` is `LIVE CAPTURE (observed metadata)`.
   - `TOP PROTOCOLS` lists both `ICMP` and `TCP`. On an otherwise idle Linux loopback, five pings give 10 ICMP packets (requests and replies).
   - `TOP OBSERVED HOSTS` includes `127.0.0.1`.
   - `Capture stats` shows more than 0 packets received.

Stop the web server with Ctrl+C when you are done. Other local programs also use loopback, so totals can be higher. Packets longer than 128 bytes count as truncated because WHOFi captures at most 128 bytes of each packet. The session files in `/tmp/whofi-live` belong to root because of `sudo`.

To compare counts, run `sudo tcpdump -i lo0 -p -n 'ip or ip6 or arp'` during the same capture, then stop it with Ctrl+C.

On Linux, you can avoid running WHOFi as root by granting the capability to the binary. Repeat this after each rebuild:

```sh
sudo setcap cap_net_raw=ep ./build/whofi
```

## Reports and exports

By default, sessions load rules from [config/anomaly_rules.conf](config/anomaly_rules.conf) and write a CSV and, when enabled, a JSONL log under `data/`. Pass `--output <directory>` when starting a session to change that location.

```sh
./build/whofi --report
./build/whofi --export-csv --config path/to/session.jsonl --output session.csv
```

Standalone reporting selects the latest session log unless you provide a JSONL path with `--config`. For these commands, `--output` specifies the destination file. The automatic session CSV uses session-wide counters. Reports and exports rebuilt from JSONL use the sampled packet records, saved alerts, and original session timestamps.

### Example output

[docs/examples/](docs/examples/) contains one synthetic session in both formats: [mixed-session.csv](docs/examples/mixed-session.csv) and [mixed-session.jsonl](docs/examples/mixed-session.jsonl). The hosts and traffic are generated by the simulator. The command was:

```sh
./build/whofi --simulate mixed --seed 42 --duration 12 --no-tui --output <directory>
```

You can read the example log back with `./build/whofi --report --config docs/examples/mixed-session.jsonl`.

## Tests

```sh
make test
make sanitizers
(cd build/sanitizers && ctest --output-on-failure)
```

The test suite covers packet parsing, configuration, queue behavior, device and traffic statistics, anomaly rules, and the simulation-to-report workflow. When Python 3.9 or later is available, it also runs the interactive dashboard in a pseudo-terminal.

CI runs these tests on Ubuntu and macOS with GCC and Clang, in Debug and Release builds. Debug builds use ASan and UBSan, except with GCC on macOS, which lacks the ASan library. It also runs `cppcheck`, which is informational and does not fail the build.

## License

WHOFi is released under the [MIT License](LICENSE).
