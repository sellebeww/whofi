# WHOFi

<img src="docs/assets/whofi-logo.jpg" alt="WHOFi project logo" width="420">

WHOFi is a C17 terminal tool for network monitoring and anomaly detection. It summarizes traffic by protocol and observed IP address, flags unusual activity with configurable rules, and exports session data for review.

## Features

- **Traffic analysis** with per-second bandwidth, protocol counts, observed hosts, and flow tracking.
- **Anomaly detection** for bandwidth spikes, connection bursts, unusual destinations, and watched ports.
- **Local simulation** with six repeatable scenarios. Synthetic packet metadata exercises the same analysis pipeline as live capture.
- **Live monitoring** through optional libpcap on a selected interface.
- **Session reporting** through an interactive dashboard, text summaries, CSV exports, and JSONL logs.

## Quick start

Build from the repository root with a C17 compiler and CMake 3.16 or later.

```sh
cmake -S . -B build
cmake --build build
./build/whofi --simulate mixed --duration 15
```

In an interactive terminal, use **1–6** to switch views, **E** to export CSV, **R** to save a report, and **Q** to end the session. Use `--no-tui` for plain terminal output.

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

Live capture requires libpcap and operating-system capture permissions. WHOFi opens the selected interface in non-promiscuous mode and stores packet metadata and alerts. What it observes depends on which traffic reaches that interface. Build with `-DWITH_LIBPCAP=OFF` to use simulation and reporting without libpcap.

## Reports and exports

By default, sessions load rules from [config/anomaly_rules.conf](config/anomaly_rules.conf) and write a CSV and, when enabled, a JSONL log under `data/`. Pass `--output <directory>` when starting a session to change that location.

```sh
./build/whofi --report
./build/whofi --export-csv --config path/to/session.jsonl --output session.csv
```

Standalone reporting selects the latest session log unless you provide a JSONL path with `--config`. For these commands, `--output` specifies the destination file. The automatic session CSV uses session-wide counters. Reports and exports rebuilt from JSONL use the sampled packet records, saved alerts, and original session timestamps.

## Tests

```sh
make test
make sanitizers
(cd build/sanitizers && ctest --output-on-failure)
```

The test suite covers packet parsing, configuration, queue behavior, device and traffic statistics, anomaly rules, and the simulation-to-report workflow.

## License

WHOFi is released under the [MIT License](LICENSE).
