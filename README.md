# High-Performance DPI System (C++17)

This project implements a scalable, multi-threaded Deep Packet Inspection (DPI) pipeline for offline `.pcap` files and optional live capture using `libpcap`.

## Features

- Packet ingestion from offline pcap files
- Ethernet/IPv4/TCP/UDP parsing
- 2 load balancer threads + 4 worker threads
- Consistent flow hashing using 5-tuple
- Per-flow connection tracking (packets, bytes, timestamps)
- DPI on TLS ClientHello for SNI extraction
- Filtering:
  - Blacklisted IP drop
  - SNI/domain block list
  - Per-connection throttling/drop threshold
- Analytics/reporting:
  - Packets seen, parsed, accepted, and dropped
  - TCP vs UDP distribution (accepted traffic)
  - SNI app classification (Google/TikTok/Telegram/Other)
  - Top talkers by source IP traffic
- Flow idle-timeout eviction to cap state-table growth
- Optional JSON report export
- Config-driven rules via JSON
- Optional live capture mode (`--live`)
- Basic benchmark mode (`--benchmark`)
- Optional progress logging (`--log`)

## Project Structure

- `src/` - Core implementation and main entry point
- `include/` - Public headers
- `tests/` - Simple smoke test
- `sample_data/test.pcap` - Place sample capture here
- `sample_data/rules.json` - Example filtering and throttling config

## Requirements

- C++17 compiler (`g++`, `clang++`, or MinGW g++)
- `libpcap` (Linux/macOS) or WinPcap/Npcap compatible `wpcap` import library on Windows
- `make`

## Build

```bash
make
```

Build output executable:

- `dpi` (or `dpi.exe` on Windows)

## Run

```bash
./dpi sample_data/test.pcap
```

With JSON export + benchmark:

```bash
./dpi sample_data/test.pcap --json report.json --benchmark
```

With config file:

```bash
./dpi sample_data/test.pcap --config sample_data/rules.json
```

Live capture (example interface):

```bash
./dpi --live eth0 --max-packets 20000 --benchmark --log
```

List capture interfaces:

```bash
./dpi --list-interfaces
```

## Sample Output

```text
=== DPI Analytics Report ===
Packets seen:            60010
Packets parsed:          54123
Packets accepted:        53882
Total packets dropped:   241
TCP packets (accepted):  41200
UDP packets (accepted):  12682
Active flows:            3267

Application stats (SNI):
  Google       : 9821
  TikTok       : 1122
  Telegram     : 419
  Other-SNI    : 5560
  Unknown      : 36523

Top talkers (source IP by bytes):
  192.168.1.10     : 19482012 bytes
  10.0.0.5         : 12041009 bytes
```

## Architecture Overview

1. **Ingestion/Parsing**: Main thread reads packets from `pcap_open_offline` and parses Layer 2/3/4 metadata.
2. **Load Balancers (2 threads)**: Round-robin receives parsed packets, hashes 5-tuple, dispatches to workers.
3. **Workers (4 threads)**: Own connection state tables and process packets on fast path.
4. **Connection Tracking**: Per-flow records packets/bytes/first-seen/last-seen/drop count.
5. **DPI/Filtering**:
   - Detect TLS ClientHello and extract SNI
   - Drop on blacklisted IP or blocked SNI match
   - Throttle/drop based on per-flow packet threshold
6. **Reporting**: Merge per-worker counters into final analytics and print/export.

## Testing

Run smoke test:

```bash
make test
```

If `sample_data/test.pcap` is unavailable, smoke test exits gracefully.

## JSON Config Format

Use `--config <path>` to load runtime rules:

```json
{
  "blacklisted_ips": ["10.0.0.66", "192.168.1.250"],
  "blocked_sni_substrings": ["youtube.com", "doubleclick.net"],
  "throttle_drop_threshold_packets": 500,
  "throttle_with_delay": false,
  "throttle_delay_ms": 2,
  "flow_idle_timeout_us": 120000000,
  "flow_eviction_check_interval": 4096,
  "enable_logging": false
}
```

## Completion Notes

- Core deliverables from your brief are implemented.
- Included optional enhancements: live capture, config-based rules, logging, and benchmark output.
- A minimal `sample_data/test.pcap` is included so `make test` can run offline without extra captures.
- Local build/run still requires `make` plus `libpcap` or Npcap (MSYS2/MinGW or Linux/macOS).
