# WiFi Deauth Workspace — Copilot Instructions

## Workspace Layout

Two projects live side-by-side:

| Directory | Purpose |
|-----------|---------|
| `wifi_deauth_bt/` | Lightweight Bluetooth-controlled ESP32 deauth tool (the primary project) |
| `ESP32Marauder/` | Reference codebase — full-featured WiFi/BT security toolkit; read for patterns, don't modify casually |

## Build & Flash (wifi_deauth_bt)

- **IDE**: Arduino IDE (or Arduino CLI)
- **Board**: "ESP32 Dev Module" or "NodeMCU-32S"
- **ESP32 board package**: **v2.0.17** — mandatory. v3.x (IDF 5.x) blocks raw frame injection.
- **Partition Scheme**: Huge APP (3 MB No OTA / 1 MB SPIFFS)
- **Flash Frequency**: 80 MHz
- **Upload Speed**: 921600
- **Serial baud**: 115200
- **No external library dependencies** — only ESP32 core builtins (`BluetoothSerial`, `WiFi`, `esp_wifi`)

## Build & Flash (ESP32Marauder)

See [ESP32Marauder/.github/copilot-instructions.md](../ESP32Marauder/.github/copilot-instructions.md) for full details.
Key: uncomment exactly one board define in `ESP32Marauder/esp32_marauder/configs.h` before compiling.

## Code Style

- **Naming**: `camelCase` for functions/variables, `PascalCase` for structs/classes, `UPPER_SNAKE` for constants/macros
- **Indentation**: 4 spaces (wifi_deauth_bt), 2 spaces (ESP32Marauder)
- **Section separators**: `// ── Section Name ──────────` banner comments to delimit logical blocks
- **Output helper**: dual-print via `print()` which writes to both `Serial` and `SerialBT`
- **Frame templates**: raw byte arrays with `memcpy` to fill addresses, sent via `esp_wifi_80211_tx()`

## Architecture (wifi_deauth_bt)

Single-file `.ino` with no class hierarchy — intentionally simple:

1. **Frame injection setup** — `enableInjectionMode()` starts a hidden SoftAP on the target channel
2. **Sanity check override** — `ieee80211_raw_frame_sanity_check()` overrides the weak symbol in libnet80211.a (magic value `31337`)
3. **Scan** — `WiFi.scanNetworks()` populates `ap_list[]` (max 40 APs)
4. **Target selection** — by index (`select <n>`) or SSID (`target <ssid>`, attacks all APs sharing that SSID)
5. **Attack loop** — sends 4 frames per burst (deauth + disassoc, both directions) with 2ms pacing
6. **BT command interface** — `runCommand()` dispatches text commands from phone or USB serial

## Key Constraints

- **2.4 GHz only** — ESP32 WROOM cannot inject on 5 GHz channels
- **WPA3/PMF immune** — 802.11w (Protected Management Frames) blocks unsigned deauth
- **TX buffer**: ~25 frames; use backoff retry pattern (see `fillAndSend()`) instead of hammering
- **Channel hopping**: restart SoftAP on new channel via `enableInjectionMode(ch)` — no promiscuous-mode channel switch

## Conventions

- Always include the legal-notice header comment when creating new attack sketches
- Bluetooth device name: `"ESP32-Deauth"` — keep consistent for pairing instructions
- Commands are case-insensitive; SSID matching uses `equalsIgnoreCase()`
- Report packet stats every ~2000 packets via `SerialBT.println()`
- Enterprise mode: when multiple APs share an SSID, round-robin deauth across all of them with channel hopping
