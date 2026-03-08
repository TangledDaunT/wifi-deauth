# ESP32 WiFi Deauth Tool

A lightweight, Bluetooth-controlled WiFi deauthentication tool for ESP32. Control it wirelessly from your phone using any Bluetooth serial terminal app.

> **Legal Notice:** Sending deauth frames against networks you do not own or do not have explicit written permission to test is illegal in most countries. Use ONLY on your own network for educational/authorized security testing.

## Features

- **Bluetooth control** — pair to `ESP32-Deauth` from your phone, no PC needed after flashing
- **Scan** nearby 2.4 GHz WiFi networks
- **Target** by SSID name or scan index
- **Enterprise mode** — automatically attacks all APs sharing the same SSID (round-robin with channel hopping)
- **Band & security analysis** — warns about 5 GHz, WPA3/PMF, and enterprise networks
- **Paced TX** — backoff retry pattern keeps TX errors near zero (~2000 frames/sec)

## Hardware

- **ESP32 NodeMCU-32** (any ESP32-WROOM dev board works)
- USB cable for flashing, USB powerbank for portable use

## Requirements

| Setting | Value |
|---------|-------|
| **Arduino board package** | `esp32 by Espressif Systems` **v2.0.17** |
| **Board** | ESP32 Dev Module (or NodeMCU-32S) |
| **Partition Scheme** | Huge APP (3 MB No OTA / 1 MB SPIFFS) |
| **Flash Frequency** | 80 MHz |
| **Upload Speed** | 921600 |

> **Critical:** ESP32 board package v3.x (ESP-IDF 5.x) blocks raw frame injection. You **must** use v2.0.17.

No external libraries needed — only ESP32 core builtins (`BluetoothSerial`, `WiFi`, `esp_wifi`).

## Flash

1. Install [Arduino IDE](https://www.arduino.cc/en/software)
2. Add ESP32 board support: `File → Preferences → Additional Board URLs` → add `https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json`
3. Install ESP32 board package **v2.0.17**: `Tools → Board → Boards Manager → esp32 by Espressif Systems → 2.0.17`
4. Open `wifi_deauth_bt/wifi_deauth_bt.ino`
5. Select board & settings from the table above
6. Upload

## Usage

1. Power on the ESP32 (USB powerbank or PC)
2. On your phone, pair Bluetooth to **ESP32-Deauth**
3. Open a Bluetooth serial terminal app (e.g., [Serial Bluetooth Terminal](https://play.google.com/store/apps/details?id=de.kai_morich.serial_bluetooth_terminal) on Android)
4. Type commands:

```
scan              → scan nearby WiFi networks
list              → print last scan results
target <ssid>     → pick target by SSID (attacks all APs with that name)
select <n>        → pick target by scan index
info              → show selected target details
attack            → start deauth attack
stop              → stop attack
status            → show state + packet count
check             → check if target is 5 GHz / WPA3
help              → show command list
```

## Limitations

- **2.4 GHz only** — ESP32 WROOM cannot transmit on 5 GHz
- **WPA3 / 802.11w (PMF)** — protected management frames block unsigned deauth
- **Enterprise networks** — modern clients (Mac, iPhone) on enterprise APs with PMF will ignore deauth frames

## Reference Codebase

This project uses techniques from [ESP32Marauder](https://github.com/justcallmekoko/ESP32Marauder). To clone it locally as a reference:

```bash
git clone https://github.com/justcallmekoko/ESP32Marauder.git
```

## License

For educational and authorized security testing only.
