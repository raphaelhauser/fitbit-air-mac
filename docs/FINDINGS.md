# Google Fitbit Air (`GW9C8`) — Direct macOS BLE & CoAP Findings

> Tested on physical **Google Fitbit Air** (Model `67`, Firmware `67.20001.253.2`) directly from macOS using CoreBluetooth (`bleak`) + native C11 Golden Gate (`libgg_explorer.dylib`). All personal identifiers (serial, MAC address, host names, encrypted sync blobs) are omitted.

---

## 1. Unlocking Direct macOS ↔ Fitbit Air Golden Gate Sessions (No Phone App, No Cloud Keys)

Previous open-source Golden Gate clients for Fitbit Air ran on a bonded iPhone or Android phone (`octavi42/airbuzz-app`, `medpar/pebble`, `ashu-sa/AirBridge`, `paceaitian/fitbit-air-notification-bridge`). On macOS, naive BLE connection + writing Gattlink SYN (`0x80`) to `abbaff01` produces **zero replies** on `abbaff02`.

We isolated the exact **4-step bring-up sequence** that unlocks full DTLS 1.2 + CoAP directly from macOS:

1. **Make the band visible to macOS:** Enable **"Share heart rate"** (*Herzfrequenz teilen*) in the Google Health app. The band then continuously advertises `Google Fitbit Air` (`0x180D`) **and** exposes its full 6-service GATT table (including Golden Gate) to macOS.
2. **Free the single Golden Gate slot:** Turn Bluetooth off on the paired phone while using Golden Gate from the Mac (the Air maintains one active Golden Gate session at a time).
3. **Trigger macOS BLE link encryption (`BondSecure`):**
   - Initially, Golden Gate Link Status `abbafd02` reports `01 00 00 00 00 00 00` (`bonded=1`, `encrypted=0`).
   - Reading `abbafd03` (`bondSecureUUID`, `.readEncryptionRequired`) triggers macOS BLE bonding/encryption. `abbafd02` transitions to `03 00 00 00 00 00 00` (`bonded=1`, `encrypted=1`), and `abbafd03` returns `0x00`.
4. **Confirm GATT database (`ConfirmationService`):**
   - Read the 16-byte ephemeral UUID pointer from `ac2f0145-8182-4be5-91e0-2992e6b40ebb` (e.g. `ac2f2845-8182-4be5-91e0-2992e6b40ebb`).
   - Write a single `0x00` byte (**with response**) to that ephemeral characteristic.
   - Immediately afterward, Gattlink SYN (`0x80`) on `abbaff01` receives `0x80` / `0x81 00 00 20 20` on `abbaff02` (`Session READY`).
5. **DTLS 1.2 `BOOTSTRAP` PSK fallback:**
   - The band acts as the **DTLS 1.2 client** (`TLS_PSK_WITH_AES_128_CCM`, IPv4 `169.254.0.3` ↔ `169.254.0.2`, UDP port `5684`).
   - On the first handshake attempt, it requests its cloud-provisioned `MD-<keyId>-<expiry>` PSK identity. When the server rejects that identity, the band automatically resets Gattlink and retries with the public `BOOTSTRAP` PSK identity (`9` bytes `"BOOTSTRAP"`, 16-byte key `81 06 54 e3 36 ad ca b0 a0 3c 60 f7 4a a0 b6 fb`), establishing an authenticated DTLS 1.2 + CoAP session in ~0.3 s (~60 ms CoAP round-trip).

On disconnect, running a brief handoff stack that refuses `BOOTSTRAP` cleanly resets the band's session so Google Health can reconnect smoothly.

---

## 2. Complete BLE GATT Table (6 Services, MTU = 247)

| Service UUID | Name / Role | Characteristics | Notes |
| :--- | :--- | :--- | :--- |
| `0x180A` | Device Information | `2a29` (`Fitbit`), `2a24` (`67`), `2a25` (serial), `2a26` (`67.20001.253.2`), `2a23`, `2a2a`, `2a50` | Open read |
| `0x180D` | Heart Rate Service | `2a37` (`notify`) | Streams 1 Hz BPM (`01 <uint16_le bpm>`); no contact flag or RR-intervals populated |
| `abbafd00-e56a-484c-b832-8b17cf6cbfe8` | Golden Gate Link Status | `abbafd01` (ConnConfig), `abbafd02` (ConnStatus bitmask), `abbafd03` (`bondSecureUUID`) | `abbafd01` shows e.g. `30 ms` interval, `MTU 247` |
| `abbaff00-e56a-484c-b832-8b17cf6cbfe8` | Golden Gate Gattlink | `abbaff01` (`write-without-response` TX), `abbaff02` (`notify` RX) | Requires `encrypted=1` + `ConfirmationService` write |
| `ac2f0045-8182-4be5-91e0-2992e6b40ebb` | Golden Gate Confirmation | `ac2f0145` (`read` → ephemeral UUID), `ac2f2845` (`write`) | Write `0x00` with response to unlock Gattlink |
| `4eee1c00-4133-479b-8663-02c84bdc14be` | **Undocumented proprietary service (7 chars)** | `c01` (`notify,indicate`), `c02` (`write,wwr`), `c03` (`read` → ATT error `0x85`), `c04` (`indicate`), `c05` (`notify`), `c06` (`read,notify,write` = `0x00`), `c07` (`read,indicate,write` = `0x00`) | Emits zero spontaneous traffic during motion, double-tap, or wrist removal. Likely OTA/DFU or internal companion/diagnostic service; not poked blindly. |

---

## 3. CoAP Firmware Surface Audit (869 Read-Only Routes Probed)

Using `coap_deep_scan.py` + round-2 camelCase/Fitbit/RTOS probes (869 total `GET` routes against `67.20001.253.2`), non-existent routes return `4.04 Not Found`, while existing routes reveal themselves via `2.05`, `4.01`, `4.05`, or `5.00`.

### Every Registered CoAP Root Found on Firmware `67.20001.253.2`

| Route | `GET` Result (`BOOTSTRAP`) | Purpose / Decoded Findings |
| :--- | :--- | :--- |
| `/helloworld` | `2.05 Content` (`18 B`) | Returns literal `"Hello CoAP client!"` (Golden Gate sample handler compiled into production firmware) |
| `/device/info` | `2.05 Content` (`79 B`) | Protobuf: firmware major/minor (`field 4, 5`), BLE MAC (`field 11`), battery voltage in mV (`field 12`), battery % (`field 13`), Unix timestamp (`field 14`), model ID `67` (`field 17`) |
| `/device/state` | `4.01 Unauthorized` | Requires `MD-` key |
| `/settings/capabilities` | `2.05 Content` (`10 B`) | Advertises setting types `1` (Haptics) & `2`, haptic intensities `1` (Off), `2` (Low), `3` (High) |
| `/settings` | `4.05` on `GET` · `2.05` on `PUT` | Read-only query via `PUT` (`0a 01 <type>`): `type=1` returns haptic intensity (`0a 04 0a 02 08 02`), `type=2` returns `0a 04 12 02 08 00`, `type=3..10` return `4.00`. `POST /settings` mutates haptic intensity and triggers a physical motor pulse. |
| `/sync/dump` | `2.05 Content` (`1024 B` Block2) | Cloud-encrypted megadump payload (high-entropy ciphertext after 24-byte header) |
| `/sync/status`, `/sync/config` | `4.01 Unauthorized` | Requires `MD-` key |
| `/exercise/capabilities` | `2.05 Content` (`1024 B+` Block2) | Protobuf list of 33+ supported exercise types and their tracked metric IDs |
| `/exercise/sessions` | `2.05 Content` (`0 B`) | Empty when no workout is active |
| `/exercise/metrics` | `5.00` (when idle) | Exists under `BOOTSTRAP`; returns `5.00` when no exercise session is running |
| `/exercise` | `4.05 Method Not Allowed` | Expects `POST` / `PUT` |
| `/sb/records` | `4.05 Method Not Allowed` | Switchboard records (`POST`) |
| `/liveactivity` | `4.01 Unauthorized` | Steps, heart rate, confidence (requires `MD-` key) |
| `/alarms` | `4.01 Unauthorized` | Alarm CRUD (requires `MD-` key) |
| `/time` | `4.01 Unauthorized` | Clock/timezone sync (requires `MD-` key) |
| `/aspen/info` | `4.01 Unauthorized` | Peer/host metadata (requires `MD-` key) |

### Band-Initiated CoAP Requests (`BAND → MAC`) Observed Live

* `POST /events` → `rset` (`0x72736574`), `bsnc` (`0x62736e63`)
* `POST /eventsSecure` → `rset`, **`wrs-`** (`0x7772732d` — **verified live immediately upon removing the band from the wrist!**)
* `POST /sync/request` → `DEVICE_BGSYNC` + 16-byte UUID
* `POST /aspen/info` → includes connected host's Bluetooth name (e.g. MacBook name)

---

## 4. Raw IMU / Motion Tracking Conclusion

* **No raw accelerometer or gyroscope stream is exposed over BLE or CoAP.** All ~850 sensor/IMU/accel/gyro/motion/gesture/debug/factory/datalog CoAP probes returned `4.04 Not Found`.
* **Double-tap stays internal** on the firmware (zero BLE or CoAP packets emitted during live 35 s all-channel capture).
* **What DOES work live for Mac interaction:**
  1. **Connected `CBPeripheral.readRSSI()`:** macOS throttles connected RSSI reads to **1.0 Hz**, but signal stability is remarkably clean (`±1 dB` resting noise, `+14 dB` jump when bringing the wrist close to the MacBook keyboard — reliable for touchless **hover gestures** and **walk-away detection**). Unconnected BLE advertisements run at only `~0.50 Hz`.
  2. **Instant `wrs-` / `wrs+` wrist detection** via CoAP `/eventsSecure`.
  3. **1 Hz Live Heart Rate** via `0x2A37`.
  4. **Bidirectional Haptic Feedback (`POST /settings`)** directly from macOS (~0.8 s per pulse, always read-before-write and verified-restore).
