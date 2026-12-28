# SmartLock_MB — Hardware Pinout & Electrical Interface

This document specifies the verified GPIO assignments, power rails, connector mappings, and bring-up timing constraints for the **SmartLock_MB** controller board (`ESP32-S3-WROOM-1-N8R8` + `OV2640`).

---

## 1. Board Connectors & Power Rails

| Designator | Interface | Function & Electrical Notes |
| :--- | :--- | :--- |
| **`J2`** | 12 V DC Power Input | Main 12 V power distribution feeding the lock-side rail and the `LM2596S-3.3` step-down regulator; protected by `SMBJ12A` TVS clamping and `SS54` Schottky diodes. |
| **`J1`** | Solenoid / Lock Trigger | Galvanically isolated actuation header driving the `PS817C` optocoupler output into the 12 V motorized door lock PCB. |
| **`J3`** | 24-Pin 0.5 mm FFC ZIF | Opposite-side contact ZIF connector for the `OV2640` parallel DVP camera module (supplied by dedicated filtered `2.8 V` and `1.2 V` LDO rails). |

### Power Domain Summary
* **Primary Logic Rail (`3.3 V`):** Regulated from the 12 V input via **`LM2596S-3.3`** buck converter with bulk/decoupling filtering (`C1`, `C10`).
* **Camera Analog Rail (`2.8 V`):** Dedicated LDO rail isolated through ferrite bead **`FB1`** to suppress digital switching noise on the `OV2640` sensor.
* **Camera Core Rail (`1.2 V`):** Dedicated LDO rail supplying the `OV2640` digital core.

---

## 2. Isolated Actuation Path (`GPIO4`)

```text
[SmartLock_MB PCB]                                        │ [External Door Lock PCB]
ESP32-S3 GPIO4 ──► 330 Ω (R1) ──► Q1 (AO3400A) ──► J1 ────┼──► PS817C Optocoupler ──► 12 V Lock Actuator
                        │                                 │
                      10 kΩ (R7 to GND)                   │
```

| Parameter | Value / Behavior | Security & Reliability Purpose |
| :--- | :--- | :--- |
| **Control Pin** | `GPIO4` (`MOSFET_PIN`) | Driven `LOW` via `digitalWrite(MOSFET_PIN, LOW)` *before* `pinMode(..., OUTPUT)` at boot; external `10 kΩ` pull-down keeps `Q1` off while GPIO is high-Z during reset/flashing. |
| **Gate Drive** | `330 Ω` series (`R1`) + `10 kΩ` pull-down | Limits gate inrush current into `AO3400A` and prevents floating-gate false triggers. |
| **Galvanic Isolation** | `PS817C` Optocoupler via `J1` | Decouples 12 V inductive motor transients and lock-side ground noise from the `3.3 V` MCU domain. |
| **Active Pulse (`PULSE_MS`)** | `500 ms` | Non-blocking firmware guard preempts all outbound TLS/camera I/O while `pulseActive == true` so the MOSFET never latches open during network stalls. |
| **Cooldown (`COOLDOWN_MS`)** | `4500 ms` | Matches the mechanical latch's 4–5 s auto-relock cycle; independently enforced on both firmware and cloud relay (`5.0 s` total window). |

---

## 3. OV2640 Camera DVP Mapping (`J3`)

| OV2640 Signal | ESP32-S3 GPIO | Direction / Notes |
| :--- | :---: | :--- |
| `Y2` (`D0`) | `GPIO39` | Parallel DVP data bit 0 (LSB) |
| `Y3` (`D1`) | `GPIO42` | Parallel DVP data bit 1 |
| `Y4` (`D2`) | `GPIO41` | Parallel DVP data bit 2 |
| `Y5` (`D3`) | `GPIO40` | Parallel DVP data bit 3 |
| `Y6` (`D4`) | `GPIO38` | Parallel DVP data bit 4 |
| `Y7` (`D5`) | `GPIO9` | Parallel DVP data bit 5 |
| `Y8` (`D6`) | `GPIO10` | Parallel DVP data bit 6 |
| `Y9` (`D7`) | `GPIO11` | Parallel DVP data bit 7 (MSB) |
| `XCLK` | `GPIO5` | `15 MHz` master sensor clock |
| `PCLK` | `GPIO6` | Pixel clock |
| `HREF` | `GPIO7` | Horizontal sync / line reference |
| `VSYNC` | `GPIO8` | Vertical frame sync |
| `SCCB_SDA` | `GPIO18` | Sensor I²C data (`4.7 kΩ` pull-up via `R3`/`R4`) |
| `SCCB_SCL` | `GPIO17` | Sensor I²C clock (`4.7 kΩ` pull-up via `R3`/`R4`) |

---

## 4. Firmware Bring-Up Constraints

* **Wi-Fi Before Camera Clock:** `WiFi.begin()` with `WiFi.setSleep(false)` must finish associating *before* enabling the `15 MHz` `OV2640` `XCLK` to avoid RF and power-rail contention during boot.
* **PSRAM Frame Pipeline:** Uses `ESP32-S3-WROOM-1-N8R8` OPI PSRAM (`fb_count = 3`, `FRAMESIZE_VGA` `640×480`, `PIXFORMAT_JPEG`, quality `16`, `CAMERA_GRAB_LATEST`) so live streaming never starves TLS buffers in internal SRAM.
