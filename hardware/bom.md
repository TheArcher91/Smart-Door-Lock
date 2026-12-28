# SmartLock_MB — Bill of Materials (BOM)

Core electrical components for the **SmartLock_MB** controller board. Exact passive reference designators and footprints are defined in [`schematic.pdf`](./schematic.pdf).

---

## 1. Compute & Optical Sensing

| Subsystem | Part / Specification | Key Designators | Role |
| :--- | :--- | :--- | :--- |
| **MCU Module** | `ESP32-S3-WROOM-1-N8R8` (8 MB Flash, 8 MB OPI PSRAM) | `U1` | Main controller; executes PSA HMAC-SHA256, pinned-CA TLS 1.3, DVP camera DMA, and actuation timing. |
| **Camera Sensor** | `OV2640` 2 MP DVP Camera Module | via `J3` | On-demand VGA (`640×480`) JPEG capture into PSRAM. |
| **Camera Connector** | 24-Pin `0.5 mm` Pitch ZIF Connector (Opposite-Side Contact FFC) | `J3` | Mechanical and electrical interface to `OV2640` ribbon cable. |

---

## 2. Power Regulation & Transient Protection

| Subsystem | Part / Specification | Key Designators | Role |
| :--- | :--- | :--- | :--- |
| **Primary Buck Regulator** | `LM2596S-3.3` (Fixed `3.3 V` Step-Down Switching Regulator) | `U3` | Steps `12 V` input rail (`J2`) down to `3.3 V` logic supply. |
| **Camera Analog LDO** | `XC6206-2.8V` Low-Dropout Regulator *(verify exact IC part in schematic)* | `U4` | Low-noise `2.8 V` AVDD rail for `OV2640`. |
| **Camera Core LDO** | `XC6206-1.2V` Low-Dropout Regulator *(verify exact IC part in schematic)* | `U5` | Dedicated `1.2 V` DVDD core rail for `OV2640`. |
| **Surge / ESD Clamping** | `SMBJ12A` Unidirectional TVS Diode | `D3` | Clamps inductive 12 V supply spikes from the motorized door lock. |
| **Power / Freewheeling Diodes** | `SS54` Schottky Barrier Rectifiers (40 V / 5 A) | `D1, D2, D4` | Buck freewheeling and reverse-polarity / rail isolation. |
| **Analog Noise Filtering** | Ferrite Bead | `FB1` | Isolates `2.8 V` camera analog rail from digital switching ripple. |
| **Bulk & Decoupling Caps** | Electrolytic & MLCC Bypass Capacitors | `C1`, `C10`, et al. | Input/output buck smoothing and local IC rail decoupling. |

---

## 3. Lock Trigger Driver (Board-Side Interface to `J1`)

| Subsystem | Part / Specification | Key Designators | Role |
| :--- | :--- | :--- | :--- |
| **Low-Side MOSFET** | `AO3400A` (N-Channel, Logic-Level SOT-23) | `Q1` | Low-side switch controlled by `3.3 V` `GPIO4`; sinks the external lock PCB's trigger input (onboard `PS817C` optocoupler LED) via `J1`. |
| **Gate Series Resistor** | `330 Ω` | `R1` | Limits `GPIO4` peak gate charge current into `Q1`. |
| **Gate Pull-Down Resistor** | `10 kΩ` | `R7` | Forces `Q1` firmly `OFF` during MCU boot, reset, or flash states. |

---

## 4. Interfaces & Bus Passives

| Subsystem | Part / Specification | Key Designators | Role |
| :--- | :--- | :--- | :--- |
| **I²C (SCCB) Pull-Ups** | `4.7 kΩ` (×2) | `R3`, `R4` | Pull-up resistors on `SCCB_SDA` (`GPIO18`) and `SCCB_SCL` (`GPIO17`). |
| **Lock Output Header** | 2-Pin Header / Terminal | `J1` | Connects isolated actuation output to the `PS817C` / lock PCB. |
| **Power Input Header** | 2-Pin `12 V` Power Header / Terminal | `J2` | Supplies `12 V` DC to the controller and lock distribution path. |
