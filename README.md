# HoundGate — Defense-in-Depth Cyber-Physical Smart Lock & Live Camera System

[![MCU](https://img.shields.io/badge/MCU-ESP32--S3--WROOM--1-blue.svg)](#hardware-boundary--electrical-safety)
[![Crypto](https://img.shields.io/badge/Crypto-PSA%20HMAC--SHA256%20%7C%20Pinned%20TLS-red.svg)](#threat-matrix-attack-vectors-vs-implemented-defenses)
[![Backend](https://img.shields.io/badge/Relay-Nginx%20%2B%20Gunicorn%20%2B%20Flask%20%2B%20SQLite%20WAL-green.svg)](#cloud-relay--api-surface)
[![Client](https://img.shields.io/badge/Android-Kotlin%20%2B%20Jetpack%20Compose-7F52FF.svg)](#client-interface--supply-chain-distribution)

**HoundGate** is a self-hosted, end-to-end authenticated cyber-physical access control system built from custom hardware (`SmartLock_MB`, `ESP32-S3-WROOM-1-N8R8` + `OV2640`) through a TLS-authenticated cloud relay (Nginx + Gunicorn + Flask + SQLite WAL) to a native Kotlin / Jetpack Compose Android client.

Commercial smart locks routinely trade away security for convenience—exposing inbound LAN ports, relying on spoofable Wi-Fi SSID checks with invasive GPS permissions, skipping TLS certificate validation on microcontrollers, or trusting opaque third-party IoT clouds. **HoundGate approaches physical door control as an adversarial problem**: every trust boundary across the WAN, home LAN, cloud database, runtime concurrency layer, and 12 V actuation path is engineered to contain specific attack classes without relying on external IoT cloud vendors.

---

## Table of Contents

1. [System Architecture & Trust Boundaries](#system-architecture--trust-boundaries)
2. [Threat Matrix: Attack Vectors vs. Implemented Defenses](#threat-matrix-attack-vectors-vs-implemented-defenses)
3. [Deep Dive: Defensive Mechanisms by Attack Surface](#deep-dive-defensive-mechanisms-by-attack-surface)
4. [Hardware Boundary & Electrical Safety](#hardware-boundary--electrical-safety)
5. [Client Interface & Supply-Chain Distribution](#client-interface--supply-chain-distribution)
6. [Cloud Relay & API Surface](#cloud-relay--api-surface)
7. [Production Security & Reliability Postmortems](#production-security--reliability-postmortems)
8. [Residual Physical & Silicon Attack Surface (Hardening Roadmap)](#residual-physical--silicon-attack-surface-hardening-roadmap)
9. [Repository Structure & Deployment](#repository-structure--deployment)
10. [Hardware Demo](#hardware-demo)

---

## System Architecture & Trust Boundaries

HoundGate enforces three explicit trust boundaries: **(1) Pinned-CA Outbound WAN TLS** (zero inbound port forwarding on the home router), **(2) Cryptographic LAN Reachability Attestation** (proving live IP routability to the ESP32-S3 on the home subnet without relying on spoofable Wi-Fi SSIDs or Android Location permissions), and **(3) Galvanic Hardware Isolation** across connector `J1` into the external 12 V door lock PCB.

```text
+-----------------------------------+      Boundary 1: WAN (TLS 1.2/1.3)      +------------------------------------+
|       HoundGate Android App       | <=====================================> |      Cloud Relay (GCP Ubuntu)      |
|    (Kotlin / Jetpack Compose)     |   Bearer Session (SHA-256 at rest)      |  Nginx (TLS, X-Accel-Buffering:no) |
|  - Tab 1: Status, Gate & Unlock   |   24h Rotating Remote Token / LAN Lease |  -> Gunicorn (1w, 8 gthread, t=0)  |
|  - Tab 2: Live VGA MJPEG + Unlock |   HTTPS-only WAN (network_security_cfg) |  -> Flask + SQLite (WAL mode)      |
|  - Tab 3: Audit Logs & Admin Ops  |                                         +-----------------+------------------+
+-----------------+-----------------+                                                           ^
                  |                                                                             |
                  |  Boundary 2: Home LAN (Port 80, strictly scoped)           Outbound-Only HTTPS (Pinned ISRG Root X1)
                  |  GET /api/lan-proof?nonce=<128-bit CSPRNG>                 - Idle: GET /api/device/poll (1.5 s)
                  |  Returns PSA_HMAC_SHA256(DEVICE_TOKEN, nonce)              - Live: POST /api/device/frame (JPEG)
                  |  (Offline fallback: PIN-gated POST /api/unlock)            - Commands via X-Stream / X-Unlock
                  v                                                                             v
+--------------------------------------------------------------------------------------------------------------------+
|                                 SmartLock_MB PCB (ESP32-S3-WROOM-1-N8R8 + OV2640)                                  |
|  [ARM PSA Crypto HMAC-SHA256]    [WiFiClientSecure + NTP/HTTP Date Sync]    [OV2640 DVP -> 8 MB OPI PSRAM JPEG]    |
|                                                                                                                    |
|  GPIO4 (500ms pulse, 4.5s cooldown) -> 330R (R1) + 10k pull-down (R7) -> Q1 (AO3400A) -> J1                        |
+------------------------------------------------------------------------------------------+-------------------------+
                                                                                           | Boundary 3: J1 Interface
                                                                                           v (External Lock PCB)
                                                                           [ PS817C Optocoupler -> 12 V Lock Motor ]
```

---

## Threat Matrix: Attack Vectors vs. Implemented Defenses

| Adversary & Attack Vector | Goal of Attack | HoundGate Defensive Mechanism |
| :--- | :--- | :--- |
| **Remote / Rogue-AP SSID Spoofer** | Bypass the "must be on the home network" policy by spoofing the home Wi-Fi SSID on a mobile hotspot or fake AP, or relaying a stale proof. | **3-Party PSA HMAC-SHA256 Challenge-Response:** Relay issues a 128-bit CSPRNG single-use nonce (`5 s` TTL, bound to `user_id`); only the real ESP32-S3 on the home LAN can sign it via on-chip PSA Crypto (`psa_mac_compute`). Proves live home-LAN reachability (defeating SSID spoofing and slow relay attacks) with zero SSID or GPS trust—not physical distance. |
| **Passive WAN / ISP MITM Attacker** | Intercept unlock commands, hijack device tokens, or spoof the cloud relay to send unauthorized `X-Unlock: 1` headers. | **Outbound-Only Pull + Pinned Root CA:** No home router ports exposed. ESP32 pins `ISRG Root X1` via `setCACert()` (zero `setInsecure()`) with NTP + HTTP `Date` wall-clock sync so X.509 expiry checks always execute. |
| **Timing Side-Channel / Token Brute-Forcer** | Recover `DEVICE_TOKEN` or forge LAN proofs by measuring byte-wise comparison latency or replaying old challenges. | **Constant-Time Verification + Single-Use Nonces:** All secret and HMAC checks use `hmac.compare_digest()`; nonces are atomically deleted on first verification attempt; LAN proof endpoint is rate-limited on the MCU. |
| **Database Exfiltration Attacker** | Extract usable credentials, active sessions, or Guest Passes from a stolen `smartlock.db` snapshot. | **Zero Plaintext Secrets at Rest:** Passwords use salted `scrypt` hashes (Werkzeug); session and remote tokens are stored as SHA-256 digests; Guest Pass codes carry 128 bits of entropy and are stored only as HMAC-SHA256 under a server-side key. |
| **Insider / Post-Access Log Erasure** | Unlock the door and immediately delete the user account to erase forensic evidence of entry. | **Tamper-Preserving Pseudonymized Audit Logs:** Account deletion (`DELETE /api/auth/account` or `/delete-account`) purges credentials, email, sessions, and remote tokens, but retains `access_logs` entries pseudonymized as `deleted_user_<id>` alongside an `ACCOUNT_DELETED` audit event. |
| **Malicious Guest / Compromised User (Privilege & DoS)** | Flood the lock solenoid to overheat/jam hardware, hog camera streams to blind homeowners, or keep access after revocation. | **5-Tier Priority RBAC + Dual-Layer Cooldowns:** Priority preemption (`Admin 100 > Family 70 > Standard 40 > Guest 10 > Demo 0`), per-tier 60 s sliding-window unlock caps, `5.0 s` cloud + firmware mechanical cooldown, 3-viewer cap with eviction, 5 s mid-stream re-auth, and instant Admin Lockdown. |
| **Privacy / Surveillance Adversary** | Recover historical footage of residents entering/leaving by compromising the cloud VM disk. | **RAM-Only Transient Streaming:** JPEGs are validated for SOI/EOI bounds (`100 B`–`200 KB`), held strictly in a volatile memory buffer (`state["frame"]`), overwritten on every frame, and never written to disk. |
| **Boot-Glitch / Electrical Transient / Stall Latch** | Trigger an unintended door unlock during power brownout, MCU reset, inductive surge, or mid-stream network hang. | **Fail-Safe Hardware & Preemptive Pulse Guard:** External `10 kΩ` gate pull-down (`R7`) + `LOW`-before-`OUTPUT` boot init, `SMBJ12A` TVS clamping, external `PS817C` galvanic isolation across `J1`, and top-of-loop firmware guard blocking all TLS I/O until the `500 ms` pulse ends. |
| **App Impersonation / Supply-Chain Tampering** | Trick family members into installing a trojanized APK or intercepting updates. | **Signed Direct Distribution + Limited Distribution Registry:** Dedicated upload keystore registered via public SHA-256 fingerprint on Google's Android Developer Console with per-device cryptographic trust handshakes. |
| **LAN Attacker Targeting Local Fallback PIN** | Brute-force `POST /api/unlock` on port `80`, bypass an active Admin Lockdown, or unlock offline without leaving an audit trail. | **Constant-Time PIN + Exponential Lockout + NVS Lockdown Sync + Buffered Audit Flush:** ESP32 verifies `LOCAL_PIN` in constant time, enforces NVS-persisted exponential backoff (`15 s → 60 s → 240 s → 900 s` after 3 failures), persists `X-Lockdown` in NVS to block local unlocks even across power cycles while WAN is down, and buffers all local PIN events (unlocks, failures, lockouts, lockdown blocks) for upload via `POST /api/device/events`. |

---

## Deep Dive: Defensive Mechanisms by Attack Surface

### 1. Defeating SSID Spoofing: Zero-Location Cryptographic LAN Attestation
Standard smart-home apps verify "at home" presence by reading the Android Wi-Fi SSID, which forces invasive Fine Location permissions and collapses immediately against a rogue AP broadcasting the same SSID. HoundGate treats the Wi-Fi network name as untrusted and proves live LAN reachability cryptographically:

```text
Android Client                     Cloud Relay (GCP)                      ESP32-S3 (Home LAN)
      |                                    |                                       |
      |-- 1. POST /api/lan/challenge ----->|                                       |
      |   (Bearer token)                   |-- Generate 128-bit CSPRNG nonce       |
      |                                    |-- Bind (nonce, user_id, TTL = 5s)     |
      |<-- {nonce, esp_local_ip} ----------|                                       |
      |                                    |                                       |
      |-- 2. GET /api/lan-proof?nonce=<n> ---------------------------------------->|
      |                                    |    Validate charset/len (8..128)      |
      |                                    |    Enforce MCU proof rate limit       |
      |                                    |    psa_import_key(DEVICE_TOKEN)       |
      |                                    |    sig = psa_mac_compute(HMAC-SHA256) |
      |                                    |    psa_destroy_key(handle)            |
      |<-- {ok: true, nonce, sig} -------------------------------------------------|
      |                                    |                                       |
      |-- 3. POST /api/lan/verify -------->|                                       |
      |   {nonce, sig}                     |-- Delete nonce immediately (1-use)    |
      |                                    |-- hmac.compare_digest(expected, sig)  |
      |                                    |-- Issue 5-minute LAN lease            |
      |<-- {ok: true, valid_for_s: 300} ---|                                       |
```

* **On-Chip PSA Crypto:** Uses the **ARM PSA Crypto API** (`PSA_ALG_HMAC(PSA_ALG_SHA_256)`) on the ESP32-S3, destroying transient key handles immediately after computing the MAC.
* **Cross-User Replay Defense:** Nonces are bound to the requesting `user_id` and deleted on the first verification attempt, preventing an on-LAN observer from replaying another user's proof.

### 2. Defeating WAN MITM & CGNAT Clock Attacks
* **Zero Inbound Attack Surface:** Because residential ISPs frequently deploy CGNAT and exposed home ports invite automated exploitation, the ESP32-S3 initiates all cloud communication outbound (`GET /api/device/poll` when idle; `POST /api/device/frame` when a viewer is active).
* **Pinned Root CA (`ISRG Root X1`):** `WiFiClientSecure::setCACert(ROOT_CA_PEM)` validates the relay's certificate chain strictly—never falling back to `setInsecure()`.
* **Resilient Wall-Clock Sync:** TLS certificate validity windows fail if an MCU boots at Unix epoch `0`. Firmware syncs UTC via NTP (`in.pool.ntp.org`, `time.google.com`, `time.cloudflare.com`); if an ISP or firewall blocks UDP/123, it falls back to parsing the RFC-standard `Date` header from an HTTP `HEAD` probe to the relay before engaging TLS.

### 3. Defeating Abuse, Privilege Escalation & Resource Exhaustion
HoundGate enforces a **five-tier RBAC priority model** across both door actuation and video streaming:

| Role / Tier | Priority | Remote Access Policy | Unlock Flood Cap (60 s) | Preemption & Lockdown Rules |
| :--- | :---: | :--- | :--- | :--- |
| **Admin** | `100` | Always allowed (24 h auto-token) | Exempt from flood cap (`5 s` motor cooldown enforced) | Evicts any viewer; overrides Emergency Lockdown |
| **Family (Trusted)** | `70` | Admin-allowlisted (24 h rotating token, max 4 rotations/24 h) | `3` unlocks / min | Evicts Standard & Guest viewers; blocked during Lockdown |
| **Standard User** | `40` | LAN presence proof only (`5 min` lease) | `2` unlocks / min | Evicts Guest viewers; blocked during Lockdown |
| **Temporary Guest Pass** | `10` | Time-boxed (`valid_from` → `valid_until`), zero permanent account | Configurable `max_unlocks` + optional view-only mode | Evicted first when `MAX_STREAM_VIEWERS` (3) is full |
| **Reviewer Demo** | `0` | Sandboxed synthetic PIL stream & simulated unlocks | Isolated from hardware & real audit logs | Never touches ESP32 state or family records |

* **Single-Flight Prioritized Unlock Queue:** Only one unlock command can be pending in memory (`UNLOCK_EXPIRY_S = 10 s`). Lower-priority collisions receive `429 LOCK_BUSY`; higher-priority users atomically preempt the slot and record an audit trail entry.
* **Real-Time Revocation & Emergency Lockdown:** Active `/stream` generators re-verify database authorization (account approval, lockdown flag, LAN lease, remote token validity, guest pass expiry) every **5 seconds**. Toggling `/api/admin/lockdown` immediately rejects all non-admin unlocks/redemptions and triggers `frame_cond.notify_all()` to disconnect every non-admin viewer in real time.

### 4. Defeating Disk Forensics & Privacy Leakage
* **Volatile Frame Handling:** Incoming camera frames must pass strict JPEG `0xFF 0xD8` (SOI) / `0xFF 0xD9` (EOI) validation and `100 B`–`200 KB` size bounds before entering the in-memory `state["frame"]` buffer. Frames are never logged, cached, or written to disk.
* **Least-Privilege OS Deployment:** Gunicorn binds strictly to loopback (`127.0.0.1:8055`) behind Nginx and runs under a hardened `systemd` unit (`NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, `ProtectHome=true`).

---

## Hardware Boundary & Electrical Safety

Full electrical specifications are documented directly in the `hardware/` directory:
* **Vector Schematic:** [`hardware/schematic.pdf`](hardware/schematic.pdf)
* **Pinout & Bring-Up Timing:** [`hardware/pinout.md`](hardware/pinout.md)
* **Board Bill of Materials (1:1 with schematic):** [`hardware/bom.md`](hardware/bom.md)

### Key Physical & Electrical Guardrails
* **Galvanic Isolation Across `J1`:** `SmartLock_MB` uses `GPIO4` → `330 Ω` (`R1`) + `10 kΩ` pull-down (`R7`) → `AO3400A` low-side MOSFET (`Q1`) to sink low-current trigger drive across header `J1` into the **`PS817C` optocoupler located on the external 12 V OEM lock PCB**. Inductive lock currents remain decoupled from the `3.3 V` MCU logic domain.
* **Boot-Glitch & Surge Protection:** Firmware drives `GPIO4` `LOW` prior to `pinMode(..., OUTPUT)`, while `R7` (`10 kΩ`) holds `Q1` firmly off while `GPIO4` is high-Z during reset or flashing. The 12 V input (`J2`) feeds an `LM2596S-3.3` buck regulator protected by an `SMBJ12A` TVS diode and `SS54` Schottky rectifiers, alongside dedicated `2.8 V` (ferrite-bead `FB1` isolated) and `1.2 V` LDOs for the `OV2640` sensor (`J3`).
* **Wi-Fi Before Camera Bring-Up:** Station Wi-Fi association (`WiFi.setSleep(false)`) completes before enabling the `15 MHz` `OV2640` `XCLK`, preventing RF/power-rail contention at boot while `8 MB` OPI PSRAM (`fb_count = 3`, VGA `640×480` JPEG) prevents camera DMA from starving internal SRAM TLS buffers.
* **Offline Resilience:** If WAN connectivity drops, residents on the home Wi-Fi can still trigger the lock via a PIN-authenticated local `POST /api/unlock` fallback on port `80`.

---

## Client Interface & Supply-Chain Distribution

The native **Kotlin / Jetpack Compose** client enforces HTTPS-only WAN traffic via `network_security_config.xml` (scoping cleartext strictly to the single configured local LAN IP for `/api/lan-proof`), streams MJPEG frames through a custom `MjpegStreamReader`, and checks `/api/app-version` for self-hosted release alerts.

*(All screenshots below were captured in sanitized/demo-safe form with personal network identifiers and live resident activity redacted.)*

| Tab 1: Status, Gate & Unlock | Tab 2: Live Camera & Unlock | Tab 3: Audit Logs & Admin Controls |
| :---: | :---: | :---: |
| ![Tab 1 Unlock](docs/screenshots/tab1_unlock.jpeg) | ![Tab 2 Live Stream](docs/screenshots/tab2_stream.jpeg) | ![Tab 3 Audit Logs](docs/screenshots/tab3_logs.jpeg) |

### Trusted Direct Distribution (No Public Store Exposure)
Rather than publishing a private home lock controller to the public Play Store, release APKs are signed locally with a dedicated upload keystore and registered via its public **SHA-256 certificate fingerprint** under Google's **Android Developer Console (Limited Distribution)**. Family phones complete a one-time cryptographic device trust handshake, allowing clean direct-APK updates without recurring store fees or 2027 unverified-developer install blocks.

---

## Cloud Relay & API Surface

Deployed behind Nginx (`TLS 1.2/1.3`, `X-Accel-Buffering: no`, `512k` body cap, `ProxyFix` trusting 1 proxy hop) using **Gunicorn (`1` worker, `gthread`, `8` threads, `--timeout 0`)** so the in-memory JPEG buffer, `threading.Condition` (`frame_cond`), viewer registry, sliding-window auth rate limiters, and prioritized unlock state machine remain lock-consistent without external Redis state.

| Domain | Endpoints | Auth / Access Gate | Function |
| :--- | :--- | :--- | :--- |
| **Auth** | `POST /api/auth/register`, `login`, `logout`<br>`GET /api/auth/me`, `DELETE /api/auth/account` | Public / Bearer | Constant-time `scrypt` login (dummy-hash timing equalization + IP/user rate limits), account lifecycle & self-service deletion (pseudonymizes audit logs) |
| **Guest** | `POST /api/guest/redeem` | Pass Code | IP rate-limited redemption of 128-bit Base32 pass codes (HMAC-SHA256 server-peppered, zero hints) for time-boxed `guest_sessions` bearer token |
| **LAN Proof** | `POST /api/lan/challenge`, `POST /api/lan/verify` | Permanent User | `5 s` single-use nonce issuance & constant-time HMAC verification (`5 min` lease) |
| **Remote** | `GET /api/remote-token/status`, `POST /api/remote-token/ensure` | Allowlisted User | Silent 24 h rotating remote access token lifecycle |
| **Control** | `GET /api/status`, `POST /api/unlock` | Approved + Gate | Hardware telemetry (RSSI, latency, viewers) & prioritized unlock dispatch |
| **Stream** | `GET /stream` | Approved + Gate | RAM-only `multipart/x-mixed-replace` live MJPEG stream (max 3 viewers) |
| **Audit** | `GET /api/logs?limit=50` | Approved | Tamper-preserving audit trail covering cloud unlocks, local PIN events, preemptions & account deletions (guests strictly isolated to own logs) |
| **Admin** | `/api/admin/users`, `guest-passes`, `lockdown` | Admin (`100`) | User approval, tier assignment, token revocation, one-time pass issuance, Lockdown |
| **Device** | `GET /api/device/poll`, `POST /api/device/frame`<br>`POST /api/device/events` | `X-Device-Token` | ESP32-S3 heartbeat, JPEG ingest & offline local-PIN audit flush; returns `X-Stream` / `X-Unlock` / `X-Lockdown` headers |
| **Updates** | `GET /api/app-version` | Public | Lightweight JSON metadata driving the Android in-app update banner |

---

## Production Security & Reliability Postmortems

Three subtle bugs emerged during live hardware-to-cloud integration and were isolated using Nginx access logs, Linux socket inspection (`ss -tnp`), and firmware timing analysis:

### 1. Mid-Stream Unlock Stretched Actuation Pulse 7× (`500 ms` → `3.3–5+ s`)
* **Failure Mode:** Unlocks from Tab 1 worked reliably, but unlocking from Tab 2 during live video caused missed actuations and hardware brownout/offline drops.
* **Root Cause:** In the single-threaded Arduino `loop()`, `pushCloudFrame()` received `X-Unlock: 1`, drove `GPIO4` `HIGH`, ran `updateLockPulse()` `< 1 ms` later, yielded `15 ms`, and immediately blocked inside the *next* TLS JPEG upload for `3.3–5 s`—preventing `GPIO4` from returning `LOW` at `500 ms` while camera DMA and Wi-Fi TX peaked simultaneously.
* **Fix:** Added a top-of-loop preemption guard (`if (pulseActive) { delay(10); return; }`) so zero outbound HTTPS I/O can start until `GPIO4` returns `LOW` at `500 ms`.

### 2. Gunicorn `CLOSE-WAIT` Thread Leaks & Ghost Viewers (`503 STREAM_CAPACITY_FULL`)
* **Failure Mode:** Leaving Tab 2 during a brief ESP32 hiccup left leaked `CLOSE-WAIT` sockets on port `8055` (`ss -tnp | grep 8055`), locked out subsequent viewers with `503 STREAM_CAPACITY_FULL`, and forced the ESP32 to stream indefinitely.
* **Root Cause:** Under Gunicorn `--timeout 0`, when `frame_cond.wait_for(..., timeout=2.0)` timed out without a new frame, the generator hit `continue` without `yield`ing. Because WSGI only detects a closed client socket on write, dead viewer threads stayed parked in `active_viewers` refreshing `last_viewer_ts`.
* **Fix:** Yielded a 2-byte `\r\n` keep-alive heartbeat on timeout inside `gen()`. Clients safely ignore blank lines between multipart boundaries, while Gunicorn detects dead sockets within `2 s` and executes the `finally:` cleanup block.

### 3. Intermittent 40–140 s Outbound Stalls from HTTP/1.1 Keep-Alive Desync
* **Failure Mode:** Random 41–147 s heartbeat gaps in Nginx logs caused false `503 Offline` errors while the ESP32 remained reachable on the local LAN.
* **Root Cause:** `cloudHttp.setReuse(true)` was enabled without draining the 2-byte `"OK"` response body, TCP connect timeout was unset, TLS handshake timeout sat at `15 s`, and the relay offline threshold (`10 s`) left zero retry headroom.
* **Fix:** Drained response bodies via `cloudHttp.getString()`, enforced bounded TCP/read/TLS timeouts (`3.5 s` / `4 s` / `6 s`), added a 5-failure Wi-Fi reconnect circuit breaker, and tuned `DEVICE_ONLINE_TIMEOUT_S` to `15.0 s`.

---

## Residual Physical & Silicon Attack Surface (Hardening Roadmap)

Because a smart lock controller resides at a physical perimeter, software and transport cryptography alone do not stop a determined physical adversary with hardware tools. The current prototype explicitly leaves four silicon/physical attack classes out of scope, forming the next engineering phase:

1. **Physical SPI Flash Extraction of `DEVICE_TOKEN`:**
   * *Current Exposure:* `DEVICE_TOKEN` is compiled into external SPI flash (`secrets.h`). An attacker with physical access to `SmartLock_MB` could dump the flash via `esptool` or an SOIC-8 clip and forge both cloud telemetry and LAN proofs.
   * *Planned Mitigation:* Enable **ESP32-S3 Flash Encryption (`XTS-AES`)** and **Secure Boot v2**, and burn the HMAC secret into the **ESP32-S3 eFuse HMAC peripheral** (`KEY_PURPOSE_HMAC_UP`) so raw key bytes are hardware-locked, unreadable by software, and never enter CPU SRAM.
2. **Symmetric Key Blast Radius:**
   * *Current Exposure:* One shared symmetric `DEVICE_TOKEN` authenticates both WAN telemetry and LAN proofs; compromising the cloud relay would allow forging LAN proofs.
   * *Planned Mitigation:* Provision a per-device asymmetric keypair (ECDSA P-256 / Ed25519) or mutual TLS (mTLS) client certificate on the MCU, and separate WAN vs. LAN signing keys via HKDF domain separation.
3. **Fault Injection & Brownout Latching During Actuation:**
   * *Current Exposure:* A voltage/EM fault injection glitch or firmware hang during the `500 ms` `GPIO4 HIGH` window could leave `Q1` conducting indefinitely.
   * *Planned Mitigation:* Enable the ESP32-S3 hardware Task Watchdog (`esp_task_wdt`) alongside an **external hardware one-shot pulse limiter** (RC edge-trigger / 555 monostable) on the `GPIO4` → `Q1` gate path so `Q1` physically cannot stay active beyond `~600 ms` regardless of firmware state.
4. **Active On-LAN Cleartext Observation:**
   * *Current Exposure:* `/api/lan-proof` executes over local LAN HTTP (port `80`). While single-use `user_id`-bound nonces block replay and cross-user theft, passive LAN observers can inspect traffic metadata.
   * *Planned Mitigation:* Bind LAN proofs to ephemeral client public keys or serve `/api/lan-proof` over pinned local TLS.
5. **LAN-Pivot & Low-Latency Relay Attacks (VPN / SSH Tunnel / Compromised LAN Host):**
   * *Current Exposure:* The `5 s` HMAC challenge-response proves the client can reach the ESP32-S3 over the home subnet—it is **not** a physical distance-bounding protocol. An attacker with a home VPN, SSH tunnel, or compromised host inside the LAN can relay a valid proof in `< 100 ms`.
   * *Planned Mitigation:* Restrict `SmartLock_MB` to an isolated IoT VLAN with firewall rules blocking VPN/WAN-forwarded subnets from reaching port `80`, and treat true physical proximity as requiring hardware RF Time-of-Flight (e.g., UWB distance bounding).

---

## Repository Structure & Deployment

```text
.
├── firmware/smartlock_houndgate/          # ESP32-S3 C++ firmware & secrets.h.example
├── relay/                                 # Flask cloud relay, requirements.txt & deploy/*.example
├── android/                               # Native Kotlin / Jetpack Compose app & keystore template
├── hardware/                              # KiCad schematic.pdf, pinout.md, bom.md
└── docs/screenshots/                      # Redacted 3-tab client screenshots
```

### Quick Setup (All Secrets Excluded From Git)
1. **Cloud Relay (`relay/`):** Copy `deploy/relay.env.example` → `deploy/relay.env` (`chmod 600`), populate CSPRNG secrets (`python3 -c "import secrets; print(secrets.token_hex(32))"`), copy `app_version.json.example` → `app_version.json`, install `requirements.txt` in a `.venv`, and deploy the `systemd` + Nginx templates in `relay/deploy/`.
2. **ESP32-S3 Firmware (`firmware/smartlock_houndgate/`):** Copy `secrets.h.example` → `secrets.h`, set Wi-Fi credentials, `CLOUD_BASE`, matching `DEVICE_TOKEN`, `LOCAL_PIN`, and `ROOT_CA_PEM` (e.g., Let's Encrypt ISRG Root X1), and flash **ESP32-S3 Dev Module** with **OPI PSRAM** enabled.
3. **Android Client (`android/`):** Update the placeholder server URL in `TokenStore.kt` and the ESP32 LAN IP in `network_security_config.xml`, configure `keystore.properties` from `keystore.properties.example`, and build a signed release APK in Android Studio.

---

## License

Released under the MIT License. See [`LICENSE`](LICENSE) for details.


---

## Hardware Demo

Watch locally hosted portal perform an unlock (Web client → GCP TLS relay → ESP32-S3 `GPIO4` `500 ms` actuation pulse → isolated lock trigger):

<p align="left">
  <a href="https://www.youtube.com/shorts/jAjW2_jkb9c">
    <img src="https://img.youtube.com/vi/jAjW2_jkb9c/hqdefault.jpg" alt="Unlock Demo" width="360" />
  </a>
</p>

[![Watch on YouTube Shorts](https://img.shields.io/badge/YouTube_Shorts-Watch_Live_Unlock_Demo-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://www.youtube.com/shorts/jAjW2_jkb9c)


