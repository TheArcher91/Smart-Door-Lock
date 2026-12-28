#include "esp_camera.h"
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <Preferences.h>
#include <time.h>
#include <ctype.h>
#include <string.h>
#include "psa/crypto.h"
#include "secrets.h"
#include <sys/time.h>

const int MOSFET_PIN = 4;               // GPIO4 -> R1 -> Q1 (AO3400A) -> J1 -> PS817C
const unsigned long PULSE_MS    = 500;  // 0.5 s trigger for motorized lock PCB
const unsigned long COOLDOWN_MS = 4500; // Matches ~4-5s magnetic auto-relock cycle
const unsigned long POLL_MS     = 1500; // Idle cloud heartbeat interval
const time_t MIN_VALID_EPOCH    = 1700000000;
unsigned long lastProofMs = 0;

// Local LAN PIN Hardening Guardrails
const uint8_t PIN_MAX_FREE_FAILS          = 3;
const uint8_t PIN_FAIL_CAP                = 10;
const unsigned long PIN_BASE_BACKOFF_MS   = 15000UL;   // 15s -> 60s -> 240s -> 900s cap
const unsigned long PIN_MAX_BACKOFF_MS    = 900000UL;  // 15 minutes
const unsigned long LOCKOUT_LOG_MIN_MS    = 10000UL;   // Throttle lockout audit spam
const unsigned long EVENT_FLUSH_RETRY_MS  = 5000UL;
const size_t AUDIT_QUEUE_CAP              = 24;

struct LocalAuditEvent {
  const char* eventType;
  char clientIp[16];
  unsigned long eventMs;
};

WebServer localServer(80);
WiFiClientSecure cloudClient;
HTTPClient cloudHttp;
Preferences prefs;

bool cameraReady = false;
bool pulseActive = false;
bool inCooldown  = false;
unsigned long pulseStartMs    = 0;
unsigned long cooldownStartMs = 0;

bool cloudStreamActive = false;
bool cloudLockdown     = false;
unsigned long lastPollMs      = 0;
unsigned long lastWifiCheckMs = 0;
unsigned long lastNtpRetryMs  = 0;
int consecutiveCloudFails = 0;

// Local PIN brute-force lockout state
uint8_t pinFailCount = 0;
bool pinLockoutActive = false;
unsigned long pinLockoutStartMs    = 0;
unsigned long pinLockoutDurationMs = 0;
unsigned long lastLockoutLogMs     = 0;

// Offline-buffered local PIN audit ring buffer
LocalAuditEvent auditQueue[AUDIT_QUEUE_CAP];
size_t auditHead  = 0;
size_t auditCount = 0;
bool auditFlushBackoff = false;
unsigned long lastEventFlushTryMs = 0;

const char* COLLECT_HEADERS[] = {"X-Stream", "X-Unlock", "X-Lockdown"};
const size_t COLLECT_HEADERS_COUNT = sizeof(COLLECT_HEADERS) / sizeof(COLLECT_HEADERS[0]);

// ---------------------------------------------------------------------------
// Hardware Actuation & Security Helpers
// ---------------------------------------------------------------------------

bool triggerUnlock(const char* source) {
  if (pulseActive || inCooldown) {
    Serial.printf("[%s] Unlock ignored (busy/cooldown)\n", source);
    return false;
  }
  digitalWrite(MOSFET_PIN, HIGH);
  pulseActive = true;
  pulseStartMs = millis();
  Serial.printf("[%s] UNLOCK TRIGGER ON (%lu ms)\n", source, PULSE_MS);
  return true;
}

void updateLockPulse() {
  unsigned long now = millis();
  if (pulseActive && (now - pulseStartMs >= PULSE_MS)) {
    digitalWrite(MOSFET_PIN, LOW);
    pulseActive = false;
    inCooldown = true;
    cooldownStartMs = now;
    Serial.println("UNLOCK TRIGGER OFF");
  }
  if (inCooldown && (now - cooldownStartMs >= COOLDOWN_MS)) {
    inCooldown = false;
  }
}

bool ctEquals(const String& a, const char* b) {
  if (!b) return false;
  size_t la = a.length();
  size_t lb = strlen(b);
  if (lb == 0 || la > 64) return false;

  size_t maxLen = (la > lb) ? la : lb;
  volatile uint8_t diff = (la != lb) ? 1 : 0;
  for (size_t i = 0; i < maxLen; i++) {
    uint8_t ca = (i < la) ? (uint8_t)a[i] : 0;
    uint8_t cb = (i < lb) ? (uint8_t)b[i] : 0;
    diff |= (uint8_t)(ca ^ cb);
  }
  return diff == 0;
}

unsigned long calcPinBackoffMs(uint8_t fails) {
  if (fails < PIN_MAX_FREE_FAILS) return 0;
  uint8_t step = fails - PIN_MAX_FREE_FAILS;
  if (step >= 3) return PIN_MAX_BACKOFF_MS; // 900 s cap
  unsigned long ms = PIN_BASE_BACKOFF_MS << (step * 2); // 15s, 60s, 240s
  return (ms > PIN_MAX_BACKOFF_MS) ? PIN_MAX_BACKOFF_MS : ms;
}

unsigned long remainingLockoutSec() {
  if (!pinLockoutActive) return 0;
  unsigned long elapsed = millis() - pinLockoutStartMs;
  if (elapsed >= pinLockoutDurationMs) {
    pinLockoutActive = false;
    return 0;
  }
  return (pinLockoutDurationMs - elapsed + 999UL) / 1000UL;
}

void setCloudLockdown(bool enabled) {
  if (enabled == cloudLockdown) return;
  cloudLockdown = enabled;
  prefs.putBool("lockdown", cloudLockdown);
  Serial.printf("Admin lockdown state -> %s (persisted to NVS)\n",
                cloudLockdown ? "ACTIVE" : "INACTIVE");
}

void persistPinFailCount(uint8_t count) {
  if (count == pinFailCount) return;
  pinFailCount = count;
  prefs.putUChar("pin_fails", pinFailCount);
}

void queueLocalAuditEvent(const char* eventType, const String& ip) {
  size_t idx;
  if (auditCount < AUDIT_QUEUE_CAP) {
    idx = (auditHead + auditCount) % AUDIT_QUEUE_CAP;
    auditCount++;
  } else {
    // Buffer full: drop oldest entry
    idx = auditHead;
    auditHead = (auditHead + 1) % AUDIT_QUEUE_CAP;
  }
  auditQueue[idx].eventType = eventType;
  strncpy(auditQueue[idx].clientIp, ip.c_str(), sizeof(auditQueue[idx].clientIp) - 1);
  auditQueue[idx].clientIp[sizeof(auditQueue[idx].clientIp) - 1] = '\0';
  auditQueue[idx].eventMs = millis();
}

bool isValidNonce(const String& s) {
  size_t len = s.length();
  if (len < 8 || len > 128) return false;
  for (size_t i = 0; i < len; i++) {
    if (!isalnum((unsigned char)s[i])) return false;
  }
  return true;
}

String computeHmacSha256Hex(const char* key, const String& msg) {
  if (psa_crypto_init() != PSA_SUCCESS) {
    return "";
  }

  psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
  psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attrs, PSA_ALG_HMAC(PSA_ALG_SHA_256));

  psa_key_id_t key_id = 0;
  psa_status_t status = psa_import_key(
      &attrs,
      (const uint8_t*)key,
      strlen(key),
      &key_id
  );
  psa_reset_key_attributes(&attrs);
  if (status != PSA_SUCCESS) {
    return "";
  }

  uint8_t hmac[32] = {0};
  size_t mac_len = 0;
  status = psa_mac_compute(
      key_id,
      PSA_ALG_HMAC(PSA_ALG_SHA_256),
      (const uint8_t*)msg.c_str(),
      msg.length(),
      hmac,
      sizeof(hmac),
      &mac_len
  );
  psa_destroy_key(key_id);

  if (status != PSA_SUCCESS || mac_len != 32) {
    return "";
  }

  char hex[65];
  for (int i = 0; i < 32; i++) {
    snprintf(hex + (i * 2), 3, "%02x", hmac[i]);
  }
  hex[64] = '\0';
  return String(hex);
}

// ---------------------------------------------------------------------------
// Camera & Clock Sync
// ---------------------------------------------------------------------------

bool initCamera() {
  camera_config_t config = {};
  config.ledc_channel = LEDC_CHANNEL_0;
  config.ledc_timer   = LEDC_TIMER_0;

  // Verified SmartLock_MB J3 -> OV2640 DVP mapping
  config.pin_d0       = 39; // Y2 (LSB)
  config.pin_d1       = 42; // Y3
  config.pin_d2       = 41; // Y4
  config.pin_d3       = 40; // Y5
  config.pin_d4       = 38; // Y6
  config.pin_d5       = 9;  // Y7
  config.pin_d6       = 10; // Y8
  config.pin_d7       = 11; // Y9 (MSB)

  config.pin_xclk     = 5;
  config.pin_pclk     = 6;
  config.pin_vsync    = 8;
  config.pin_href     = 7;
  config.pin_sccb_sda = 18;
  config.pin_sccb_scl = 17;
  config.pin_pwdn     = -1;
  config.pin_reset    = -1;

  config.xclk_freq_hz = 15000000;
  config.pixel_format = PIXFORMAT_JPEG;
  config.frame_size   = FRAMESIZE_VGA; // 640x480 balanced for WAN upload
  config.jpeg_quality = 16;            // ~8-14 KB per frame for snappy WAN FPS
  config.fb_count     = 3;
  config.fb_location  = CAMERA_FB_IN_PSRAM;
  config.grab_mode    = CAMERA_GRAB_LATEST;

  esp_err_t err = esp_camera_init(&config);
  if (err != ESP_OK) {
    Serial.printf("Camera init FAILED: 0x%x\n", err);
    return false;
  }
  sensor_t* s = esp_camera_sensor_get();
  Serial.printf("Camera init PASS | PID: 0x%02X\n", s->id.PID);
  return true;
}

bool syncClockFromHttpDate() {
  String url = String(CLOUD_BASE);
  if (url.startsWith("https://")) {
    url = "http://" + url.substring(8);
  }
  url += "/";

  WiFiClient plainClient;
  HTTPClient http;
  const char* dateHdr[] = {"Date"};
  http.setTimeout(5000);
  http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  if (!http.begin(plainClient, url)) return false;
  http.collectHeaders(dateHdr, 1);

  int code = http.sendRequest("HEAD");
  String dateStr = http.header("Date");
  http.end();

  Serial.printf("HTTP Date fallback -> code=%d | Date='%s'\n", code, dateStr.c_str());
  if (dateStr.length() < 20) return false;

  char dow[8] = {0}, monStr[8] = {0};
  int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
  if (sscanf(dateStr.c_str(), "%3s, %d %3s %d %d:%d:%d",
             dow, &day, monStr, &year, &hh, &mm, &ss) != 7) {
    return false;
  }

  const char* months[] = {"Jan","Feb","Mar","Apr","May","Jun",
                          "Jul","Aug","Sep","Oct","Nov","Dec"};
  int mon = -1;
  for (int i = 0; i < 12; i++) {
    if (strncmp(monStr, months[i], 3) == 0) { mon = i; break; }
  }
  if (mon < 0 || year < 2024) return false;

  struct tm tmUtc = {};
  tmUtc.tm_year = year - 1900;
  tmUtc.tm_mon  = mon;
  tmUtc.tm_mday = day;
  tmUtc.tm_hour = hh;
  tmUtc.tm_min  = mm;
  tmUtc.tm_sec  = ss;

  setenv("TZ", "UTC0", 1);
  tzset();
  time_t epoch = mktime(&tmUtc);
  if (epoch < MIN_VALID_EPOCH) return false;

  struct timeval tv = { .tv_sec = epoch, .tv_usec = 0 };
  settimeofday(&tv, nullptr);
  Serial.printf("Clock synced via GCP HTTP Date -> Epoch: %ld (VALID)\n", (long)epoch);
  return true;
}

bool syncClockNTP(unsigned long waitMs = 4000) {
  static bool ntpStarted = false;
  if (!ntpStarted) {
    configTime(0, 0, "in.pool.ntp.org", "time.google.com", "time.cloudflare.com");
    ntpStarted = true;
  }
  Serial.print("Syncing NTP");
  unsigned long t0 = millis();
  while (time(nullptr) < MIN_VALID_EPOCH && millis() - t0 < waitMs) {
    delay(250);
    Serial.print(".");
  }
  time_t nowEpoch = time(nullptr);
  Serial.printf("\nEpoch: %ld (%s)\n", (long)nowEpoch,
                nowEpoch >= MIN_VALID_EPOCH ? "VALID" : "NOT SYNCED");
  if (nowEpoch >= MIN_VALID_EPOCH) return true;

  // Fallback if UDP/123 is blocked by ISP/CGNAT
  return syncClockFromHttpDate();
}

// ---------------------------------------------------------------------------
// Cloud Relay Communication
// ---------------------------------------------------------------------------

void handleCloudHeaders() {
  if (cloudHttp.hasHeader("X-Lockdown")) {
    setCloudLockdown(cloudHttp.header("X-Lockdown") == "1");
  }
  if (cloudHttp.hasHeader("X-Stream")) {
    bool wantStream = (cloudHttp.header("X-Stream") == "1");
    if (wantStream != cloudStreamActive) {
      cloudStreamActive = wantStream;
      Serial.printf("Cloud stream mode -> %s\n", cloudStreamActive ? "ACTIVE" : "IDLE");
    }
  }
  // X-Unlock from relay is already RBAC-verified (Admin may still unlock during lockdown)
  if (cloudHttp.hasHeader("X-Unlock") && cloudHttp.header("X-Unlock") == "1") {
    triggerUnlock("CLOUD");
  }
}

void noteCloudFailure(const char* tag, int code) {
  consecutiveCloudFails++;
  Serial.printf("%s error: %d (fail #%d)\n", tag, code, consecutiveCloudFails);
  cloudStreamActive = false;
  cloudClient.stop();
  if (consecutiveCloudFails >= 5) {
    consecutiveCloudFails = 0;
    Serial.println("Too many cloud failures — resetting Wi-Fi...");
    WiFi.disconnect(false);
    delay(150);
    WiFi.reconnect();
  }
}

void pollCloud() {
  String url = String(CLOUD_BASE) + "/api/device/poll";
  cloudHttp.setReuse(true);
  cloudHttp.setConnectTimeout(3500);
  cloudHttp.setTimeout(4000);
  if (!cloudHttp.begin(cloudClient, url)) {
    noteCloudFailure("Cloud poll begin", -1);
    return;
  }

  cloudHttp.collectHeaders(COLLECT_HEADERS, COLLECT_HEADERS_COUNT);
  cloudHttp.addHeader("X-Device-Token", DEVICE_TOKEN);
  cloudHttp.addHeader("X-RSSI", String(WiFi.RSSI()));
  cloudHttp.addHeader("X-Local-IP", WiFi.localIP().toString());

  int code = cloudHttp.GET();
  if (code == 200) {
    consecutiveCloudFails = 0;
    handleCloudHeaders();
    cloudHttp.getString(); // Drain 2-byte "OK" body so HTTP/1.1 keep-alive stays synced
  } else {
    noteCloudFailure("Cloud poll", code);
  }
  cloudHttp.end();
}

void pushCloudFrame() {
  camera_fb_t* fb = esp_camera_fb_get();
  if (!fb) return;

  bool validJpeg = (fb->len > 100 &&
                    fb->buf[0] == 0xFF && fb->buf[1] == 0xD8 &&
                    fb->buf[fb->len - 2] == 0xFF && fb->buf[fb->len - 1] == 0xD9);
  if (!validJpeg) {
    esp_camera_fb_return(fb);
    return;
  }

  String url = String(CLOUD_BASE) + "/api/device/frame";
  cloudHttp.setReuse(true);
  cloudHttp.setConnectTimeout(3500);
  cloudHttp.setTimeout(5000);
  if (cloudHttp.begin(cloudClient, url)) {
    cloudHttp.collectHeaders(COLLECT_HEADERS, COLLECT_HEADERS_COUNT);
    cloudHttp.addHeader("Content-Type", "image/jpeg");
    cloudHttp.addHeader("X-Device-Token", DEVICE_TOKEN);
    cloudHttp.addHeader("X-RSSI", String(WiFi.RSSI()));
    cloudHttp.addHeader("X-Local-IP", WiFi.localIP().toString());

    int code = cloudHttp.POST(fb->buf, fb->len);
    if (code == 200) {
      consecutiveCloudFails = 0;
      handleCloudHeaders();
      cloudHttp.getString(); // Drain "OK" body cleanly
    } else {
      noteCloudFailure("Frame push", code);
    }
    cloudHttp.end();
  } else {
    noteCloudFailure("Frame push begin", -1);
  }
  esp_camera_fb_return(fb);
}

void flushLocalAuditEvents() {
  if (auditCount == 0) return;

  unsigned long now = millis();
  if (auditFlushBackoff && (now - lastEventFlushTryMs < EVENT_FLUSH_RETRY_MS)) {
    return;
  }
  lastEventFlushTryMs = now;

  size_t batchCount = auditCount;
  String payload;
  payload.reserve(batchCount * 72 + 16);
  payload += "{\"events\":[";
  for (size_t i = 0; i < batchCount; i++) {
    const LocalAuditEvent& ev = auditQueue[(auditHead + i) % AUDIT_QUEUE_CAP];
    unsigned long ageSec = (now - ev.eventMs) / 1000UL;
    if (i > 0) payload += ",";
    payload += "{\"event\":\"";
    payload += ev.eventType;
    payload += "\",\"ip\":\"";
    payload += ev.clientIp;
    payload += "\",\"age_s\":";
    payload += String(ageSec);
    payload += "}";
  }
  payload += "]}";

  String url = String(CLOUD_BASE) + "/api/device/events";
  cloudHttp.setReuse(true);
  cloudHttp.setConnectTimeout(3500);
  cloudHttp.setTimeout(4000);
  if (!cloudHttp.begin(cloudClient, url)) {
    auditFlushBackoff = true;
    noteCloudFailure("Event flush begin", -1);
    return;
  }

  cloudHttp.addHeader("Content-Type", "application/json");
  cloudHttp.addHeader("X-Device-Token", DEVICE_TOKEN);

  int code = cloudHttp.POST(payload);
  if (code == 200) {
    consecutiveCloudFails = 0;
    auditFlushBackoff = false;
    cloudHttp.getString(); // Drain response cleanly
    auditHead = (auditHead + batchCount) % AUDIT_QUEUE_CAP;
    auditCount -= batchCount;
    Serial.printf("Flushed %u local PIN audit event(s) to relay\n", (unsigned)batchCount);
  } else {
    auditFlushBackoff = true;
    noteCloudFailure("Event flush", code);
  }
  cloudHttp.end();
}

// ---------------------------------------------------------------------------
// Local LAN HTTP Server (Port 80)
// ---------------------------------------------------------------------------

void setupLocalServer() {
  // Cryptographic LAN reachability proof for Android app (no Location permission needed)
  localServer.on("/api/lan-proof", HTTP_GET, []() {
    localServer.sendHeader("Cache-Control", "no-store");
    if (millis() - lastProofMs < 200) {
      localServer.send(429, "application/json", "{\"ok\":false,\"error\":\"Slow down\"}");
      return;
    }
    lastProofMs = millis();

    if (!localServer.hasArg("nonce")) {
      localServer.send(400, "application/json", "{\"ok\":false,\"error\":\"Missing nonce\"}");
      return;
    }
    String nonce = localServer.arg("nonce");
    if (!isValidNonce(nonce)) {
      localServer.send(400, "application/json", "{\"ok\":false,\"error\":\"Invalid nonce format\"}");
      return;
    }
    String sig = computeHmacSha256Hex(DEVICE_TOKEN, nonce);
    if (sig.length() != 64) {
      localServer.send(500, "application/json", "{\"ok\":false,\"error\":\"HMAC failed\"}");
      return;
    }
    String body = "{\"ok\":true,\"nonce\":\"" + nonce + "\",\"sig\":\"" + sig + "\"}";
    localServer.send(200, "application/json", body);
  });

  // Local LAN status & diagnostics
  localServer.on("/api/status", HTTP_GET, []() {
    localServer.sendHeader("Cache-Control", "no-store");
    String j = "{\"online\":true,\"camera\":" + String(cameraReady ? "true" : "false") +
               ",\"rssi\":" + String(WiFi.RSSI()) +
               ",\"ip\":\"" + WiFi.localIP().toString() + "\"" +
               ",\"cloud_stream\":" + String(cloudStreamActive ? "true" : "false") +
               ",\"lockdown\":" + String(cloudLockdown ? "true" : "false") +
               ",\"pin_lockout_s\":" + String(remainingLockoutSec()) +
               ",\"pending_audit_events\":" + String((unsigned)auditCount) + "}";
    localServer.send(200, "application/json", j);
  });

  // Hardened offline-fallback local PIN unlock (lockdown-aware, rate-limited, audited)
  localServer.on("/api/unlock", HTTP_POST, []() {
    localServer.sendHeader("Cache-Control", "no-store");
    String clientIp = localServer.client().remoteIP().toString();

    // 1. Respect persisted Admin Emergency Lockdown even when WAN is down
    if (cloudLockdown) {
      queueLocalAuditEvent("local_pin_blocked_lockdown", clientIp);
      localServer.send(403, "application/json",
                       "{\"ok\":false,\"error\":\"Door is in admin lockdown\"}");
      return;
    }

    // 2. Enforce exponential brute-force lockout
    unsigned long retrySec = remainingLockoutSec();
    if (retrySec > 0) {
      unsigned long now = millis();
      if (lastLockoutLogMs == 0 || (now - lastLockoutLogMs >= LOCKOUT_LOG_MIN_MS)) {
        lastLockoutLogMs = now;
        queueLocalAuditEvent("local_pin_lockout", clientIp);
      }
      localServer.sendHeader("Retry-After", String(retrySec));
      String body = "{\"ok\":false,\"error\":\"Too many failed PIN attempts\",\"retry_after_s\":" +
                    String(retrySec) + "}";
      localServer.send(429, "application/json", body);
      return;
    }

    // 3. Constant-time PIN verification
    String providedPin = localServer.arg("pin");
    if (!ctEquals(providedPin, LOCAL_PIN)) {
      uint8_t nextFails = (pinFailCount < PIN_FAIL_CAP) ? (pinFailCount + 1) : PIN_FAIL_CAP;
      persistPinFailCount(nextFails);
      queueLocalAuditEvent("local_pin_failed", clientIp);

      unsigned long backoffMs = calcPinBackoffMs(pinFailCount);
      if (backoffMs > 0) {
        pinLockoutActive = true;
        pinLockoutStartMs = millis();
        pinLockoutDurationMs = backoffMs;
        unsigned long lockSec = (backoffMs + 999UL) / 1000UL;
        localServer.sendHeader("Retry-After", String(lockSec));
        String body = "{\"ok\":false,\"error\":\"Invalid PIN — lockout engaged\",\"retry_after_s\":" +
                      String(lockSec) + "}";
        localServer.send(401, "application/json", body);
        return;
      }

      localServer.send(401, "application/json", "{\"ok\":false,\"error\":\"Invalid PIN\"}");
      return;
    }

    // 4. Valid PIN: reset failure counter & enforce hardware cooldown
    persistPinFailCount(0);
    pinLockoutActive = false;

    if (!triggerUnlock("LAN")) {
      localServer.send(429, "application/json",
                       "{\"ok\":false,\"error\":\"Lock mechanism cycling — retry shortly\"}");
      return;
    }

    queueLocalAuditEvent("local_pin_unlock", clientIp);
    localServer.send(200, "application/json", "{\"ok\":true,\"message\":\"Unlocked via LAN\"}");
  });

  localServer.begin();
}

// ---------------------------------------------------------------------------
// Setup & Main Loop
// ---------------------------------------------------------------------------

void setup() {
  digitalWrite(MOSFET_PIN, LOW);
  pinMode(MOSFET_PIN, OUTPUT);

  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== SmartLock_MB HTTPS Cloud + LAN Proof Firmware ===");

  // 0. Restore NVS-persisted lockdown and PIN lockout state before bringing up LAN server
  prefs.begin("houndgate", false);
  cloudLockdown = prefs.getBool("lockdown", false);
  pinFailCount  = prefs.getUChar("pin_fails", 0);
  if (pinFailCount >= PIN_MAX_FREE_FAILS) {
    pinLockoutActive = true;
    pinLockoutStartMs = millis();
    pinLockoutDurationMs = calcPinBackoffMs(pinFailCount);
  }
  Serial.printf("NVS restored | lockdown=%d | pin_fails=%u\n",
                cloudLockdown ? 1 : 0, (unsigned)pinFailCount);

  // 1. Connect Wi-Fi completely BEFORE initializing camera clock
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  Serial.print("Connecting to Wi-Fi");
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) {
    delay(300);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("Wi-Fi connected | IP: %s | RSSI: %d dBm\n",
                  WiFi.localIP().toString().c_str(), WiFi.RSSI());
    syncClockNTP();
  }

  // 2. Configure verified TLS with ISRG Root X1
  cloudClient.setCACert(ROOT_CA_PEM);
  cloudClient.setHandshakeTimeout(6);
  cloudClient.setNoDelay(true);

  // 3. Initialize OV2640 camera
  cameraReady = initCamera();
  if (cameraReady) {
    camera_fb_t* f0 = esp_camera_fb_get();
    if (f0) esp_camera_fb_return(f0);
  }

  setupLocalServer();
  Serial.println("Ready. Polling HTTPS cloud relay...");
}

void loop() {
  updateLockPulse();
  localServer.handleClient();

  // Guarantee an exact 500 ms GPIO4 pulse: never start a blocking HTTPS call while pulsing
  if (pulseActive) {
    delay(10);
    return;
  }

  unsigned long now = millis();
  if (WiFi.status() != WL_CONNECTED) {
    if (now - lastWifiCheckMs >= 10000) {
      lastWifiCheckMs = now;
      Serial.println("Wi-Fi lost — reconnecting...");
      cloudStreamActive = false;
      cloudClient.stop();
      WiFi.reconnect();
    }
    delay(20);
    return;
  }

  // Ensure valid wall-clock time for TLS validation
  if (time(nullptr) < MIN_VALID_EPOCH) {
    if (now - lastNtpRetryMs >= 10000) {
      lastNtpRetryMs = now;
      syncClockNTP(5000);
    }
    delay(20);
    return;
  }

  // Flush any buffered local LAN PIN audit events promptly
  if (auditCount > 0) {
    flushLocalAuditEvents();
    updateLockPulse();
    localServer.handleClient();
  }

  if (cloudStreamActive && cameraReady) {
    pushCloudFrame();
    updateLockPulse();
    localServer.handleClient();
    delay(15);
  } else if (now - lastPollMs >= POLL_MS) {
    pollCloud();
    lastPollMs = millis();
    updateLockPulse();
  }
}
