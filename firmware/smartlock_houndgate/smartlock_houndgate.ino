#include "esp_camera.h"
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <time.h>
#include <ctype.h>
#include "psa/crypto.h"
#include "secrets.h"
#include <sys/time.h>

const int MOSFET_PIN = 4;               // GPIO4 -> R1 -> Q1 (AO3400A) -> J1 -> PS817C
const unsigned long PULSE_MS    = 500;  // 0.5 s trigger for motorized lock PCB
const unsigned long COOLDOWN_MS = 4500; // Matches ~4-5s magnetic auto-relock cycle
const unsigned long POLL_MS     = 1500; // Idle cloud heartbeat interval
const time_t MIN_VALID_EPOCH    = 1700000000;
unsigned long lastProofMs = 0;

WebServer localServer(80);
WiFiClientSecure cloudClient;
HTTPClient cloudHttp;

bool cameraReady = false;
bool pulseActive = false;
bool inCooldown  = false;
unsigned long pulseStartMs    = 0;
unsigned long cooldownStartMs = 0;

bool cloudStreamActive = false;
unsigned long lastPollMs      = 0;
unsigned long lastWifiCheckMs = 0;
unsigned long lastNtpRetryMs  = 0;
int consecutiveCloudFails = 0;

const char* COLLECT_HEADERS[] = {"X-Stream", "X-Unlock"};

void triggerUnlock(const char* source) {
  if (pulseActive || inCooldown) {
    Serial.printf("[%s] Unlock ignored (busy/cooldown)\n", source);
    return;
  }
  digitalWrite(MOSFET_PIN, HIGH);
  pulseActive = true;
  pulseStartMs = millis();
  Serial.printf("[%s] UNLOCK TRIGGER ON (%lu ms)\n", source, PULSE_MS);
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

void handleCloudHeaders() {
  if (cloudHttp.hasHeader("X-Stream")) {
    bool wantStream = (cloudHttp.header("X-Stream") == "1");
    if (wantStream != cloudStreamActive) {
      cloudStreamActive = wantStream;
      Serial.printf("Cloud stream mode -> %s\n", cloudStreamActive ? "ACTIVE" : "IDLE");
    }
  }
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

  cloudHttp.collectHeaders(COLLECT_HEADERS, 2);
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
    cloudHttp.collectHeaders(COLLECT_HEADERS, 2);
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

void setupLocalServer() {
  // Cryptographic LAN presence proof for Android app (no Location permission needed)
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

  // Local LAN status & fallback unlock if home internet is down
  localServer.on("/api/status", HTTP_GET, []() {
    localServer.sendHeader("Cache-Control", "no-store");
    String j = "{\"online\":true,\"camera\":" + String(cameraReady ? "true" : "false") +
               ",\"rssi\":" + String(WiFi.RSSI()) +
               ",\"ip\":\"" + WiFi.localIP().toString() + "\"" +
               ",\"cloud_stream\":" + String(cloudStreamActive ? "true" : "false") + "}";
    localServer.send(200, "application/json", j);
  });

  localServer.on("/api/unlock", HTTP_POST, []() {
    if (localServer.arg("pin") != String(LOCAL_PIN)) {
      localServer.send(403, "application/json", "{\"ok\":false,\"error\":\"Invalid PIN\"}");
      return;
    }
    triggerUnlock("LAN");
    localServer.send(200, "application/json", "{\"ok\":true,\"message\":\"Unlocked via LAN\"}");
  });

  localServer.begin();
}

void setup() {
  digitalWrite(MOSFET_PIN, LOW);
  pinMode(MOSFET_PIN, OUTPUT);

  Serial.begin(115200);
  delay(1500);
  Serial.println("\n=== SmartLock_MB HTTPS Cloud + LAN Proof Firmware ===");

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


