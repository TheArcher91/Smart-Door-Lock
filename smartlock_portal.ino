#include <WiFi.h>
#include <WebServer.h>
#include <ESPmDNS.h>

const int MOSFET_PIN = 4;              // GPIO4 -> R1 (330 ohm) -> Q1 (AO3400A) -> J1 -> 817C
const unsigned long PULSE_MS = 500;    // 0.5 s momentary trigger for intelligent lock PCB
const unsigned long COOLDOWN_MS = 2500;

// --- CONFIGURE THESE BEFORE FLASHING ---
const char* WIFI_SSID  = "Judo wifi";
const char* WIFI_PASS  = "20151005";
const char* UNLOCK_PIN = "1234";       // Change to your preferred demo PIN
const char* MDNS_NAME  = "smartlock";  // Opens at http://smartlock.local/
// ---------------------------------------

WebServer server(80);

bool pulseActive = false;
bool inCooldown = false;
unsigned long pulseStartMs = 0;
unsigned long cooldownStartMs = 0;
unsigned long lastWifiCheckMs = 0;

const char INDEX_HTML[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>SmartLock Control</title>
  <style>
    *{box-sizing:border-box;font-family:system-ui,-apple-system,sans-serif}
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;padding:16px}
    .card{width:100%;max-width:360px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:24px;box-shadow:0 12px 30px rgba(0,0,0,.35)}
    h1{margin:0 0 6px;font-size:1.35rem;text-align:center}
    .sub{margin:0 0 20px;font-size:.85rem;color:#94a3b8;text-align:center}
    input{width:100%;padding:14px;font-size:1.15rem;text-align:center;letter-spacing:4px;border-radius:10px;border:1px solid #475569;background:#0f172a;color:#f8fafc;margin-bottom:14px}
    button{width:100%;padding:14px;font-size:1.05rem;font-weight:600;border:none;border-radius:10px;background:#22c55e;color:#052e16;cursor:pointer;transition:opacity .15s}
    button:disabled{opacity:.5;cursor:not-allowed}
    .status{margin-top:16px;padding:10px 12px;border-radius:8px;font-size:.9rem;text-align:center;background:#0f172a;color:#cbd5e1;min-height:40px}
    .ok{color:#4ade80}.err{color:#f87171}
    .meta{margin-top:14px;font-size:.78rem;color:#64748b;text-align:center}
  </style>
</head>
<body>
  <div class="card">
    <h1>SmartLock Portal</h1>
    <p class="sub">Local Wi-Fi Door Controller</p>
    <input id="pin" type="password" inputmode="numeric" placeholder="Enter PIN" autocomplete="off">
    <button id="btn" onclick="unlock()">Unlock Door</button>
    <div id="msg" class="status">Ready</div>
    <div id="meta" class="meta">Checking link...</div>
  </div>
  <script>
    async function refreshStatus(){
      try{
        const r = await fetch('/api/status');
        const d = await r.json();
        document.getElementById('meta').textContent =
          'IP: ' + d.ip + ' | RSSI: ' + d.rssi + ' dBm | Uptime: ' + d.uptime_s + 's';
      }catch(e){
        document.getElementById('meta').textContent = 'Offline';
      }
    }
    async function unlock(){
      const btn = document.getElementById('btn');
      const msg = document.getElementById('msg');
      const pin = document.getElementById('pin').value.trim();
      if(!pin){ msg.className='status err'; msg.textContent='Enter PIN first'; return; }
      btn.disabled = true;
      msg.className = 'status';
      msg.textContent = 'Sending unlock request...';
      try{
        const r = await fetch('/api/unlock', {
          method: 'POST',
          headers: {'Content-Type': 'application/x-www-form-urlencoded'},
          body: 'pin=' + encodeURIComponent(pin)
        });
        const d = await r.json();
        msg.className = 'status ' + (d.ok ? 'ok' : 'err');
        msg.textContent = d.ok ? d.message : d.error;
      }catch(e){
        msg.className = 'status err';
        msg.textContent = 'Connection error';
      }finally{
        setTimeout(()=>{ btn.disabled = false; }, 1500);
      }
    }
    document.getElementById('pin').addEventListener('keydown', e=>{ if(e.key==='Enter') unlock(); });
    refreshStatus();
    setInterval(refreshStatus, 5000);
  </script>
</body>
</html>
)rawliteral";

void handleRoot() {
  server.send_P(200, "text/html", INDEX_HTML);
}

void handleStatus() {
  String json = "{";
  json += "\"online\":true,";
  json += "\"ip\":\"" + WiFi.localIP().toString() + "\",";
  json += "\"rssi\":" + String(WiFi.RSSI()) + ",";
  json += "\"uptime_s\":" + String(millis() / 1000) + ",";
  json += "\"busy\":" + String((pulseActive || inCooldown) ? "true" : "false");
  json += "}";
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", json);
}

void handleUnlock() {
  if (pulseActive || inCooldown) {
    server.send(429, "application/json", "{\"ok\":false,\"error\":\"Lock busy — wait 2 seconds\"}");
    return;
  }

  String providedPin = server.hasArg("pin") ? server.arg("pin") : "";
  if (providedPin != String(UNLOCK_PIN)) {
    Serial.println("Rejected unlock attempt: invalid PIN");
    server.send(403, "application/json", "{\"ok\":false,\"error\":\"Invalid PIN\"}");
    return;
  }

  digitalWrite(MOSFET_PIN, HIGH);
  pulseActive = true;
  pulseStartMs = millis();
  Serial.printf("UNLOCK TRIGGER ON (%lu ms) from %s\n",
                PULSE_MS, server.client().remoteIP().toString().c_str());

  server.send(200, "application/json", "{\"ok\":true,\"message\":\"Door unlocked (auto-relock active)\"}");
}

void setup() {
  // Guarantee MOSFET stays OFF immediately at boot
  digitalWrite(MOSFET_PIN, LOW);
  pinMode(MOSFET_PIN, OUTPUT);

  Serial.begin(115200);
  delay(1000);
  Serial.println("\n=== SmartLock_MB Web Portal Booting ===");

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);           // Keeps HTTP latency snappy on LAN
  WiFi.setAutoReconnect(true);
  WiFi.setHostname(MDNS_NAME);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  Serial.print("Connecting to Wi-Fi");
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) {
    delay(300);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("Connected! IP: http://%s/ | RSSI: %d dBm | MAC: %s\n",
                  WiFi.localIP().toString().c_str(), WiFi.RSSI(), WiFi.macAddress().c_str());
    if (MDNS.begin(MDNS_NAME)) {
      MDNS.addService("http", "tcp", 80);
      Serial.printf("mDNS active: http://%s.local/\n", MDNS_NAME);
    }
  } else {
    Serial.println("Initial Wi-Fi timeout — will keep retrying in background.");
  }

  server.on("/", HTTP_GET, handleRoot);
  server.on("/api/status", HTTP_GET, handleStatus);
  server.on("/api/unlock", HTTP_POST, handleUnlock);
  server.begin();
  Serial.println("HTTP server started on port 80.");
}

void loop() {
  unsigned long now = millis();

  // End unlock pulse cleanly without blocking HTTP
  if (pulseActive && (now - pulseStartMs >= PULSE_MS)) {
    digitalWrite(MOSFET_PIN, LOW);
    pulseActive = false;
    inCooldown = true;
    cooldownStartMs = now;
    Serial.println("UNLOCK TRIGGER OFF");
  }

  // Clear cooldown window
  if (inCooldown && (now - cooldownStartMs >= COOLDOWN_MS)) {
    inCooldown = false;
  }

  // Background Wi-Fi recovery if router reboots
  if (now - lastWifiCheckMs >= 10000) {
    lastWifiCheckMs = now;
    if (WiFi.status() != WL_CONNECTED) {
      Serial.println("Wi-Fi dropped — reconnecting...");
      WiFi.reconnect();
    }
  }

  server.handleClient();
}
