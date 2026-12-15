const int MOSFET_PIN = 4;            // GPIO4 -> R1 (330 ohm) -> Q1 (AO3400A) Gate
const unsigned long PULSE_MS = 500;  // Momentary 0.5 s unlock trigger for intelligent lock PCB

void setup() {
  pinMode(MOSFET_PIN, OUTPUT);
  digitalWrite(MOSFET_PIN, LOW);     // Keep Q1 OFF at boot
  Serial.begin(115200);
  delay(1500);
  Serial.println("SmartLock_MB booted - trigger OFF. Type 'u' + Enter to pulse 500 ms.");
}

void loop() {
  if (Serial.available() > 0) {
    char cmd = Serial.read();
    if (cmd == 'u' || cmd == 'U') {
      Serial.println("UNLOCK TRIGGER ON (500 ms)");
      digitalWrite(MOSFET_PIN, HIGH);
      delay(PULSE_MS);
      digitalWrite(MOSFET_PIN, LOW);
      Serial.println("UNLOCK TRIGGER OFF");
      delay(1500);                   // Cooldown while internal motor finishes cycle
    }
  }
}
