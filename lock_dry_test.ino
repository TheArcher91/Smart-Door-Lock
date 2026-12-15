const int MOSFET_PIN = 4; // GPIO4 -> R1 (330 ohm) -> Q1 (AO3400A) Gate

void setup() {
  pinMode(MOSFET_PIN, OUTPUT);
  digitalWrite(MOSFET_PIN, LOW);
  Serial.begin(115200);
  delay(1500);
  Serial.println("SmartLock_MB runtime active");
}

void loop() {
  digitalWrite(MOSFET_PIN, LOW);
  Serial.println("MOSFET_GATE (GPIO4) = LOW (OFF)");
  delay(5000);

  digitalWrite(MOSFET_PIN, HIGH);
  Serial.println("MOSFET_GATE (GPIO4) = HIGH (ON)");
  delay(5000);
}