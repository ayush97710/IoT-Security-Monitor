/*
 * ESP32 + MFRC522 RFID Reader -> IoT Guard SOC Live Telemetry Client
 *
 * Wiring (MFRC522 -> ESP32):
 *   SDA (SS) -> GPIO 5
 *   SCK      -> GPIO 18
 *   MOSI     -> GPIO 23
 *   MISO     -> GPIO 19
 *   IRQ      -> Not connected
 *   GND      -> GND
 *   RST      -> GPIO 22
 *   3.3V     -> 3.3V  (IMPORTANT: Never connect MFRC522 to 5V!)
 *
 * Required Arduino Libraries:
 *   - MFRC522 by GithubCommunity (install via Arduino Library Manager)
 *   - Built-in ESP32 libraries: WiFi, HTTPClient
 */

#include <WiFi.h>
#include <HTTPClient.h>
#include <SPI.h>
#include <MFRC522.h>

// 1. Update with your Wi-Fi credentials (same network as your PC)
const char* WIFI_SSID = "YOUR_WIFI_NAME";
const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

// 2. Update with your PC's LAN IP shown on the Monitoring page
const char* SERVER_URL = "http://192.168.1.100:5000/api/ingest";

// 3. Device Identity
const char* DEVICE_ID   = "ESP32-RFID-01";
const char* DEVICE_NAME = "Main Gate ESP32 RFID Reader";
const char* DEVICE_TYPE = "RFID Reader";

// 4. Add your authorized RFID Card UID(s) in uppercase hex without spaces
const char* AUTHORIZED_UIDS[] = {
  "A1B2C3D4",
  "11223344"
};
const int AUTHORIZED_COUNT = sizeof(AUTHORIZED_UIDS) / sizeof(AUTHORIZED_UIDS[0]);

#define SS_PIN  5
#define RST_PIN 22

MFRC522 mfrc522(SS_PIN, RST_PIN);
unsigned long lastHeartbeatMs = 0;
const unsigned long HEARTBEAT_INTERVAL_MS = 15000;

String getUidHex() {
  String uid = "";
  for (byte i = 0; i < mfrc522.uid.size; i++) {
    if (mfrc522.uid.uidByte[i] < 0x10) uid += "0";
    uid += String(mfrc522.uid.uidByte[i], HEX);
  }
  uid.toUpperCase();
  return uid;
}

bool isAuthorizedUid(const String& uid) {
  for (int i = 0; i < AUTHORIZED_COUNT; i++) {
    if (uid == AUTHORIZED_UIDS[i]) return true;
  }
  return false;
}

void sendTelemetry(const String& status, const String& description, int packets, int bytesTx) {
  if (WiFi.status() != WL_CONNECTED) return;

  HTTPClient http;
  http.begin(SERVER_URL);
  http.addHeader("Content-Type", "application/json");

  String ipAddr = WiFi.localIP().toString();
  String payload = "{";
  payload += "\"device_id\":\"" + String(DEVICE_ID) + "\",";
  payload += "\"device_name\":\"" + String(DEVICE_NAME) + "\",";
  payload += "\"ip_address\":\"" + ipAddr + "\",";
  payload += "\"device_type\":\"" + String(DEVICE_TYPE) + "\",";
  payload += "\"connection_type\":\"HTTP\",";
  payload += "\"activity_status\":\"" + status + "\",";
  payload += "\"event_description\":\"" + description + "\",";
  payload += "\"packet_count\":" + String(packets) + ",";
  payload += "\"bytes_transferred\":" + String(bytesTx);
  payload += "}";

  int httpCode = http.POST(payload);
  Serial.printf("[INGEST] HTTP %d -> %s (%s)\n", httpCode, status.c_str(), description.c_str());
  http.end();
}

void setup() {
  Serial.begin(115200);
  SPI.begin();
  mfrc522.PCD_Init();

  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Connecting to Wi-Fi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nConnected! ESP32 IP: " + WiFi.localIP().toString());
  sendTelemetry("ONLINE", "ESP32 RFID reader connected to Wi-Fi", 2, 180);
}

void loop() {
  unsigned long now = millis();

  // Periodic health heartbeat
  if (now - lastHeartbeatMs >= HEARTBEAT_INTERVAL_MS) {
    lastHeartbeatMs = now;
    sendTelemetry("NORMAL", "ESP32 RFID reader alive heartbeat", 2, 220);
  }

  // Check for new RFID card tap
  if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) {
    delay(80);
    return;
  }

  String uid = getUidHex();
  if (isAuthorizedUid(uid)) {
    sendTelemetry("NORMAL", "Authorized RFID badge scanned: UID " + uid, 4, 340);
  } else {
    // Unauthorized card taps log as FAILED so repeated taps trigger security alerts
    sendTelemetry("FAILED", "Unauthorized RFID access attempt: UID " + uid, 10, 1250);
  }

  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();
  delay(800);
}
