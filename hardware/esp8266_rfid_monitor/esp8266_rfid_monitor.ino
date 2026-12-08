/*
 * NodeMCU ESP8266 (CP2102) + RFID-RC522 -> IoT Guard SOC Live Telemetry Client
 *
 * Wiring (RFID-RC522 -> NodeMCU ESP8266):
 *   3.3V -> 3V3   (NEVER connect to 5V / Vin!)
 *   GND  -> GND
 *   RST  -> D1    (GPIO 5)
 *   SDA  -> D2    (GPIO 4)
 *   SCK  -> D5    (GPIO 14)
 *   MISO -> D6    (GPIO 12)
 *   MOSI -> D7    (GPIO 13)
 *   IRQ  -> Not connected
 *
 * Arduino IDE Setup:
 *   1. Board Manager: Install "esp8266" by ESP8266 Community
 *      Additional Boards URL: https://arduino.esp8266.com/stable/package_esp8266com_index.json
 *   2. Select Board: "NodeMCU 1.0 (ESP-12E Module)"
 *   3. Library Manager: Install "MFRC522" by GithubCommunity
 */

#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <SPI.h>
#include <MFRC522.h>

// 1. Apna Wi-Fi / Mobile Hotspot naam aur password dalein (same network jo PC par hai)
const char* WIFI_SSID = "YOUR_WIFI_NAME";
const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

// 2. Apne PC ka LAN IP dalein (App ke Network Monitoring page par dikhega)
const char* SERVER_URL = "http://192.168.31.94:5000/api/ingest";

// 3. Device Identity
const char* DEVICE_ID   = "ESP8266-RFID-01";
const char* DEVICE_NAME = "NodeMCU RFID Security Reader";
const char* DEVICE_TYPE = "RFID Reader";

// 4. Apne Authorized RFID Card UID(s) uppercase hex mein dalein (Serial Monitor se UID dekh sakte hain)
const char* AUTHORIZED_UIDS[] = {
  "A1B2C3D4",
  "11223344"
};
const int AUTHORIZED_COUNT = sizeof(AUTHORIZED_UIDS) / sizeof(AUTHORIZED_UIDS[0]);

#define SS_PIN  D2
#define RST_PIN D1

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
  // USB Serial par bhi print karega (debugging & USB bridge ke liye)
  Serial.println("EVENT|" + status + "|" + description + "|" + String(packets) + "|" + String(bytesTx));

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WIFI] Not connected, skipping HTTP POST.");
    return;
  }

  WiFiClient client;
  HTTPClient http;
  http.begin(client, SERVER_URL);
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
  delay(200);
  SPI.begin();
  mfrc522.PCD_Init();
  Serial.println("\n[BOOT] RFID-RC522 initialized on NodeMCU ESP8266.");
  mfrc522.PCD_DumpVersionToSerial();

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("[WIFI] Connecting");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\n[WIFI] Connected! NodeMCU IP: " + WiFi.localIP().toString());
  sendTelemetry("ONLINE", "NodeMCU ESP8266 RFID reader connected to Wi-Fi", 2, 180);
}

void loop() {
  unsigned long now = millis();

  if (now - lastHeartbeatMs >= HEARTBEAT_INTERVAL_MS) {
    lastHeartbeatMs = now;
    sendTelemetry("NORMAL", "NodeMCU RFID reader alive heartbeat", 2, 220);
  }

  if (!mfrc522.PICC_IsNewCardPresent() || !mfrc522.PICC_ReadCardSerial()) {
    delay(80);
    return;
  }

  String uid = getUidHex();
  Serial.println("[RFID] Scanned Card UID: " + uid);

  if (isAuthorizedUid(uid)) {
    sendTelemetry("NORMAL", "Authorized RFID badge scanned: UID " + uid, 4, 340);
  } else {
    sendTelemetry("FAILED", "Unauthorized RFID access attempt: UID " + uid, 10, 1250);
  }

  mfrc522.PICC_HaltA();
  mfrc522.PCD_StopCrypto1();
  delay(900);
}
