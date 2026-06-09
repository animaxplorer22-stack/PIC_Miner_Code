/*
  ESP8266 DUCO Master - Controls PIC16F1827 slaves via I2C
  Based on DuinoI2C_ESP project [citation:4]
  Supports up to 20 slaves
*/

#include <ESP8266WiFi.h>
#include <Wire.h>

// ========== CHANGE THESE 3 LINES ==========
const char* ssid = "YOUR_WIFI";
const char* password = "YOUR_PASS";
const char* duco_user = "YOUR_USERNAME";
// ===========================================

const char* server = "server.duinocoin.com";
const int port = 2811;

WiFiClient client;

// I2C Settings
#define I2C_SDA 4  // D2
#define I2C_SCL 5  // D1
#define I2C_CLOCK 100000

// Slave addresses (PIC16F1827 uses 0x08, 0x09, etc.)
uint8_t slave_addrs[] = {0x08};  // Add more for multiple slaves
uint8_t num_slaves = 1;

struct Worker {
  uint32_t nonce;
  uint32_t total_hashes;
  bool has_job;
  String last_hash;
  String target_hash;
  int difficulty;
};

Worker workers[20];

void setup() {
  Serial.begin(115200);
  delay(1000);
  
  Serial.println("\nESP8266 DUCO Master Starting...");
  
  Wire.begin(I2C_SDA, I2C_SCL);
  Wire.setClock(I2C_CLOCK);
  
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nWiFi connected!");
  
  getJob();
  
  // Initialize workers
  for (int i = 0; i < num_slaves; i++) {
    workers[i].has_job = false;
  }
}

String getJob() {
  if (!client.connect(server, port)) {
    Serial.println("Connection failed");
    return "";
  }
  
  client.print("JOB," + String(duco_user) + ",\n");
  
  unsigned long start = millis();
  while (!client.available() && millis() - start < 8000) {
    delay(10);
  }
  
  if (client.available()) {
    String resp = client.readStringUntil('\n');
    resp.trim();
    client.stop();
    return resp;
  }
  
  client.stop();
  return "";
}

void sendJobToSlave(uint8_t addr, String job_data) {
  Wire.beginTransmission(addr);
  Wire.write("JOB,");
  for (int i = 0; i < job_data.length(); i++) {
    Wire.write(job_data[i]);
  }
  Wire.endTransmission();
}

uint32_t readNonceFromSlave(uint8_t addr) {
  uint32_t nonce = 0;
  Wire.requestFrom(addr, 8);
  if (Wire.available() >= 8) {
    nonce |= (uint32_t)Wire.read() << 24;
    nonce |= (uint32_t)Wire.read() << 16;
    nonce |= (uint32_t)Wire.read() << 8;
    nonce |= Wire.read();
    
    // Read hashes (for stats)
    Wire.read(); Wire.read(); Wire.read(); Wire.read();
  }
  return nonce;
}

bool submitShare(uint32_t nonce) {
  if (!client.connect(server, port)) return false;
  
  client.print(String(nonce) + ",0,ESP_Master,DUCO_Master\n");
  
  unsigned long start = millis();
  while (!client.available() && millis() - start < 10000) delay(10);
  
  if (client.available()) {
    String resp = client.readStringUntil('\n');
    resp.trim();
    client.stop();
    return resp.startsWith("GOOD");
  }
  
  client.stop();
  return false;
}

void loop() {
  static unsigned long lastJob = 0;
  static int worker_idx = 0;
  
  // Get new job every 30 seconds or when needed
  if (millis() - lastJob > 30000) {
    String job = getJob();
    if (job.length() > 0) {
      int first = job.indexOf(',');
      int second = job.indexOf(',', first + 1);
      
      if (first > 0 && second > 0) {
        String last_hash = job.substring(0, first);
        String target = job.substring(first + 1, second);
        int diff = job.substring(second + 1).toInt();
        
        // Distribute job to all slaves
        for (int i = 0; i < num_slaves; i++) {
          sendJobToSlave(slave_addrs[i], job);
          workers[i].has_job = true;
          workers[i].last_hash = last_hash;
          workers[i].target_hash = target;
          workers[i].difficulty = diff;
        }
        lastJob = millis();
        Serial.println("Job sent to all workers");
      }
    }
  }
  
  // Check each worker for results
  for (int i = 0; i < num_slaves; i++) {
    uint32_t nonce = readNonceFromSlave(slave_addrs[i]);
    if (nonce != 0) {
      Serial.printf("Worker %d found nonce: %lu\n", i, nonce);
      if (submitShare(nonce)) {
        Serial.println("Share ACCEPTED!");
      } else {
        Serial.println("Share REJECTED");
      }
      workers[i].has_job = false;
    }
  }
  
  delay(10);
}
