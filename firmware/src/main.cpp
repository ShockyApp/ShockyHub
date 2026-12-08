// Shocky ESP32 firmware: WebSocket in, CaiXianlin 433 MHz frames out.
//
// One generic build for everyone. Settings live in NVS and are set either over USB serial by the web UI,
// one JSON line per command, one JSON line per reply (log lines never start with '{'):
//   {"cmd":"info"}                       -> {"type":"info", fw, chip, mac, configured, ssid, host, port, tls, pin, wifi, ip, server, hotspot, pins, unsafe}
//   {"cmd":"scan"}                       -> {"type":"scan","networks":[{"ssid","rssi","secure"}]}
//   {"cmd":"set","ssid","pass","host","port","tls","token","pin","ap_pass"} -> {"type":"saved"}, then restarts
//   {"cmd":"forget"}                     -> {"type":"forgotten"}, then restarts unconfigured
//   anything invalid                     -> {"type":"error","error":"..."}
// or through the setup hotspot (Shocky-XXXX, a captive page at 10.1.1.1):
//   - unconfigured: the hotspot is always up and open
//   - configured: it comes up, WPA2 with ap_pass, after kHotspotAfterMs without Wi-Fi, and goes away once Wi-Fi is back
// The page takes Wi-Fi, server address, TX pin and an 8-character pairing code from the web app. After a restart the
// device joins Wi-Fi and trades the code at POST <server>/api/pair for its token and ap_pass.
//
// Server WebSocket, JSON text both ways:
//   in:  {"rf_id","type","intensity","duration_ms"} command · {"ping":n} · {"set_pin":n} · {"local_key":[32 bytes]}
//   out: {"pong":n} · {"info":{fw,chip,pin,pins,unsafe,ip}} on connect and after set_pin · {"log":"[12s] ..."} every log line
//        {"ran":[key id, shocker id, type, intensity, duration_ms]} a command that came in over the local network
// Apps on the same network can also send commands straight here over UDP, see "local control" below.
#include <Arduino.h>
#include <ArduinoJson.h>
#include <DNSServer.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <WebServer.h>
#include <WebSocketsClient.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <lwip/sockets.h>
#include <mbedtls/md.h>

#include "roots.h"

#define FW_VERSION "10"

// 1 tick = 1 us. {high us, 1, low us, 0}
static const rmt_data_t kPreamble = {1400, 1, 750, 0};
static const rmt_data_t kOne = {750, 1, 250, 0};
static const rmt_data_t kZero = {250, 1, 750, 0};
static const int32_t kTerminatorMs = 300;  // after a command ends, send "vibrate 0" this long so the collar stops
static const uint32_t kHotspotAfterMs = 5 * 60 * 1000;  // configured but without Wi-Fi this long -> setup hotspot
static const uint32_t kRetryEveryMs = 60 * 1000;        // while the hotspot is up, try the saved Wi-Fi this often
// Output pins that are safe on each chip: no flash, USB, UART0 or input-only pins, and no strapping pins except the ESP32's
// mostly harmless 5 and 15. GPIO 4 is in every list, so it stays the default.
// kFlash is the one thing "I know what I'm doing" can't pick: taking over a flash pin crashes the chip on every boot.
#if CONFIG_IDF_TARGET_ESP32S2
static const int kPins[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 33, 34, 35, 36, 37, 38, 39, 40};
static const int kFlash[] = {26, 32};  // first, last
#elif CONFIG_IDF_TARGET_ESP32S3
static const int kPins[] = {1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 38, 39, 40, 41, 42, 47};
static const int kFlash[] = {26, 32};
#elif CONFIG_IDF_TARGET_ESP32C3
static const int kPins[] = {0, 1, 3, 4, 5, 6, 7, 10};
static const int kFlash[] = {11, 17};
#else
static const int kPins[] = {4, 5, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 25, 26, 27, 32, 33};
static const int kFlash[] = {6, 11};
#endif

struct Command {
  bool active;
  uint16_t rfId;
  uint8_t type;  // 1 shock, 2 vibrate, 3 beep
  uint8_t intensity;
  uint32_t until;  // millis()
};

static Command cmds[8];  // one slot per shocker currently transmitting
static rmt_obj_t* rmt;
static int udp = -1;  // local control socket

struct ServerSocket : WebSocketsClient {
  // Sleep until the server or a local app sends something or ms pass, so commands still arrive at once without polling TLS
  void wait(uint32_t ms) {
    if (_client.tcp && _client.tcp->available() > 0) return;  // already decrypted or buffered: select() can't see it
    int fd = _client.tcp ? _client.tcp->fd() : -1;
    if (fd < 0) return delay(ms);
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(fd, &readable);
    if (udp >= 0) FD_SET(udp, &readable);
    timeval timeout = {0, suseconds_t(ms * 1000)};
    if (select(max(fd, udp) + 1, &readable, nullptr, nullptr, &timeout) < 0) delay(ms);
  }
};
static ServerSocket ws;
static Preferences prefs;
static DNSServer dns;
static WebServer web(80);
static bool configured = false, serverUp = false, tls = true, hotspot = false;
static String host, token, apPass, authHeader, line;
static uint16_t port = 443;
static uint8_t pin = 4;
static uint32_t lastWifi = 0, lastTry = 0;  // millis() Wi-Fi was last up / last retried from hotspot mode

static bool safePin(int p) {
  for (int k : kPins)
    if (k == p) return true;
  return false;
}

static bool validPin(int p) {  // any real output, safe or not; the UIs ask before offering the unsafe ones
  return p >= 0 && p < GPIO_NUM_MAX && GPIO_IS_VALID_OUTPUT_GPIO(p) && (p < kFlash[0] || p > kFlash[1]);
}

static void addPins(JsonObject o) {
  JsonArray pins = o["pins"].to<JsonArray>(), unsafe = o["unsafe"].to<JsonArray>();
  for (int p : kPins) pins.add(p);
  for (int p = 0; p < GPIO_NUM_MAX; p++)
    if (validPin(p) && !safePin(p)) unsafe.add(p);
}

// ---- log lines: always to USB serial; to the server's device log when connected, else kept (last kLogKeep) until it is ----

static const int kLogKeep = 20;
static String logKept[kLogKeep];
static int logFirst = 0, logCount = 0;

static void sendJson(JsonDocument& d) {
  String out;
  serializeJson(d, out);
  ws.sendTXT(out);
}

static void sendLog(const String& text) {
  JsonDocument d;
  d["log"] = text;
  sendJson(d);
}

static void logf(const char* fmt, ...) {
  char msg[200];
  va_list args;
  va_start(args, fmt);
  vsnprintf(msg, sizeof msg, fmt, args);
  va_end(args);
  String text = "[" + String(millis() / 1000) + "s] " + msg;  // uptime, so lines sent late still read in order
  Serial.println(text);  // never starts with '{', so the setup wizard skips it
  if (serverUp) return sendLog(text);
  logKept[(logFirst + logCount) % kLogKeep] = text;
  if (logCount < kLogKeep) logCount++;
  else logFirst = (logFirst + 1) % kLogKeep;  // full: drop the oldest
}

// What the dashboard needs to offer a TX pin picker
static void sendInfo() {
  JsonDocument d;
  JsonObject i = d["info"].to<JsonObject>();
  i["fw"] = FW_VERSION;
  i["chip"] = ESP.getChipModel();
  i["pin"] = pin;
  i["ip"] = WiFi.localIP().toString();
  addPins(i);
  sendJson(d);
}

static void setTxPin(int p) {
  if (!validPin(p)) return logf("tx pin %d rejected: not a usable output GPIO on this chip", p);
  if (p != pin) {
    rmtDeinit(rmt);
    pinMode(pin, OUTPUT);
    digitalWrite(pin, LOW);  // old pin idles low, so the transmitter on it stays quiet
    pin = p;
    rmt = rmtInit(pin, RMT_TX_MODE, RMT_MEM_64);
    rmtSetTick(rmt, 1000);  // ns per tick
    prefs.putUChar("pin", pin);  // last, so a pin that crashes the chip is forgotten by the restart
  }
  logf("tx pin is now GPIO %u", pin);
  sendInfo();
}

// Frame: preamble, [id:16][channel:4=0][type:4][intensity:8][sum8:8][000], MSB first
static void sendFrame(uint16_t id, uint8_t type, uint8_t intensity) {
  uint32_t payload = (uint32_t(id) << 16) | (uint32_t(type & 0xF) << 8) | intensity;
  uint8_t sum = uint8_t(payload) + uint8_t(payload >> 8) + uint8_t(payload >> 16) + uint8_t(payload >> 24);
  uint64_t bits = ((uint64_t(payload) << 8) | sum) << 3;
  rmt_data_t frame[44];
  frame[0] = kPreamble;
  for (int i = 0; i < 43; i++) frame[1 + i] = (bits >> (42 - i)) & 1 ? kOne : kZero;
  rmtWriteBlocking(rmt, frame, 44);
}

static void stopAll() {
  uint32_t now = millis();
  for (auto& c : cmds)
    if (c.active && int32_t(c.until - now) > 0) c.until = now;  // drops straight into the terminator phase
}

// False if 8 other shockers are already running. A new command for the same shocker replaces the running one.
static bool run(uint16_t id, uint8_t type, uint8_t intensity, uint32_t duration) {
  Command* slot = nullptr;
  for (auto& c : cmds)
    if (c.active && c.rfId == id) slot = &c;
  for (auto& c : cmds)
    if (!slot && !c.active) slot = &c;
  if (slot) *slot = {true, id, type, intensity, millis() + duration};
  return slot;
}

// ---- local control: signed UDP packets from apps on the same network, only while the server is connected ----
//
// The server gives us a fresh secret on every connection, and gives apps tickets: what their API key may do with one
// shocker, plus HMAC-SHA256(secret, ticket) as the key to sign with. So the key's limits hold here too, and there's
// nothing to store per app. Integers are big-endian.

static const uint16_t kLocalPort = 47832;
static const int32_t kLocalMaxAgeMs = 2000;  // a late shock is worse than none
enum { kPing = 0, kBeep = 3, kStop = 4 };   // 1-3 are the same as Command::type

struct __attribute__((packed)) Ticket {
  uint32_t keyId, shockerId;
  uint16_t rfId, maxDuration;
  uint8_t maxIntensity, types;  // types: bit n = type n allowed
};
struct __attribute__((packed)) Request {
  Ticket ticket;
  uint8_t type, intensity;
  uint16_t duration;
  uint32_t seq, at;  // at: our millis() when it was sent, worked out from an earlier reply
  uint8_t mac[16];
};
struct __attribute__((packed)) Reply {
  uint32_t seq, now;
  uint8_t refused;
  uint8_t mac[16];
};

static uint8_t localKey[32];
static bool localOn = false;

static void sign(const uint8_t* key, const void* data, size_t len, uint8_t* out) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32, (const uint8_t*)data, len, out);
}

// Runs a checked command once. A repeat of one that ran (its reply got lost) counts as done.
static bool runLocal(const Request& r, bool& isNew) {
  static uint8_t seen[16][sizeof r.mac];  // shortcut: 16 newer commands within 2 s make one replayable; a longer list fixes that
  static int next = 0;
  for (auto& s : seen)
    if (!memcmp(s, r.mac, sizeof s)) return true;
  int32_t age = millis() - ntohl(r.at);
  if (age < -kLocalMaxAgeMs || age > kLocalMaxAgeMs) return false;
  uint16_t rfId = ntohs(r.ticket.rfId), duration = ntohs(r.duration);
  if (r.type == kStop) return run(rfId, 2, 0, 300);
  if (r.type > kBeep || !(r.ticket.types >> r.type & 1) || r.intensity > r.ticket.maxIntensity ||
      duration < 300 || duration > min<uint16_t>(ntohs(r.ticket.maxDuration), 30000))
    return false;
  if (!run(rfId, r.type, r.type == kBeep ? 0 : min<uint8_t>(r.intensity, 99), duration)) return false;
  memcpy(seen[next], r.mac, sizeof r.mac);
  next = (next + 1) % 16;
  return isNew = true;
}

static void readLocal() {
  for (int i = 0; i < 8; i++) {  // a few at a time, so a flood of junk can't hold up a running command
    Request r;
    sockaddr_in from;
    socklen_t fromLen = sizeof from;
    int len = recvfrom(udp, &r, sizeof r, MSG_DONTWAIT, (sockaddr*)&from, &fromLen);
    if (len < 0) return;
    if (len != sizeof r || !localOn) continue;
    uint8_t key[32], mac[32], diff = 0;
    sign(localKey, &r.ticket, sizeof r.ticket, key);
    sign(key, &r, offsetof(Request, mac), mac);
    for (size_t b = 0; b < sizeof r.mac; b++) diff |= mac[b] ^ r.mac[b];
    if (diff) continue;

    bool isNew = false;
    Reply out;
    out.refused = r.type != kPing && !runLocal(r, isNew);
    out.seq = r.seq;
    out.now = htonl(millis());
    sign(key, &out, offsetof(Reply, mac), mac);
    memcpy(out.mac, mac, sizeof out.mac);
    sendto(udp, &out, sizeof out, MSG_DONTWAIT, (sockaddr*)&from, fromLen);
    if (!isNew) continue;  // stops aren't reported: the app sends those to the server too
    JsonDocument d;
    JsonArray ran = d["ran"].to<JsonArray>();
    ran.add(ntohl(r.ticket.keyId));
    ran.add(ntohl(r.ticket.shockerId));
    ran.add(r.type);
    ran.add(r.intensity);
    ran.add(ntohs(r.duration));
    sendJson(d);
    logf("local: rf %u type %u intensity %u for %ums", ntohs(r.ticket.rfId), r.type, r.intensity, ntohs(r.duration));
  }
}

static void startLocal() {
  udp = socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in any = {};
  any.sin_family = AF_INET;
  any.sin_port = htons(kLocalPort);
  if (udp < 0 || bind(udp, (sockaddr*)&any, sizeof any) < 0) logf("local control unavailable");
}

static void onMessage(uint8_t* data, size_t len) {
  JsonDocument doc;
  if (deserializeJson(doc, data, len)) return;
  if (!doc["ping"].isNull()) {  // server latency check: echo it straight back
    JsonDocument r;
    r["pong"] = doc["ping"];  // copied as-is, so the server gets its own number back
    String pong;
    serializeJson(r, pong);
    ws.sendTXT(pong);
    return;
  }
  if (!doc["set_pin"].isNull()) return setTxPin(doc["set_pin"] | -1);
  JsonArray key = doc["local_key"];
  if (key.size() == sizeof localKey) {
    int i = 0;
    for (JsonVariant b : key) localKey[i++] = b;
    localOn = true;
    return;
  }
  uint16_t id = doc["rf_id"];
  uint8_t type = doc["type"];
  uint8_t intensity = min<int>(doc["intensity"] | 0, 99);
  uint32_t duration = min<uint32_t>(doc["duration_ms"] | 0, 30000);
  if (type < 1 || type > 3 || !run(id, type, intensity, duration)) return;
  logf("rf %u type %u intensity %u for %ums", id, type, intensity, duration);
}

static void onEvent(WStype_t type, uint8_t* data, size_t len) {
  if (type == WStype_TEXT) onMessage(data, len);
  else if (type == WStype_CONNECTED) {
    serverUp = true;
    for (; logCount; logCount--, logFirst = (logFirst + 1) % kLogKeep) sendLog(logKept[logFirst]);  // what happened while offline
    logf("server connected, Wi-Fi signal %d dBm", WiFi.RSSI());
    sendInfo();
  } else if (type == WStype_DISCONNECTED) {
    bool was = serverUp;
    serverUp = localOn = false;
    if (was) logf("server disconnected");
    stopAll();  // never keep shocking without a link to the server
  }
}

// ---- settings, shared by the serial protocol and the hotspot page ----

// Validates and stores everything; returns an error, or nullptr once saved. Empty tok/ap keep the stored ones.
static const char* saveSettings(const String& ssid, const String& pass, const String& h, int p, bool t,
                                const String& tok, int txPin, const String& ap) {
  if (ssid.isEmpty() || ssid.length() > 32) return "Wi-Fi network missing or too long";
  if (pass.length() > 64) return "Wi-Fi password too long";
  if (h.isEmpty() || h.length() > 128 || tok.length() > 128) return "Server address missing or too long";
  if (p < 1 || p > 65535) return "Bad server port";
  if (!validPin(txPin)) return "pin is not a usable output GPIO";
  if (ap.length() && (ap.length() < 8 || ap.length() > 63)) return "hotspot password must be 8-63 characters";
  prefs.putString("ssid", ssid);
  prefs.putString("pass", pass);
  prefs.putString("host", h);
  prefs.putUShort("port", p);
  prefs.putBool("tls", t);
  if (tok.length()) prefs.putString("token", tok);
  prefs.putUChar("pin", txPin);
  if (ap.length()) prefs.putString("appass", ap);
  return nullptr;
}

// "shocks.example.com", "host:8443", "https://host", "ws://192.168.1.5:8000" -> host, port, tls (TLS unless http/ws)
static bool parseServer(String s, String& h, int& p, bool& t) {
  s.trim();
  t = true;
  int i = s.indexOf("://");
  if (i >= 0) {
    String scheme = s.substring(0, i);
    scheme.toLowerCase();
    if (scheme == "http" || scheme == "ws") t = false;
    else if (scheme != "https" && scheme != "wss") return false;
    s = s.substring(i + 3);
  }
  if (s.indexOf('/') >= 0) s = s.substring(0, s.indexOf('/'));
  int colon = s.lastIndexOf(':');
  h = colon < 0 ? s : s.substring(0, colon);
  p = colon < 0 ? (t ? 443 : 80) : s.substring(colon + 1).toInt();
  return h.length() && p > 0 && p < 65536;
}

static String serverText() {  // the stored server, the way a person would type it
  bool usual = port == (tls ? 443 : 80);
  return String(tls ? "https://" : "http://") + host + (usual ? "" : ":" + String(port));
}

static void restartSoon() {
  Serial.flush();
  delay(500);  // let the reply (serial or HTTP) get out first
  ESP.restart();
}

// ---- USB serial setup protocol ----

static void reply(JsonDocument& doc) {
  serializeJson(doc, Serial);
  Serial.println();
}

static void replyType(const char* type, const char* error = nullptr) {
  JsonDocument d;
  d["type"] = type;
  if (error) d["error"] = error;
  reply(d);
}

static void cmdInfo() {
  JsonDocument d;
  d["type"] = "info";
  d["fw"] = FW_VERSION;
  d["chip"] = ESP.getChipModel();
  d["mac"] = WiFi.macAddress();
  d["configured"] = configured;
  if (configured) {
    d["ssid"] = prefs.getString("ssid");
    d["host"] = host;
    d["port"] = port;
    d["tls"] = tls;
    d["pin"] = pin;
  }
  d["wifi"] = WiFi.status() == WL_CONNECTED;
  d["ip"] = WiFi.localIP().toString();
  d["server"] = serverUp;
  d["hotspot"] = hotspot;
  addPins(d.as<JsonObject>());
  reply(d);
}

static void cmdScan() {
  int n = WiFi.scanNetworks();
  if (n < 0) {  // a pending connect attempt can block the scan
    WiFi.disconnect();
    n = WiFi.scanNetworks();
  }
  JsonDocument d;
  d["type"] = "scan";
  JsonArray nets = d["networks"].to<JsonArray>();
  for (int i = 0; i < n && nets.size() < 30; i++) {
    String ssid = WiFi.SSID(i);
    bool seen = ssid.isEmpty();  // skip hidden networks and repeats of the same name (mesh/extenders)
    for (JsonObject o : nets) seen |= o["ssid"] == ssid;
    if (seen) continue;
    JsonObject o = nets.add<JsonObject>();
    o["ssid"] = ssid;
    o["rssi"] = WiFi.RSSI(i);
    o["secure"] = WiFi.encryptionType(i) != WIFI_AUTH_OPEN;
  }
  WiFi.scanDelete();
  if (configured) WiFi.begin();  // resume connecting with the saved network
  reply(d);
}

static void cmdSet(JsonDocument& doc) {
  if (!(doc["token"] | "")[0]) return replyType("error", "token is required");
  const char* err = saveSettings(doc["ssid"] | "", doc["pass"] | "", doc["host"] | "", doc["port"] | 443,
                                 doc["tls"] | true, doc["token"] | "", doc["pin"] | 4, doc["ap_pass"] | "");
  if (err) return replyType("error", err);
  replyType("saved");
  restartSoon();
}

static void handleLine(const String& text) {
  JsonDocument doc;
  if (deserializeJson(doc, text)) return replyType("error", "not JSON");
  String cmd = doc["cmd"] | "";
  if (cmd == "info") cmdInfo();
  else if (cmd == "scan") cmdScan();
  else if (cmd == "set") cmdSet(doc);
  else if (cmd == "forget") {
    prefs.clear();
    replyType("forgotten");
    restartSoon();
  } else replyType("error", "unknown cmd");
}

static void readSerial() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n') {
      if (line.length()) handleLine(line);
      line = "";
    } else if (c != '\r' && line.length() < 1024) line += c;
  }
}

// ---- setup hotspot with a captive page ----

static String esc(String s) {  // network names come from anyone nearby
  s.replace("&", "&amp;");
  s.replace("<", "&lt;");
  s.replace(">", "&gt;");
  s.replace("\"", "&quot;");
  s.replace("'", "&#39;");
  return s;
}

static String hotspotName() {
  String mac = WiFi.macAddress();
  mac.replace(":", "");
  return "Shocky-" + mac.substring(8);
}

static const char kHead[] PROGMEM = R"(<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Shocky setup</title><style>
body{font:16px system-ui,sans-serif;background:#141415;color:#ededed;max-width:420px;margin:24px auto;padding:0 16px}
h1{font-size:20px}label{display:block;margin:14px 0 4px;color:#a1a1a6;font-size:14px}p{color:#a1a1a6;font-size:14px}
input,select,button{width:100%;box-sizing:border-box;font:inherit;padding:10px;border-radius:8px;border:1px solid #3a3a3d;background:#19191b;color:#ededed}
button{margin-top:20px;background:#f0a83c;color:#141415;border:0;font-weight:600}.err{color:#ff6b6b}
</style></head><body><h1>Shocky setup</h1>)";

static void page(const String& body) { web.send(200, "text/html", String(FPSTR(kHead)) + body + "</body></html>"); }

static String formValue(const char* name, const String& fallback) {  // keep what was typed when the form comes back with an error
  return web.hasArg(name) ? web.arg(name) : fallback;
}

static void pageForm(const String& error = "") {
  int n = WiFi.scanNetworks();
  String nets;
  for (int i = 0; i < n; i++)
    if (WiFi.SSID(i).length()) nets += "<option value=\"" + esc(WiFi.SSID(i)) + "\">";
  WiFi.scanDelete();
  int txPin = formValue("pin", String(pin)).toInt();
  String pins, unsafe;
  for (int p = 0; p < GPIO_NUM_MAX; p++)
    if (validPin(p)) (safePin(p) ? pins : unsafe) += "<option" + String(p == txPin ? " selected" : "") + ">" + p + "</option>";
  bool expert = validPin(txPin) && !safePin(txPin);
  String b, pairErr = prefs.getString("pairerr");
  if (error.length()) b += "<p class=err>" + esc(error) + "</p>";
  else if (pairErr.length()) b += "<p class=err>" + esc(pairErr) + "</p>";
  b += configured ? "<p>Can't reach the saved Wi-Fi <b>" + esc(prefs.getString("ssid")) + "</b>. Pick a network to use instead. "
                    "This hotspot turns off by itself once that Wi-Fi is back.</p>"
                  : String("<p>On the device's card in the Shocky web app, open <b>Set up over Wi-Fi hotspot</b> to get a pairing code.</p>");
  b += "<form method=post action=/save><label>Wi-Fi network (2.4 GHz)</label><input name=ssid list=nets required maxlength=32 value=\"" +
       esc(formValue("ssid", prefs.getString("ssid"))) + "\"><datalist id=nets>" + nets + "</datalist>"
       "<label>Wi-Fi password</label><input name=pass type=password maxlength=64>"
       "<label>Server</label><input name=server required autocapitalize=off autocorrect=off placeholder=\"shocks.example.com\" value=\"" +
       esc(formValue("server", host.length() ? serverText() : String())) + "\">"
       "<label>Pairing code</label><input name=code autocomplete=off autocapitalize=characters maxlength=12 " +
       String(configured ? "placeholder=\"Leave empty to keep the current pairing\"" : "required placeholder=\"ABCD-EFGH\"") + ">"
       "<label>TX pin (GPIO wired to the transmitter's DATA)</label><select name=pin id=tx>" + pins +
       "<optgroup id=more label=\"Not recommended\"" + (expert ? "" : " disabled") + ">" + unsafe + "</optgroup></select>"
       "<label><input type=checkbox style=\"width:auto\" onchange=\"more.disabled=!this.checked;if(!this.checked)tx.value=4\"" +
       (expert ? " checked" : "") + "> I know what I'm doing: allow pins that can stop the ESP32 starting or cut off USB</label>"
       "<button>Save and restart</button></form>";
  page(b);
}

static void pageSave() {
  String ssid = web.arg("ssid"), code;
  ssid.trim();
  for (char c : web.arg("code"))  // ABCD-EFGH, abcd efgh -> ABCDEFGH
    if (isalnum(c)) code += char(toupper(c));
  String h;
  int p;
  bool t;
  if (!parseServer(web.arg("server"), h, p, t)) return pageForm("Enter the server address, like shocks.example.com");
  if (code.length() && code.length() != 8) return pageForm("The pairing code has 8 characters, like ABCD-EFGH");
  if (!code.length() && !configured) return pageForm("Enter the pairing code from the web app");
  if (const char* err = saveSettings(ssid, web.arg("pass"), h, p, t, "", formValue("pin", String(pin)).toInt(), "")) return pageForm(err);
  if (code.length()) prefs.putString("paircode", code);
  prefs.remove("pairerr");
  page("<p>Saved. The device is restarting, joining <b>" + esc(ssid) + "</b>" +
       (code.length() ? " and pairing with " + esc(h) : String()) +
       ". This hotspot goes away; check the web app to see it come online. If something is wrong, the hotspot comes back with the reason.</p>");
  restartSoon();
}

// Join Wi-Fi and trade the pairing code for a token. Restarts on success; on failure leaves the reason for the hotspot page.
static void pair() {
  String code = prefs.getString("paircode");
  prefs.remove("paircode");  // one try per save, so a bad code can't loop
  String ssid = prefs.getString("ssid");
  logf("pairing: joining %s", ssid.c_str());
  WiFi.begin(ssid.c_str(), prefs.getString("pass").c_str());
  for (int i = 0; i < 60 && WiFi.status() != WL_CONNECTED; i++) delay(500);
  if (WiFi.status() != WL_CONNECTED) {
    prefs.putString("pairerr", "Couldn't join the Wi-Fi " + ssid + ". Check the password, and that it's a 2.4 GHz network.");
    WiFi.disconnect();
    return;
  }
  WiFiClientSecure secure;
  WiFiClient plain;
  HTTPClient http;
  String url = String(tls ? "https://" : "http://") + host + ":" + port + "/api/pair";
  if (tls) {
    secure.setCACert(kRootCAs);
    http.begin(secure, url);
  } else http.begin(plain, url);
  http.addHeader("Content-Type", "application/json");
  int status = http.POST("{\"code\":\"" + code + "\"}");  // code is [A-Z0-9] only
  JsonDocument d;
  bool ok = status == 200 && !deserializeJson(d, http.getString()) && (d["token"] | "")[0];
  http.end();
  logf("pairing: %s -> HTTP %d", url.c_str(), status);
  if (ok) {
    prefs.putString("token", d["token"] | "");
    prefs.putString("appass", d["hotspot_pass"] | "");
    prefs.remove("pairerr");
    restartSoon();
  }
  prefs.putString("pairerr", status == 404 ? String("That pairing code is wrong or has expired. Make a new one in the web app.")
                             : status == 429 ? String("Too many pairing attempts. Wait an hour and try again.")
                             : status < 0    ? "Couldn't reach the server " + serverText() + ". Check the address."
                                             : "The server " + serverText() + " answered HTTP " + status + ". Is that the right address?");
  WiFi.disconnect();
}

static void startHotspot() {
  hotspot = true;
  lastTry = millis();  // first retry a full interval from now
  WiFi.mode(WIFI_AP_STA);  // STA stays on, for scans and for retrying the saved network
  WiFi.softAPConfig(IPAddress(10, 1, 1, 1), IPAddress(10, 1, 1, 1), IPAddress(255, 255, 255, 0));  // easy to type
  WiFi.setAutoReconnect(false);  // its constant retries hop channels and drop phones off the hotspot; loop() retries instead
  WiFi.softAP(hotspotName().c_str(), configured ? apPass.c_str() : nullptr);
  dns.start(53, "*", WiFi.softAPIP());  // every name resolves to us, so phones pop the setup page up
  web.begin();
  logf("setup hotspot %s up, open http://%s", hotspotName().c_str(), WiFi.softAPIP().toString().c_str());
}

static void stopHotspot() {
  hotspot = false;
  web.stop();
  dns.stop();
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  logf("Wi-Fi back, setup hotspot off");
}

// Configured: hotspot after kHotspotAfterMs offline, retry the saved Wi-Fi every kRetryEveryMs, drop the hotspot once it's back
static void watchWifi() {
  uint32_t now = millis();
  static bool wasUp = false;
  bool up = WiFi.status() == WL_CONNECTED;
  if (up != wasUp) {
    wasUp = up;
    if (up) logf("Wi-Fi connected to %s, signal %d dBm, IP %s", WiFi.SSID().c_str(), WiFi.RSSI(), WiFi.localIP().toString().c_str());
    else logf("Wi-Fi lost (status %d), retrying", WiFi.status());
  }
  if (up) {
    lastWifi = now;
    if (hotspot) stopHotspot();
  } else if (!hotspot) {
    if (now - lastWifi > kHotspotAfterMs && apPass.length()) startHotspot();  // no apPass = set up before v4: never open
  } else if (now - lastTry > kRetryEveryMs && WiFi.softAPgetStationNum() == 0) {  // don't knock a phone off mid-setup
    lastTry = now;
    WiFi.begin(prefs.getString("ssid").c_str(), prefs.getString("pass").c_str());
  }
}

// The core formats TLS error text only for debug logs this build leaves out; an empty stub drops 15 KB of strings.
extern "C" void mbedtls_strerror(int, char* buf, size_t len) {
  if (len) *buf = 0;
}

void setup() {
  Serial.setRxBufferSize(1024);
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);  // also needed unconfigured, for scans
  prefs.begin("shock");
  web.on("/", HTTP_GET, [] { pageForm(); });
  web.on("/save", HTTP_POST, pageSave);
  web.onNotFound([] {  // captive portal checks (generate_204, hotspot-detect...) land here
    web.sendHeader("Location", "http://" + WiFi.softAPIP().toString() + "/");
    web.send(302);
  });
  pin = prefs.getUChar("pin", 4);
  host = prefs.getString("host");  // loaded even when not set up, so the hotspot page can show it again
  port = prefs.getUShort("port", 443);
  tls = prefs.getBool("tls", true);
  if (prefs.getString("paircode").length()) pair();  // restarts once paired
  token = prefs.getString("token");
  if (token.isEmpty()) {
    logf("not set up yet: use the Shocky web app, over USB or the setup hotspot");
    startHotspot();
    return;
  }
  configured = true;
  apPass = prefs.getString("appass");

  rmt = rmtInit(pin, RMT_TX_MODE, RMT_MEM_64);
  rmtSetTick(rmt, 1000);  // ns per tick

  WiFi.setSleep(false);  // modem sleep adds latency to incoming commands
  WiFi.begin(prefs.getString("ssid").c_str(), prefs.getString("pass").c_str());  // the core auto-reconnects on drop

  startLocal();
  authHeader = "Authorization: Bearer " + token;
  if (tls) ws.beginSslWithCA(host.c_str(), port, "/ws/device", kRootCAs);  // verifies the server cert against roots.h
  else ws.begin(host.c_str(), port, "/ws/device");
  ws.setExtraHeaders(authHeader.c_str());
  ws.onEvent(onEvent);
  ws.setReconnectInterval(5000);
  ws.enableHeartbeat(10000, 3000, 2);  // detect a dead link within ~16s
  logf("configured: %s://%s:%u, tx pin %u%s", tls ? "wss" : "ws", host.c_str(), port, pin,
                apPass.length() ? "" : ", no hotspot password (set up again to enable the fallback hotspot)");
}

// Chip temperature into the device log every 10 minutes. The classic ESP32's sensor is rough (and absent on some
// revisions, reading a constant ~53 C); the S2/S3/C3 sensors are fine for spotting a board running hot.
static void logTemperature() {
  static uint32_t last = 0;
  static bool first = true;
  if (!first && millis() - last < 10 * 60 * 1000) return;
  first = false;
  last = millis();
  logf("chip temperature %.0f C", temperatureRead());
}

void loop() {
  readSerial();
  if (hotspot) {
    dns.processNextRequest();
    web.handleClient();
  }
  bool sending = false;
  if (configured) {
    watchWifi();
    ws.loop();
    readLocal();
    if (serverUp) logTemperature();
    uint32_t now = millis();
    for (auto& c : cmds) {
      if (!c.active) continue;
      sending = true;
      int32_t left = int32_t(c.until - now);
      if (left > 0) sendFrame(c.rfId, c.type, c.intensity);
      else if (left > -kTerminatorMs) sendFrame(c.rfId, 2, 0);
      else c.active = false;
    }
  }
  // Idle: let the CPU rest. 50 ms is short enough that USB serial (1024-byte buffer, 89 ms at 115200) can't overflow.
  if (!sending) ws.wait(hotspot ? 10 : 50);
}
