// Device setup over USB (Web Serial): flash with ESP Web Tools, then talk to the firmware's JSON-line protocol.

class SerialLink {
  // flashed: the port that was just flashed. The board is restarting, so it may take a few tries to open.
  static async open(flashed) {
    const only = async () => { const granted = await navigator.serial.getPorts(); return granted.length === 1 ? granted[0] : null; };
    let port = flashed ?? (await only()) ?? (await navigator.serial.requestPort());
    for (let tries = flashed ? 10 : 0; ; tries--) {
      try { await port.open({ baudRate: 115200 }); break; } catch (err) { if (!tries) throw err; }
      await new Promise((r) => setTimeout(r, 500));
      port = (await only()) ?? port;  // native USB boards can come back as a new port
    }
    const link = new SerialLink(port);
    await port.setSignals({ dataTerminalReady: false, requestToSend: false });  // release EN/IO0 so the board runs normally
    link.loop();
    return link;
  }

  constructor(port) { this.port = port; this.listeners = new Set(); }

  async loop() {
    const dec = new TextDecoder();
    let buf = "";
    this.reader = this.port.readable.getReader();
    try {
      for (;;) {
        const { value, done } = await this.reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i).trim();
          buf = buf.slice(i + 1);
          if (!line.startsWith("{")) continue;  // boot noise and log lines
          try { const msg = JSON.parse(line); this.listeners.forEach((f) => f(msg)); } catch {}
        }
      }
    } catch {} finally { this.reader.releaseLock(); }
  }

  async send(cmd, timeout = 3000) {
    const want = { info: "info", scan: "scan", set: "saved", forget: "forgotten" }[cmd.cmd];
    const reply = new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.listeners.delete(on); reject(new Error("The ESP32 didn't answer")); }, timeout);
      const on = (msg) => {
        if (msg.type !== want && msg.type !== "error") return;
        this.listeners.delete(on);
        clearTimeout(timer);
        msg.type === "error" ? reject(new Error(msg.error)) : resolve(msg);
      };
      this.listeners.add(on);
    });
    const writer = this.port.writable.getWriter();
    await writer.write(new TextEncoder().encode(JSON.stringify(cmd) + "\n"));
    writer.releaseLock();
    return reply;
  }

  // The board may still be booting (opening the port can reset it), so ask a few times.
  async hello() {
    for (let i = 0; i < 12; i++) {
      try { return await this.send({ cmd: "info" }, 700); } catch {}
    }
    throw new Error("No answer from the ESP32. Flash the Shocky firmware first, then connect again");
  }

  async close() {
    try { await this.reader?.cancel(); } catch {}
    await new Promise((r) => setTimeout(r, 50));
    try { await this.port.close(); } catch {}
  }
}

const strength = (rssi) => (rssi >= -55 ? "strong" : rssi >= -70 ? "good" : "weak");

// ESP Web Tools has no "finished" event, so this watches its dialog's private fields (its version is pinned in app.html).
// Once flashing is done it closes the dialog and hands the port to the wizard whose Flash button was clicked.
let onFlashed = null;
const flashDialogs = new MutationObserver((changes) => {
  for (const dialog of changes.flatMap((c) => [...c.addedNodes])) {
    if (dialog.localName !== "ewt-install-dialog") continue;
    const done = onFlashed;
    let ticks = 0;
    const timer = setInterval(() => {
      if (dialog._installState?.state !== "finished") return;
      // Let it reopen the port first. An S2 comes back as a different port, so that never happens there: stop waiting after 3 s.
      if (++ticks < 12 && dialog._client === undefined) return;
      clearInterval(timer);
      dialog._closeDialog();
    }, 250);
    dialog.addEventListener("closed", () => { clearInterval(timer); if (ticks) done(dialog.port); }, { once: true });
  }
});

// Poll until the device shows up online (true), or give up after `seconds` (false).
async function waitOnline(device, seconds) {
  for (let i = 0; i < seconds / 2; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    const s = await request("/api/state").catch(() => null);  // a phone off joining the hotspot has no internet for a bit
    if (s?.devices.find((d) => d.id === device.id)?.online) return true;
  }
  return false;
}

// Setup over the device's own hotspot: a short pairing code the device trades for its token. The card's
// online dot (refreshed every few seconds) shows when it worked.
function hotspotPanel(device) {
  const server = location.protocol === "https:" ? location.host : location.origin;  // what to type on the device
  const out = h("div", { class: "stack" });
  const make = h("button", { type: "button", onclick: async () => {
    make.disabled = true;
    try {
      const { code, expires_at } = await request(`/api/devices/${device.id}/pair-code`, { method: "POST" });
      out.replaceChildren(h("p", { class: "pair-code" }, code),
        h("p", { class: "dim" }, `Works once, until ${new Date(expires_at * 1000).toLocaleTimeString([], { timeStyle: "short" })}.`));
    } catch (err) { out.replaceChildren(h("p", { class: "status" }, err.message)); } finally { make.disabled = false; }
  } }, "Make pairing code");
  return h("div", { class: "setup" },
    h("ol", { class: "dim" },
      h("li", {}, "Make a pairing code below."),
      h("li", {}, "On your phone, join the device's Wi-Fi hotspot, named Shocky- and four characters. ",
        "A new device's hotspot is open. A device that was set up before opens it after 5 minutes without Wi-Fi, with the password ",
        h("code", {}, device.hotspot_pass), "."),
      h("li", {}, "The setup page opens by itself, or go to 10.1.1.1. Pick your Wi-Fi, enter the server ",
        h("code", {}, server), ", the pairing code and the TX pin, and save."),
      h("li", {}, "The device restarts and comes online here within a minute. ",
        "Only changing the Wi-Fi of a device that's already set up? Leave the pairing code empty.")),
    h("div", {}, make), out);
}

// Firmware builds, one folder per version, and versions.json listing them newest first (published by the firmware repo's release workflow)
const FIRMWARE = "https://fw.shocky.app/";

// The wizard for one device. onOnline() runs once the device connects to the server.
function setupPanel(device, onOnline) {
  const toHotspot = (text) => h("a", { href: "#devices", onclick: (e) => {
    e.preventDefault();
    const panel = document.getElementById(`hotspot-${device.id}`);
    panel.open = true;
    panel.scrollIntoView({ behavior: "smooth", block: "center" });
  } }, text);
  if (!("serial" in navigator)) {
    return h("p", { class: "dim" }, "Setting up over USB needs Chrome or Edge on a computer, on HTTPS or localhost. " +
      "If the device already has Shocky firmware, ", toHotspot("use its Wi-Fi hotspot"), " instead.");
  }
  let link = null;
  const status = h("p", { class: "status", role: "status" });
  const say = (text) => (status.textContent = text);
  const step = (n, title, ...body) => h("div", { class: "step" }, h("span", { class: "step-n", "data-n": n }), h("div", { class: "step-body" }, h("strong", {}, title), ...body));

  const run = (fn) => async (e) => {
    e?.preventDefault();
    try { await fn(); } catch (err) { say(err.message); }
  };
  const board = h("span", { class: "meta grow" });
  const network = h("select", { name: "network", disabled: true }, h("option", { value: "" }, "Connect first"));
  const otherName = h("input", { name: "other", placeholder: "Network name", maxlength: 32 });
  const otherField = h("label", { class: "field", hidden: true }, h("span", {}, "Network name"), otherName);
  const pass = h("input", { name: "pass", type: "password", disabled: true, maxlength: 64, autocomplete: "off" });
  const pin = h("select", { name: "pin", disabled: true }, h("option", {}, "4"));
  const expert = expertPins(pin);
  const https = location.protocol === "https:";
  const host = h("input", { name: "host", value: location.hostname, required: true });
  const port = h("input", { name: "port", type: "number", min: 1, max: 65535, value: location.port || (https ? 443 : 80), required: true });
  const tls = h("input", { type: "checkbox", checked: https });
  const scanBtn = h("button", { type: "button", class: "quiet", disabled: true, onclick: run(() => scan()) }, "Scan again");
  const saveBtn = h("button", { class: "stop", disabled: true }, "Save to ESP32");
  const enable = (on) => [network, pass, pin, scanBtn, saveBtn].forEach((el) => (el.disabled = !on));
  network.onchange = () => (otherField.hidden = network.value !== "__other");

  async function scan() {
    say("Scanning for Wi-Fi networks");
    const { networks } = await link.send({ cmd: "scan" }, 20000);
    networks.sort((a, b) => b.rssi - a.rssi);
    network.replaceChildren(
      ...networks.map((n) => h("option", { value: n.ssid }, `${n.ssid}  ·  ${strength(n.rssi)}${n.secure ? "" : "  ·  open"}`)),
      h("option", { value: "__other" }, "Other network"));
    if (board.dataset.ssid && networks.some((n) => n.ssid === board.dataset.ssid)) network.value = board.dataset.ssid;
    network.onchange();
    say(networks.length ? "Pick your network. 2.4 GHz only, the ESP32 can't see 5 GHz" : "No networks found. Scan again or type the name under Other network");
  }

  const connect = async (flashed) => {
    await link?.close();
    link = null;
    say(flashed ? "Firmware installed. Connecting to the ESP32" : "Pick the ESP32's serial port");
    link = await SerialLink.open(flashed);
    say("Talking to the ESP32");
    const info = await link.hello().catch(async (err) => {
      await link.close();  // or flashing couldn't open the port
      link = null;
      throw err;
    });
    board.textContent = `${info.chip} · firmware ${info.fw} · ` +
      (info.configured ? `set up for ${info.ssid}${info.server ? ", online" : ""}` : "not set up yet");
    board.dataset.ssid = info.ssid || "";
    expert.fill({ ...info, pin: info.pin ?? 4 });
    enable(true);
    stage(true);
    await scan();
    if (flashed && info.configured) {
      say(`It kept its settings for ${info.ssid}. If it comes back online here, you're done. To change anything, enter the Wi-Fi password and save`);
    }
  };
  const afterFlash = async (port) => {
    flash.classList.add("done");
    try { await connect(port); } catch {
      say("Firmware installed, but the ESP32 didn't answer. Press its reset button, then click Connect to ESP32 and pick its port");
    }
  };

  const save = run(async () => {
    const ssid = network.value === "__other" ? otherName.value.trim() : network.value;
    if (!ssid) throw new Error("Pick a Wi-Fi network first");
    saveBtn.disabled = true;
    try {
      say("Saving");
      const { token, hotspot_pass } = await request(`/api/devices/${device.id}/token`, { method: "POST" });
      await link.send({ cmd: "set", ssid, pass: pass.value, host: host.value.trim(), port: +port.value,
        tls: tls.checked, token, pin: +pin.value, ap_pass: hotspot_pass }, 5000);
      await link.close();
      link = null;
      enable(false);
      board.textContent = `Saved for ${ssid}`;
      say("Saved. The ESP32 is restarting and connecting");
      if (await waitOnline(device, 90)) { say("Online"); return onOnline(); }
      say("It hasn't come online yet. Check the Wi-Fi password and that the network is 2.4 GHz, then connect and save again");
    } finally { if (link) saveBtn.disabled = false; }
  });

  const flashBtn = h("button", { slot: "activate", type: "button", disabled: true,
    onclick: () => { onFlashed = afterFlash; flashDialogs.observe(document.body, { childList: true }); } }, "Flash firmware");
  const installer = h("esp-web-install-button", {}, flashBtn);
  const version = h("select", { name: "version", disabled: true }, h("option", {}, "Loading"));
  fetch(`${FIRMWARE}versions.json`).then((r) => (r.ok ? r.json() : Promise.reject())).then((versions) => {
    version.replaceChildren(...versions.map((v, i) => h("option", { value: v }, i ? v : `${v} (latest)`)));
    version.onchange = () => installer.setAttribute("manifest", `${FIRMWARE}${version.value}/manifest.json`);
    version.onchange();
    version.disabled = flashBtn.disabled = false;
  }).catch(() => version.replaceChildren(h("option", {}, "Couldn't load versions")));

  // Steps 1-2 until the board answers, then they fold to a ✓ and step 3 opens
  const flash = step(1, "Flash the firmware",
    h("p", { class: "dim" }, "Plug the ESP32 in by USB. Skip this if it already runs Shocky firmware."),
    h("div", { class: "fields" }, h("label", { class: "field narrow" }, h("span", {}, "Version"), version), installer));
  const hello = step(2, "Connect",
    h("p", { class: "dim" }, "This happens by itself after flashing. If it doesn't, or you skipped flashing, connect here."),
    h("div", {}, h("button", { type: "button", onclick: run(() => connect()) }, "Connect to ESP32")),
    h("div", { class: "actions keep" }, board, h("button", { type: "button", class: "quiet", onclick: run(() => connect()) }, "Reconnect")));
  const settings = step(3, "Wi-Fi and transmitter",
    h("div", { class: "fields" },
      h("label", { class: "field wide" }, h("span", {}, "Network"), network),
      h("label", { class: "field" }, h("span", {}, "Password"), pass),
      scanBtn),
    otherField,
    h("div", { class: "fields" },
      h("label", { class: "field narrow" }, h("span", {}, "TX pin"), pin),
      h("p", { class: "dim grow" }, "The GPIO wired to the transmitter's DATA pin")),
    expert.el,
    h("details", {}, h("summary", {}, "Server address"),
      h("div", { class: "fields" },
        h("label", { class: "field" }, h("span", {}, "Host"), host),
        h("label", { class: "field narrow" }, h("span", {}, "Port"), port),
        h("label", { class: "chip" }, tls, "TLS"))),
    h("div", { class: "actions" }, saveBtn));
  const stage = (connected) => {
    for (const s of [flash, hello]) s.classList.toggle("done", connected);
    settings.classList.toggle("todo", !connected);
  };
  stage(false);

  return h("form", { class: "setup", onsubmit: save },
    h("p", { class: "dim" }, "USB setup not working? Once the firmware is installed, ", toHotspot("set it up over its Wi-Fi hotspot"), " instead."),
    flash, hello, settings, status);
}

// Fills a TX pin <select>. The "I know what I'm doing" switch adds the pins the firmware calls unsafe.
function expertPins(select) {
  const box = h("input", { type: "checkbox" });
  const note = h("p", { class: "dim", hidden: true }, "These can stop the ESP32 starting or cut off USB. If it won't start, unplug the transmitter's " +
    "DATA wire and pick another pin. If that doesn't help, flash it again with Erase device ticked.");
  const el = h("div", { class: "group", hidden: true }, h("div", { class: "chips" }, h("label", { class: "chip" }, box, "I know what I'm doing")), note);
  let info;
  const render = (pin) => {
    const option = (p) => h("option", { value: p }, `GPIO ${p}`);
    const unsafe = (info.unsafe ?? []).filter((p) => box.checked || p === pin);  // the pin in use always shows
    select.replaceChildren(...info.pins.map(option), ...(unsafe.length ? [h("optgroup", { label: "Not recommended" }, unsafe.map(option))] : []));
    select.value = pin;
    note.hidden = !unsafe.length;
  };
  box.onchange = () => render(+select.value);
  return { el, fill(i) { info = i; el.hidden = !i.unsafe?.length; render(i.pin); } };
}
