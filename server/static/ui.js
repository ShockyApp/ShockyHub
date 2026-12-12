// Flatten nested child lists and drop null/undefined, so builders can return arrays or nothing
const nodes = (kids) => kids.flat(Infinity).filter((k) => k != null);

// Tiny DOM helper: h("div", {class: "x", onclick: fn}, child, "text")
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...nodes(kids));
  return el;
}

async function request(path, opts = {}, headers = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "Content-Type": "application/json", ...headers },
    body: opts.body && JSON.stringify(opts.body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.detail?.[0]?.msg || data.detail || res.statusText), { status: res.status });
  return data;
}

const WIKI = "https://wiki.shocky.app/";

// Every page ends with a link to the wiki and the version this server runs
addEventListener("DOMContentLoaded", () => request("/api/version").catch(() => ({ version: "?" })).then(({ version }) =>
  document.body.append(h("footer", { class: "site" }, h("a", { href: WIKI, target: "_blank", rel: "noopener" }, "Help"), ` · Shocky ${version}`))));

const cap = (s) => s[0].toUpperCase() + s.slice(1);
const when = (unix) => new Date(unix * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

// One instrument readout: label, big figure with unit, slider underneath. Returns {el, value}.
// The slider covers 0..max in `slide` steps. The figure is also a number field: click it and type any multiple of `step`.
// Both are clamped to min..limit.
function readout(kind, label, unit, { min, max, limit, step, slide, value }, format, shared) {
  const hi = +(Math.floor(limit / step + 1e-9) * step).toFixed(1);  // highest step not over the limit
  const unitName = unit === "%" ? "percent" : "seconds";
  const input = h("input", { type: "range", min: 0, max, step: slide, "aria-label": label });
  const figure = h("input", { class: "figure", type: "number", inputmode: "decimal", min, max: hi, step,
    "aria-label": `${label} in ${unitName}`, style: `--w: ${String(format(hi)).length + 0.5}ch` });
  const set = (v) => {
    value = +Math.min(hi, Math.max(min, Math.round(v / step) * step)).toFixed(1);
    input.value = value;  // the thumb rests on the nearest slider step; `value` is what gets sent
    if (shared && hi < max) input.style.setProperty("--position", input.valueAsNumber / max);
    input.setAttribute("aria-valuetext", `${format(value)} ${unitName}`);
  };
  const show = () => (figure.value = format(value));
  set(value);
  show();
  input.addEventListener("input", () => { set(+input.value); show(); });
  figure.addEventListener("input", () => { if (figure.value !== "") set(+figure.value); });
  figure.addEventListener("blur", show);  // on Enter/blur, show what will be sent
  figure.addEventListener("focus", () => figure.select());
  figure.addEventListener("keydown", (e) => e.key === "Enter" && figure.blur());
  const ceiling = shared ? `Max ${format(hi)}${unit === "%" ? "%" : " s"}` : null;
  if (shared) {
    input.setAttribute("aria-description", ceiling);
    figure.setAttribute("aria-description", ceiling);
  }
  const el = h("div", { class: "readout " + kind },
    h("span", { class: "label" }, label, shared ? h("span", { class: "limit" }, ceiling) : null),
    h("output", {}, figure, h("small", {}, unit)),
    shared && hi < max ? h("div", { class: "limited", style: `--ceiling: ${hi / max}` }, input) : input);
  return { el, get value() { return value; } };
}

function connectionBadge(id, online) {
  return h("span", { class: "dot" + (online ? " on" : ""), "data-device": id }, online ? "Online" : "Offline");
}

// Control card for one shocker. limits = {types, max_intensity, max_duration_ms}; send(body) does the POST.
// shocker.online drives the link dot; extra = meta and buttons for the header.
function controlCard(shocker, limits, send, extra) {
  const status = h("span", { class: "status", role: "status" });
  // Full scales match the server's caps (intensity 0-100, duration 0.3-30 s)
  const intensity = readout("intensity", "Intensity", "%",
    { min: 0, max: 100, limit: limits.max_intensity, step: 1, slide: 1, value: 25 }, (v) => v, !extra);
  const duration = readout("duration", "Duration", "s",
    { min: 0.3, max: 30, limit: limits.max_duration_ms / 1000, step: 0.1, slide: 0.5, value: 1 }, (v) => v.toFixed(1), !extra);

  // Active state: the pressed button stays ringed, a meter drains under the readouts and the status counts down.
  // Timed in the browser from the server's OK; the ESP32 itself stops on its own timer (and on disconnect).
  const VERB = { shock: "Shocking", vibrate: "Vibrating", beep: "Beeping" };
  const bar = h("span");
  const meter = h("div", { class: "meter", "aria-hidden": "true" }, bar);
  let ticker = null;
  const idle = () => {
    clearInterval(ticker);
    card.removeAttribute("data-active");
    buttons.forEach((b) => b.classList.remove("on"));
    bar.style.transition = "none";
    bar.style.transform = "scaleX(0)";
  };
  const activate = (type, ms) => {
    const until = performance.now() + ms;
    card.dataset.active = type;
    buttons.find((b) => b.dataset.type === type).classList.add("on");
    bar.style.transition = "none";
    bar.style.transform = "scaleX(1)";
    bar.getBoundingClientRect();  // commit the full bar before animating it down
    bar.style.transition = `transform ${ms}ms linear`;
    bar.style.transform = "scaleX(0)";
    const tick = () => {
      const left = until - performance.now();
      if (left <= 0) { idle(); status.textContent = "Done"; return; }
      status.textContent = `${VERB[type]} · ${(left / 1000).toFixed(1)} s`;
    };
    tick();
    ticker = setInterval(tick, 100);
  };

  let presses = 0, last;
  const go = async (type) => {
    const press = ++presses;
    last = type;
    idle();  // a new command (or Stop) replaces the running one, same as on the ESP32
    status.textContent = "Sending";
    try {
      const duration_ms = Math.round(duration.value * 1000);
      const command = { shocker_id: shocker.id, type, intensity: intensity.value, duration_ms };
      await send(command);
      if (press !== presses) {  // something else was pressed meanwhile. A Stop may have overtaken this, so stop again
        if (type !== "stop" && last === "stop") await send({ ...command, type: "stop" });
        return;
      }
      if (type === "stop") status.textContent = "Stopped";
      else activate(type, duration_ms);
    } catch (e) {
      status.textContent = e.message;
    }
  };
  const buttons = ["shock", "vibrate", "beep"].filter((t) => limits.types.includes(t))
    .map((t) => h("button", { class: t, "data-type": t, onclick: () => go(t) }, cap(t)));

  const card = h("div", { class: "card controller" },
    h("div", { class: "head" },
      h("div", { class: "identity" }, h("strong", {}, shocker.name), extra?.[0]),
      connectionBadge(shocker.device_id, shocker.online), extra?.[1]),
    h("div", { class: "readouts" },
      intensity.el, duration.el, meter),
    h("div", { class: "actions" }, buttons, status,
      h("button", { class: "stop", onclick: () => go("stop") }, "Stop")));
  return card;
}
