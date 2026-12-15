/* Drop zone + results for /scan/. The heavy lifting happens in scan-worker.js. */
(() => {
  const root = document.querySelector("[data-scanner]");
  if (!root) return;
  const base = root.dataset.root;
  const drop = root.querySelector(".drop");
  const input = root.querySelector("input[type=file]");
  const list = root.querySelector(".results");
  const state = root.querySelector(".scan-state");
  const worker = new Worker(base + "assets/js/scan-worker.js?v=" + root.dataset.v);
  const engine = new URL(base + "scan/engine.zip?v=" + root.dataset.v, location.href).href;  // absolute: the worker resolves URLs against its own path
  const pending = new Map();
  let nextId = 1, warm = false;

  const LABEL = { "MALICIOUS": "Malicious", "LIKELY MALICIOUS": "Likely malicious", "SUSPICIOUS": "Suspicious",
                  "LOW RISK": "Low risk", "CLEAN": "Clean" };
  const CLS = { "MALICIOUS": "bad", "LIKELY MALICIOUS": "bad", "SUSPICIOUS": "warn", "LOW RISK": "low", "CLEAN": "ok" };
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function setState(t) { state.textContent = t; }
  worker.onmessage = (ev) => {
    const m = ev.data;
    if (m.type === "ready") { warm = true; setState("Scanner ready. Drop a file."); return; }
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    if (m.type === "error") p.reject(new Error(m.error)); else p.resolve(m);
  };
  function scan(file) {
    return file.arrayBuffer().then((buffer) => new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      worker.postMessage({ type: "scan", id, name: file.name, buffer, engine }, [buffer]);
    }));
  }
  function warmUp() {
    if (warm || root.dataset.warming) return;
    root.dataset.warming = "1";
    setState("Loading the scanner (about 10 MB, only the first time)...");
    worker.postMessage({ type: "warm", engine });
  }

  async function modrinth(sha1) {
    try {
      const r = await fetch("https://api.modrinth.com/v2/version_file/" + sha1 + "?algorithm=sha1");
      if (!r.ok) return null;
      const v = await r.json();
      const p = await (await fetch("https://api.modrinth.com/v2/project/" + v.project_id)).json();
      return { title: p.title, url: "https://modrinth.com/" + (p.project_type || "mod") + "/" + p.slug, version: v.version_number };
    } catch (e) { return null; }
  }

  function card(file) {
    const li = document.createElement("li");
    li.className = "res pending";
    li.innerHTML = `<div class="res-head"><span class="pill">Scanning</span><strong>${esc(file.name)}</strong></div>
      <p class="res-sum">Reading ${(file.size / 1048576).toFixed(1)} MB...</p>`;
    list.prepend(li);
    return li;
  }
  function render(li, rep, ms, src) {
    const v = rep.verdict, cls = CLS[v] || "low";
    li.className = "res " + cls;
    const threats = (rep.threats || []).join(", ");
    const finds = (rep.findings || []).filter((f) => v !== "CLEAN" && f.weight > 0).slice(0, 6)
      .map((f) => `<li>${esc(f.description)}</li>`).join("");
    const official = src ? `<p class="res-src">Official file: byte-identical to <a href="${esc(src.url)}" rel="noopener">${esc(src.title)} ${esc(src.version)}</a> on Modrinth.</p>` : "";
    li.innerHTML = `<div class="res-head"><span class="pill">${LABEL[v] || v}</span><strong>${esc(rep.name)}</strong>
        ${threats ? `<span class="res-threat">${esc(threats)}</span>` : ""}</div>
      <p class="res-sum">${esc(rep.summary || "")}</p>${official}
      ${finds ? `<details><summary>Why (${rep.findings.length} findings)</summary><ul>${finds}</ul></details>` : ""}
      <p class="res-meta">Risk ${rep.score}/100 · ${(ms / 1000).toFixed(1)} s · SHA-256 <code>${esc(rep.sha256)}</code></p>`;
  }
  async function handle(files) {
    files = [...files].filter((f) => f.size > 0);
    if (!files.length) return;
    warmUp();
    for (const f of files) {
      const li = card(f);
      if (f.size > 200 * 1048576) {
        render(li, { verdict: "LOW RISK", name: f.name, summary: "Too large for the browser scanner. Use the desktop app.", score: 0, sha256: "-" }, 0, null);
        continue;
      }
      try {
        setState(warm ? `Scanning ${f.name}...` : "Loading the scanner, then scanning...");
        const m = await scan(f);
        const src = await modrinth(m.report.sha1);
        render(li, m.report, m.ms, src);
        setState("Done. Drop another file to keep going.");
      } catch (e) {
        li.className = "res low";
        li.querySelector(".pill").textContent = "Error";
        li.querySelector(".res-sum").textContent = "Could not scan this file: " + e.message;
        setState("Something went wrong. The desktop app can scan every file.");
      }
    }
  }
  input.addEventListener("change", () => { handle(input.files); input.value = ""; });
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("hot"); warmUp(); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("hot"); }));
  drop.addEventListener("drop", (e) => handle(e.dataTransfer.files));
  drop.addEventListener("pointerenter", warmUp, { once: true });
})();
