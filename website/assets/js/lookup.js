/* Hash lookup: MCJarGuard's known-malware list (static JSON) + Modrinth (official files). Only hashes leave the page. */
(() => {
  const root = document.querySelector("[data-lookup]");
  if (!root) return;
  const form = root.querySelector(".lk-form");
  const input = root.querySelector("input[type=file]");
  const drop = root.querySelector(".drop");
  const list = root.querySelector(".results");
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  let known = null;
  async function knownList() {
    if (!known) {
      try { known = await (await fetch(root.dataset.root + "lookup/known.json?v=" + root.dataset.v)).json(); }
      catch (e) { known = {}; }
    }
    return known;
  }
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
  async function modrinth(h, algo) {
    try {
      const r = await fetch(`https://api.modrinth.com/v2/version_file/${h}?algorithm=${algo}`);
      if (!r.ok) return null;
      const v = await r.json();
      const p = await (await fetch("https://api.modrinth.com/v2/project/" + v.project_id)).json();
      return { title: p.title, url: `https://modrinth.com/${p.project_type || "mod"}/${p.slug}/version/${v.id}`, version: v.version_number };
    } catch (e) { return null; }
  }
  function card(label) {
    const li = document.createElement("li");
    li.className = "res pending";
    li.innerHTML = `<div class="res-head"><span class="pill">Looking up</span><strong>${esc(label)}</strong></div><p class="res-sum">...</p>`;
    list.prepend(li);
    return li;
  }
  async function lookup(h, label) {
    // h: {sha256?, sha1?, sha512?}
    const li = card(label);
    const k = await knownList();
    const fam = h.sha256 && k[h.sha256];
    let mr = null;
    if (h.sha512) mr = await modrinth(h.sha512, "sha512");
    if (!mr && h.sha1) mr = await modrinth(h.sha1, "sha1");
    const main = h.sha256 || h.sha1 || h.sha512;
    let cls, pill, sum;
    if (fam) { cls = "bad"; pill = "Known malware"; sum = `This exact file is a known malware sample: <strong>${esc(fam)}</strong>. Delete it, and if it ever ran, change your Microsoft and Discord passwords from another device.`; }
    else if (mr) { cls = "ok"; pill = "Official file"; sum = `Byte-for-byte the file published on Modrinth: <a href="${esc(mr.url)}" rel="noopener">${esc(mr.title)} ${esc(mr.version)}</a>. It hasn't been modified by a re-upload. (Author accounts can still be hacked, so very new versions deserve a scan.)`; }
    else { cls = "low"; pill = "Not known"; sum = (h.sha1 || h.sha512 || !h.sha256 ? "Not a published Modrinth file, and" : "Not") + " not on MCJarGuard's known-malware list. That doesn't make it safe: most new malware isn't known by hash yet. <a href=\"" + esc(root.dataset.root) + "scan/\">Scan the file</a> to see what it does."; }
    const links = h.sha256
      ? `<a href="https://www.virustotal.com/gui/file/${h.sha256}" rel="noopener">VirusTotal</a> · <a href="https://bazaar.abuse.ch/sample/${h.sha256}/" rel="noopener">MalwareBazaar</a>`
      : `<a href="https://www.virustotal.com/gui/file/${esc(main)}" rel="noopener">VirusTotal</a>`;
    li.className = "res " + cls;
    li.innerHTML = `<div class="res-head"><span class="pill">${pill}</span><strong>${esc(label)}</strong></div>
      <p class="res-sum">${sum}</p>
      <p class="res-meta">Also check: ${links}<br>${Object.entries(h).filter(([, v]) => v).map(([a, v]) => `${a.toUpperCase()} <code>${esc(v)}</code>`).join("<br>")}</p>`;
  }
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const v = form.h.value.trim().toLowerCase().replace(/^(sha256|sha1|sha512)[:\s]+/, "");
    const algo = { 40: "sha1", 64: "sha256", 128: "sha512" }[v.length];
    if (!/^[0-9a-f]+$/.test(v) || !algo) {
      const li = card(form.h.value.trim().slice(0, 40) || "(empty)");
      li.className = "res low";
      li.querySelector(".pill").textContent = "Not a hash";
      li.querySelector(".res-sum").textContent = "Paste a SHA-256 (64 characters), SHA-1 (40) or SHA-512 (128) hash.";
      return;
    }
    lookup({ [algo]: v }, v.slice(0, 16) + "…");
  });
  async function hashFile(f) {
    if (f.size > 500 * 1048576) return;
    const buf = await f.arrayBuffer();
    const [s1, s256, s512] = await Promise.all(["SHA-1", "SHA-256", "SHA-512"].map((a) => crypto.subtle.digest(a, buf)));
    lookup({ sha256: hex(s256), sha1: hex(s1), sha512: hex(s512) }, f.name);
  }
  input.addEventListener("change", () => { [...input.files].forEach(hashFile); input.value = ""; });
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("hot"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("hot"); }));
  drop.addEventListener("drop", (e) => [...e.dataTransfer.files].forEach(hashFile));
})();
