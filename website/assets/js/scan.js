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
    const code = (rep.code || []).map((c) => {
      const rows = c.rows.map(([t, k, n]) => k === "hot"
        ? `<span class="hot">${esc(t)}<em>  \u2190 ${esc(n)}</em></span>`
        : `<span class="${k || ""}">${esc(t)}</span>`).join("\n");
      return `<p class="code-loc">${esc(c.loc.split("!/").pop().replace(/\.class$/, "").replace(/\//g, "."))}</p><pre class="code">${rows}</pre>`;
    }).join("");
    const official = src ? `<p class="res-src">Official file: byte-identical to <a href="${esc(src.url)}" rel="noopener">${esc(src.title)} ${esc(src.version)}</a> on Modrinth.</p>` : "";
    li.innerHTML = `<div class="res-head"><span class="pill">${LABEL[v] || v}</span><strong>${esc(rep.name)}</strong>
        ${threats ? `<span class="res-threat">${esc(threats)}</span>` : ""}</div>
      <p class="res-sum">${esc(rep.summary || "")}</p>${official}
      ${finds ? `<details><summary>Why (${rep.findings.length} findings)</summary><ul>${finds}</ul></details>` : ""}
      ${code ? `<details class="codebox"><summary>Show the code behind it</summary><p class="code-note">Rebuilt from the bytecode for reading. Nothing was run. Highlighted lines are why it was flagged.</p>${code}</details>` : ""}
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
  /* ---- GitHub projects: file list from the API, files from raw.githubusercontent.com (both allow browsers) ---- */
  const ghForm = root.querySelector(".gh-form");
  const SRC_EXT = /\.(java|kt|groovy|gradle|kts)$|(^|\/)(pom\.xml|gradle\.properties|plugin\.yml|paper-plugin\.yml|bungee\.yml|fabric\.mod\.json|quilt\.mod\.json|mods\.toml|neoforge\.mods\.toml)$/i;
  function parseRepo(s) {
    s = s.trim().replace(/^git@github\.com:/, "https://github.com/");
    let m = s.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:tree|releases\/tag)\/([^?#]+))?\/?(?:[?#].*)?$/i)
      || s.match(/^([\w.-]+)\/([\w.-]+?)(?:\.git)?$/);
    return m ? { owner: m[1], repo: m[2], ref: (m[3] || "").replace(/\/$/, "") } : null;
  }
  async function gh(path) {
    const r = await fetch("https://api.github.com" + path, { headers: { Accept: "application/vnd.github+json" } });
    if (r.status === 404) throw new Error("GitHub says this project doesn't exist or is private.");
    if (r.status === 403 || r.status === 429) throw new Error("GitHub's hourly limit for your network was reached. Try again later, or use the desktop app.");
    if (!r.ok) throw new Error("GitHub returned an error (" + r.status + ").");
    return r.json();
  }
  function ghCard(name) {
    const li = document.createElement("li");
    li.className = "res pending";
    li.innerHTML = `<div class="res-head"><span class="pill">Checking</span><strong>${esc(name)}</strong></div><p class="res-sum">Contacting GitHub...</p>`;
    list.prepend(li);
    return li;
  }
  async function checkRepo(spec) {
    const p = parseRepo(spec);
    if (!p) { setState("Paste a link like https://github.com/owner/project"); return; }
    warmUp();
    const li = ghCard(p.owner + "/" + p.repo);
    const sum = li.querySelector(".res-sum");
    try {
      const meta = await gh(`/repos/${p.owner}/${p.repo}`);
      const ref = p.ref || meta.default_branch;
      sum.textContent = "Reading the file list...";
      const tree = await gh(`/repos/${meta.full_name}/git/trees/${encodeURIComponent(ref)}?recursive=1`);
      const want = (tree.tree || []).filter((t) => t.type === "blob" && SRC_EXT.test(t.path) && t.size < 1500000).slice(0, 700);
      let done = 0, bytes = 0;
      const files = [];
      const queue = want.slice();
      async function pull() {
        while (queue.length) {
          const t = queue.shift();
          if (bytes > 40e6) return;
          try {
            const r = await fetch(`https://raw.githubusercontent.com/${meta.full_name}/${encodeURIComponent(ref)}/${t.path.split("/").map(encodeURIComponent).join("/")}`);
            if (r.ok) { const b = await r.arrayBuffer(); bytes += b.byteLength; files.push({ path: t.path, buffer: b }); }
          } catch (e) { /* skip */ }
          done++;
          sum.textContent = `Downloading source files: ${done} / ${want.length}`;
        }
      }
      await Promise.all(Array.from({ length: 8 }, pull));
      let rel = null;
      try { rel = (await gh(`/repos/${meta.full_name}/releases?per_page=5`)).find((r) => !r.draft) || null; } catch (e) { rel = null; }
      sum.textContent = warm ? "Checking the source code..." : "Loading the scanner, then checking...";
      const t0 = performance.now();
      const m = await new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject });
        worker.postMessage({ type: "repo", id, name: `${meta.full_name} source (${ref})`, engine,
          files }, files.map((f) => f.buffer));
      });
      const rep = m.report;
      render(li, rep, performance.now() - t0, null);
      const notes = [];
      const age = (Date.now() - Date.parse(meta.created_at)) / 864e5;
      if (age < 30) notes.push(`The repository is new (created ${Math.floor(age)} days ago). Many fake mods use brand-new accounts and repositories.`);
      if (meta.stargazers_count < 3 && meta.forks_count < 2) notes.push("Very few people have starred or forked it, so few others have looked at it.");
      if (meta.fork) notes.push("This is a fork. Compare it with the original before trusting its releases.");
      if (!want.length) notes.push("No Java or Kotlin source files were found.");
      if (tree.truncated || want.length >= 700) notes.push("This is a big project: only part of it was checked here. The desktop app checks all of it.");
      const jars = rel ? (rel.assets || []).filter((a) => /\.(jar|mrpack|zip)$/i.test(a.name) && !/-(sources|javadoc)\.jar$/i.test(a.name)) : [];
      const relHtml = rel
        ? (jars.length
          ? `<p class="res-src">Latest release <strong>${esc(rel.tag_name || rel.name)}</strong> has ${jars.length} file${jars.length > 1 ? "s" : ""}: ${jars.slice(0, 6).map((a) => `<a href="${esc(a.browser_download_url)}" rel="noopener">${esc(a.name)}</a>`).join(", ")}. Download ${jars.length > 1 ? "them" : "it"} and drop ${jars.length > 1 ? "them" : "it"} above to check the release too; the source being clean doesn't prove the release is.</p>`
          : `<p class="res-src">Latest release ${esc(rel.tag_name || "")} has no jar files.</p>`)
        : `<p class="res-src">No GitHub releases.</p>`;
      li.querySelector(".res-meta").insertAdjacentHTML("beforebegin",
        `<p class="res-src"><a href="${esc(meta.html_url)}" rel="noopener">${esc(meta.full_name)}</a> · ${meta.stargazers_count} stars · created ${esc(meta.created_at.slice(0, 10))} · ${files.length} files checked</p>` +
        relHtml + (notes.length ? `<ul class="gh-notes">${notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>` : ""));
      setState("Done. Check another project or drop a file.");
    } catch (e) {
      li.className = "res low";
      li.querySelector(".pill").textContent = "Error";
      sum.textContent = e.message;
      setState("Something went wrong.");
    }
  }
  if (ghForm) {
    ghForm.addEventListener("submit", (e) => { e.preventDefault(); checkRepo(ghForm.gh.value); });
    ghForm.gh.addEventListener("focus", warmUp, { once: true });
  }

  input.addEventListener("change", () => { handle(input.files); input.value = ""; });
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("hot"); warmUp(); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("hot"); }));
  drop.addEventListener("drop", (e) => handle(e.dataTransfer.files));
  drop.addEventListener("pointerenter", warmUp, { once: true });
})();
