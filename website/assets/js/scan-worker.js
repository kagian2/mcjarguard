/* MCJarGuard in the browser: runs the real scanning engine (pure Python) on Pyodide, inside this worker.
   Files are read locally and never uploaded anywhere. */
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.28.3/full/";
let ready = null;

async function boot(engineUrl) {
  importScripts(PYODIDE + "pyodide.js");
  const py = await loadPyodide({ indexURL: PYODIDE });
  const zip = await (await fetch(engineUrl)).arrayBuffer();
  py.unpackArchive(zip, "zip", { extractDir: "/engine" });
  py.runPython(`
import sys, json
sys.path.insert(0, "/engine")
from mcjarguard import engine as E, VERSION
E.init_engine(options={"yara": False, "deep": True})

from mcjarguard import codeview as CV
import io, zipfile

def scan_repo(files, name):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for path, data in files:
            z.writestr("repo/" + path, bytes(data))
    return scan(buf.getvalue(), name)

def scan(data, name):
    data = bytes(data)
    r = E.scan_bytes(data, name)
    d = r.to_dict()
    d["engine_version"] = VERSION
    if r.verdict != "CLEAN":
        try:
            d["code"] = CV.flagged_snippets(r, data)
        except Exception:
            d["code"] = []
    return json.dumps(d)
`);
  return py;
}

self.onmessage = async (ev) => {
  const msg = ev.data;
  try {
    if (!ready) ready = boot(msg.engine);
    const py = await ready;
    if (msg.type === "warm") { self.postMessage({ type: "ready" }); return; }
    const t0 = performance.now();
    let out;
    py.globals.set("fname", msg.name);
    if (msg.type === "repo") {
      py.globals.set("files", msg.files.map((f) => [f.path, new Uint8Array(f.buffer)]));
      out = py.runPython("scan_repo([(p, d) for p, d in files.to_py()], fname)");
    } else {
      py.globals.set("buf", new Uint8Array(msg.buffer));
      out = py.runPython("scan(buf.to_py(), fname)");
    }
    self.postMessage({ type: "result", id: msg.id, report: JSON.parse(out), ms: performance.now() - t0 });
  } catch (err) {
    self.postMessage({ type: "error", id: msg.id, error: String(err && err.message || err).slice(-600) });
  }
};
