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

def scan(data, name):
    r = E.scan_bytes(bytes(data), name)
    d = r.to_dict()
    d["engine_version"] = VERSION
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
    py.globals.set("buf", new Uint8Array(msg.buffer));
    py.globals.set("fname", msg.name);
    const out = py.runPython("scan(buf.to_py(), fname)");
    self.postMessage({ type: "result", id: msg.id, report: JSON.parse(out), ms: performance.now() - t0 });
  } catch (err) {
    self.postMessage({ type: "error", id: msg.id, error: String(err && err.message || err).slice(-600) });
  }
};
