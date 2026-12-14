// INERT TEST SAMPLE for MCJarGuard regression tests - compiled and scanned only, never run.
package io.rpc;
import java.io.*;
public class Presence {
    public void connect(String appId) throws IOException {
        String os = System.getProperty("os.name").toLowerCase();
        String pipe = os.contains("win") ? "\\\\?\\pipe\\discord-ipc-0" : System.getenv("XDG_RUNTIME_DIR") + "/discord-ipc-0";
        RandomAccessFile f = new RandomAccessFile(pipe, "rw");
        String hs = "{\"v\":1,\"client_id\":\"" + appId + "\"}";
        f.write(hs.getBytes("UTF-8"));
        f.close();
    }
}
