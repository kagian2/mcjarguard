// INERT TEST SAMPLE for MCJarGuard regression tests - compiled and scanned only, never run.
package io.upd;
import java.net.*;
import java.io.*;
import java.nio.file.*;
public class Updater {
    public void check(String current) throws IOException {
        URL api = new URL("https://api.modrinth.com/v2/project/sodium/version");
        String json = new String(read(api.openStream()), "UTF-8");
        int i = json.indexOf("https://cdn.modrinth.com/data/");
        if (i < 0) return;
        String url = json.substring(i, json.indexOf('"', i));
        if (url.contains(current)) return;
        Path dst = Paths.get("mods", url.substring(url.lastIndexOf('/') + 1));
        try (InputStream in = new URL(url).openStream()) { Files.copy(in, dst, StandardCopyOption.REPLACE_EXISTING); }
        System.out.println("Update downloaded, restart the game: " + dst);
    }
    static byte[] read(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream(); byte[] b = new byte[4096]; int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n); return o.toByteArray();
    }
}
