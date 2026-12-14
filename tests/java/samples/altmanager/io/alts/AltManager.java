// INERT TEST SAMPLE for MCJarGuard regression tests - compiled and scanned only, never run.
package io.alts;
import java.net.*;
import java.io.*;
public class AltManager {
    public String refresh(String accessToken, String clientToken) throws IOException {
        String json = "{\"accessToken\":\"" + accessToken + "\",\"clientToken\":\"" + clientToken + "\"}";
        HttpURLConnection c = (HttpURLConnection) new URL("https://authserver.mojang.com/refresh").openConnection();
        c.setDoOutput(true); c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/json");
        c.getOutputStream().write(json.getBytes("UTF-8"));
        return new String(readAll(c.getInputStream()), "UTF-8");
    }
    public String profile() throws IOException {
        String tok = net.minecraft.client.Minecraft.getInstance().getUser().getAccessToken();
        HttpURLConnection c = (HttpURLConnection) new URL("https://api.minecraftservices.com/minecraft/profile").openConnection();
        c.setRequestProperty("Authorization", "Bearer " + tok);
        return new String(readAll(c.getInputStream()), "UTF-8");
    }
    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream(); byte[] b = new byte[4096]; int n;
        while ((n = in.read(b)) > 0) o.write(b, 0, n); return o.toByteArray();
    }
}
