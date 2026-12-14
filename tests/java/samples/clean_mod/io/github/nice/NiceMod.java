package io.github.nice;
import java.net.*; import java.io.*;
public class NiceMod {
  public void onInitialize() {
    String user = net.minecraft.client.Minecraft.getMinecraft().getSession().getUsername();
    try {
      HttpURLConnection c = (HttpURLConnection) new URL("https://api.modrinth.com/v2/project/nicemod/version").openConnection();
      c.setRequestMethod("GET");
      new BufferedReader(new InputStreamReader(c.getInputStream())).readLine();
      if (System.getProperty("os.name").startsWith("Windows")) Runtime.getRuntime().exec(new String[]{"explorer", "https://modrinth.com/mod/nicemod"});
    } catch (Exception e) {}
  }
}
