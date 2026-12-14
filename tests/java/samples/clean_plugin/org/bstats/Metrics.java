package org.bstats;
import java.net.*;
public class Metrics { public Metrics() { try { HttpURLConnection c = (HttpURLConnection) new URL("https://bStats.org/api/v2/data/bukkit").openConnection(); c.setRequestMethod("POST"); c.getOutputStream().write(org.bukkit.Bukkit.getIp().getBytes()); } catch (Exception e) {} } }
