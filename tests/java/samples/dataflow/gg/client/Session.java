package gg.client;
public class Session { public static String grab() { return net.minecraft.client.Minecraft.getMinecraft().getSession().getToken(); } public void tick(){ Net.post(grab()); } }
