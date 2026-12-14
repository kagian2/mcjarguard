package me.fun.chatreact;
import org.bukkit.Bukkit; import org.bukkit.event.*; import org.bukkit.event.player.AsyncPlayerChatEvent;
public class ChatReact extends org.bukkit.plugin.java.JavaPlugin implements Listener {
  String word = "banana";
  @EventHandler public void onChat(AsyncPlayerChatEvent e) {
    if (e.getMessage().equalsIgnoreCase(word)) { Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "eco give " + e.getPlayer().getName() + " 100"); }
  }
}
