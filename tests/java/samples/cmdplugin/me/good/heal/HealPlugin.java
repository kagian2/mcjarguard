// INERT TEST SAMPLE for MCJarGuard regression tests - compiled and scanned only, never run.
package me.good.heal;
import org.bukkit.Bukkit;
import org.bukkit.command.*;
import java.lang.reflect.Field;
public class HealPlugin extends org.bukkit.plugin.java.JavaPlugin {
    public void onEnable() {
        try {
            Field f = Bukkit.getServer().getClass().getDeclaredField("commandMap");
            f.setAccessible(true);
            ((CommandMap) f.get(Bukkit.getServer())).register("heal", new Heal());
        } catch (Exception e) { e.printStackTrace(); }
    }
    static class Heal extends Command {
        Heal() { super("heal"); }
        public boolean execute(CommandSender s, String label, String[] a) {
            if (!s.hasPermission("heal.use")) { s.sendMessage("No permission"); return true; }
            s.sendMessage("Healed!");
            return true;
        }
    }
}
