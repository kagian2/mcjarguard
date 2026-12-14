package org.bukkit.command;
public interface CommandSender { String getName(); void sendMessage(String s); boolean hasPermission(String p); }
