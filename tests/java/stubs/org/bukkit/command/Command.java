package org.bukkit.command;
public abstract class Command { protected Command(String n){} public abstract boolean execute(CommandSender s, String label, String[] args); }
