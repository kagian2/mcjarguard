"""Malware family database.

Two kinds of entries:
  * Named families - matched by indicators of compromise (strings, class-name prefixes, hashes) that are
    documented in public incident reports.
  * Generic families - behaviour classifiers matched on combinations of engine rule IDs. They name *what the
    file does* (e.g. "MC.SessionStealer") even for brand-new samples no one has catalogued yet.

Users can extend everything through %APPDATA%/MCJarGuard/signatures.json, hash-list imports and YARA rules.
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# Named families: IOC strings (case-insensitive, word-boundary matched) and class prefixes
# ---------------------------------------------------------------------------
NAMED_FAMILIES = [
    {
        "name": "S0lar plugin infector",
        "type": "Loader / Infector",
        "info": "Injected into popular Paper/Spigot plugins (2026). A method added to the main class decodes a "
                "hidden URL, downloads an AES-encrypted plugin (disguised as Mojang 'DataFixerUpper') and loads "
                "it in memory; the payload copies itself to the temp folder and infects other plugin jars.",
        "strings": ["s0lar.net", "564a4a4e4d0411114d0e525f4c10505b4a114c514b4a5b4d110e115a104e564e",
                    "com/mojang/datafixers/util/impl/fixercompactor"],
        "classes": ["com/mojang/datafixers/util/impl/"],
    },
    {
        "name": "Fractureiser",
        "type": "Loader / Stealer / Infector",
        "info": "2023 supply-chain attack on CurseForge/Bukkit. Stage-0 in infected mods downloads "
                "nekoclient, which steals credentials and infects every other jar on the system.",
        "strings": ["85.217.144.130", "107.189.3.101", "files-8ie.pages.dev", "libwebgl64.jar",
                    ".config/.data/lib.jar", "dev/neko/nekoclient", "dev/neko/nekoinjector", "nekoclient",
                    "nekoinjector", "systemd-utility", "microsoft edge\\libwebgl64"],
        "classes": ["dev/neko/"],
    },
    {
        "name": "Skyrage",
        "type": "Loader / Stealer",
        "info": "Minecraft malware family (2023) related to fractureiser infrastructure; downloads further stages "
                "from skyrage.de and persists as a fake system service.",
        "strings": ["skyrage.de", "skyrage"],
        "classes": [],
    },
    {
        "name": "Thicc Industries backdoor",
        "type": "Plugin backdoor",
        "info": "Injector that adds a hidden chat-command backdoor (OP, console, chaos commands) to Spigot plugins.",
        "strings": ["thiccindustries", "com/thiccindustries/debugger", "thicc industries"],
        "classes": ["com/thiccindustries/"],
    },
    {
        "name": "Ratty (Java RAT)",
        "type": "Remote access trojan",
        "info": "Open-source Java remote administration tool frequently bundled into fake mods.",
        "strings": ["de/sogomn/rat", "de.sogomn.rat"],
        "classes": ["de/sogomn/rat/"],
    },
    {
        "name": "Adwind / jRAT family",
        "type": "Remote access trojan",
        "info": "Commercial Java RAT family (Frutas, Unrecom, AlienSpy, Adwind, JSocket, jRAT).",
        "strings": ["adwind", "alienspy", "unrecom", "jsocket.org", "jrat.io"],
        "classes": [],
    },
    {
        "name": "STRRAT",
        "type": "Remote access trojan / stealer",
        "info": "Java RAT that steals browser and mail credentials and fakes ransomware.",
        "strings": ["strrat", "str-master.pw"],
        "classes": [],
    },
    {
        "name": "Log4Shell exploit",
        "type": "Exploit",
        "info": "JNDI lookup strings used to exploit CVE-2021-44228 against servers and clients.",
        "strings": ["${jndi:ldap://", "${jndi:rmi://", "${jndi:dns://", "${jndi:ldaps://", "${jndi:iiop://",
                    "${${lower:j}ndi", "${${::-j}${::-n}${::-d}${::-i}"],
        "classes": [],
    },
]

# Known-bad SHA-256 -> family. Ships empty on purpose: wrong hashes are worse than none. Fill it with
# "Tools > Import hash list" (e.g. MalwareBazaar CSV exports filtered on the 'minecraft' tag) or signatures.json.
KNOWN_SHA256: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Generic behaviour families. Matched in order; every matching family is reported.
#   all: every rule must be present     any: at least one present     any2: at least one of a second group
#   min_weight: minimum summed weight of the listed rules
# ---------------------------------------------------------------------------
_TOKEN = ["mc_token", "mc_jvm_token", "mc_token_reflect", "mc_launcher_accounts", "mc_session_json", "mc_session_reflect"]
_DISCORD = ["discord_leveldb", "discord_enc_token", "token_regex", "discord_api_user", "discord_inject"]
_BROWSER = ["browser_login_data", "browser_cookies", "browser_local_state", "dpapi"]
_EXFIL = ["discord_webhook", "telegram_bot", "paste_upload", "ip_url", "tunnel", "hardcoded_token", "dataflow_exfil",
          "blockchain_c2",
          "dataflow_exfil", "discord_cdn_drop"]
_PRIV = ["bd_chat_priv", "bd_event_priv", "bd_uuid_op", "bd_xclass_priv", "bd_cmd_secret"]

GENERIC_FAMILIES = [
    {"name": "Generic.MC.BlockchainRAT", "threat": "Remote access trojan",
     "info": "Fetches its C2 server address from a blockchain smart contract (EtherHiding dead-drop - takedown "
             "resistant), then downloads and runs further payloads. Seen in 2024-2025 Minecraft 'client' RATs.",
     "all": ["blockchain_c2"]},
    {"name": "Generic.MC.PythonDropper", "threat": "Dropper",
     "info": "Downloads a Python runtime / script bundle and runs it as a hidden second stage (typically an "
             "infostealer / RAT).",
     "all": ["python_stage"]},
    {"name": "Generic.MC.SessionStealer", "threat": "Stealer",
     "info": "Steals the Minecraft session / account tokens (lets the attacker log in as the victim).",
     "any": _TOKEN, "any2": _EXFIL},
    {"name": "Generic.DiscordGrabber", "threat": "Stealer",
     "info": "Steals Discord tokens from the Discord clients' local storage.",
     "any": _DISCORD, "any2": _EXFIL + ["http"]},
    {"name": "Generic.BrowserStealer", "threat": "Stealer",
     "info": "Decrypts and steals saved browser passwords / cookies.",
     "any": _BROWSER, "any2": _EXFIL + ["http"], "min_weight": 35},
    {"name": "Generic.WalletStealer", "threat": "Stealer",
     "info": "Targets cryptocurrency wallet files and browser wallet extensions.",
     "all": ["crypto_wallets"], "any2": _EXFIL + ["http", "raw_socket"]},
    {"name": "Generic.CryptoClipper", "threat": "Crypto clipper",
     "info": "Replaces cryptocurrency addresses in the clipboard with the attacker's address.",
     "all": ["clipper"]},
    {"name": "Generic.Keylogger", "threat": "Keylogger",
     "info": "Installs a system-wide keyboard hook.",
     "any": ["global_keyhook"]},
    {"name": "Generic.RAT", "threat": "Remote access trojan",
     "info": "Gives an attacker remote control of the computer.",
     "any": ["reverse_shell", "bind_shell", "process_injection"]},
    {"name": "Generic.Spy", "threat": "Spyware",
     "info": "Captures screenshots / webcam and sends them away.",
     "any": ["screenshot", "webcam"], "any2": _EXFIL},
    {"name": "Generic.Plugin.ForceOP", "threat": "Backdoor",
     "info": "Hidden trigger (chat message / join / UUID) that grants operator or permissions.",
     "any": _PRIV + ["sk_backdoor"]},
    {"name": "Generic.Plugin.HiddenConsole", "threat": "Backdoor",
     "info": "Hidden chat command that runs console commands invisibly.",
     "any": ["bd_hidden_cmd", "bd_uuid_dispatch", "sk_hidden_cmd", "bd_xclass_dispatch"]},
    {"name": "Generic.Plugin.ServerLeaker", "threat": "Server info leak",
     "info": "Leaks the server IP / operators / secrets to the attacker.",
     "any": ["server_info_exfil"]},
    {"name": "Generic.Loader.RemoteClass", "threat": "Loader",
     "info": "Downloads Java code at runtime and runs it from memory (the real payload is never in the jar).",
     "any": ["fracture_loader", "remote_classload", "download_define", "encrypted_payload", "crypto_load_stub"]},
    {"name": "Generic.Dropper", "threat": "Dropper",
     "info": "Downloads and runs an executable / second Java process.",
     "any": ["download_exec", "download_exec_jar", "discord_cdn_drop"]},
    {"name": "Generic.Infector.Jar", "threat": "Infector",
     "info": "Rewrites other jar files so the infection spreads to every mod/plugin.",
     "any": ["jar_infector"]},
    {"name": "Generic.Miner", "threat": "Crypto miner",
     "info": "Mines cryptocurrency on the victim's hardware.",
     "all": ["miner"]},
    {"name": "Generic.Persistence", "threat": "Persistence",
     "info": "Installs itself to run on system start-up outside of Minecraft.",
     "any": ["persist_windows", "persist_unix", "registry_write"], "any2": ["runtime_exec", "process_builder",
                                                                            "self_copy"]},
    {"name": "Generic.DefenseEvasion", "threat": "Defense evasion",
     "info": "Disables antivirus / bypasses UAC / tampers with the hosts file.",
     "any": ["uac_bypass", "defender_tamper", "hosts_write"]},
    {"name": "Vuln.BleedingPipe", "threat": "Vulnerable (RCE)",
     "info": "Deserialises network packets with ObjectInputStream: any player/server can run code on you "
             "(BleedingPipe, 2023). Update or remove this mod.",
     "any": ["bleedingpipe"]},
]
