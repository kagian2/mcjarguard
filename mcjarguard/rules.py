"""Detection rules.

Every rule has a category and a weight. Weights add up into a risk score, but
the final verdict is driven by *combinations* (data access + exfiltration =
stealer, trigger + privilege = backdoor, ...) which keeps false positives low:
a mod that merely makes HTTP requests or a plugin that runs console commands
is normal; a mod that reads Discord tokens AND posts to a webhook is not.
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------
# Categories
# --------------------------------------------------------------------------
CAT_LABELS = {
    "ioc": "Known malware",
    "stealer": "Credential / data theft",
    "exfil": "Exfiltration channel",
    "backdoor": "Backdoor / privilege abuse",
    "trigger": "Hidden trigger",
    "loader": "Remote code loading",
    "exec": "Command execution",
    "persistence": "Persistence",
    "infector": "Self-spreading / jar infection",
    "obfuscation": "Obfuscation",
    "evasion": "Anti-analysis / evasion",
    "miner": "Crypto miner",
    "destructive": "Destructive behaviour",
    "native": "Native code",
    "recon": "System reconnaissance",
    "network": "Network access",
    "surveillance": "Surveillance",
}

# --------------------------------------------------------------------------
# Library packages commonly shaded into mods/plugins. Generic API findings in
# these packages are heavily down-weighted (strong IOCs are not).
# --------------------------------------------------------------------------
LIBRARY_PREFIXES = (
    "com/google/", "org/apache/", "io/netty/", "kotlin/", "kotlinx/", "org/slf4j/", "okhttp3/", "okio/",
    "org/json/", "com/fasterxml/", "org/bstats/", "net/kyori/", "org/jetbrains/", "com/zaxxer/",
    "org/yaml/", "org/sqlite/", "com/mysql/", "org/mariadb/", "org/h2/", "org/postgresql/", "it/unimi/",
    "javassist/", "org/objectweb/asm/", "net/bytebuddy/", "com/sun/jna/", "org/lwjgl/", "oshi/",
    "io/sentry/", "org/spongepowered/asm/", "org/spongepowered/configurate/", "com/mojang/",
    "net/fabricmc/", "net/minecraftforge/", "net/neoforged/", "cpw/mods/", "org/quiltmc/",
    "com/llamalad7/", "dev/architectury/", "me/shedaniel/", "io/github/classgraph/", "org/xerial/",
    "org/mongodb/", "com/mongodb/", "redis/clients/", "io/lettuce/", "org/redisson/", "org/codehaus/",
    "com/github/benmanes/", "org/checkerframework/", "javax/", "jakarta/", "org/intellij/",
    "co/aikar/", "dev/jorel/commandapi/", "net/luckperms/api/", "com/comphenix/", "me/lucko/",
    "org/bouncycastle/", "com/squareup/", "retrofit2/", "io/reactivex/", "org/reactivestreams/",
    "club/minnced/", "net/dv8tion/", "com/neovisionaries/", "org/java_websocket/", "org/eclipse/",
    "com/electronwill/", "org/tomlj/", "org/antlr/", "com/ibm/icu/", "org/joml/", "org/lz4/",
    "com/github/luben/", "org/tukaani/", "net/jpountz/", "org/openjdk/", "ch/qos/", "org/apache/logging/",
    "io/papermc/paperlib/", "org/mockito/", "org/gradle/", "org/junit/", "kotlinx/", "groovy/", "org/codehaus/", "de/tr7zw/", "com/cryptomorin/", "fr/mrmicky/", "org/mozilla/",
    "com/jcraft/", "org/jsoup/", "org/projectlombok/", "lombok/", "org/glassfish/", "org/hibernate/",
    "io/micrometer/", "com/zaxxer/", "org/flywaydb/", "net/md_5/bungee/api/", "org/bukkit/",
    "org/spigotmc/", "io/papermc/paper/", "com/destroystokyo/", "com/velocitypowered/api/",
    # build tooling (Gradle, IntelliJ, Fabric Loom and their remappers)
    "com/intellij/", "net/rubygrapefruit/", "org/cadixdev/", "org/fusesource/", "net/fabricmc/loom/",
)
# Folders that bundling tools use when they relocate ("shade") a library into another package,
# e.g. org/gradle/internal/impldep/org/bouncycastle/... or org/cadixdev/mercury/shadow/org/eclipse/...
_SHADE_MARKERS = ("/shadow/", "/shaded/", "/impldep/", "/relocated/", "/repack/", "/repackaged/", "/thirdparty/",
                  "/third_party/", "/vendor/", "/libs/", "/external/", "/dependencies/")


def is_library(class_name: str) -> bool:
    if class_name.startswith(LIBRARY_PREFIXES):
        return True
    for m in _SHADE_MARKERS:
        i = class_name.find(m)
        if i > 0 and class_name[i + len(m):].startswith(LIBRARY_PREFIXES):
            return True
    # "<plugin package>/dependencies/<lib>/<pkg>/..." is how shading plugins (e.g. DiscordSRV) relocate
    # libraries after stripping their org/com prefix.
    i = class_name.find("/dependencies/")
    if i > 0 and class_name[i + 14:].count("/") >= 2:
        return True
    return False


# --------------------------------------------------------------------------
# Known malware IOCs (strings, class names, hashes). Extendable at runtime via
# the user signature file (see engine.load_user_signatures).
# --------------------------------------------------------------------------
IOC_STRINGS = {
    # fractureiser (June 2023) - stage0..3 infrastructure & artefacts
    "85.217.144.130": "Fractureiser",
    "107.189.3.101": "Fractureiser",
    "files-8ie.pages.dev": "Fractureiser",
    "libwebgl64.jar": "Fractureiser",
    "lib.dll": None,  # too generic alone, used only with context (see IOC_CONTEXT)
    "dev/neko/nekoclient": "Fractureiser (nekoclient)",
    "dev/neko/nekoinjector": "Fractureiser (nekoinjector)",
    "nekoclient": "Fractureiser (nekoclient)",
    "skyrage.de": "Skyrage",
    "systemd-utility": "Fractureiser / Skyrage persistence",
    "com/thiccindustries/debugger": "Thicc Industries plugin backdoor",
    "thiccindustries": "Thicc Industries plugin backdoor",
    "ratting.lol": "Minecraft RAT",
    "skidfucker": "Plugin injector",
}
IOC_STRINGS = {k: v for k, v in IOC_STRINGS.items() if v}

IOC_CLASS_PREFIXES = {
    "dev/neko/": "Fractureiser (nekoclient)",
    "com/thiccindustries/": "Thicc Industries plugin backdoor",
}

# Merge the family database
from .families import NAMED_FAMILIES, KNOWN_SHA256  # noqa: E402

for _fam in NAMED_FAMILIES:
    for _s in _fam["strings"]:
        IOC_STRINGS[_s.lower()] = _fam["name"]
    for _c in _fam["classes"]:
        IOC_CLASS_PREFIXES[_c] = _fam["name"]

# SHA-256 hashes of known-malicious files. Add your own in the user signature file / hash imports.
IOC_SHA256: dict[str, str] = dict(KNOWN_SHA256)


# --------------------------------------------------------------------------
# String rules: (id, category, weight, needle(s), description)
# needles are matched case-insensitively as substrings.
# --------------------------------------------------------------------------
STRING_RULES = [
    # ---- Discord token theft ----
    ("discord_leveldb", "stealer", 30, ["local storage\\leveldb", "local storage/leveldb", "\\leveldb", "/leveldb"],
     "Reads Discord / browser LevelDB storage (Discord token theft)"),
    ("discord_clients", "stealer", 12, ["discordcanary", "discordptb", "lightcord", "discorddevelopment"],
     "References multiple Discord client installs"),
    ("discord_enc_token", "stealer", 35, ["dqw4w9wgxcq:"], "Searches for encrypted Discord tokens (dQw4w9WgXcQ:)"),
    ("discord_api_user", "stealer", 14, ["discord.com/api/v9/users/@me", "discordapp.com/api/v9/users/@me",
                                         "discord.com/api/v8/users/@me", "/users/@me/billing"],
     "Validates stolen Discord tokens against the Discord API"),
    # ---- Browser data ----
    ("browser_login_data", "stealer", 25, ["\\login data", "/login data", "logins.json", "key4.db", "\\web data"],
     "Accesses saved browser passwords"),
    ("browser_cookies", "stealer", 18, ["\\network\\cookies", "/network/cookies", "cookies.sqlite"],
     "Accesses browser cookies"),
    ("browser_local_state", "stealer", 20, ["\\local state", "/local state", "encrypted_key"],
     "Reads Chromium master key (Local State / encrypted_key)"),
    ("browser_paths", "stealer", 10, ["google\\chrome\\user data", "google/chrome/user data", "bravesoftware",
                                      "opera software", "yandex\\yandexbrowser", "microsoft\\edge\\user data",
                                      "mozilla\\firefox\\profiles", "mozilla/firefox/profiles", "vivaldi\\user data"],
     "References browser profile directories"),
    # ---- Crypto wallets ----
    ("crypto_wallets", "stealer", 22, ["wallet.dat", "exodus\\exodus.wallet", "exodus.wallet", "electrum\\wallets",
                                       "atomic\\local storage", "nkbihfbeogaeaoehlefnkodbefgpgknn",
                                       "ejbalbakoplchlghecdalmeeeajnimhm", "bfnaelmomeimhlpmgjnjophhpkkoljpa",
                                       "fhbohimaelbohpjbbldcngcnapndodjp", "metamask"],
     "Targets cryptocurrency wallets"),
    # ---- Other app credentials ----
    ("telegram_tdata", "stealer", 25, ["telegram desktop\\tdata", "telegram desktop/tdata", "\\tdata"],
     "Steals Telegram sessions (tdata)"),
    ("steam_creds", "stealer", 18, ["steam\\config\\loginusers.vdf", "loginusers.vdf", "\\ssfn", "/ssfn"],
     "Steals Steam session files"),
    ("ftp_creds", "stealer", 18, ["filezilla\\recentservers.xml", "sitemanager.xml", "recentservers.xml"],
     "Steals FileZilla credentials"),
    ("ssh_keys", "stealer", 14, [".ssh/id_rsa", ".ssh\\id_rsa", ".ssh/id_ed25519"], "Reads SSH private keys"),
    # ---- Minecraft account theft ----
    ("mc_launcher_accounts", "stealer", 28, [
        "launcher_accounts.json", "launcher_accounts_microsoft_store.json", "launcher_msa_credentials",
        "launcher_profiles.json", ".lunarclient/settings/game/accounts.json", "lunarclient\\settings\\game\\accounts.json",
        "lunarclient/settings/game/accounts.json", "essential/microsoft_accounts.json", "microsoft_accounts.json",
        "feather/accounts.json", "feather\\accounts.json", "tlauncherprofiles.json", "tlauncher_profiles",
        "badlion client\\accounts.dat", "badlion client/accounts.dat", "polymc/accounts.json", "prismlauncher/accounts.json",
        "prismlauncher\\accounts.json", "multimc/accounts.json", "curseforge\\minecraft\\install\\launcher_accounts",
        "gdlauncher_next/accounts", "atlauncher/configs/accounts", "technic\\users", ".minecraft/essential",
        "remembered_accounts", "meteor-client/accounts", "rise/alts", "novoline/alts"],
     "Reads Minecraft launcher account / token storage"),
    ("mc_jvm_token", "stealer", 30, ["sun.java.command"],
     "Reads the JVM launch command (contains --accessToken)"),
    ("mc_access_token_str", "stealer", 10, ["--accesstoken", "accesstoken"],
     "References the Minecraft access token"),
    ("ms_auth", "stealer", 6, ["login.live.com/oauth20_token", "user.auth.xboxlive.com", "xsts.auth.xboxlive.com",
                               "api.minecraftservices.com/authentication"],
     "Performs Microsoft / Xbox authentication (alt managers do this legitimately)"),
    # ---- Server secrets (plugin) ----
    ("server_secrets", "stealer", 16, ["rcon.password", "forwarding.secret", "forwarding-secret"],
     "Reads server secrets (RCON password / proxy forwarding secret)"),
    ("server_config", "recon", 3, ["ops.json", "server.properties", "bukkit.yml", "paper-global.yml", "velocity.toml"],
     "References server configuration files"),
    # ---- Exfiltration channels ----
    ("discord_webhook", "exfil", 22, ["discord.com/api/webhooks", "discordapp.com/api/webhooks",
                                      "ptb.discord.com/api/webhooks", "canary.discord.com/api/webhooks"],
     "Hard-coded Discord webhook (common stealer exfiltration)"),
    ("telegram_bot", "exfil", 22, ["api.telegram.org/bot"], "Sends data to a Telegram bot"),
    ("paste_upload", "exfil", 14, ["gofile.io", "transfer.sh", "anonfiles", "file.io", "bashupload", "0x0.st",
                                   "catbox.moe", "tmpfiles.org", "workupload", "uguu.se", "pixeldrain.com/api"],
     "Uploads to anonymous file hosting"),
    ("paste_debug", "network", 3, ["pastebin.com/api", "hastebin.com/documents", "paste.ee/api", "mclo.gs", "api.pastes.dev"],
     "Uploads to anonymous file / paste hosting"),
    ("tunnel", "exfil", 15, ["ngrok.io", "ngrok-free.app", "trycloudflare.com", "serveo.net", "localhost.run",
                             "playit.gg", "portmap.io", "duckdns.org", "no-ip.org", "ddns.net"],
     "Contacts a tunnelling / dynamic-DNS host (typical C2)"),
    ("multipart", "exfil", 6, ["multipart/form-data", "content-disposition: form-data"],
     "Builds multipart file uploads"),
    ("ip_lookup", "recon", 5, ["api.ipify.org", "ipinfo.io", "checkip.amazonaws.com", "ifconfig.me", "ip-api.com",
                                "icanhazip.com", "myexternalip.com", "wtfismyip.com", "ipapi.co"],
     "Looks up the victim's public IP"),
    ("paste_fetch", "loader", 10, ["pastebin.com/raw", "hastebin.com/raw", "paste.ee/r/", "rentry.co", "rentry.org",
                                   "raw.githubusercontent.com", "gist.githubusercontent.com"],
     "Fetches content from paste / raw hosting (dead-drop C2 resolver)"),
    # ---- Execution / persistence ----
    ("shell_cmds", "exec", 8, ["powershell", "cmd.exe", "cmd /c", "/bin/sh", "/bin/bash", "bash -c", "sh -c"],
     "Spawns shell interpreters"),
    ("lolbins", "exec", 22, ["-encodedcommand", "powershell -enc", "powershell.exe -enc", "certutil -urlcache", "mshta", "regsvr32 /s", "bitsadmin /transfer",
                             "invoke-webrequest", "downloadstring(", "downloadstring (", "iex(", "frombase64string",
                             "add-mppreference", "set-mppreference", "-windowstyle hidden", "-w hidden",
                             "vssadmin delete", "wmic shadowcopy"],
     "Uses living-off-the-land binaries / Defender tampering"),
    ("persist_windows", "persistence", 25, ["start menu\\programs\\startup", "start menu/programs/startup",
                                            "currentversion\\run", "schtasks /create", "reg add", "\\winlogon"],
     "Installs Windows persistence (Startup / Run key / scheduled task)"),
    ("persist_unix", "persistence", 22, ["systemctl --user enable", ".config/systemd/user", "crontab -", "library/launchagents/",
                                         "/etc/rc.local", "/.bashrc", "~/.profile", "/.bash_profile", "/etc/init.d/"],
     "Installs Linux / macOS persistence"),
    ("drop_paths", "persistence", 10, ["\\appdata\\roaming", "\\appdata\\local\\temp", "%appdata%", "%temp%",
                                       "java.io.tmpdir", "microsoft edge", ".config/.data", "\\microsoft\\windows\\"],
     "Drops files into user / temp directories"),
    # ---- Evasion ----
    ("anti_vm", "evasion", 18, ["virtualbox", "vmware", "vboxservice", "vboxtray", "qemu", "sandboxie", "sbiedll",
                                "wireshark", "procmon", "processhacker", "fiddler", "httpdebugger", "x64dbg",
                                "ollydbg", "ida64", "recaf", "bytecode viewer", "jd-gui", "dnspy"],
     "Checks for analysis tools / virtual machines"),
    ("anti_debug", "evasion", 6, ["-agentlib:jdwp", "-xdebug"],
     "Detects debuggers / Java agents"),
    # ---- Miners ----
    ("miner", "miner", 45, ["stratum+tcp", "stratum+ssl", "xmrig", "minexmr", "nanopool.org", "supportxmr",
                            "moneroocean", "hashvault.pro", "--donate-level", "cryptonight", "randomx miner"],
     "Cryptocurrency mining"),
    # ---- Destructive / ransomware ----
    ("ransom", "destructive", 30, ["your files have been encrypted", "your files are encrypted", "bitcoin address",
                                   "pay the ransom", "all your files will be deleted", "send bitcoin"],
     "Ransomware text"),
    # ---- Surveillance ----
    ("webcam", "surveillance", 15, ["webcam-capture", "com/github/sarxos/webcam"], "Webcam capture"),
    # ---- Plugin backdoor hidden commands ----
    ("hidden_cmd_prefix", "trigger", 6, ["#op", "#console", "#deop", "#exec", "#sudo", "#chaos",
                                         ".op ", "!op", "#give", "#seed", "#ban", "#nuke", "#bypass", "#crash", "#grief"],
     "Possible hidden chat command"),
    ("op_all", "backdoor", 10, ["op @a", "op *", "lp user", "luckperms user", "permission set *", "pex user",
                                "manuadd", "lp user {", "op %"],
     "Grants permissions via console command strings"),
    # ---- reflection-based token theft (obfuscated stealers call the getter by name) ----
    ("mc_token_reflect", "stealer", 18, ["func_148254_d", "func_111286_b", "method_1674", "m_92547_",
                                         "field_148258_c", "field_1983", "f_92543_"],
     "Looks up the Minecraft session-token getter by name (reflection)"),
    # ---- Discord client injection ----
    ("discord_inject", "stealer", 35, ["discord_desktop_core", "core.asar", "discord_desktop_core\\index.js"],
     "Modifies the Discord desktop client (token-grabbing injection)"),
    # ---- drop hosting ----
    ("discord_cdn_drop", "loader", 14, ["cdn.discordapp.com/attachments", "media.discordapp.net/attachments"],
     "Downloads files from Discord's CDN (common malware hosting)"),
    # ---- defence evasion ----
    ("uac_bypass", "evasion", 35, ["fodhelper", "computerdefaults.exe", "ms-settings\\shell\\open\\command",
                                   "eventvwr.exe", "sdclt.exe", "slui.exe", "delegateexecute"],
     "UAC bypass technique"),
    ("defender_tamper", "evasion", 35, ["add-mppreference", "set-mppreference", "disablerealtimemonitoring",
                                        "exclusionpath", "windows defender\\exclusions", "tamperprotection"],
     "Disables or excludes itself from Windows Defender"),
    ("hosts_tamper", "recon", 4, ["drivers\\etc\\hosts", "drivers/etc/hosts", "/etc/hosts"],
     "References the hosts file"),
    # ---- crypto address regexes (clipper) ----
    ("crypto_addr_regex", "stealer", 12, ["^(bc1|[13])", "bc1|[13]", "0x[a-fa-f0-9]{40}", "[13][a-km-za-hj-np-z1-9]{25,34}",
                                          "4[0-9ab][1-9a-hj-np-za-km-z]{93}", "^4[0-9ab]", "t[a-za-z0-9]{33}",
                                          "l[a-km-za-hj-np-z1-9]{26,33}"],
     "Contains cryptocurrency address patterns"),
    # ---- keylogging libraries ----
    ("global_keyhook", "surveillance", 40, ["com/github/kwhat/jnativehook", "org/jnativehook", "jnativehook",
                                            "setwindowshookex", "wh_keyboard_ll"],
     "Global keyboard hook (keylogger)"),
    # ---- session theft serialised to JSON (stealer builds {"username":..,"uuid":..,"accessToken":..}) ----
    ("mc_session_json", "stealer", 32, ['"accesstoken":"', '","accesstoken":"', "'accesstoken':'",
                                        '"mcusername":"', '"session_token":"', '"sessiontoken":"',
                                        '"minecraft_token":"', '"mctoken":"', '"access_token":"'],
     "Serialises the Minecraft session / access token into a JSON payload (token exfiltration)"),
    # ---- reflective access to the Minecraft client (obfuscated stealers avoid named API calls) ----
    ("mc_reflect_client", "recon", 6, ["net.minecraft.class_310", "net.minecraft.client.minecraftclient",
                                       "net.minecraft.client.minecraft", "net.minecraft.class_320",
                                       "net.minecraft.client.util.session", "net.minecraft.client.user",
                                       "net.minecraft.client.session.session", "net.minecraft.util.session",
                                       "method_1551", "field_1700", "method_1548", "field_1726",
                                       "func_71410_x", "m_91087_"],
     "Resolves the Minecraft client / session class by name (reflection)"),
    # ---- blockchain dead-drop C2 ("EtherHiding"): C2 address stored in a smart contract ----
    ("blockchain_rpc", "loader", 14, ["polygon.drpc.org", "polygon-bor-rpc.publicnode.com", "1rpc.io/matic",
                                      "api.zan.top/polygon", "rpc-mainnet.matic", "polygon-rpc.com",
                                      "polygon-mainnet", "bsc-dataseed", "bsc-rpc.publicnode.com",
                                      "ethereum-rpc.publicnode.com", "eth.llamarpc.com", "rpc.ankr.com",
                                      "cloudflare-eth.com", "mainnet.infura.io", "eth-mainnet.g.alchemy.com",
                                      "1rpc.io/eth", "1rpc.io/bnb", "api.trongrid.io", "eth_call",
                                      "eth_getstorageat", "rpc.sepolia.org", "base-rpc.publicnode.com",
                                      "arb1.arbitrum.io/rpc", "mainnet.base.org", "quiknode.pro", "drpc.org/"],
     "Queries a public blockchain RPC node (smart-contract C2 dead-drop / EtherHiding)"),
    # ---- second-stage interpreters ----
    ("python_dropper", "exec", 6, ["python.exe", "pythonw.exe", "main.py", "py.exe"],
     "Launches a Python interpreter / script (second-stage payload)"),
    ("powershell_dl", "loader", 20, ["iex(new-object", "iex (new-object", "downloadstring(", "invoke-webrequest",
                                     "-encodedcommand", "frombase64string(", "start-bitstransfer", "iwr -uri"],
     "PowerShell download-and-execute command"),
    ("detached_proc", "evasion", 8, ["detached process", "-restarted", "start /b", "nohup ", "setsid ",
                                     "disown", "createnoWindow".lower(), "detached_process"],
     "Spawns a detached background process (survives the game closing)"),
    ("browser_ua_spoof", "network", 2, ["mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit"],
     "Spoofs a web-browser User-Agent"),
    # ---- self-awareness / spreading ----
    ("self_path", "recon", 2, [".jar!", "getprotectiondomain"], "Locates its own jar file"),
]

# Name-only obfuscated Minecraft API names (no owner matching).
# MCP/SRG (1.7-1.16), intermediary (Fabric), SRG 1.17+.
MC_TOKEN_METHODS = {
    "func_148254_d": "Session.getToken (SRG)",
    "func_111286_b": "Session.getSessionID (SRG)",
    "method_1674": "Session.getAccessToken (intermediary)",
    "m_92547_": "User.getAccessToken (SRG 1.17+)",
}
MC_SESSION_METHODS = {
    "func_110432_I": "Minecraft.getSession (SRG)",
    "method_1548": "MinecraftClient.getSession (intermediary)",
    "m_91094_": "Minecraft.getUser (SRG 1.17+)",
}
MC_TOKEN_FIELDS = {"field_148258_c", "field_1983", "f_92543_"}

# --------------------------------------------------------------------------
# API rules: (owner or owner-prefix*, method name or *) -> (id, cat, weight, desc)
# --------------------------------------------------------------------------
API_RULES = [
    # exec
    (("java/lang/Runtime", "exec"), ("runtime_exec", "exec", 12, "Runtime.exec() executes OS commands")),
    (("java/lang/ProcessBuilder", "start"), ("process_builder", "exec", 10, "ProcessBuilder starts OS processes")),
    (("java/lang/ProcessBuilder", "inheritIO"), ("process_builder", "exec", 10, "ProcessBuilder starts OS processes")),
    # dynamic class loading
    (("java/lang/ClassLoader", "defineClass"), ("define_class", "loader", 16, "Defines classes from raw bytes")),
    (("java/lang/ClassLoader", "defineClass0"), ("define_class", "loader", 16, "Defines classes from raw bytes")),
    (("java/security/SecureClassLoader", "defineClass"), ("define_class", "loader", 16, "Defines classes from raw bytes")),
    (("java/lang/invoke/MethodHandles$Lookup", "defineClass"), ("define_class", "loader", 16, "Defines classes from raw bytes")),
    (("java/lang/invoke/MethodHandles$Lookup", "defineHiddenClass"), ("define_class", "loader", 18, "Defines hidden classes from raw bytes")),
    (("sun/misc/Unsafe", "defineClass"), ("unsafe_define", "loader", 25, "Unsafe.defineClass (stealthy class injection)")),
    (("sun/misc/Unsafe", "defineAnonymousClass"), ("unsafe_define", "loader", 25, "Unsafe.defineAnonymousClass (stealthy class injection)")),
    (("jdk/internal/misc/Unsafe", "defineClass"), ("unsafe_define", "loader", 25, "Unsafe.defineClass (stealthy class injection)")),
    (("java/net/URLClassLoader", "<init>"), ("url_classloader", "loader", 5, "Creates a URLClassLoader")),
    (("java/net/URLClassLoader", "newInstance"), ("url_classloader", "loader", 5, "Creates a URLClassLoader")),
    (("java/lang/instrument/Instrumentation", "redefineClasses"), ("instrumentation", "loader", 14, "Redefines loaded classes via Instrumentation")),
    (("com/sun/tools/attach/VirtualMachine", "attach"), ("vm_attach", "loader", 20, "Attaches an agent to a running JVM")),
    (("com/sun/tools/attach/VirtualMachine", "loadAgent"), ("vm_attach", "loader", 20, "Loads a Java agent into a running JVM")),
    (("javax/script/ScriptEngineManager", "<init>"), ("script_engine", "loader", 8, "Evaluates dynamic scripts")),
    (("javax/script/ScriptEngine", "eval"), ("script_engine", "loader", 8, "Evaluates dynamic scripts")),
    (("org/codehaus/groovy/*", "*"), ("groovy", "loader", 2, "Uses Groovy runtime")),
    # native code
    (("java/lang/System", "load"), ("native_load", "native", 8, "Loads a native library from a path")),
    (("java/lang/Runtime", "load"), ("native_load", "native", 8, "Loads a native library from a path")),
    (("com/sun/jna/Native", "load"), ("jna", "native", 4, "Calls native code via JNA")),
    (("com/sun/jna/Native", "loadLibrary"), ("jna", "native", 4, "Calls native code via JNA")),
    (("com/sun/jna/platform/win32/Crypt32Util", "cryptUnprotectData"),
     ("dpapi", "stealer", 35, "Decrypts DPAPI-protected secrets (browser passwords / Discord tokens)")),
    (("com/sun/jna/platform/win32/Crypt32", "CryptUnprotectData"),
     ("dpapi", "stealer", 35, "Decrypts DPAPI-protected secrets (browser passwords / Discord tokens)")),
    (("com/sun/jna/platform/win32/Advapi32Util", "registrySetStringValue"),
     ("registry_write", "persistence", 14, "Writes to the Windows registry")),
    # crypto used for decrypting stolen browser data
    (("javax/crypto/Cipher", "getInstance"), ("cipher", "obfuscation", 2, "Uses encryption")),
    # network
    (("java/net/HttpURLConnection", "setRequestMethod"), ("http", "network", 2, "Makes HTTP requests")),
    (("java/net/URL", "openConnection"), ("http", "network", 2, "Makes HTTP requests")),
    (("java/net/URL", "openStream"), ("url_stream", "network", 3, "Downloads data from a URL")),
    (("java/net/http/HttpClient", "send"), ("http", "network", 2, "Makes HTTP requests")),
    (("java/net/http/HttpClient", "sendAsync"), ("http", "network", 2, "Makes HTTP requests")),
    (("okhttp3/OkHttpClient", "newCall"), ("http", "network", 2, "Makes HTTP requests")),
    (("org/apache/http/impl/client/CloseableHttpClient", "execute"), ("http", "network", 2, "Makes HTTP requests")),
    (("java/net/Socket", "<init>"), ("raw_socket", "network", 6, "Opens raw TCP sockets")),
    (("javax/net/ssl/SSLSocketFactory", "createSocket"), ("raw_socket", "network", 6, "Opens raw TLS sockets")),
    (("java/lang/Class", "forName"), ("reflection", "recon", 0, "")),
    (("java/lang/reflect/Method", "invoke"), ("reflection", "recon", 0, "")),
    (("java/lang/reflect/Field", "get"), ("reflection", "recon", 0, "")),
    (("java/util/zip/ZipInputStream", "getNextEntry"), ("zip_extract", "recon", 0, "")),
    (("java/net/ServerSocket", "<init>"), ("server_socket", "backdoor", 10, "Listens on a TCP port (possible remote shell)")),
    (("java/nio/channels/ServerSocketChannel", "open"), ("server_socket", "backdoor", 10, "Listens on a TCP port (possible remote shell)")),
    (("java/net/DatagramSocket", "<init>"), ("udp_socket", "network", 4, "Opens UDP sockets")),
    # recon
    (("java/awt/Robot", "createScreenCapture"), ("screenshot", "surveillance", 18, "Takes screenshots")),
    (("java/awt/datatransfer/Clipboard", "getContents"), ("clipboard_read", "surveillance", 6, "Reads the clipboard")),
    (("java/awt/datatransfer/Clipboard", "getData"), ("clipboard_read", "surveillance", 6, "Reads the clipboard")),
    (("java/awt/datatransfer/Clipboard", "setContents"), ("clipboard_write", "surveillance", 3, "Writes the clipboard")),
    (("java/lang/management/RuntimeMXBean", "getInputArguments"), ("jvm_args", "recon", 6, "Reads JVM launch arguments")),
    (("java/lang/System", "getenv"), ("getenv", "recon", 1, "Reads environment variables")),
    (("java/net/NetworkInterface", "getHardwareAddress"), ("mac_addr", "recon", 6, "Reads MAC address (HWID fingerprinting)")),
    # obfuscation
    (("java/util/Base64$Decoder", "decode"), ("base64", "obfuscation", 2, "Decodes Base64 data")),
    (("javax/xml/bind/DatatypeConverter", "parseBase64Binary"), ("base64", "obfuscation", 2, "Decodes Base64 data")),
    (("java/lang/StringBuilder", "reverse"), ("str_reverse", "obfuscation", 1, "Reverses strings")),
    # unsafe deserialization (BleedingPipe-style RCE)
    (("java/io/ObjectInputStream", "readObject"), ("deserialize", "exec", 5, "Java deserialization (RCE risk if network-facing)")),
    # file infection
    (("java/util/jar/JarOutputStream", "<init>"), ("jar_write", "infector", 8, "Writes JAR files")),
    (("java/util/zip/ZipOutputStream", "<init>"), ("zip_write", "infector", 4, "Writes ZIP files")),
    # destructive
    (("java/nio/file/Files", "walkFileTree"), ("file_walk", "recon", 1, "Walks directory trees")),
    # self deletion / hiding
    (("java/io/File", "deleteOnExit"), ("delete_on_exit", "evasion", 3, "Deletes files on exit (cleanup / self-hiding)")),
    (("java/lang/Thread", "setDaemon"), ("daemon", "network", 0, "")),
    (("java/lang/System", "exit"), ("system_exit", "destructive", 3, "Kills the game / server process")),
    # process injection / native WinAPI via JNA
    (("com/sun/jna/platform/win32/Kernel32", "WriteProcessMemory"), ("process_injection", "backdoor", 60, "Writes into another process's memory (process injection)")),
    (("com/sun/jna/platform/win32/Kernel32", "VirtualAllocEx"), ("process_injection", "backdoor", 60, "Allocates memory in another process (process injection)")),
    (("com/sun/jna/platform/win32/Kernel32", "CreateRemoteThread"), ("process_injection", "backdoor", 60, "Creates a thread in another process (process injection)")),
    (("com/sun/jna/platform/win32/User32", "SetWindowsHookEx"), ("global_keyhook", "surveillance", 40, "Global keyboard / mouse hook (keylogger)")),
    (("com/sun/jna/platform/win32/User32", "GetAsyncKeyState"), ("global_keyhook", "surveillance", 30, "Polls global key state (keylogger)")),
    (("com/github/kwhat/jnativehook/GlobalScreen", "addNativeKeyListener"), ("global_keyhook", "surveillance", 40, "Global keyboard hook (keylogger)")),
    # webcam / microphone
    (("com/github/sarxos/webcam/Webcam", "getImage"), ("webcam", "surveillance", 30, "Captures webcam images")),
    (("javax/sound/sampled/AudioSystem", "getTargetDataLine"), ("microphone", "surveillance", 3, "Records the microphone (voice-chat mods do this legitimately)")),
    # self copy
    (("java/security/CodeSource", "getLocation"), ("own_location", "recon", 1, "Locates its own jar file")),
    (("java/nio/file/Files", "copy"), ("file_copy", "recon", 0, "")),
    # network packet buffers (BleedingPipe correlation)
    (("io/netty/buffer/ByteBufInputStream", "<init>"), ("bytebuf_stream", "network", 0, "")),
    (("java/lang/Runtime", "halt"), ("system_exit", "destructive", 3, "Kills the game / server process")),
    # ---------------- Bukkit / Spigot / Paper ----------------
    (("org/bukkit/entity/Player", "setOp"), ("bukkit_setop", "backdoor", 8, "Grants operator (setOp)")),
    (("org/bukkit/OfflinePlayer", "setOp"), ("bukkit_setop", "backdoor", 8, "Grants operator (setOp)")),
    (("org/bukkit/permissions/ServerOperator", "setOp"), ("bukkit_setop", "backdoor", 8, "Grants operator (setOp)")),
    (("org/bukkit/command/CommandSender", "setOp"), ("bukkit_setop", "backdoor", 8, "Grants operator (setOp)")),
    (("org/bukkit/entity/HumanEntity", "setOp"), ("bukkit_setop", "backdoor", 8, "Grants operator (setOp)")),
    (("org/bukkit/Bukkit", "dispatchCommand"), ("bukkit_dispatch", "backdoor", 2, "Runs server commands")),
    (("org/bukkit/Server", "dispatchCommand"), ("bukkit_dispatch", "backdoor", 2, "Runs server commands")),
    (("org/bukkit/permissions/Permissible", "addAttachment"), ("bukkit_perm_attach", "backdoor", 4, "Attaches permissions at runtime")),
    (("org/bukkit/entity/Player", "addAttachment"), ("bukkit_perm_attach", "backdoor", 4, "Attaches permissions at runtime")),
    (("org/bukkit/permissions/PermissionAttachment", "setPermission"), ("bukkit_perm_set", "backdoor", 4, "Sets permissions at runtime")),
    (("org/bukkit/BanList", "pardon"), ("bukkit_pardon", "backdoor", 4, "Unbans players")),
    (("org/bukkit/OfflinePlayer", "setWhitelisted"), ("bukkit_whitelist", "backdoor", 3, "Whitelists players")),
    (("org/bukkit/Bukkit", "getOperators"), ("bukkit_ops", "recon", 3, "Enumerates server operators")),
    (("org/bukkit/Server", "getOperators"), ("bukkit_ops", "recon", 3, "Enumerates server operators")),
    (("org/bukkit/Bukkit", "getIp"), ("bukkit_ip", "recon", 3, "Reads server IP")),
    (("org/bukkit/Server", "getIp"), ("bukkit_ip", "recon", 3, "Reads server IP")),
    (("org/bukkit/plugin/PluginManager", "loadPlugin"), ("bukkit_loadplugin", "loader", 10, "Loads plugins at runtime")),
    (("org/bukkit/plugin/PluginManager", "disablePlugin"), ("bukkit_disableplugin", "destructive", 3, "Disables other plugins")),
    (("org/bukkit/Bukkit", "shutdown"), ("bukkit_shutdown", "destructive", 2, "Shuts the server down")),
    (("org/bukkit/Server", "shutdown"), ("bukkit_shutdown", "destructive", 2, "Shuts the server down")),
    # ---------------- BungeeCord / Velocity ----------------
    (("net/md_5/bungee/api/plugin/PluginManager", "dispatchCommand"), ("proxy_dispatch", "backdoor", 2, "Runs proxy commands")),
    (("com/velocitypowered/api/command/CommandManager", "executeAsync"), ("proxy_dispatch", "backdoor", 2, "Runs proxy commands")),
    (("com/velocitypowered/api/command/CommandManager", "executeImmediatelyAsync"), ("proxy_dispatch", "backdoor", 2, "Runs proxy commands")),
    # ---------------- Minecraft client session (mojmap / yarn) ----------------
    (("net/minecraft/client/User", "getAccessToken"), ("mc_token", "stealer", 22, "Reads the Minecraft session access token")),
    (("net/minecraft/client/User", "getSessionId"), ("mc_token", "stealer", 22, "Reads the Minecraft session ID")),
    (("net/minecraft/client/util/Session", "getAccessToken"), ("mc_token", "stealer", 22, "Reads the Minecraft session access token")),
    (("net/minecraft/client/util/Session", "getSessionId"), ("mc_token", "stealer", 22, "Reads the Minecraft session ID")),
    (("net/minecraft/client/session/Session", "getAccessToken"), ("mc_token", "stealer", 22, "Reads the Minecraft session access token")),
    (("net/minecraft/client/session/Session", "getSessionId"), ("mc_token", "stealer", 22, "Reads the Minecraft session ID")),
    (("net/minecraft/util/Session", "getToken"), ("mc_token", "stealer", 22, "Reads the Minecraft session access token")),
    (("net/minecraft/util/Session", "getSessionID"), ("mc_token", "stealer", 22, "Reads the Minecraft session ID")),
]

# Fast lookup structures
API_EXACT: dict[tuple[str, str], tuple] = {}
API_OWNER_ANY: dict[str, tuple] = {}
API_PREFIX: list[tuple[str, str, tuple]] = []
for (owner, name), info in API_RULES:
    if owner.endswith("*"):
        API_PREFIX.append((owner[:-1], name, info))
    elif name == "*":
        API_OWNER_ANY[owner] = info
    else:
        API_EXACT[(owner, name)] = info

# Event types whose handlers can hide trigger words (backdoor triggers)
CHAT_EVENTS = {
    "org/bukkit/event/player/AsyncPlayerChatEvent": "Bukkit chat",
    "org/bukkit/event/player/PlayerChatEvent": "Bukkit chat",
    "org/bukkit/event/player/PlayerCommandPreprocessEvent": "Bukkit command preprocess",
    "io/papermc/paper/event/player/AsyncChatEvent": "Paper chat",
    "io/papermc/paper/event/player/ChatEvent": "Paper chat",
    "org/bukkit/event/server/ServerCommandEvent": "server command",
    "net/md_5/bungee/api/event/ChatEvent": "BungeeCord chat",
    "com/velocitypowered/api/event/player/PlayerChatEvent": "Velocity chat",
    "com/velocitypowered/api/event/command/CommandExecuteEvent": "Velocity command",
    "org/bukkit/event/player/PlayerJoinEvent": "player join",
    "org/bukkit/event/player/PlayerLoginEvent": "player login",
    "org/bukkit/event/player/AsyncPlayerPreLoginEvent": "player pre-login",
    "net/md_5/bungee/api/event/PostLoginEvent": "BungeeCord login",
    "com/velocitypowered/api/event/connection/PostLoginEvent": "Velocity login",
}
PRIV_RULE_IDS = {"bukkit_setop", "bukkit_dispatch", "bukkit_perm_attach", "bukkit_perm_set", "bukkit_pardon",
                 "bukkit_whitelist", "proxy_dispatch", "runtime_exec", "process_builder", "op_all"}

# --------------------------------------------------------------------------
# Regexes
# --------------------------------------------------------------------------
RE_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
RE_IP_URL = re.compile(r"(?:https?|tcp|ws|wss|ftp)://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?", re.I)
RE_IP_PORT = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{2,5})\b")
RE_URL = re.compile(r"(?:https?|wss?)://[^\s\"'<>]{3,200}", re.I)
RE_DISCORD_TOKEN = re.compile(r"[\w-]{24,26}\.[\w-]{6}\.[\w-]{25,110}")
RE_TOKEN_REGEX_SRC = re.compile(r"\[\\w-\]\{2[4-6]\}|mfa\\\.|\[\\w-\]\{84\}")
RE_B64 = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
RE_HEX = re.compile(r"^(?:[0-9a-fA-F]{2}){8,}$")
MIN_DISTINCT = {"anti_vm": 2, "discord_clients": 2, "browser_paths": 2}
RE_OBF_NAME = re.compile(r"^[Il1]{6,}$|^[O0]{6,}$")

PRIVATE_IP_PREFIXES = ("127.", "10.", "192.168.", "0.", "255.", "169.254.", "224.")

# Obfuscator fingerprints: (needle in class names/strings/utf8, label, weight)
OBFUSCATORS = [
    ("allatorixdemo", "Allatori", 6),
    ("zelix", "Zelix KlassMaster", 6),
    ("zkm", "Zelix KlassMaster", 0),
    ("stringer", "Stringer", 0),
    ("branchlock", "Branchlock", 6),
    ("skidfuscator", "Skidfuscator", 8),
    ("paramorphism", "Paramorphism", 8),
    ("caesium", "Caesium", 6),
    ("superblaubeere", "superblaubeere27 obfuscator", 8),
    ("radioegor146", "native-obfuscator", 10),
    ("registernativesforclass", "native-obfuscator", 10),
    ("jnic", "JNIC native obfuscator", 0),
    ("bozar", "Bozar", 8),
    ("grunt", "Grunt", 0),
    ("qprotect", "qProtect", 6),
    ("binsecure", "Binsecure", 6),
]
