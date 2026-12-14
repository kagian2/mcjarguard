/*
  Bundled MCJarGuard YARA rules. Matched against every archive entry (classes, resources) and the whole file.
  meta.family  -> treated as known malware (verdict MALICIOUS)
  meta.weight  -> otherwise, finding weight (default 30)
  Add your own .yar files to %APPDATA%\MCJarGuard\yara\
*/

rule MC_Fractureiser_Stage0
{
    meta:
        family = "Fractureiser"
        description = "fractureiser stage-0 C2 addresses in a class file"
    strings:
        $s1 = "85.217.144.130" ascii
        $s2 = "107.189.3.101" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and any of them
}

rule MC_Fractureiser_Artifacts
{
    meta:
        family = "Fractureiser"
        description = "fractureiser stage 1-3 artefacts"
    strings:
        $a = "libWebGL64.jar" ascii nocase
        $b = "dev/neko/nekoclient" ascii
        $c = "dev/neko/nekoinjector" ascii
        $d = "files-8ie.pages.dev" ascii
    condition:
        any of them
}

rule MC_Discord_Token_Grabber
{
    meta:
        description = "Discord token grabber: LevelDB path + token regex / encrypted-token marker"
        weight = 45
    strings:
        $p1 = "Local Storage\\leveldb" ascii nocase
        $p2 = "Local Storage/leveldb" ascii nocase
        $t1 = "dQw4w9WgXcQ:" ascii
        $t2 = "[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}" ascii
        $t3 = "mfa\\.[\\w-]{84}" ascii
    condition:
        any of ($p*) and any of ($t*)
}

rule MC_Webhook_Session_Stealer
{
    meta:
        description = "Minecraft session token getter and a Discord webhook in the same class"
        weight = 60
    strings:
        $w = /discord(app)?\.com\/api\/webhooks\/[0-9]{5,}/ ascii
        $s1 = "func_148254_d" ascii
        $s2 = "method_1674" ascii
        $s3 = "getAccessToken" ascii
        $s4 = "func_111286_b" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and $w and any of ($s*)
}

rule MC_Plugin_ForceOP_Strings
{
    meta:
        description = "Plugin with hidden '#'-commands next to setOp/dispatchCommand"
        weight = 25
    strings:
        $op = "setOp" ascii
        $dc = "dispatchCommand" ascii
        $chat = "AsyncPlayerChatEvent" ascii
        $h1 = "#op" ascii fullword
        $h2 = "#console" ascii
        $h3 = "#deop" ascii
        $h4 = "#exec" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and $chat and ($op or $dc) and any of ($h*)
}

rule Java_Embedded_PE_In_Class
{
    meta:
        description = "Class file carrying an embedded Windows executable (Base64 'TVqQ' header)"
        weight = 40
    strings:
        $b64pe = "TVqQAAMAAAAEAAAA" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and $b64pe
}

rule MC_Blockchain_DeadDrop_C2
{
    meta:
        description = "Reads its C2 address from a smart contract via public blockchain RPC nodes (EtherHiding)"
        weight = 40
    strings:
        $r1 = "polygon-rpc.com" ascii
        $r2 = "polygon.drpc.org" ascii
        $r3 = "publicnode.com" ascii
        $r4 = "rpc.ankr.com" ascii
        $r5 = "bsc-dataseed" ascii
        $r6 = "1rpc.io/" ascii
        $r7 = "infura.io" ascii
        $call = "eth_call" ascii
        $addr = /0x[0-9a-fA-F]{40}/ ascii
    condition:
        uint32be(0) == 0xCAFEBABE and (2 of ($r*) or (1 of ($r*) and ($call or $addr)))
}

rule MC_Session_Token_JSON_Exfil
{
    meta:
        description = "Builds a JSON body containing the Minecraft access token and posts it somewhere"
        weight = 30
    strings:
        $j1 = "\"accessToken\":\"" ascii
        $j2 = "\",\"accessToken\":\"" ascii
        $j3 = "\"mcUsername\"" ascii
        $legit1 = "authserver.mojang.com" ascii
        $legit2 = "api.minecraftservices.com" ascii
        $legit3 = "login.live.com" ascii
        $post = "POST" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and any of ($j*) and $post and not any of ($legit*)
}

rule MC_Telegram_Exfil
{
    meta:
        description = "Sends data to a Telegram bot from a class file"
        weight = 30
    strings:
        $t = "api.telegram.org/bot" ascii
        $m1 = "sendMessage" ascii
        $m2 = "sendDocument" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and $t and any of ($m*)
}

rule MC_Python_Second_Stage
{
    meta:
        description = "Java code that launches python.exe with a script (second-stage dropper)"
        weight = 30
    strings:
        $py1 = "python.exe" ascii
        $py2 = "pythonw.exe" ascii
        $s = "main.py" ascii
        $pb = "java/lang/ProcessBuilder" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and $pb and any of ($py*) and $s
}

rule MC_Plugin_CommandMap_Injection
{
    meta:
        description = "Plugin registers a command straight into the server's CommandMap via reflection"
        weight = 6
    strings:
        $f = "commandMap" ascii
        $r = "setAccessible" ascii
        $c = "org/bukkit/command/Command" ascii
    condition:
        uint32be(0) == 0xCAFEBABE and all of them
}

rule Java_Trust_All_TLS_With_Raw_HTTP
{
    meta:
        description = "Disables certificate checks and speaks HTTP by hand over sockets (C2 traffic hiding)"
        weight = 15
    strings:
        $tm = "javax/net/ssl/X509TrustManager" ascii
        $sock = "javax/net/ssl/SSLSocket" ascii
        $h1 = "Host: " ascii
        $h2 = "Content-Length: " ascii
    condition:
        uint32be(0) == 0xCAFEBABE and $tm and $sock and all of ($h*)
}
