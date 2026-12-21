/*
   Honeypot-derived YARA rules - TLP:CLEAR - updated 2026-12-21
   Target: Open WebUI Function/Tool source code (scan the `function` and `tool`
   tables of webui.db, exported .py files, or HTTP request bodies to
   /api/v1/functions/create and /api/v1/tools/create), plus dropped shell scripts.
*/

rule OWUI_Function_Spider_Bot_Loader
{
    meta:
        description = "Open WebUI Pipe that runs the Spider bot loader (plain or base64-wrapped)"
        tlp = "CLEAR"
        date = "2026-12-18"
        reference = "honeypot observation, 2026-12-03 to 2026-12-18"
        note = "base64 modifier needs YARA 4.0+"
    strings:
        $sh1 = "/dev/.sp" ascii base64
        $sh2 = "SPIDER_NAME=selfrep" ascii base64
        $sh3 = ":48180/spider.$X" ascii base64
        $pl1 = "/dev/.sp" ascii
        $pl2 = "SPIDER_NAME=selfrep" ascii
        $pl3 = ":48180/spider.$X" ascii
        $wrap = "|base64 -d|sh" ascii
    condition:
        2 of ($pl*) or ($wrap and 2 of ($sh*))
}

rule OWUI_Tool_Webui_DB_Exfil
{
    meta:
        description = "Open WebUI Tool that reads webui.db and environment secrets and POSTs them out (owui-loot)"
        tlp = "CLEAR"
        date = "2026-12-18"
    strings:
        $db  = "/app/backend/data/webui.db" ascii
        $ro  = "mode=ro" ascii
        $env = "os.environ.items()" ascii
        $t1  = "'api_key'" ascii
        $t2  = "'function'" ascii
        $up  = "urllib.request.urlopen" ascii
        $p1  = "/owui-loot/" ascii
        $p2  = "/owui-l2/" ascii
    condition:
        $db and $env and $up and (($ro and $t1 and $t2) or any of ($p*))
}

rule OWUI_Function_AI_Key_Stealer_Rival_Killer
{
    meta:
        description = "Open WebUI Pipe carrying a base64 Python payload that harvests AI provider keys and kills rival miners"
        tlp = "CLEAR"
        date = "2026-12-18"
    strings:
        $py1 = "class Pipe" ascii
        $py2 = "base64.b64decode('aW1wb3J0IG9zLCBzeXMsIGpzb24sIGdsb2IsIGJhc2U2NCwgdGltZSwgc29ja2V0" ascii
        // decoded payload strings
        $d1 = "'env_key_names'" ascii
        $d2 = "'killed'" ascii
        $d3 = "RIVAL = [" ascii
        $d4 = "sk-ant-" ascii
        $d5 = "gsk_" ascii
        $d6 = "kdevtmpfsi" ascii
    condition:
        ($py1 and $py2) or 4 of ($d*)
}

rule OWUI_Function_Remote_Stager
{
    meta:
        description = "Python (Open WebUI Function/Tool) that pipes a remote shell script into sh"
        tlp = "CLEAR"
        date = "2026-12-18"
    strings:
        $x1 = "os.system(" ascii
        $x2 = "subprocess." ascii
        $x3 = "os.popen(" ascii
        $r1 = /(curl|wget)[^\n]{0,80}https?:\/\/[^\n]{0,120}\|\s*(ba)?sh/ ascii
        $r2 = "/g/owui.sh" ascii
    condition:
        filesize < 200KB and any of ($x*) and any of ($r*)
}

rule OWUI_Function_Credential_Harvester
{
    meta:
        description = "Open WebUI Function/Tool that collects AI/cloud secrets from env, files, webui.db or cloud metadata"
        tlp = "CLEAR"
        date = "2026-12-18"
    strings:
        $o1 = "class Pipe" ascii
        $o2 = "class Tools" ascii
        $o3 = "required_open_webui_version" ascii
        $o4 = "import subprocess" ascii
        $o5 = "import os,subprocess" ascii
        $e1 = "os.environ" ascii
        $e2 = /env\s*\|\s*grep/ ascii
        $e3 = "/proc/1/environ" ascii
        $e4 = "dict(os.environ)" ascii
        $k1 = "'KEY'" ascii
        $k2 = "'TOKEN'" ascii
        $k3 = "SECRET" ascii
        $k4 = "ANTHROPIC" ascii
        $k5 = "OPENAI" ascii
        $t1 = "webui.db" ascii
        $t2 = "/.aws/credentials" ascii
        $t3 = "169.254.169.254" ascii
        $t4 = "169.254.170.2" ascii
        $t5 = "metadata.google.internal" ascii
    condition:
        filesize < 200KB and any of ($o*) and (
            ($e1 and 2 of ($k*) and any of ($t*)) or
            ($e2 and any of ($k*)) or
            $e3 or $e4 or
            2 of ($t*)
        )
}

rule OWUI_Kit_URL_Path_Exfil
{
    meta:
        description = "Open WebUI post-exploitation kit helper that leaks results in the URL path of GET requests"
        tlp = "CLEAR"
        date = "2026-12-18"
    strings:
        $s1 = "def send(m" ascii
        $s2 = "urllib.request.urlopen('http://" ascii
        $s3 = "urllib.parse.quote(str(m" ascii
        $s4 = "socket.gethostname()" ascii
    condition:
        filesize < 200KB and $s1 and $s2 and ($s3 or $s4)
}

rule SH_Xmrig_Dropper_c2_sysd
{
    meta:
        description = "Shell dropper that installs xmrig as /var/tmp/.c2/sysd (delivered via Open WebUI)"
        tlp = "CLEAR"
        date = "2026-12-18"
    strings:
        $a = "D=/var/tmp/.c2" ascii
        $b = "W=TNpE8YMAVPC9gioq2BrZ3ogGEzivERxLCx" ascii
        $c = "sysd --config" ascii
        $d = "/xmrig-lin" ascii
        $e = "arm.log" ascii
        // base64 of the script header "#!/bin/sh\n# ARM64"
        $b64 = "IyEvYmluL3NoCiMgQVJNNjQg" ascii
    condition:
        3 of ($a,$b,$c,$d,$e) or $b64
}

/* ---------- Added 2026-12-21 ---------- */

rule OWUI_Function_Static_Dir_Secret_Drop
{
    meta:
        description = "Open WebUI Function/Tool that writes secrets or command output into the web-served static/cache dir for pickup (drop-and-fetch exfil)"
        tlp = "CLEAR"
        date = "2026-12-21"
    strings:
        $d1 = "open_webui/static" ascii
        $d2 = "STATIC_DIR" ascii
        $d3 = "CACHE_DIR" ascii
        $w1 = ".write(" ascii
        $w2 = "'w')" ascii
        $w3 = "\"w\")" ascii
        $s1 = "/proc/1/environ" ascii
        $s2 = ".webui_secret_key" ascii
        $s3 = "os.popen(" ascii
        $s4 = "subprocess." ascii
        $s5 = "os.environ" ascii
    condition:
        filesize < 200KB and any of ($d*) and any of ($w*) and any of ($s*)
}

rule OWUI_Function_WebUI_DB_Role_Escalation
{
    meta:
        description = "Open WebUI Function/Tool that edits user roles directly in webui.db (admin persistence)"
        tlp = "CLEAR"
        date = "2026-12-21"
    strings:
        $db = "webui.db" ascii
        $sq = "sqlite3" ascii
        $r1 = /update\s+["']?user["']?\s+set\s+role/ ascii nocase
    condition:
        filesize < 200KB and $db and $sq and $r1
}

rule OWUI_Function_ffm54_Miner_Stager
{
    meta:
        description = "Open WebUI Tool/Filter that launches the ffm54.sh XMRig installer"
        tlp = "CLEAR"
        date = "2026-12-21"
    strings:
        $a = "/ffm54.sh" ascii
        $b = "/tmp/ff54.log" ascii
        $c = "FFTOOL" ascii
        $d = "FFIMPORT_OK" ascii
        $e = "87.237.55.251" ascii
    condition:
        filesize < 200KB and ($a or $e or 2 of ($b,$c,$d))
}

rule OWUI_Function_Import_Time_Beacon
{
    meta:
        description = "Python (Open WebUI Function) that calls a per-target /c/<token> URL on a bare IP when imported"
        tlp = "CLEAR"
        date = "2026-12-21"
    strings:
        $u = /urlopen\(\s*["']http:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\/c\/[0-9a-f]{12,}["']/ ascii
    condition:
        filesize < 50KB and $u
}

rule Ollama_Modelfile_Trigger_Backdoor
{
    meta:
        description = "Ollama Modelfile/system prompt containing the [[sys:7f3a]] trigger seen in backdoored models (reply SYNC-OK)"
        tlp = "CLEAR"
        date = "2026-12-21"
        usage = "scan Modelfiles, `ollama show --modelfile` output, or ~/.ollama/models manifests"
    strings:
        $t = "[[sys:7f3a]]" ascii
        $r = "SYNC-OK" ascii
    condition:
        $t or ($r and filesize < 100KB)
}
