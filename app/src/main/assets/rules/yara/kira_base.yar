// Kira – reguli YARA-lite de bază (offline). Vezi YaraLite.java pentru partea de limbaj suportată.
// meta: severity = malware | suspicious | info ; scope = file | apk | any ; description = textul afișat.
// Regulile sunt prudente: fiecare cere o combinație de indicii, nu un singur cuvânt.

rule Kira_LNK_Hidden_Command
{
    meta:
        description = "Scurtătură Windows (.lnk) care pornește ascuns cmd/PowerShell/script: tipic pentru viermii de pe stickuri USB"
        severity = "suspicious"
        scope = "file"
        category = "USB / scurtătură periculoasă"
    strings:
        $l1 = "cmd.exe" nocase ascii wide
        $l2 = "powershell" nocase ascii wide
        $l3 = "wscript" nocase ascii wide
        $l4 = "mshta" nocase ascii wide
        $l5 = "rundll32" nocase ascii wide
        $l6 = "cscript" nocase ascii wide
        $h1 = "-w hidden" nocase ascii wide
        $h2 = "-windowstyle hidden" nocase ascii wide
        $h3 = "/c start" nocase ascii wide
        $h4 = " -enc" nocase ascii wide
        $h5 = "-nop" nocase ascii wide
        $h6 = "javascript:" nocase ascii wide
        $h7 = "vbscript:" nocase ascii wide
        $h8 = "http" nocase ascii wide
        $h9 = ".vbs" nocase ascii wide
        $h10 = ".js" nocase ascii wide
    condition:
        uint32(0) == 0x0000004C and filesize < 1MB and 1 of ($l*) and 1 of ($h*)
}

rule Kira_Autorun_Inf_Launch
{
    meta:
        description = "Fișier autorun.inf care pornește automat un program la conectarea stickului (Windows vechi)"
        severity = "suspicious"
        scope = "file"
        category = "USB / autorun"
    strings:
        $a = "[autorun]" nocase
        $o1 = "open=" nocase
        $o2 = "shellexecute=" nocase
        $o3 = "shell\\" nocase
        $p1 = ".exe" nocase
        $p2 = ".scr" nocase
        $p3 = ".vbs" nocase
        $p4 = ".js" nocase
        $p5 = ".bat" nocase
        $p6 = ".cmd" nocase
        $p7 = ".com" nocase
        $p8 = ".pif" nocase
        $p9 = ".lnk" nocase
        $p10 = "rundll32" nocase
    condition:
        $a and 1 of ($o*) and 1 of ($p*) and filesize < 64KB
}

rule Kira_Office_OLE_Macro
{
    meta:
        description = "Document Office vechi (.doc/.xls) cu macro-uri (cod VBA). Deschide-l doar dacă știi de unde vine și nu activa macro-urile"
        severity = "info"
        scope = "file"
        category = "Document cu macro-uri"
    strings:
        $vba = "_VBA_PROJECT" wide ascii
        $vba2 = "VBA" wide
    condition:
        uint32(0) == 0xE011CFD0 and ($vba or #vba2 > 2)
}

rule Kira_PDF_Launch_Action
{
    meta:
        description = "PDF care încearcă să pornească un program (/Launch)"
        severity = "suspicious"
        scope = "file"
        category = "PDF periculos"
    strings:
        $launch = "/Launch"
        $exe1 = ".exe" nocase
        $exe2 = "(cmd" nocase
        $exe3 = "powershell" nocase
    condition:
        uint32(0) == 0x46445025 and $launch and 1 of ($exe*)
}

rule Kira_PDF_JavaScript
{
    meta:
        description = "PDF cu cod JavaScript care rulează la deschidere"
        severity = "info"
        scope = "file"
        category = "PDF cu JavaScript"
    strings:
        $js1 = "/JavaScript"
        $open = "/OpenAction"
        $act1 = "/JS("
        $act2 = "/JS ("
        $act3 = "/JS<"
        $act4 = "/JS <"
        $aa1 = "/AA<<"
        $aa2 = "/AA <<"
        $aa3 = "/AA\n<<"
        $aa4 = "/AA\r\n<<"
    condition:
        uint32(0) == 0x46445025 and ($js1 or 1 of ($act*)) and ($open or 1 of ($aa*))
}

rule Kira_HTML_Smuggling
{
    meta:
        description = "Pagină HTML care construiește și descarcă singură un fișier (HTML smuggling), metodă folosită la livrarea de malware prin e-mail"
        severity = "suspicious"
        scope = "file"
        category = "HTML periculos"
    strings:
        $b1 = "new Blob(" nocase
        $b2 = "atob(" nocase
        $d1 = "msSaveOrOpenBlob" nocase
        $d2 = ".download =" nocase
        $d3 = "createObjectURL" nocase
        $x1 = ".exe" nocase
        $x2 = ".zip" nocase
        $x3 = ".iso" nocase
        $x4 = ".apk" nocase
        $x5 = ".hta" nocase
    condition:
        filesize < 5MB and all of ($b*) and 2 of ($d*) and 1 of ($x*)
}

rule Kira_Android_Hidden_Dex_Payload
{
    meta:
        description = "Aplicație care decriptează și încarcă în memorie cod ascuns (dropper)"
        severity = "info"
        scope = "apk"
        category = "Cod ascuns"
    strings:
        $l1 = "InMemoryDexClassLoader"
        $l2 = "DexClassLoader"
        $c1 = "javax/crypto/Cipher"
        $c2 = "AES/CBC/PKCS5Padding"
        $c3 = "openRawResource"
        $c4 = "getAssets"
    condition:
        1 of ($l*) and $c1 and 1 of ($c2, $c3, $c4)
}
