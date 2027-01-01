rule Suspicious_PE_Process_Injection_Strings
{
    meta:
        description = "Windows executable references multiple classic process-injection APIs."
        category = "Process Injection"
        severity = "high"
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtCreateThreadEx" ascii wide
        $a5 = "QueueUserAPC" ascii wide
        $a6 = "SetThreadContext" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule Suspicious_Embedded_PE_In_Non_PE
{
    meta:
        description = "Possible embedded Windows MZ/PE stub detected inside a non-executable stream."
        category = "Embedded Payload"
        severity = "medium"
    strings:
        $dos_msg = "This program cannot be run in DOS mode" ascii
    condition:
        uint16(0) != 0x5A4D and $dos_msg
}

rule Suspicious_PowerShell_Download_Execute
{
    meta:
        description = "PowerShell download-and-execute or obfuscated invocation keywords."
        category = "Dropper / Script"
        severity = "high"
    strings:
        $ps = "powershell" ascii nocase
        $dl1 = "DownloadString" ascii nocase
        $dl2 = "DownloadFile" ascii nocase
        $dl3 = "Invoke-WebRequest" ascii nocase
        $ex1 = "Invoke-Expression" ascii nocase
        $ex2 = "IEX(" ascii nocase
        $ex3 = "-EncodedCommand" ascii nocase
        $ex4 = "FromBase64String" ascii nocase
        $bp = "-ExecutionPolicy Bypass" ascii nocase
    condition:
        $ps and (1 of ($dl*) or $bp) and 1 of ($ex*)
}

rule Suspicious_Ransomware_Note_Keywords
{
    meta:
        description = "Multiple ransom-note style extortion phrases detected."
        category = "Ransomware Indicator"
        severity = "high"
    strings:
        $k1 = "your files have been encrypted" ascii nocase
        $k2 = "recover your files" ascii nocase
        $k3 = "decrypt your files" ascii nocase
        $k4 = "bitcoin" ascii nocase
        $k5 = "tor browser" ascii nocase
        $k6 = ".onion" ascii nocase
    condition:
        3 of them
}
