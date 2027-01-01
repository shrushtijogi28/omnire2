rule EICAR_Test_File
{
    meta:
        description = "Standard harmless EICAR antivirus test signature (not real malware)."
        category = "Test Signature"
        severity = "critical"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
