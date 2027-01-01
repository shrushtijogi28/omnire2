rule Packer_UPX_Signature
{
    meta:
        description = "Detects UPX executable packer markers or section names."
        category = "Packer"
        severity = "medium"
    strings:
        $upx_magic = "UPX!"
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_info = "$Info: This file is packed with the UPX executable packer" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and
        ($upx_magic or $upx_info or ($upx0 and $upx1))
}

rule Packer_PyInstaller_Bundle
{
    meta:
        description = "Detects PyInstaller bundled Python executable markers."
        category = "Packer"
        severity = "info"
    strings:
        $meipass = "MEIPASS" ascii
        $pyi_magic = "MEI\x0c\x0b\x0a\x0b\x0e"
        $pyi_archive = "PYZ-00.pyz" ascii
    condition:
        2 of them
}

rule Packer_Themida_Or_VMProtect_Markers
{
    meta:
        description = "Detects Themida or VMProtect protector section/string markers."
        category = "Packer"
        severity = "medium"
    strings:
        $vmp0 = ".vmp0" ascii
        $vmp1 = ".vmp1" ascii
        $themida = ".themida" ascii
        $enigma = ".enigma1" ascii
    condition:
        (uint16(0) == 0x5A4D) and any of them
}
