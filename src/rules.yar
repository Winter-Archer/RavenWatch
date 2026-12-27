rule EICAR_Test_File {
    meta:
        description = "Standard Antivirus Test Signature"
        severity = "High"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Linux_Reverse_Shell_Bash {
    meta:
        description = "Detects common Bash TCP reverse shell payloads"
        severity = "Critical"
    strings:
        $s1 = "/dev/tcp/" nocase
        $s2 = "bash -i >&" nocase
        $s3 = "0>&1"
    condition:
        all of them
}

rule Suspicious_ELF_UPX_Packed {
    meta:
        description = "Detects UPX packed ELF binaries often used to hide malware"
        severity = "Medium"
    strings:
        $elf = { 7F 45 4C 46 }
        $upx = "UPX!"
    condition:
        $elf at 0 and $upx
}

rule RavenWatch_E2E_Test_Payload {
    meta:
        description = "Harmless test signature for RavenWatch fanotify and YARA verification"
        severity = "Critical"
    strings:
        $test_marker = "RAVENWATCH_FANOTIFY_TEST_PAYLOAD_9941"
    condition:
        $test_marker
}
