rule Webshell_PHP_Eval_Patterns
{
    meta:
        description = "Detects suspicious PHP dynamic execution combined with HTTP request input."
        category = "Webshell"
        severity = "high"
    strings:
        $php = "<?php" ascii nocase
        $in1 = "$_POST[" ascii
        $in2 = "$_GET[" ascii
        $in3 = "$_REQUEST[" ascii
        $in4 = "$_COOKIE[" ascii
        $ex1 = "eval(" ascii nocase
        $ex2 = "base64_decode(" ascii nocase
        $ex3 = "shell_exec(" ascii nocase
        $ex4 = "passthru(" ascii nocase
        $ex5 = "system(" ascii nocase
        $ex6 = "gzinflate(" ascii nocase
    condition:
        $php and 1 of ($in*) and 2 of ($ex*)
}

rule Suspicious_Shell_Persistence_Or_Dropper
{
    meta:
        description = "Shell script combines download/execution with cron or reverse shell indicators."
        category = "Shell Dropper"
        severity = "high"
    strings:
        $sh = "#!/" ascii
        $c1 = "curl " ascii
        $c2 = "wget " ascii
        $p1 = "| sh" ascii
        $p2 = "| bash" ascii
        $r1 = "/dev/tcp/" ascii
        $cr = "crontab" ascii
        $ch = "chmod +x" ascii
    condition:
        $sh at 0 and (
            $r1 or
            (1 of ($c*) and (1 of ($p*) or ($ch and $cr)))
        )
}
