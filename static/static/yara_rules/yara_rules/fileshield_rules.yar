rule FileShield_PDF_Active_Content
{
  meta:
    description = "PDF contains a JavaScript, OpenAction, or Launch marker; review required"
  strings:
    $pdf = "%PDF-"
    $js = "/JavaScript" nocase
    $open = "/OpenAction" nocase
    $launch = "/Launch" nocase
  condition:
    $pdf at 0 and any of ($js, $open, $launch)
}

rule FileShield_Office_VBA_Project
{
  meta:
    description = "Office package contains a VBA project marker; macros may be present"
  strings:
    $vba = "vbaProject.bin" nocase
  condition:
    $vba
}

rule FileShield_PE_Process_Injection_APIs
{
  meta:
    description = "PE file contains a combination of APIs commonly associated with process injection"
    mitre = "T1055"
  strings:
    $mz = "MZ"
    $alloc = "VirtualAllocEx" nocase
    $write = "WriteProcessMemory" nocase
    $thread = "CreateRemoteThread" nocase
  condition:
    $mz at 0 and 2 of ($alloc, $write, $thread)
}

rule FileShield_PowerShell_Encoded_Command
{
  meta:
    description = "File contains PowerShell and an encoded-command option; inspect the script context"
    mitre = "T1059.001"
  strings:
    $ps = "powershell" nocase
    $enc_long = "-EncodedCommand" nocase
    $enc_short = "-enc " nocase
  condition:
    $ps and any of ($enc_long, $enc_short)
}
