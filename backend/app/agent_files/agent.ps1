# ITCenteral agent for Windows (Windows PowerShell 5.1 or later). Polls the server, runs queued jobs, posts the output back. Never listens on a port.
param([switch]$Enroll)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$AgentVersion = '__VERSION__'
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfPath = Join-Path $Dir 'agent.json'
$cfg = Get-Content -Raw -Encoding UTF8 $ConfPath | ConvertFrom-Json
$Api = ($cfg.server.TrimEnd('/')) + '/api/agent'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -TypeDefinition @"
using System; using System.Net; using System.Net.Security; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
public static class ItcPin {
  public static string Pin = "";
  public static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
    if (Pin.Length == 0) return e == SslPolicyErrors.None;
    using (var h = SHA256.Create()) { return BitConverter.ToString(h.ComputeHash(c.GetRawCertData())).Replace("-", "").ToLower() == Pin; }
  }
  public static void On(string pin) { Pin = (pin ?? "").ToLower(); ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Check); }
}
"@
[ItcPin]::On([string]$cfg.pin)

function Get-Status {
    $os = Get-CimInstance Win32_OperatingSystem
    $nic = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | Where-Object { $_.DefaultIPGateway } | Select-Object -First 1
    $ip = if ($nic) { ($nic.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1) } else { '' }
    $mac = if ($nic) { ($nic.MACAddress -replace '-', ':').ToLower() } else { '' }
    $up = [int]((Get-Date) - $os.LastBootUpTime).TotalSeconds
    $arch = if ([Environment]::Is64BitOperatingSystem) { 'x86_64' } else { 'x86' }
    "hostname=$env:COMPUTERNAME`nos=windows`nos_version=$($os.Caption) $($os.Version)`narch=$arch`nip=$ip`nmac=$mac`nuptime=$up`nagent=$AgentVersion`nuid=$($cfg.uid)`n"
}

function Send($Method, $Url, $Text, $Timeout) {
    $h = @{}
    if ($cfg.token) { $h['Authorization'] = "Bearer $($cfg.token)"; $h['X-Agent-Version'] = $AgentVersion }
    $body = [Text.Encoding]::UTF8.GetBytes([string]$Text)
    Invoke-WebRequest -UseBasicParsing -Method $Method -Uri $Url -Headers $h -Body $body -ContentType 'text/plain; charset=utf-8' -TimeoutSec $Timeout
}

if ($Enroll) {
    try {
        $r = Send 'POST' "$Api/enroll" ((Get-Status) + "token=$($cfg.enroll)`n") 60
    } catch {
        $m = $_.Exception.Message
        if ($_.Exception.Response) { try { $m += ' ' + (New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch {} }
        Write-Error "Enrolment failed: $m"; exit 1
    }
    $tok = ($r.Content -split "`n" | Where-Object { $_ -like 'token=*' } | Select-Object -First 1) -replace '^token=', ''
    if (-not $tok) { Write-Error 'Enrolment reply had no token'; exit 1 }
    $cfg | Add-Member -Force -NotePropertyName token -NotePropertyValue $tok.Trim()
    $cfg.PSObject.Properties.Remove('enroll')
    ($cfg | ConvertTo-Json) | Set-Content -Encoding UTF8 $ConfPath
    Write-Host 'Enrolled.'
    exit 0
}
if (-not $cfg.token) { Write-Error 'Not enrolled (run with -Enroll)'; exit 2 }

function Uninstall-Agent {
    Unregister-ScheduledTask -TaskName 'ITCenteral Agent' -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'ITCenteral agent (outbound)' -ErrorAction SilentlyContinue
    Start-Process cmd.exe -ArgumentList "/c timeout /t 3 >nul & rmdir /s /q `"$Dir`"" -WindowStyle Hidden
    exit 0
}

function Send-Beat($id, $outFile) {
    try {
        $tail = ''
        if (Test-Path $outFile) {
            $fs = [IO.File]::Open($outFile, 'Open', 'Read', 'ReadWrite')
            try { $n = [Math]::Min($fs.Length, 4000); $fs.Seek(-$n, 'End') | Out-Null; $buf = New-Object byte[] $n; $r = $fs.Read($buf, 0, $n); $tail = [Text.Encoding]::UTF8.GetString($buf, 0, $r) } finally { $fs.Dispose() }
        }
        Send 'POST' "$Api/beat/$id" $tail 10 | Out-Null
    } catch {}
}

function Invoke-Job($id, $to, $payload) {
    $tmp = Join-Path $env:TEMP ("itc-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $script = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload))
        $pre = "`$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; `$OutputEncoding=[Text.Encoding]::UTF8`r`n"
        [IO.File]::WriteAllText("$tmp\job.ps1", $pre + $script, (New-Object Text.UTF8Encoding($true)))
        $env:ITC_SERVER = $cfg.server; $env:ITC_TOKEN = $cfg.token; $env:ITC_PIN = [string]$cfg.pin; $env:ITC_JOB = [string]$id
        $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "$tmp\job.ps1" `
            -RedirectStandardOutput "$tmp\out.txt" -RedirectStandardError "$tmp\err.txt" -PassThru -WindowStyle Hidden
        $null = $p.Handle   # keeps the exit code readable once the process has ended
        $deadline = (Get-Date).AddSeconds([int]$to); $done = $false
        while (-not $done) {
            $left = [int]($deadline - (Get-Date)).TotalMilliseconds
            if ($left -le 0) { break }
            $done = $p.WaitForExit([Math]::Min(15000, $left))
            if (-not $done) { Send-Beat $id "$tmp\out.txt" }   # tell the server this job is still running
        }
        if ($done) { $p.WaitForExit(); $rc = $p.ExitCode; if ($null -eq $rc) { $rc = 1 } } else { try { & taskkill.exe /PID $p.Id /T /F | Out-Null } catch {}; $rc = 124 }
        $out = if (Test-Path "$tmp\out.txt") { [IO.File]::ReadAllText("$tmp\out.txt") } else { '' }
        $err = if (Test-Path "$tmp\err.txt") { [IO.File]::ReadAllText("$tmp\err.txt") } else { '' }
        if ($out.Length -gt 1000000) { $out = $out.Substring($out.Length - 1000000) }
        if ($err.Length -gt 200000) { $err = $err.Substring($err.Length - 200000) }
        $sent = $false
        foreach ($try in 1..4) {   # a lost result would make a finished job look failed, so retry
            try { Send 'POST' "$Api/result/${id}?rc=$rc" ($out + "`n-----ITC-STDERR-----`n" + $err) 120 | Out-Null; $sent = $true; break } catch { Start-Sleep -Seconds (5 * $try) }
        }
    } finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
}

function Update-Agent {
    $r = Invoke-WebRequest -UseBasicParsing -Uri "$Api/update/windows" -Headers @{ Authorization = "Bearer $($cfg.token)" } -TimeoutSec 120
    $text = $r.Content
    if ($text -match 'ITCenteral agent') {
        [IO.File]::WriteAllText("$Dir\agent.ps1.new", $text, (New-Object Text.UTF8Encoding($true)))
        Move-Item -Force "$Dir\agent.ps1.new" "$Dir\agent.ps1"
        exit 1   # the scheduled task starts the new version straight away
    }
}

$fails = 0
while ($true) {
    try {
        $r = Send 'POST' "$Api/poll?wait=20" (Get-Status) 50
        $fails = 0
        if ($r.StatusCode -eq 200 -and $r.Content) {
            $head, $payload = ($r.Content -split "`n---`n", 2)
            $meta = @{}
            foreach ($l in ($head -split "`n")) { if ($l -match '^(\w+)=(.*)$') { $meta[$Matches[1]] = $Matches[2].Trim() } }
            switch ($meta['kind']) {
                'update'    { Send 'POST' "$Api/result/$($meta['job'])?rc=0" 'updating' 10 | Out-Null; Update-Agent }
                'uninstall' { Send 'POST' "$Api/result/$($meta['job'])?rc=0" 'removing agent' 10 | Out-Null; Uninstall-Agent }
                default     { Invoke-Job $meta['job'] ($(if ($meta['timeout']) { $meta['timeout'] } else { 300 })) ($payload -replace '\s', '') }
            }
        }
    } catch {
        $code = 0
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
        if ($code -eq 401 -or $code -eq 403) { Start-Sleep -Seconds 300 }
        else { $fails = [Math]::Min($fails + 1, 6); Start-Sleep -Seconds ($fails * 10) }
    }
}
