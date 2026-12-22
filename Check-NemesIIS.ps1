<#
================================================================================
  Script   : Check-NemesIIS.ps1
  Purpose  : Fleet-wide, READ-ONLY hunt for NemesIIS (CVE-2026-142748)
             compromise indicators on Windows Server 2016 / 2019 / 2025.

             Companion to IIS_Server_Check_NemesIIS_IIS2Bleed.ps1:
               - that script answers "is the fleet patched?"
               - this one answers "was the server actually compromised?"
             Recommended order: run the patch check first, then run this
             against the servers it flags (point -ServerListPath at a list
             filtered from its CSV, or at the full servers.txt).

             All checks run remotely via WinRM (the current user must be a
             local admin on the targets). The script makes NO changes: it
             only reads event logs, files, scheduled tasks, services and
             Defender settings. The only write is the CSV on this machine.
             It also sends no HTTP requests to the web sites, so it cannot
             trigger the exploit or pollute the logs it hunts.

             Evidence tiers are kept separate in the output:
               ATTEMPT   - IIS-log URL shapes of the exploit (code can run
                           under 404/500, so an attempt is not harmless)
               EXECUTION - 4688 lineage (w3wp.exe -> vbc.exe / cmd /
                           certutil / ...), Temp output files, NEMESIIS
                           markers, machineKey searches
               CONFIRMED - published IOC hash match, webshell, hidden admin,
                           ransomware artifacts

             Also covers the self-propagating worm wave from Microsoft's
             2026-12-15 advisory: WinDefUpd/WinDefUpdBoot SYSTEM scheduled
             tasks, iis.exe / iisadmin.exe / dll.exe droppers in common drop
             locations, and Defender IISNemes / Convagent detections (check 0,
             which runs on every server - even those without IIS).

             Also covers the post-NemesIIS EtherSnake Python backdoor
             (ANY.RUN 2026-12-17), which survives patching:
             MicrosoftEdgeUpdateTask<4hex> scheduled tasks and
             MicrosoftEdgeUpdate.cmd/.vbs launchers (exact IOC names, flagged
             regardless of age - the backdoor outlives the hunt window),
             pythonw.exe / python.exe running from the EdgeComponentStaging
             staging folder, python -> shell host-profiling lineage, and the
             Dec 2026 implant hash. Note: its C2 address rotates via an
             Ethereum smart contract (contract 0xe220...a67de8, domain
             plexmex1bcd.tech, delivery 45.86.68.64 / 68.164.5.179) - that is
             only visible in DNS / NetFlow telemetry, not in this local hunt.

             Checks (check 0 on every server; 1-13 on IIS servers only):
               0  Worm IOCs (ALL servers, even without IIS - the worm is
                  self-propagating): WinDefUpd/WinDefUpdBoot tasks (any age),
                  iis.exe / iisadmin.exe / dll.exe / dllhost.exe droppers,
                  Defender IISNemes / Convagent detections (MS advisory 2026-12-15)
               1  Temp artifact hunt (C:\Windows\Temp + NetworkService
                  temp): o_[6].txt, KB<digits>.tmp, nmx_/nem_<8hex>.txt,
                  literal o/e files, gp.exe, m15.dll, netsvc/svchost.exe,
                  GodPotato/SweetPotato, EdgeComponentStaging (staging
                  contents hashed, live python-from-staging process check);
                  content scan for NEMESIIS / machineKey markers
               2  Security 4688 lineage - works WITHOUT command-line
                  auditing: w3wp.exe spawning vbc.exe (compiler footprint),
                  cmd, certutil, powershell, whoami/hostname, netstat,
                  route, net, findstr/find, MSBuild/csc (ransomware wave);
                  pythonw/python spawning cmd/powershell (EtherSnake
                  host-profiling pattern)
               3  Security 4688 command lines (only if auditing is on):
                  NEMESIIS markers, machineKey/validationKey/decryptionKey/
                  AutoGenKeys searches, AWS/connection-string sweeps,
                  set /a math canary, o_*.txt redirects, certutil
                  -urlcache, net stop mssql/mysql, encoded PowerShell,
                  InstalledUICulture/SecurityCenter2 profiling queries
                  (EtherSnake)
               4  Temporary ASP.NET Files: new .compiled / App_Web_*.dll
                  runtime-compilation artifacts (correlate with vbc.exe)
               5  IIS web logs: exploit URL shapes (length >259, Unicode
                  homoglyphs, VB compiler syntax, .. / %2e 3+-dot path
                  padding, WinSxS/aspnet_webadmin, X-Marker,
                  read-back GETs of o_[6].txt, no User-Agent) plus an
                  iis2bleed (CVE-2026-145705) 206 / win32-998 pass
               6  Application 1316 ViewState verification failures (catches
                  forged-ViewState attempts even after patching)
               7  Webroot files: new .aspx/.ashx/.asmx under C:\inetpub,
                  CreationTime-aware (catches backdated webshells),
                  _vti_<6hex>.aspx keyed-webshell pattern, win_upd.aspx
               8  Persistence: MicrosoftEdgeUpdateTask<4hex> +
                  MicrosoftEdgeUpdate.cmd/.vbs launchers (EtherSnake - exact
                  IOC names, ANY age), new scheduled tasks (DeviceHealth
                  masquerade, MSBuild/csc actions), new Startup files
                  (<8hex>_svc.cmd), C:\ProgramData\netsvc
               9  New local users / hidden admins (svc_iis*, *_svc)
               10 Defender exclusions (netsvc, Temp paths, suspicious
                  processes)
               11 WinRM / RDP state (context, only shown alongside findings)
               12 Ransomware wave (Dec 2026): DeviceHealth_* folders,
                  DeviceHealth_marker_*.txt, *.sorry files (depth 3 per
                  fixed drive), C:\bootmgr.rox (Weaxor artifact)
               13 SHA256/SHA1 match of collected artifacts against the
                  published Huntress + Sophos NemesIIS IOC feeds (re-synced
                  2026-12-19) plus the EtherSnake loader / implant hashes
                  (ANY.RUN 2026-12-17)

             Servers without IIS (W3SVC) still get check 0 (worm IOCs) and are
             then reported as "N/A (no IIS)" for checks 1-13.

     Author   : ACR

     Notes    : Read-only audit - makes no changes on the target servers.
                Run from a domain-joined admin machine; uses the current
                user, which must be a domain account that is a local
                admin on the target servers (WinRM requires Kerberos).
                The 4688 scan is CPU/IO-heavy - expect several minutes per
                busy server over the default 14-day window; run outside
                peak hours or use -Days 5 for a first pass.
                -Server HOSTNAME[,HOSTNAME...] scans specific hosts (no list
                file needed); -Local scans this machine directly (no WinRM);
                without either, the list is read from C:\temp\servers.txt
                (one name per line)
                Output file : C:\temp\NemesIIS-IOA-Hunt.csv
                Each server also gets a STATUS row suffixed "[WORM: ...]" on worm
                hits (or "[worm: clear]" when clean) and one WormSummary row
                (HIGH + worm details, or "-" = no worm indicators found).
                "No indicators" does NOT prove the machine keys are safe:
                key theft is exfil-only and may surface much later. If a
                server was unpatched at any point after 2026-12-08, treat
                its machine keys as compromised and rotate them.
                The IOC hash list below is a snapshot of 2026-12-13
                (re-synced 2026-12-19) -
                re-sync from github.com/huntresslabs/threat-intel
                (20261210_IoC_NemesIIS.csv) and github.com/sophoslabs/IoCs
                (NemesIIS_IOCs_Dec2026.csv) before rerunning weeks later.
                The worm IOCs (WinDefUpd tasks, iis.exe / iisadmin.exe /
                dll.exe droppers, IISNemes / Convagent detections) come
                from the Microsoft advisory of 2026-12-15.
================================================================================
#>

param(
    [ValidateRange(1, 90)]
    [int]$Days = 14,

    # One or more servers to check (e.g. -Server WEB01 or -Server WEB01,WEB02) -
    # skips the list file when set
    [string[]]$Server = @(),

    # Scan this machine directly (no WinRM, no list file needed)
    [switch]$Local,

    # Path to server list (one server name per line)
    [string]$ServerListPath = 'C:\temp\servers.txt',

    # Output CSV path
    [string]$OutputPath = 'C:\temp\NemesIIS-IOA-Hunt.csv'
)

$outDir = Split-Path $OutputPath -Parent
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

if ($Local) {
    # -Local: scan this machine directly, no WinRM or list file needed
    $servers = @($env:COMPUTERNAME)
}
elseif ($Server.Count -gt 0) {
    # -Server HOSTNAME[,HOSTNAME...]: scan just these hosts, no list file needed.
    # Split on commas as well, so a quoted string like -Server 'WEB01,WEB02' works too.
    $servers = @()
    foreach ($s in $Server) {
        foreach ($part in ($s -split ',')) {
            $part = $part.Trim()
            if ($part -ne '') { $servers += $part }
        }
    }
}
else {
    if (-not (Test-Path $ServerListPath)) {
        Write-Error "Server list not found: $ServerListPath"
        exit 1
    }

    # Trim names (trailing spaces break the WinRM connection)
    $servers = @(Get-Content $ServerListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

Write-Host "Checking $($servers.Count) servers for NemesIIS (CVE-2026-142748) compromise indicators (last $Days days)..." -ForegroundColor Cyan
Write-Host "Read-only hunt: only reads event logs, files, tasks and services on the targets; the only write is the CSV below." -ForegroundColor DarkYellow
Write-Host "Note: the 4688 scan is heavy - expect several minutes per busy server.`n" -ForegroundColor DarkYellow
if ($Local) { Write-Host "Local mode: the hunt runs directly on this machine (no WinRM).`n" -ForegroundColor DarkYellow }

# Long 4688 pulls must not drop the channel (WinRM default idle timeout is 12 min)
$sessionOption = New-PSSessionOption -IdleTimeout 7200000  # 2 hours

# ==============================================================================
# Hunt logic - runs ON EACH TARGET (remote or local). Read-only.
# ==============================================================================
$huntScript = {
    param([int]$Days)

    $findings   = [System.Collections.Generic.List[object]]::new()
    $caps       = @{}
    $candidates = [System.Collections.Generic.List[object]]::new()  # files for IOC hash matching (check 13)

    function Add-Finding {
        param($Severity, $Category, $Detail)
        $caps[$Category] = [int]$caps[$Category] + 1
        if ($caps[$Category] -le 15) {
            $findings.Add([PSCustomObject]@{
                Severity = $Severity
                Category = $Category
                Detail   = $Detail
            })
        }
    }

    $cutoff = (Get-Date).AddDays(-$Days)

    # ---------- Context ----------
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $osLabel = if ($os) { "$($os.Caption.Trim()) ($($os.Version))" } else { 'OS unknown' }
    $hasIIS = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
    $w3wpCount = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction SilentlyContinue).Count
    $defenderPresent = [bool](Get-Command Get-MpPreference -ErrorAction SilentlyContinue)

    # ---------- 0. Worm IOCs (ALL servers, even without IIS) ----------
    # The Dec 15 worm wave is self-propagating and can land on non-IIS
    # hosts, so these cheap checks always run; the heavy IIS checks
    # (1-13) below stay gated behind IIS presence.

    # WinDefUpd / WinDefUpdBoot - NemesIIS worm persistence (MS advisory
    # 2026-12-15). Exact IOC names: flagged regardless of creation date.
    try {
        $wormTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'WinDefUpd' })
        foreach ($t in $wormTasks) {
            $tInfo = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
            $wormAction = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ')
            Add-Finding 'HIGH' 'ScheduledTask' "$($t.TaskPath)$($t.TaskName)  [WinDefUpd worm persistence task - MS advisory 2026-12-15]  State=$($t.State)  Principal=$($t.Principal.UserId)  LastRun=$($tInfo.LastRunTime)  NextRun=$($tInfo.NextRunTime)  action: $wormAction"
        }
    }
    catch { Add-Finding 'LOW' 'LogError' "WinDefUpd task query failed: $($_.Exception.Message)" }

    # Worm dropper files (MS advisory 2026-12-15):
    # The self-propagating NemesIIS worm drops iis.exe / iisadmin.exe style
    # loaders in common drop locations. Exact IOC names, so no age filter.
    # dllhost.exe is legitimate in System32/SysWOW64 - only flag it elsewhere.
    $wormNames = @('iis.exe', 'iisadmin.exe', 'iisadmin.exe.exe', 'dll.exe', 'dllhost.exe')
    $wormPaths = @('C:\Windows\Temp', 'C:\ProgramData', 'C:\Users\Public',
                 "$env:windir\System32", "$env:windir\SysWOW64") |
        Where-Object { Test-Path $_ }
    foreach ($wp in $wormPaths) {
        $wf = Get-ChildItem -Path $wp -Recurse -File -Include $wormNames -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'dllhost.exe' -or $_.DirectoryName -notmatch '\\System32$|\\SysWOW64$' }
        foreach ($f in $wf) {
            Add-Finding 'HIGH' 'SuspiciousFile' "$($f.FullName)  [NemesIIS worm dropper - MS advisory 2026-12-15]  ($($f.Length) bytes, created $($f.CreationTime))"
            $candidates.Add($f)
        }
    }

    # Defender detections: NemesIIS worm threat names (MS advisory 2026-12-15)
    if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        $mpDet = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
            Where-Object { $_.ThreatName -match 'IISNemes|Convagent' })
        foreach ($d in $mpDet) {
            Add-Finding 'HIGH' 'DefenderDetection' "$($d.ThreatName)  [NemesIIS worm detection - MS advisory 2026-12-15]  Action=$($d.ActionSuccess)  InitialDetection=$($d.InitialDetectionTime)"
        }
    }

    if (-not $hasIIS) {
        $findings.Add([PSCustomObject]@{
            Severity = 'N/A'; Category = 'NoIIS'
            Detail = "IIS (W3SVC) not installed - NemesIIS vector not present ($osLabel)"
        })
        return [PSCustomObject]@{ Findings = $findings.ToArray() }
    }

    # ---------- 1. Temp artifacts ----------
    $tempPaths = @('C:\Windows\Temp', 'C:\Users\NetworkService\AppData\Local\Temp') |
        Where-Object { Test-Path $_ }

    $artifactNames = [ordered]@{
        'o_[a-z0-9]{6}\.txt$'      = 'most common NemesIIS output file'
        '^KB\d+\.tmp$'             = 'NemesIIS whoami output file'
        '^nmx_[0-9a-f]{8}\.txt$'   = 'NemesIIS output file variant (nmx_ + __NEMESIIS_DONE__)'
        '^nem_[0-9a-f]{8}\.txt$'   = 'NemesIIS output file variant (nem_ + NEMESIISEND9F3A)'
        '^o$'                      = 'NemesIIS stdout file (literal name "o")'
        '^e$'                      = 'NemesIIS stderr file (literal name "e")'
        '^gp\.exe$'                = 'GodPotato dropped as gp.exe'
        '^godpotato(-net4)?\.exe$' = 'GodPotato privesc tool'
        '^m15\.dll$'               = 'NemesIIS in-memory machine-key-stealing implant'
        '^netsvc\.exe$'            = 'Monero miner (netsvc)'
        '^svchost\.exe$'           = 'svchost masquerade in Temp'
        '^svchoost\.exe$'          = 'svchost typo-masquerade in Temp'
        '^nm-helper\.exe$'         = 'NemesIIS campaign helper'
        '^iis2\.exe$'              = 'FinalNimAgent saved as iis2.exe'
        '^finalnimagent\.exe$'     = 'FinalNimAgent payload'
        '^sweetpotato\.exe$'       = 'SweetPotato privesc tool'
        '^ntapidotnet\.dll$'       = 'SweetPotato support DLL'
        '^nemesiis\.exe$'          = 'NemesIIS-named payload'
        '^cookie_exporter\.exe$'   = 'cookie_exporter (seen as nemesiis.exe alias)'
        '^conhost\.exe$'           = 'decoded dropper saved as conhost.exe'
        '^hh\.exe$'                = 'NemesIIS campaign payload (hh.exe)'
    }

    if ($tempPaths) {
        $tempFiles = Get-ChildItem -Path $tempPaths -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { ($_.CreationTime -ge $cutoff) -or ($_.LastWriteTime -ge $cutoff) }

        $contentScanTargets = [System.Collections.Generic.List[object]]::new()

        foreach ($f in $tempFiles) {
            $label = $null
            foreach ($pat in $artifactNames.Keys) {
                if ($f.Name -match $pat) { $label = $artifactNames[$pat]; break }
            }
            if ($label) {
                Add-Finding 'HIGH' 'TempArtifact' "$($f.FullName)  [$label]  ($($f.Length) bytes, created $($f.CreationTime), modified $($f.LastWriteTime))"
                $candidates.Add($f)
                $contentScanTargets.Add($f)
            }
            elseif ($f.Extension -in @('.txt', '.tmp') -and $f.Length -le 204800) {
                $contentScanTargets.Add($f)
            }
        }

        # Content markers (NEMESIIS section markers, machineKey, AutoGen keys)
        foreach ($f in $contentScanTargets | Select-Object -First 200) {
            if ($f.Length -gt 2MB) { continue }
            $content = Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue
            if (($null -ne $content) -and $content -match 'NEMESIIS-RCE|NEMESIIS-CMD-BEGIN|NEMESIIS-CMD-END|__NEMESIIS_DONE__|NEMESIISEND9F3A|nemesiis-end|machineKey|validationKey|decryptionKey|AutoGen') {
                Add-Finding 'HIGH' 'TempFileContent' "$($f.FullName)  contains NEMESIIS / machineKey indicators"
                if (-not ($candidates | Where-Object { $_.FullName -eq $f.FullName })) { $candidates.Add($f) }
            }
        }

        # EdgeComponentStaging - EtherSnake Python backdoor staging dir (Huntress
        # Update #4, ANY.RUN 2026-12-17). The loader unpacks Python 3.11.7 plus
        # 1.ps1 and the implant script at the staging root, so collect those for
        # the IOC hash match in check 13.
        $edgeStaging = Get-ChildItem -Path $tempPaths -Directory -Recurse -Filter 'EdgeComponentStaging*' -ErrorAction SilentlyContinue
        foreach ($d in $edgeStaging) {
            Add-Finding 'HIGH' 'TempArtifact' "$($d.FullName)  [EdgeComponentStaging - EtherSnake Python backdoor staging directory - ANY.RUN 2026-12-17]"
            foreach ($sf in @(Get-ChildItem -Path $d.FullName -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -le 5MB })) {
                $candidates.Add($sf)
            }
        }

        # Live EtherSnake implant: python running from the staging folder. After a
        # reboot the parent is the persistence mechanism, not w3wp.exe, so the
        # check-2 lineage does not catch it.
        $ethersnakeProc = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.ExecutablePath -match 'EdgeComponentStaging' })
        foreach ($p in $ethersnakeProc) {
            Add-Finding 'HIGH' 'Process' "PID $($p.ProcessId)  $($p.ExecutablePath)  [python from EdgeComponentStaging - live EtherSnake implant - ANY.RUN 2026-12-17]"
        }
    }

    # ---------- 2+3. Security 4688 (single pass: lineage + command line) ----------
    # Lineage check works WITHOUT command-line auditing (image names are always
    # logged). Command-line checks only fire if auditing is enabled.
    $w3wpChildSev = @{
        'vbc.exe' = 'HIGH'; 'whoami.exe' = 'HIGH'; 'hostname.exe' = 'HIGH'
        'certutil.exe' = 'HIGH'; 'powershell.exe' = 'HIGH'; 'pwsh.exe' = 'HIGH'
        'pythonw.exe' = 'HIGH'; 'python.exe' = 'HIGH'; 'mshta.exe' = 'HIGH'
        'msbuild.exe' = 'HIGH'; 'csc.exe' = 'HIGH'
        'cmd.exe' = 'MEDIUM'; 'findstr.exe' = 'MEDIUM'; 'find.exe' = 'MEDIUM'
        'netstat.exe' = 'MEDIUM'; 'net.exe' = 'MEDIUM'; 'route.exe' = 'MEDIUM'
        'schtasks.exe' = 'MEDIUM'; 'reg.exe' = 'MEDIUM'
    }
    $clChecks = @(
        @{ R = 'NEMESIIS';                                  Sev = 'HIGH';   Note = 'NEMESIIS marker in command line' }
        @{ R = 'o_[a-z0-9]{6}\.txt';                        Sev = 'HIGH';   Note = 'output redirected to NemesIIS o_[6].txt file' }
        @{ R = 'KB\d+\.tmp';                                Sev = 'HIGH';   Note = 'output to KB<digits>.tmp' }
        @{ R = 'machineKey|validationKey|decryptionKey|AutoGenKeys'; Sev = 'HIGH'; Note = 'machineKey / AutoGenKeys search command' }
        @{ R = 'AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|DATABASE_URL|connectionString'; Sev = 'HIGH'; Note = 'cloud credential / connection-string sweep' }
        @{ R = 'set /a \d{4}\+\d{4}';                       Sev = 'HIGH';   Note = 'math canary (set /a 4-digit + 4-digit)' }
        @{ R = 'certutil.*urlcache';                        Sev = 'HIGH';   Note = 'certutil -urlcache download' }
        @{ R = 'godpotato|sweetpotato';                     Sev = 'HIGH';   Note = 'potato privesc tool in command line' }
        @{ R = 'net(\.exe)?\s+stop\s+.*?(mssql|mysql)';     Sev = 'HIGH';   Note = 'database service stop (ransomware prep)' }
        @{ R = 'encodedcommand|-enc\b';                     Sev = 'MEDIUM'; Note = 'encoded PowerShell command line' }
        @{ R = 'InstalledUICulture|SecurityCenter2';        Sev = 'MEDIUM'; Note = 'EtherSnake host-profiling query (ANY.RUN 2026-12-17)' }
    )
    # Cheap prefilter so most events are skipped without a full parse.
    # Also covers the clChecks whose trigger word is not already implied by w3wp/python in
    # the message (multi-hop chains only show the direct parent process name).
    $prefilter = 'w3wp\.exe|NEMESIIS|machineKey|validationKey|decryptionKey|AutoGen|o_[a-z0-9]{6}\.txt|KB\d+\.tmp|godpotato|sweetpotato|net(\.exe)?\s+stop\s+.*?(mssql|mysql)|urlcache|AWS_ACCESS_KEY_ID|connectionString|DATABASE_URL|pythonw?\.exe|set /a \d{4}\+\d{4}|InstalledUICulture|SecurityCenter2|encodedcommand'

    $total4688 = 0
    $clSeen = 0

    $secReadable = $true
    try { $null = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop }
    catch {
        $secReadable = $false
        Add-Finding 'LOW' 'LogError' "Security log not readable - 4688 checks skipped: $($_.Exception.Message)"
    }

    if ($secReadable) {
        # Day-chunked so each WinRM step stays bounded and the session stays alive
        $dayStart = $cutoff.Date
        $nowDay = (Get-Date).Date
        while ($dayStart -le $nowDay) {
            $dayEnd = $dayStart.AddDays(1)
            $events = $null
            try {
                $events = @(Get-WinEvent -FilterHashtable @{
                    LogName = 'Security'; Id = 4688
                    StartTime = $dayStart; EndTime = $dayEnd
                } -ErrorAction Stop)
            }
            catch { $events = @() }

            foreach ($e in $events) {
                $total4688++
                $msg = $e.Message
                if ($msg -notmatch $prefilter) { continue }

                # Parse New Process / Parent Process / Command Line.
                # Prefer language-neutral Event XML (works on DE + EN).
                # Fall back to English message text only if XML fields are empty.
                $child = ''; $parent = ''; $cl = ''
                try {
                    $xml = [xml]$e.ToXml()
                    $data = @{}
                    foreach ($d in $xml.Event.EventData.Data) {
                        if ($d.Name) { $data[$d.Name] = [string]$d.'#text' }
                    }
                    if ($data.ContainsKey('NewProcessName')) { $child = $data['NewProcessName'] }
                    if ($data.ContainsKey('ParentProcessName')) { $parent = $data['ParentProcessName'] }
                    if ($data.ContainsKey('CommandLine')) { $cl = $data['CommandLine'] }
                }
                catch { }
                # English message fallback
                if (-not $child -or -not $parent) {
                    foreach ($l in ($msg -split "`r?`n")) {
                        if ($l -match '^\s*New Process Name:\s*(.+)$') { if (-not $child) { $child = $Matches[1].Trim() } }
                        elseif ($l -match '^\s*Creator Process Name:\s*(.+)$') { if (-not $parent) { $parent = $Matches[1].Trim() } }
                        elseif ($l -match '^\s*Command Line:\s*(.+)$') { if (-not $cl) { $cl = $Matches[1].Trim() } }
                    }
                }
                $childLeaf  = [System.IO.Path]::GetFileName($child).ToLower()
                $parentLeaf = [System.IO.Path]::GetFileName($parent).ToLower()

                # (2) w3wp.exe lineage - no auditing required
                if ($parentLeaf -eq 'w3wp.exe' -and $w3wpChildSev.ContainsKey($childLeaf)) {
                    $detail = "$($e.TimeCreated)  w3wp.exe -> $childLeaf"
                    if ($cl) { $detail += "   cmd: $($cl.Substring(0, [Math]::Min(200, $cl.Length)))" }
                    Add-Finding $w3wpChildSev[$childLeaf] 'ProcLineage' $detail
                }

                # (2b) python backdoor lineage - python(w) spawning a shell
                # (EtherSnake host profiling, ANY.RUN 2026-12-17)
                if (($parentLeaf -in @('pythonw.exe', 'python.exe')) -and ($childLeaf -in @('powershell.exe', 'pwsh.exe', 'cmd.exe'))) {
                    $detail = "$($e.TimeCreated)  $parentLeaf -> $childLeaf"
                    if ($cl) { $detail += "   cmd: $($cl.Substring(0, [Math]::Min(200, $cl.Length)))" }
                    Add-Finding 'MEDIUM' 'ProcLineage' "$detail  [python spawning shell - EtherSnake host-profiling pattern]"
                }

                # (3) command-line patterns - only if auditing is on
                if ($cl) {
                    $clSeen++
                    foreach ($c in $clChecks) {
                        if ($cl -match $c.R) {
                            $who = if ($childLeaf) { $childLeaf } else { 'unknown process' }
                            Add-Finding $c.Sev 'ProcCmdLine' "$($e.TimeCreated)  $who  [$($c.Note)]   cmd: $($cl.Substring(0, [Math]::Min(200, $cl.Length)))"
                            break
                        }
                    }
                }
            }

            $dayStart = $dayEnd
        }

        if ($total4688 -gt 0 -and $clSeen -eq 0) {
            Add-Finding 'LOW' 'CmdAuditOff' "$total4688 4688 events in window but no command lines recorded - command-line auditing is OFF (lineage check only)"
        }
    }

    # ---------- 4. Temporary ASP.NET Files (runtime compilation artifacts) ----------
    $aspNetTemp = @(
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files'),
        (Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files')
    ) | Where-Object { Test-Path $_ }

    foreach ($root in $aspNetTemp) {
        $artifacts = Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { ($_.CreationTime -ge $cutoff) -or ($_.LastWriteTime -ge $cutoff) } |
            Where-Object { $_.Name -match '\.compiled$' -or $_.Name -match '^App_Web_.*\.dll$' }
        foreach ($a in $artifacts) {
            Add-Finding 'MEDIUM' 'AspNetCompile' "$($a.FullName)  (new runtime-compilation artifact - correlate with vbc.exe launches)"
        }
    }

    # ---------- 5. IIS web logs (exploit URL shapes) ----------
    # A URL match is an ATTEMPT, not proof of success: code can run under 404/500.
    $logRoot = 'C:\inetpub\logs\LogFiles'
    if (Test-Path $logRoot) {
        # Newest first: Get-ChildItem returns name order, so without sorting the 30-file
        # cap would silently drop the recent logs of later sites on multi-site servers.
        $logFiles = Get-ChildItem -Path $logRoot -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $cutoff } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 30

        $urlPatterns = @(
            @{ R = 'NEMESIIS|X-Marker'; Sev = 'HIGH';   Note = 'NemesIIS marker in request URL' }
            @{ R = '%E2%80%9[C-D]|%EF%BC%82|%u201[C-D]|%uff02|%E2%80%A[89]'; Sev = 'HIGH'; Note = 'encoded Unicode homoglyph quote / line separator in URL' }
            @{ R = '["\u201D\uFF02]|\u2028|\u2029'; Sev = 'HIGH'; Note = 'literal Unicode quote / line separator in URL' }
            @{ R = 'WScript(\+| )Shell'; Sev = 'HIGH';  Note = 'WScript.Shell in request path' }
            @{ R = 'Shared(\+| )Sub(\+| )New|#If(\+| )P=0|#Const(\+| )P=1|End(\+| )ExternalSource|HttpContext\.Current\.Response'; Sev = 'HIGH'; Note = 'VB.NET compiler syntax in request path' }
            @{ R = 'o_[a-z0-9]{6}\.txt'; Sev = 'HIGH';  Note = 'read-back GET of NemesIIS output file' }
            @{ R = 'godpotato'; Sev = 'HIGH';           Note = 'GodPotato download in request URL' }
            @{ R = '(?:\.|%2e){3,}'; Sev = 'MEDIUM';    Note = 'padded 3+-dot path segment' }
            @{ R = 'WinSxS|aspnet_webadmin'; Sev = 'MEDIUM'; Note = 'WinSxS / aspnet_webadmin path' }
        )

        foreach ($lf in $logFiles) {
            $haveFields = $false
            $stemIx = -1; $queryIx = -1; $statusIx = -1; $dateIx = -1
            $timeIx = -1; $ipIx = -1; $methodIx = -1; $win32Ix = -1; $uaIx = 999999
            $cutoffDate = $cutoff.ToString('yyyy-MM-dd')

            foreach ($line in (Get-Content $lf.FullName -ErrorAction SilentlyContinue)) {
                if ($line.StartsWith('#Fields:')) {
                    $names = $line.Substring(8).Trim() -split ' '
                    $haveFields = $false
                    $stemIx = -1; $queryIx = -1; $statusIx = -1; $dateIx = -1
                    $timeIx = -1; $ipIx = -1; $methodIx = -1; $win32Ix = -1; $uaIx = 999999
                    for ($i = 0; $i -lt $names.Count; $i++) {
                        switch ($names[$i]) {
                            'cs-uri-stem'    { $stemIx = $i }
                            'cs-uri-query'   { $queryIx = $i }
                            'sc-status'      { $statusIx = $i }
                            'date'           { $dateIx = $i }
                            'time'           { $timeIx = $i }
                            'c-ip'           { $ipIx = $i }
                            'cs-method'      { $methodIx = $i }
                            'sc-win32-status' { $win32Ix = $i }
                            'cs-user-agent'  { $uaIx = $i }
                        }
                    }
                    # Fields before cs-user-agent are space-safe; if there is no
                    # UA field everything is safe
                    if ($uaIx -eq 999999) { $uaIx = 999999 }
                    $haveFields = ($stemIx -ge 0 -and $statusIx -ge 0)
                    continue
                }
                if (-not $haveFields -or -not $line -or $line.StartsWith('#')) { continue }

                $parts = $line -split ' '
                if ($parts.Count -le [Math]::Max($stemIx, $statusIx)) { continue }

                # Skip lines outside the window (log files can span days)
                if ($dateIx -ge 0 -and $parts.Count -gt $dateIx -and $parts[$dateIx] -lt $cutoffDate) { continue }

                $stem = $parts[$stemIx]
                $query = if (($queryIx -ge 0) -and ($queryIx -lt $uaIx) -and ($parts.Count -gt $queryIx) -and ($parts[$queryIx] -ne '-')) { $parts[$queryIx] } else { '' }
                $status = $parts[$statusIx]
                $when = ''
                if (($dateIx -ge 0 -and $parts.Count -gt $dateIx) -and ($timeIx -ge 0 -and $parts.Count -gt $timeIx)) { $when = "$($parts[$dateIx]) $($parts[$timeIx])" }
                $ip = if (($ipIx -ge 0) -and ($ipIx -lt $uaIx) -and ($parts.Count -gt $ipIx)) { $parts[$ipIx] } else { '' }
                $method = if (($methodIx -ge 0) -and ($methodIx -lt $uaIx) -and ($parts.Count -gt $methodIx)) { $parts[$methodIx] } else { '' }
                $win32 = if (($win32Ix -ge 0) -and ($win32Ix -lt $uaIx) -and ($parts.Count -gt $win32Ix)) { $parts[$win32Ix] } else { '' }
                $ua = if ($uaIx -lt $parts.Count) { ($parts | Select-Object -Skip $uaIx) -join ' ' } else { '' }

                $url = $stem
                if ($query) { $url = "$stem?$query" }
                $urlShort = $url.Substring(0, [Math]::Min(180, $url.Length))

                $hit = $null
                foreach ($p in $urlPatterns) {
                    if ($url -match $p.R) { $hit = $p; break }
                }
                if ($hit) {
                    Add-Finding $hit.Sev 'IISLog' "$when  $ip $method $status  [$($hit.Note)]   URL: $urlShort"
                }
                elseif ($url.Length -gt 259) {
                    Add-Finding 'MEDIUM' 'IISLog' "$when  $ip $method $status  [URL length $($url.Length) > 259 - exploit path threshold]   URL: $urlShort"
                }
                elseif ($status -eq '206' -and $win32 -eq '998') {
                    Add-Finding 'MEDIUM' 'IISLog' "$when  $ip $method $status/win32-998  [iis2bleed candidate - 206 with Win32 status 998]   URL: $urlShort"
                }
                elseif ($ua -eq '' -or $ua -eq '-') {
                    Add-Finding 'LOW' 'IISLog' "$when  $ip $method $status  [request with no User-Agent]   URL: $urlShort"
                }
            }
        }
    }

    # ---------- 6. Application 1316 - ViewState verification failures ----------
    # Forgery attempts of ViewState (e.g. with a stolen machineKey) surface here,
    # even after the server has been patched.
    $vsEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1316; StartTime = $cutoff } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'Viewstate validation failed|Viewstate verification failed|ViewStateException|Invalid viewstate' })
    foreach ($e in $vsEvents | Select-Object -First 10) {
        Add-Finding 'MEDIUM' 'ViewStateFail' "$($e.TimeCreated):  $($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(200, ($_.Message -replace '\s+', ' ').Length))"
    }

    # ---------- 7. Webroot files (webshells) ----------
    # CreationTime-aware: attackers backdate LastWriteTime, so a new file with an
    # old mtime is still caught.
    $webFiles = Get-ChildItem -Path 'C:\inetpub' -Recurse -File -Include *.aspx, *.ashx, *.asmx -ErrorAction SilentlyContinue |
        Where-Object { ($_.CreationTime -ge $cutoff) -or ($_.LastWriteTime -ge $cutoff) }
    foreach ($f in $webFiles) {
        $sev = 'MEDIUM'
        $note = 'recently created/modified ASP.NET file'
        if ($f.Name -match '^_vti_[0-9a-f]{6}\.aspx$') {
            $sev = 'HIGH'
            $note = 'keyed webshell pattern _vti_<6hex>.aspx'
        }
        elseif ($f.Name -eq 'win_upd.aspx') {
            $sev = 'HIGH'
            $note = 'win_upd.aspx - NemesIIS webshell (Huntress 2026-12 feed)'
        }
        Add-Finding $sev 'WebFile' "$($f.FullName)  [$note]  (created $($f.CreationTime), modified $($f.LastWriteTime))"
        $candidates.Add($f)
    }

    # ---------- 8. Persistence (scheduled tasks, Startup, netsvc) ----------
    try {
        $allTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)

        # EtherSnake persistence task (ANY.RUN 2026-12-17): exact IOC name, flagged
        # regardless of creation date - the backdoor outlives the hunt window. The
        # legitimate Edge updater tasks (MicrosoftEdgeUpdateTaskMachineCore /
        # MachineUA) do not match this anchored pattern.
        foreach ($t in $allTasks) {
            if ($t.TaskName -match '^MicrosoftEdgeUpdateTask[0-9a-f]{0,4}$') {
                $actionText = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ')
                Add-Finding 'HIGH' 'ScheduledTask' "$($t.TaskPath)$($t.TaskName)  [EtherSnake persistence task - ANY.RUN 2026-12-17]  created $($t.CreationDate)  State=$($t.State)  action: $actionText"
            }
        }

        $newTasks = @($allTasks | Where-Object { $_.CreationDate -ge $cutoff })
        foreach ($t in $newTasks) {
            if ($t.TaskName -match 'WinDefUpd') { continue }  # dedicated worm-task scan in check 0 above
            if ($t.TaskName -match '^MicrosoftEdgeUpdateTask[0-9a-f]{0,4}$') { continue }  # flagged above, any age
            $actionText = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ')
            $flags = @()
            if ($t.TaskPath -match 'DeviceHealth') { $flags += 'masquerades \Microsoft\Windows\DeviceHealth folder' }
            # Never flag the legitimate Edge updater tasks (MachineCore / MachineUA)
            if ($t.TaskName -match 'MicrosoftEdgeUpdateTask' -and $t.TaskName -notmatch 'MachineCore$|MachineUA$') { $flags += 'Edge-update miner task pattern' }
            if ($actionText -match 'MSBuild|csc\.exe|project\.xml|netsvc|certutil|powershell|svchost|xmr') { $flags += 'suspicious action' }
            if ($flags) {
                Add-Finding 'HIGH' 'ScheduledTask' "$($t.TaskPath)$($t.TaskName)  (created $($t.CreationDate))  [$($flags -join '; ')]  action: $actionText"
            }
            else {
                Add-Finding 'LOW' 'ScheduledTask' "$($t.TaskPath)$($t.TaskName)  (created $($t.CreationDate))  new scheduled task - review"
            }
        }
    }
    catch { Add-Finding 'LOW' 'LogError' "Scheduled task enumeration failed: $($_.Exception.Message)" }

    $startupDirs = @("$env:windir\..\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
    foreach ($up in (Get-ChildItem "$env:windir\Users" -Directory -ErrorAction SilentlyContinue)) {
        $p = Join-Path $up.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        if (Test-Path $p) { $startupDirs += $p }
    }

    # EtherSnake launcher (ANY.RUN 2026-12-17): MicrosoftEdgeUpdate.cmd/.vbs - exact
    # IOC names, flagged regardless of creation date. The implant keeps a second
    # copy in a host-derived install folder, so search common roots, not just the
    # Startup folders.
    $launcherRoots = @('C:\ProgramData', 'C:\Windows\Temp') | Where-Object { Test-Path $_ }
    $launcherHits = [System.Collections.Generic.List[object]]::new()
    foreach ($lr in $launcherRoots) {
        $depth = if ($lr -eq 'C:\ProgramData') { 4 } else { 5 }
        foreach ($f in @(Get-ChildItem -Path $lr -Recurse -Depth $depth -File -Include 'MicrosoftEdgeUpdate.cmd', 'MicrosoftEdgeUpdate.vbs' -ErrorAction SilentlyContinue)) {
            $launcherHits.Add($f)
        }
    }
    foreach ($f in @(Get-ChildItem -Path $startupDirs -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^MicrosoftEdgeUpdate\.(cmd|vbs)$' })) {
        $launcherHits.Add($f)
    }
    foreach ($f in @($launcherHits | Sort-Object FullName -Unique)) {
        Add-Finding 'HIGH' 'StartupFile' "$($f.FullName)  [EtherSnake launcher (MicrosoftEdgeUpdate.cmd/.vbs) - ANY.RUN 2026-12-17]  (created $($f.CreationTime))"
        $candidates.Add($f)
    }

    $startupFiles = Get-ChildItem -Path $startupDirs -File -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $cutoff }
    foreach ($f in $startupFiles) {
        if ($f.Name -match '^MicrosoftEdgeUpdate\.(cmd|vbs)$') { continue }  # flagged above, any age
        $sev = 'MEDIUM'
        $note = 'new Startup file'
        if ($f.Name -match '^[0-9a-f]{8}_svc\.cmd$') {
            $sev = 'HIGH'
            $note = 'NemesIIS campaign persistence (<8hex>_svc.cmd)'
        }
        Add-Finding $sev 'StartupFile' "$($f.FullName)  [$note]  (created $($f.CreationTime))"
        $candidates.Add($f)
    }

    if (Test-Path 'C:\ProgramData\netsvc') {
        Add-Finding 'HIGH' 'NetsvcDir' 'C:\ProgramData\netsvc  [miner staging dir from published NemesIIS IoCs]'
    }

    # ---------- 9. New local users / hidden admins ----------
    try {
        $localUsers = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)
        # Compare on the leaf name: group members may be qualified (BUILTIN\Administrators,
        # DOMAIN\user) while Win32_UserAccount.Name is never qualified
        $adminNames = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
            ForEach-Object { ([System.IO.Path]::GetFileName([string]$_.Name)).Trim() } |
            Where-Object { $_ -ne '' })
        foreach ($u in $localUsers) {
            if ($u.WhenCreated -lt $cutoff) { continue }
            $isAdmin = $adminNames -contains $u.Name
            $suspicious = [bool]($u.Name -match '^svc_iis|_svc$|_svc_')
            if ($isAdmin -or $suspicious) { $sev = 'HIGH' } else { $sev = 'MEDIUM' }
            $note = if ($suspicious) { 'hidden-admin naming pattern (svc_iis* / *_svc)' } else { 'new local account' }
            Add-Finding $sev 'NewLocalUser' "$($u.Name)  (created $($u.WhenCreated), in Administrators=$isAdmin)  [$note]"
        }
    }
    catch { Add-Finding 'LOW' 'LogError' "Local user enumeration failed: $($_.Exception.Message)" }

    # ---------- 10. Defender exclusions (worm detections are check 0) ----------
    if ($defenderPresent) {
        try {
            $mp = Get-MpPreference -ErrorAction SilentlyContinue
            foreach ($p in @($mp.ExclusionPath)) {
                $sp = [string]$p
                if ($sp.Trim() -eq '') { continue }
                $sev = 'LOW'
                $note = 'Defender path exclusion - review'
                if ($sp -match 'C:\\Windows\\Temp|C:\\ProgramData\\netsvc|C:\\inetpub|C:\\Windows\\System32') {
                    $sev = 'HIGH'
                    $note = 'Defender exclusion on sensitive path (NemesIIS miners excluded their staging dir)'
                }
                Add-Finding $sev 'DefenderExclusion' "path: $sp  [$note]"
            }
            foreach ($p in @($mp.ExclusionProcess)) {
                $pn = [System.IO.Path]::GetFileName([string]$p).ToLower()
                if ([string]$p -eq '') { continue }
                $sev = 'LOW'
                if ($pn -match 'netsvc|svchost|svchoost|xmr|miner') { $sev = 'HIGH' }
                Add-Finding $sev 'DefenderExclusion' "process: $p"
            }
        }
        catch { Add-Finding 'LOW' 'LogError' "Get-MpPreference failed: $($_.Exception.Message)" }
    }

    # ---------- 11. WinRM / RDP context (only when there are findings) ----------
    $highCount = @($findings | Where-Object { $_.Severity -eq 'HIGH' }).Count
    if ($highCount -gt 0) {
        $winrm = Get-Service WinRM -ErrorAction SilentlyContinue
        if ($winrm -and $winrm.Status -eq 'Running') {
            Add-Finding 'LOW' 'Context' 'WinRM service is Running (verify this is expected on this server)'
        }
        $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
        if ($ts -and $ts.fDenyTSConnections -eq 0) {
            Add-Finding 'LOW' 'Context' 'RDP is enabled (fDenyTSConnections=0)'
        }
    }

    # ---------- 12. Ransomware wave (Dec 2026) ----------
    $dhDirs = Get-ChildItem 'C:\ProgramData' -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^DeviceHealth' }
    foreach ($d in $dhDirs) {
        Add-Finding 'HIGH' 'Ransomware' "$($d.FullName)  [NemesIIS ransomware-wave staging dir (DeviceHealth_<id>)]"
    }
    $dhMarkers = Get-ChildItem 'C:\ProgramData' -File -Filter 'DeviceHealth_marker_*.txt' -ErrorAction SilentlyContinue
    foreach ($m in $dhMarkers) {
        Add-Finding 'HIGH' 'Ransomware' "$($m.FullName)  [ransomware payload marker file]"
    }
    $rox = Get-Item 'C:\bootmgr.rox' -ErrorAction SilentlyContinue
    if ($rox) {
        Add-Finding 'HIGH' 'Ransomware' 'C:\bootmgr.rox  [Weaxor ransomware artifact]'
    }

    $sorryCount = 0
    foreach ($drive in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DeviceID)) {
        $found = Get-ChildItem -Path $drive -Filter '*.sorry' -Recurse -Depth 3 -File -ErrorAction SilentlyContinue
        foreach ($s in $found) {
            $sorryCount++
            if ($sorryCount -le 10) {
                Add-Finding 'HIGH' 'Ransomware' "$($s.FullName)  [.sorry - NemesIIS ransomware extension]"
            }
        }
    }
    if ($sorryCount -gt 10) {
        Add-Finding 'HIGH' 'Ransomware' "... and $($sorryCount - 10) more .sorry files  [RANSOMWARE ACTIVE - isolate immediately]"
    }

    # ---------- 13. IOC hash matching (published Huntress + Sophos feeds) ----------
    # Re-synced 2026-12-19 from the Huntress (20261210_IoC_NemesIIS.csv) and Sophos
    # (NemesIIS_IOCs_Dec2026.csv) feeds, incl. the EtherSnake loader / implant hashes
    # (ANY.RUN 2026-12-17). Re-sync before rerunning weeks later.
    $iocSha256 = @{
        '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3'   = 'tesst.json miner config (134.255.225.217) [Huntress]'
        '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0'   = 'recovery-stage.ps1 [Huntress]'
        '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96'   = 'Administrator_svc.ps1 hidden-admin toolkit [Huntress]'
        '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa'   = 'netsrv.exe miner [Huntress]'
        '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2'   = 'netsrv.exe miner [Huntress]'
        '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb'   = 'batch "f" - netsrv miner installer [Huntress]'
        '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257'   = 'svchost.exe masquerade [Huntress]'
        '65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a'   = 'nms_stage.exe [Huntress]'
        '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe'   = 'FinalNimAgent.exe (132.243.175.158:8008) [Huntress]'
        '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9'   = '1.ps1 EtherSnake loader (45.86.68.64) [Huntress/ANY.RUN]'
        '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9'   = 'EfsRuntime.cs.gz [Huntress]'
        '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64'   = 'Invoke-ConPtyShell.ps1 [Huntress]'
        '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd'   = '"x" script - downloads nw.exe [Huntress]'
        '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820'   = 'ancient ASPX webshell [Huntress]'
        '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28'   = 'godpotato-net4.exe [Huntress]'
        '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b'   = 'agent-windows-stable Rust miner dropper [Huntress]'
        'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636'   = 'payload (unlabeled) [Huntress]'
        'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0'   = 'svchost.exe malware [Huntress]'
        'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41'   = 'nw.exe [Huntress]'
        'b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410'   = 'winhost.exe Monero miner [Sophos]'
        'cbbead3b9a7ca5f38ef307b5d42a08cf5344b64f0a149d629b33a9be7fb484a1'   = 'gs-netcat zip [Sophos]'
        '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377'   = 'payload [Sophos telemetry]'
        '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903'   = 'payload [Sophos telemetry]'
        'ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee'   = 'payload [Sophos telemetry]'
        '283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a'   = 'payload [Sophos telemetry]'
        '06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511'   = 'payload [Sophos telemetry]'
        '8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304'   = 'payload [Sophos telemetry]'
        '6b3118e9792775dfac3f7d08a7a073abd19437f4b56fb13da4ba5c4f3f16863f'   = 'payload (miner chain, 64.178.113.197) [Sophos telemetry]'
        '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7'   = 'Weaxor encryptor (System32\svchost.<5>.exe) [Sophos]'
        'ce86b976ff582588a6f1e87b7f12c250b8952bb1954309a252cb1c1f0dc41d3b'   = 'miner (NemesIIS ransomware incident 1) [Sophos]'
        '651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08'   = '.sorry payload.dat [Sophos]'
        '5305d8d3ee9aa4b136662a890c3d9b723d5fd35355badb4a32adb7411425cea1'   = '.sorry MSBuild loader project.xml variant [Sophos]'
        '942643275489f23eca31386cdc522f5dc50fba562ff2d1a04b374b04ccf0dcea'   = 'payload (unlabeled) [Sophos telemetry]'
        'de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728'   = 'EtherSnake Python implant (Dec 2026 build) [ANY.RUN/eSentire]'
    }
    $iocSha1 = @{
        '4ca0df84026a98d1b6dd9cd33d95a956d5a6da2b'                           = 'm15.dll machine-key-stealing implant [Sophos]'
        '4695bf3ad37a082ea70bb67dbd6cd13fccb7d00a'                           = 'install-agent.ps1 (38.55.133.238) [Sophos]'
        '2dcf95bc02e3078e30da9494d7effde22b0ff777'                           = '1.ps1 downloader [Sophos]'
        'e4df7b41f31413d6c813e3cf05910cf39bab1c1e'                           = 'EtherSnake implant 2nd-stage python (contract 0xe220...a67de8) [Sophos]'
        '73604c6d530d54b4f509cc99608ec12337713c71'                           = 'rs_pool_000.exe reverse Socks proxy [Sophos]'
        '65265c8ab2ce937e5d1045c71c209b0a906c9fde'                           = 'up.bin / Privcalc.dll [Sophos]'
        '5865b21160553cad959941fae83669f283d8ba9d'                           = 'up.bin / Privcalc.dll (variant) [Sophos]'
        'c0408da553d905857ac4f559b0438b99316f1bda'                           = 'GodPotato-NET4.exe [Sophos]'
        '71c77b7186620ac2c5402aa92495027b33ea3652'                           = 'x.ps1 downloader [Sophos]'
        'af94eefb39f060d4a2ebda4de9d52c486716f118'                           = 'i.ps1 (referenced by x.ps1) [Sophos]'
        'ffa12db770ef4887ce6e2069b7556a895af40c28'                           = 'FinalNimAgent.exe [Sophos]'
        '51dac89e5fbfa2e3bca3a955ee6c40485bc287d5'                           = 'payload "u" (140.235.39.236) [Sophos]'
        'afd1e47cff9453aa83f66e3f2024184a72aac739'                           = 'x.ps1 downloader [Sophos]'
        'b23f94ffcfc7f4b28b73f5d422c329d4ea1c705f'                           = 'svchoost.exe masquerade [Sophos]'
        'a6fb3861a7963dd8c8b4bf9c77d1a34786bae6b5'                           = 'v8agent.exe [Sophos]'
        '92b80d5eb8673c1ab955cfba45735b78de4691b6'                           = 'v8agent.exe related [Sophos]'
        '9cfbe827428cfa0d5fc9ba59ef298f6d3623b70e'                           = 'v8agent.exe related [Sophos]'
        '79ecd4a9b6296c87a193077fee5cace2e12580a3'                           = 'v8agent.exe related [Sophos]'
        '543be03d27962f8b8cd57ec5693ffeeb226e62ad'                           = 'avkiller_2d.zip EDR killer [Sophos]'
        'ab6d73d1e164515e1edd371380bb06004a881dba'                           = 'winmm.dll sideloaded via zoom.exe (avkiller chain) [Sophos]'
        'bfd862d5b67680cebcc3fab4cc71ca108da7dc86'                           = 'EDR-killer related (avkiller chain) [Sophos]'
        '18aae133bbda359c33b9287d953c5cac0d9d15ea'                           = 'payload "s" (180.71.194.241:5999) [Sophos]'
        '2bbd56d0a1c88833c208ede121c687b9a1b76692'                           = 'payload "s" (180.71.194.241:5999) [Sophos]'
        '1c285413dce8f9838b1210303bf9b79e7b19a2ff'                           = 'install-1.bat [Sophos]'
        'b904104a5df80621e7d69f3c96ece5868e3c99d8'                           = 'sspicli.dll [Sophos]'
        '5e12b91d81913f0e1df57035429eaa48faf9aa57'                           = 'wd.ps1 WebSocket C2 [Sophos]'
        '44de0cf8e71c10516105d2a59494b000c0db1fbe'                           = 'dlllhost.exe (svchost typo masquerade) [Sophos]'
        '1da69057c417995bc3f3a924a62573755c60d79d'                           = 'nj8ao4.ps1 metadata credential theft [Sophos]'
        '795fd9a07331c16eb6425d759c50321f07f41510'                           = '0zkly4.ps1 [Sophos]'
        '43b17c7e1c6eef3389c587cc5ef9ac64c0ee68a8'                           = 'nemesiis.exe / cookie_exporter.exe [Sophos]'
        'a1174c369eaf1ce23c95e7e2cd4e969da80a55be'                           = 'nc.ps1 credential harvester [Sophos]'
        '5220c679727d40d2d6a16609d7842a58e5523d4c'                           = 'pastebin bat (FvX4YQcs) [Sophos]'
        '9fda2b3d3e3ed0abef8bbc223997fffac7dbc9e7'                           = 'pastebin asp (eEebS72f) [Sophos]'
        '7793a2475ea88959385b48bc7d2d08ed0c43b4b2'                           = 'pastebin asp (h1NE2ku9) [Sophos]'
        '2ea8a01bad1fca56325171e4761d7d1a693345fc'                           = 'opayload-forged-windows-amd64.exe (w3pt3.exe) [Sophos]'
        '5240a187b1ec3fe486ce8e63d455ea631e449558'                           = 'nx.aspx webshell [Sophos]'
        'd1cf1de725d76e44fa13108dfdc17834948ec6f4'                           = 'nx.aspx webshell [Sophos]'
        '8458f875669146f41ed8d00a8d30f97f594a2b4f'                           = 'nx.aspx webshell (64.83.17.253) [Sophos]'
        'e1f1c6fb60d0270a1b08c368233049b39eff4760'                           = 'nmx.aspx webshell [Sophos]'
        '9693fdfa10e98cdb7347df753ebcecf8d4cb6fb7'                           = 'nc.ps1 credential harvester (coral-86 relay) [Sophos]'
        '5abb22bac1acbcfc106038bb3319c70c6b101b4c'                           = 'l.ps1 (decodes d.bin, 64.83.17.253) [Sophos]'
        '53529c98f4595715c94dd62ec929f52e22de9679'                           = 'd.bin (64.83.17.253) [Sophos]'
        '0b497049a8dc5d129c32c807e41e98413fcf0f37'                           = 'install_user.ps1 (py2bd Python C2) [Sophos]'
        '2fdcba80b8e47eaf551ced8f4f689f0b0953c787'                           = 'w.aspx webshell [Sophos]'
        '8a8ae6bc3f275b911fc7b361103a30e7ec00f981'                           = 'sv1.dat [Sophos]'
        'dbb03a83914bd45d2614bfbe3f6601d53876a6fb'                           = 'a8f3c2.txt [Sophos]'
        'a639d5c823d0d1799952d9ac19dc17155785e56d'                           = 'healthcheck.exe [Sophos]'
        '4f4ee9a85b6500f446cf36619c7c604fd6453e83'                           = 'winhost.exe Monero miner (variant) [Sophos]'
        'ed639ed404d19b7aa9ed4e1c296642a6266f9922'                           = 'hh.exe campaign payload [Sophos]'
        '9a9ed387dae9d84ce651ffa65c00f0bbef1c8e05'                           = 'payload "u" (140.235.39.236) [Sophos]'
        '84f0075499cdbc3915f5248acbca1204b00718d0'                           = 'payload "u" (140.235.39.236) [Sophos]'
        '7552f7aa6d6522c9da82a27ca9f445738f0613e6'                           = '7d7f94ffc8.ps1 [Sophos]'
        'cd6ef8714ebe24b030718dbf8a3837ddfd0c14f2'                           = 'SdMon.exe [Sophos]'
        'ace4e50f501cc93ad8dde87ebf22e7d7cc5b6db8'                           = 'iis_webshell.aspx [Sophos]'
        'ce819c4f0d2ee854965e936143d2fa1f33c01dd2'                           = 'NtApiDotNet.dll (SweetPotato) [Sophos]'
        'db48fa89f35e46ca5652f93056c88c6b1462d8a7'                           = 'SweetPotato.exe [Sophos]'
        'f335557e969e8685d8bced0451c6f2c330223128'                           = 'meshagents (MeshCentral agent) [Sophos]'
        'af6d4b325ef935926ea383aaa89f1a3a72944138'                           = 'FujimiHelper.exe [Sophos]'
        '66b415d0a4a8b7143b32ce403dd164d9b4e743d3'                           = 'extract64.exe / wsslogon.exe [Sophos]'
        'e6e5165df6924016e383341840698cc14d07d795'                           = 'extract64.exe / wsslogon.exe (variant) [Sophos]'
        '20177aa4f5930aa93c274d507c14cb7eea3f68ed'                           = 'extract64.exe / wsslogon.exe (variant) [Sophos]'
        'f1f6b8a4e02dda1a5e240aea3ef327a323c33bea'                           = 'dpapimig.exe [Sophos]'
        'b7586d3b4be6091b9a52b315139cd701fa18c1f2'                           = 'capability-stage.ps1 (197.255.224.29) [Sophos]'
        '93b2fbc10a13f1ae7f7d2a7fca187e70ccf5724d'                           = '.sorry FileEncryptor20.dll (Troj/Ransom-HMV) [Sophos]'
        'ecb83f1c8344c460643f6ccb950c4d274afbb0b7'                           = 'Rust-based GodPotato [Sophos]'
        'e3fa4abe3f69cadb3613cee815944ffd19751a5b'                           = 'payload (Troj/Loader-UJ) [Sophos]'
        'a4bcc289ce0d2d5793a6f3790caf9792d1ff6606'                           = 'unbcl.dll sideload [Sophos]'
        'e92eaa0a054c540a575341d3b0b11eef37341d19'                           = 'payload [Sophos telemetry]'
        '30108061fffc0e66812d3ee0f77a4e0467b4a613'                           = 'payload [Sophos telemetry]'
        '311607dd16202c9f98ee97c73e3e6013e6c99389'                           = 'payload [Sophos telemetry]'
        'eda71b645654fd16a5609f74d7075c83f9ff7a7b'                           = 'payload [Sophos telemetry]'
        '940f473c1f56d62db9c84bbbcbf8fc0b81bf288d'                           = 'payload (cap.run chain) [Sophos telemetry]'
        'df53d35a967b10db7a4753cbaebec962cf7e6e20'                           = 'payload (miner chain) [Sophos telemetry]'
        '184c24db0ae29cc0411c4e69675a94f40c16c224'                           = 'payload (miner chain) [Sophos telemetry]'
        '6bc06d1109ed380bd6c5d5b3c27ac9484e570ac4'                           = 'payload (miner chain) [Sophos telemetry]'
        '0d6f6b443f110c89179e1378125a8d3338164c62'                           = 'payload [Sophos telemetry]'
        'cdb8a5da84d32dae6a2855cb6599e5098971d520'                           = 'payload [Sophos telemetry]'
    }

    $hashed = @{}
    foreach ($f in $candidates) {
        if (-not (Test-Path $f.FullName)) { continue }
        if ($f.Length -gt 5MB) { continue }
        if ($hashed.ContainsKey($f.FullName)) { continue }
        $hashed[$f.FullName] = $true
        try {
            $h256 = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLower()
            if ($iocSha256.ContainsKey($h256)) {
                Add-Finding 'HIGH' 'IoCHash' "$($f.FullName)  SHA256 matches published NemesIIS IoC: $($iocSha256[$h256])"
                continue
            }
            $h1 = (Get-FileHash -Path $f.FullName -Algorithm SHA1).Hash.ToLower()
            if ($iocSha1.ContainsKey($h1)) {
                Add-Finding 'HIGH' 'IoCHash' "$($f.FullName)  SHA1 matches published NemesIIS IoC: $($iocSha1[$h1])"
            }
        }
        catch { }
    }

    # ---------- Context row + clean row ----------
    $clState = if ($clSeen -gt 0) { 'ON' } elseif ($total4688 -gt 0) { 'OFF' } else { 'unknown' }
    $findings.Add([PSCustomObject]@{
        Severity = '-'
        Category = 'Context'
        Detail   = "$osLabel; IIS=Yes; w3wp processes=$w3wpCount; 4688 events in window=$total4688; command-line auditing=$clState; Defender=$defenderPresent; window=last $Days days"
    })

    $actionable = @($findings | Where-Object { $_.Severity -in 'HIGH', 'MEDIUM', 'LOW' })
    if ($actionable.Count -eq 0) {
        $findings.Add([PSCustomObject]@{
            Severity = 'OK'
            Category = 'Clean'
            Detail   = "no indicators found in the last $Days days - note: successful ViewState forgery is silent; if this server was unpatched after 2026-12-08, machine keys must still be rotated"
        })
    }

    return [PSCustomObject]@{ Findings = $findings.ToArray() }
}

# ==============================================================================
# Client: run the hunt per server, collect rows, export CSV
# ==============================================================================
$rows = foreach ($server in $servers) {
    # Normalise to a plain host-name string (guards against collection values
    # sneaking in via argument binding) - used for the CSV and for connecting
    $serverName = @($server)[0]
    Write-Host " -> $serverName" -ForegroundColor Yellow
    try {
        if ($Local) {
            # Local mode: run the hunt in this session (no WinRM transport)
            $r = Invoke-Command -ScriptBlock $huntScript -ArgumentList $Days
        }
        else {
            $r = Invoke-Command -ComputerName $serverName -SessionOption $sessionOption -ScriptBlock $huntScript -ArgumentList $Days -ErrorAction Stop
        }
        $fs = @($r.Findings)
        $actionable = @($fs | Where-Object { $_.Severity -in 'HIGH', 'MEDIUM', 'LOW' })
        $high = @($actionable | Where-Object { $_.Severity -eq 'HIGH' }).Count
        $med  = @($actionable | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
        $low  = @($actionable | Where-Object { $_.Severity -eq 'LOW' }).Count

        $worm = @($fs | Where-Object { $_.Severity -eq 'HIGH' -and $_.Detail -match 'WinDefUpd|NemesIIS worm dropper|NemesIIS worm detection' })

        if ($fs | Where-Object { $_.Category -eq 'NoIIS' }) {
            $status = 'N/A (no IIS) - IIS hunt skipped'
        }
        elseif ($actionable.Count -eq 0) {
            $status = 'clean - no indicators'
        }
        else {
            $status = "$($actionable.Count) finding(s)  (H:$high M:$med L:$low)"
        }

        if ($worm.Count -gt 0) {
            $status += '  [WORM: self-propagating NemesIIS worm indicators present - isolate host, assume lateral spread]'
        }
        else {
            $status += '  [worm: clear]'
        }
        if ($worm.Count -gt 0 -or $high -gt 0) {
            $status += '  -> treat as potentially compromised: isolate, preserve logs/Temp, rotate machine keys'
        }

        foreach ($f in $fs) {
            [PSCustomObject]@{
                ComputerName = $serverName
                Severity     = [string]$f.Severity
                Category     = [string]$f.Category
                Detail       = [string]$f.Detail
            }
        }
        [PSCustomObject]@{
            ComputerName = $serverName
            Severity     = 'STATUS'
            Category     = 'Summary'
            Detail       = $status
        }

        $wormDetail = if ($worm.Count -gt 0) {
            $wormParts = @($worm | Select-Object -First 10 | ForEach-Object {
                $wd = [string]$_.Detail
                if ($wd.Length -gt 200) { $wd = $wd.Substring(0, 200) + '...' }
                $wd
            })
            "$($worm.Count) worm indicator(s): " + ($wormParts -join ' | ')
        }
        else { 'no worm indicators (Dec 15 advisory) found' }
        [PSCustomObject]@{
            ComputerName = $serverName
            Severity     = if ($worm.Count -gt 0) { 'HIGH' } else { '-' }
            Category     = 'WormSummary'
            Detail       = $wormDetail
        }
    }
    catch {
        Write-Host "    ERROR on $serverName : $($_.Exception.Message)" -ForegroundColor Red
        [PSCustomObject]@{
            ComputerName = $serverName
            Severity     = 'ERROR'
            Category     = 'Summary'
            Detail       = "ERROR: $($_.Exception.Message)"
        }
    }
}

# Console: compact view so the Status is always visible. Full detail is in the CSV.
$rows | Where-Object { $_.Category -eq 'Summary' } |
    Select-Object ComputerName, @{ Name = 'Status'; Expression = { $_.Detail } } |
    Format-Table -Wrap -AutoSize

$rows | Export-Csv -Path $OutputPath -NoTypeInformation
Write-Host "`nResults exported to: $OutputPath" -ForegroundColor Green
