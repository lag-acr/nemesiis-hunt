# nemesiis-hunt

<p align="center">
  <img src="docs/title.jpg" alt="nemesiis-hunt — read-only PowerShell hunt for NemesIIS compromises (CVE-2026-142748, December 2026)" width="100%">
</p>

**Read-only compromise hunt for IIS servers — the NemesIIS wave, December 2026.**

`Check-NemesIIS.ps1` answers the one question that matters in the first 48 hours of an IIS breach: **"Was this server actually compromised?"** — a 14-check IOA/IoC hunt (0–13) covering worm IOCs, dropped artifacts, 4688 process lineage, exploit URL shapes, webshells, persistence, and published IoC hashes.

The script is **strictly read-only** on the targets: only event logs, files, scheduled tasks, services and Defender settings are read. The only write is the results CSV on *your* admin machine. No HTTP requests are ever sent to the web sites, so the exploit cannot be triggered and the very logs you are hunting are never polluted.

---

## Table of contents

- [Threat background](#threat-background)
- [What it checks](#what-it-checks)
- [Usage](#usage)
- [Output](#output)
- [Prerequisites](#prerequisites)
- [Caveats](#caveats)
- [Changelog](#changelog)
- [Keeping the embedded IoCs fresh](#keeping-the-embedded-iocs-fresh)
- [References](#references)
- [Disclaimer](#disclaimer)

---

## Threat background

- **NemesIIS (CVE-2026-142748)** — unauthenticated ASP.NET **ViewState RCE** against IIS servers. No login, no on-disk payload required for the initial drop. Actively exploited since **2026-12-09**; ~3,400+ servers hit by December 12.
- The attackers' objective is the **IIS machine keys** — the crown jewels. With them, valid ViewState can be forged *indefinitely*, so a clean patch does not make a stolen key un-stolen.
- Typical follow-on drops: Monero miners (`netsvc`), persistence (scheduled tasks, Startup files), privesc tools (GodPotato / SweetPotato).
- **Dec 12 ransomware wave** — `DeviceHealth_*` scheduled tasks, `.sorry` file extension, `MSBuild`/`csc.exe` compilation chains.
- **Dec 15 worm wave** (Microsoft advisory) — the payload goes **self-propagating**: `WinDefUpd`/`WinDefUpdBoot` SYSTEM scheduled tasks, `iis.exe` / `iisadmin.exe` / `dll.exe` droppers in common drop locations, Defender detections named `IISNemes*` / `Convagent*`. Check 0 of the hunt targets this on *every* server, IIS or not.
- **EtherSnake backdoor** ([ANY.RUN, 2026-12-17](https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/)) — a **Python** implant dropped via NemesIIS that **survives patching**. It resolves its C2 address from an Ethereum smart contract (the operator rotated it on-chain within 4 hours) and persists via a `MicrosoftEdgeUpdateTask<4hex>` scheduled task plus `MicrosoftEdgeUpdate.cmd`/`.vbs` launchers (two copies: the Startup folder and a host-derived install folder). The loader stages Python 3.11.7 in `%TEMP%\EdgeComponentStaging` and runs the implant as `pythonw.exe`.
- Unpatched — or patched-but-not-rebooted — servers were **re-exploited within minutes**.

---

## What it checks

Read-only IOA hunt over a configurable time window.
**14 checks (0–13)** — check 0 runs on **every** server (the worm is self-propagating, not IIS-only); checks 1–13 only on IIS servers:

| # | Check | Catches |
|---|---|---|
| 0 | **Worm IOCs** — all servers, even without IIS (the worm is self-propagating) | `WinDefUpd`/`WinDefUpdBoot` scheduled tasks (any age, state + principal + action captured), `iis.exe`/`iisadmin.exe`/`dll.exe` droppers in Temp/ProgramData/Users\Public/System32/SysWOW64, `dllhost.exe` only **outside** System32/SysWOW64 (legitimate there), Defender `IISNemes`/`Convagent` detections (MS advisory 2026-12-15) |
| 1 | Temp artifact hunt | `o_[6].txt`, `KB*.tmp`, `nmx_/nem_<8hex>.txt`, literal `o`/`e` files, `gp.exe`, `m15.dll`, `netsvc`/`svchost` in Temp, GodPotato/SweetPotato, `EdgeComponentStaging*` (contents collected for the IoC hash match + live `pythonw`/`python`-from-staging process check = running EtherSnake implant); content scan for `NEMESIIS` / machineKey markers |
| 2 | 4688 lineage (works **without** command-line auditing) | `w3wp.exe` spawning `vbc.exe` (compiler footprint), `cmd`, `certutil`, `powershell`, `msbuild`/`csc`, …; `pythonw`/`python` spawning `cmd`/`powershell` (EtherSnake host-profiling pattern). Event fields are read from the **language-neutral Event XML** (`NewProcessName` / `ParentProcessName` / `CommandLine`), with the English message text as fallback — works on non-English OS locales (e.g. German) |
| 3 | 4688 command lines (only if auditing is on) | `NEMESIIS` markers, machineKey/AutoGenKeys searches, AWS key / connection-string sweeps, `set /a` canary, `certutil -urlcache`, `net stop mssql`, `InstalledUICulture`/`SecurityCenter2` profiling queries (EtherSnake) |
| 4 | Temporary ASP.NET Files | new `.compiled` / `App_Web_*.dll` runtime-compilation artifacts |
| 5 | IIS web logs | exploit URL shapes: length > 259, Unicode homoglyphs, VB compiler syntax, `..`/`%2e` 3+-dot path padding, `X-Marker`, read-back GETs of `o_[6].txt`, no User-Agent; plus the iis2bleed (CVE-2026-145705) 206/win32-998 pass |
| 6 | Application 1316 | ViewState verification failures — forged-ViewState attempts, even on patched servers |
| 7 | Webroot files | new `.aspx/.ashx/.asmx` under `C:\inetpub`, **CreationTime-aware** (catches backdated webshells), `_vti_<6hex>.aspx` and `win_upd.aspx` patterns |
| 8 | Persistence | `MicrosoftEdgeUpdateTask<4hex>` + `MicrosoftEdgeUpdate.cmd`/`.vbs` launchers (**EtherSnake — exact IOC names, any age**, also searched in `C:\ProgramData` / `C:\Windows\Temp` for the install-folder copy; the anchored task pattern does not match the legitimate `MicrosoftEdgeUpdateTaskMachineCore/UA`), new scheduled tasks (`DeviceHealth` masquerade, `MSBuild`/`csc` actions), new Startup files, `C:\ProgramData\netsvc` |
| 9 | New local users | hidden-admin naming patterns (`svc_iis*`, `*_svc`) |
| 10 | Defender exclusions | miners excluding their staging dir, suspicious excluded processes |
| 11 | WinRM / RDP state | context, only shown alongside findings |
| 12 | Ransomware wave (Dec 2026) | `DeviceHealth_*` folders, `DeviceHealth_marker_*.txt`, `*.sorry` files, `C:\bootmgr.rox` (Weaxor artifact) |
| 13 | IoC hash match | SHA256/SHA1 of collected artifacts vs. the published **Huntress + Sophos** NemesIIS feeds (34 SHA256 + 77 SHA1, re-synced 2026-12-19) plus the EtherSnake loader (`1.ps1`) and Dec 2026 implant hashes (embedded snapshot) |

**Evidence tiers** stay separate in the output:

- `ATTEMPT` — exploit URL shapes in the IIS logs (code can run under a 404/500, so an attempt is not harmless)
- `EXECUTION` — 4688 lineage, Temp output files, `NEMESIIS` markers, machineKey searches
- `CONFIRMED` — published IoC hash match, webshell, hidden admin, ransomware artifacts

Any `HIGH` finding → treat the server as compromised: **isolate, preserve logs + `C:\Windows\Temp`, rotate the IIS machine keys**.

---

## Usage

```powershell
# whole fleet from C:\temp\servers.txt (default, 14-day window)
.\Check-NemesIIS.ps1

# specific hosts (comma list; quotes optional)
.\Check-NemesIIS.ps1 -Server WEB01, WEB02, WEB03
.\Check-NemesIIS.ps1 -Server 'WEB01,WEB02'

# this machine directly - no WinRM, no list file
.\Check-NemesIIS.ps1 -Local

# shorter window / different output
.\Check-NemesIIS.ps1 -Days 5 -OutputPath C:\temp\hunt.csv
```

| Parameter | Default | Meaning |
|---|---|---|
| `-Days` | `14` | look-back window (1–90) |
| `-Server` | — | one or more hosts; skips the list file |
| `-Local` | off | scan this machine in the current session (no WinRM); takes precedence over `-Server` and the list file |
| `-ServerListPath` | `C:\temp\servers.txt` | one host name per line |
| `-OutputPath` | `C:\temp\NemesIIS-IOA-Hunt.csv` | results CSV |

## Output

CSV with **one row per finding** (`ComputerName, Severity, Category, Detail`) plus **one `STATUS`/`Summary` row per server** (e.g. `4 finding(s) (H:2 M:1 L:1) [worm: clear] -> treat as potentially compromised: ...`) and **one `WormSummary` row per reached server** — `HIGH` with up to 10 worm-indicator details on a hit, or `-` / `no worm indicators (Dec 15 advisory) found` when clean (skipped only when the connection fails). The `STATUS` row is suffixed `[WORM: self-propagating NemesIIS worm indicators present - isolate host, assume lateral spread]` on worm hits and `[worm: clear]` otherwise. Servers without IIS: `N/A (no IIS)` status (checks 1–13 skipped) — check 0 and the `WormSummary` row still run. Per category at most 15 detail rows are exported — categories with more hits are truncated (the `STATUS` counts reflect the exported rows), so the CSV stays bounded.

**Example** (clean server, 14-day window):

```
ComputerName  Severity  Category       Detail
WEB01     -         Context        Microsoft Windows Server 2019 Datacenter (10.0.17763); IIS=Yes; w3wp processes=1; 4688 events in window=0; command-line auditing=unknown; Defender=True; window=last 14 days
WEB01     STATUS    Summary        0 finding(s)  (H:0 M:0 L:0)  [worm: clear]
WEB01     -         WormSummary    no worm indicators (Dec 15 advisory) found
```

---

## Prerequisites

- Run from a **domain-joined admin machine**
- The **current user must be a local admin on the targets** (WinRM requires Kerberos) — no passwords, no stored credentials
- Server list in `C:\temp\servers.txt`, one name per line (overridable via `-Server` / `-Local`)
- The 4688 scan is **CPU/IO-heavy** — expect several minutes per busy server over the default 14-day window (day-chunked, 2 h WinRM idle timeout built in). Run outside peak hours, or start with `-Days 5`

## Caveats

- **"No indicators" does not prove the machine keys are safe.** Key theft is exfil-only and may surface much later. If a server was unpatched at any point after **2026-12-08**, treat its machine keys as compromised and rotate them.
- **EtherSnake C2 is invisible to this local hunt.** Its C2 address lives in an Ethereum smart contract (`0xe2204a0869ace9db931fb79730ae9fa867a67de8`, owner wallet `0x9273...844e`) and rotates on-chain — known values: `plexmex1bcd.tech` → `proxy2.plexmex1bcd.tech` (switched 2026-12-10), delivery servers `45.86.68.64` / `68.164.5.179`. Hunt your **DNS / NetFlow logs from 2026-12-09** for the domain, both IPs, or a Python process resolving multiple public Ethereum RPC providers in a short window (the implant polls ~every 5 min). Blocklisting the known domains only buys hours, not days.

## Changelog

### 2026-12-22

- **4688 lineage parser (checks 2/2b)**: event fields (`NewProcessName` / `ParentProcessName` / `CommandLine`) are now read from the **language-neutral Event XML** (`$e.ToXml()` → `EventData`) first, falling back to the English message text only when the XML fields are empty. This makes the lineage checks work on **non-English OS locales** (e.g. German, where the message reads `Neuer Prozessname:` / `Erzeugender Prozessname:` and the text-based parser silently captured nothing — false negatives on the `w3wp.exe` / python lineage). Cost is negligible: the XML parse runs only for events that already pass the cheap prefilter. (Supersedes the text-based field parsing introduced 2026-12-21, which is kept as the fallback.)

### 2026-12-21

Fixes to the hunt (full review of the script; everything else verified as working):

- **4688 lineage parser (checks 2/2b — critical)**: the parser matched section markers that do not exist in real 4688 events (`New Process:` / `Parent Process:`); the actual fields are `New Process Name:` / `Creator Process Name:` under `Process Information:` / `Parent Process Information:`. Child and parent were therefore **never** captured, so the `w3wp.exe` and python lineage checks — the only part of the hunt that works **without** command-line auditing — silently never fired, and check 3 printed `unknown process`. The parser now reads the real field names, anchored at line start, which also prevents a `Command Line` value containing that literal text from hijacking the capture (the Command Line line precedes the Parent Process Information section).
- **Check 5 (IIS web logs)**: in-window log files are now sorted by `LastWriteTime` (newest first) before the 30-file cap — in name order, recent logs of later sites could be silently dropped on multi-site servers.
- **Check 8 (persistence)**: the "Edge-update miner task pattern" flag on new scheduled tasks no longer fires on the legitimate `MicrosoftEdgeUpdateTaskMachineCore` / `MachineUA` tasks.
- **4688 prefilter**: added the math canary, `InstalledUICulture`/`SecurityCenter2` and `encodedcommand`, so multi-hop process chains (an event shows only the direct parent) can no longer bypass the command-line checks.
- **Check 9 (new local users)**: Administrators membership is compared on the leaf name — qualified group-member names (`BUILTIN\...`, `DOMAIN\...`) were previously missed.

Documentation accuracy (no detection behavior changed):

- **Check 0 row**: the System32/SysWOW64 exclusion applies only to `dllhost.exe` (the legitimate binary); `iis.exe` / `iisadmin.exe` / `dll.exe` are also flagged **inside** System32/SysWOW64.
- **Check 5 row + script header**: removed the cookieless `(X(/(S(` claim — no such pattern is implemented in check 5; re-add code **and** docs once a confirmed exploit request sample validates the regex.
- **Output paragraph**: hits beyond the 15-row per-category cap are truncated, not counted in the `STATUS` row.
- **Script header**: clarified the IoC list dates (snapshot 2026-12-13, re-synced 2026-12-19 — matching check 13).

Not changed (deliberately): the check-5 URL-pattern separator classes (`%20` / literal `.` variants) await verification against the actual NemesIIS request format; per-category hit totals are still not surfaced in the `STATUS` row.

## Keeping the embedded IoCs fresh

The hunt's embedded IoC hash table (check 13) is a snapshot, re-synced **2026-12-19** from the public feeds. Re-sync it again before rerunning weeks later:

- [Huntress Labs — threat-intel](https://github.com/huntresslabs/threat-intel) → `2026/2026-12/20261210_IoC_NemesIIS.csv`
- [Sophos Labs — IoCs](https://github.com/sophoslabs/IoCs) → `NemesIIS_IOCs_Dec2026.csv`

Merge new SHA256/SHA1 rows into the `$iocSha256` / `$iocSha1` hashtables in `Check-NemesIIS.ps1` (check 13) with a short label per hash.

## References

- NemesIIS campaign coverage & IOCs: [Huntress Labs threat-intel](https://github.com/huntresslabs/threat-intel), [Sophos Labs IoCs](https://github.com/sophoslabs/IoCs)
- EtherSnake backdoor write-up: [ANY.RUN — "NemesIIS EtherSnake backdoor" (2026-12-17)](https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/)
- Microsoft Dec 15 worm advisory (self-propagating NemesIIS payload)
- CVE-2026-142748 (NemesIIS ViewState RCE) · CVE-2026-145705 (IIS2Bleed) · CVE-2026-105519 (OOB, CISA KEV)

## Disclaimer

Personal toolkit written and maintained by its author for their own estate. It is provided as-is, without warranty of any kind. The script performs no writes on the targets, but review it before deploying it to your infrastructure. Threat-intel feeds and hash lists are snapshots of public information and go stale; always re-verify against current sources.
