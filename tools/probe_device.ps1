#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Read-only anonymized ADB device prober for KernBox multi-variant selection.
.DESCRIPTION
  Collects OEM signals, Android SDK, CPU ABI, kernel version, cgroup v2 freezer support,
  TProxy netfilter support, root manager flavor, and Zygisk provider availability.
  Compatible with Windows PowerShell 5.1+ and PowerShell 7+.
  Never collects or outputs hardware serials, IMEI, MAC addresses, or IP addresses.
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [string]$Out = "",
    [string]$Adb = "adb"
)

$ErrorActionPreference = "Stop"

function Invoke-AdbNative {
    param([string[]]$AdbArgs, [string]$StdinText = "")
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($StdinText -ne "") {
            $res = $StdinText | & $Adb @AdbArgs 2>&1
        } else {
            $res = & $Adb @AdbArgs 2>&1
        }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    return [pscustomobject]@{
        ExitCode = $code
        Output   = ($res | ForEach-Object { "$_" } | Out-String).Trim()
    }
}

function Invoke-AdbShellScript {
    param([string]$ScriptText)
    $lf = $ScriptText.Replace("`r`n", "`n").Replace("`r", "")
    $full = @()
    if ($Serial -ne "") {
        $full += @("-s", $Serial)
    }
    $full += @("shell", "sh")
    $r = Invoke-AdbNative -AdbArgs $full -StdinText $lf
    if ($r.ExitCode -ne 0) {
        throw "adb $($full -join ' ') failed ($($r.ExitCode)): $($r.Output)"
    }
    return $r.Output
}

$adbCmd = Get-Command $Adb -ErrorAction SilentlyContinue
if (-not $adbCmd -and -not (Test-Path $Adb)) {
    throw "ADB executable '$Adb' not found in PATH."
}

$devRes = Invoke-AdbNative -AdbArgs @("devices")
if ($devRes.ExitCode -ne 0) {
    throw "adb devices failed: $($devRes.Output)"
}
$devicesRaw = $devRes.Output
$online = @()
foreach ($line in ($devicesRaw -split "`r?`n")) {
    if ($line -match '^(\S+)\s+device\b') {
        $online += $Matches[1]
    } elseif ($line -match '^(\S+)\s+(unauthorized|offline)\b') {
        if ($Serial -eq "" -or $Serial -eq $Matches[1]) {
            throw "ADB device is $($Matches[2]). Unlock screen and accept RSA authorization."
        }
    }
}
if ($online.Count -eq 0) {
    throw "No authorized online ADB device found."
}
if ($Serial -eq "" -and $online.Count -gt 1) {
    throw "Multiple ADB devices detected ($($online.Count)); pass -Serial <target> to disambiguate."
}

$shellProbe = @'
getprop_s() { getprop "$1" 2>/dev/null | tr -d "\r\n"; }
echo "MFG=$(getprop_s ro.product.manufacturer)"
echo "BRAND=$(getprop_s ro.product.brand)"
echo "SDK=$(getprop_s ro.build.version.sdk)"
echo "REL=$(getprop_s ro.build.version.release)"
echo "ABI=$(getprop_s ro.product.cpu.abi)"
echo "FLAVOR=$(getprop_s ro.build.flavor)"
echo "MIUI_UI=$(getprop_s ro.miui.ui.version.name)"
echo "HYPEROS=$(getprop_s ro.mi.os.version.name)"
echo "OPLUSROM=$(getprop_s ro.build.version.oplusrom)"
echo "ONEUI=$(getprop_s ro.build.version.oneui)"
echo "KREL=$(uname -r 2>/dev/null | tr -d '\r\n')"
PGSIZE=$(getconf PAGESIZE 2>/dev/null | tr -d '\r\n')
[ -z "$PGSIZE" ] && PGSIZE=$(getconf PAGE_SIZE 2>/dev/null | tr -d '\r\n')
echo "PAGESIZE=$PGSIZE"
echo "VBSTATE=$(getprop_s ro.boot.verifiedbootstate)"
echo "FLOCKED=$(getprop_s ro.boot.flash.locked)"
echo "BTAGS=$(getprop_s ro.build.tags)"
echo "ADB_EN=$(settings get global adb_enabled 2>/dev/null | tr -d '\r\n')"
ACC_RAW=$(settings get secure enabled_accessibility_services 2>/dev/null | tr -d '\r\n')
if [ -n "$ACC_RAW" ] && [ "$ACC_RAW" != "null" ]; then echo "ACC_ON=1"; else echo "ACC_ON=0"; fi
echo "USERS_V=$(cmd user list -v 2>/dev/null | tr '\n' '|' | tr -d '\r')"
echo "USERS_PM=$(pm list users 2>/dev/null | tr '\n' '|' | tr -d '\r')"
echo "DPC_OWNERS_SHELL=$(cmd device_policy list-owners 2>/dev/null | tr '\n' '|' | tr -d '\r')"

ROOT_OUT=$(su -c '
  rmgr="none"; rver=""
  if [ -x /data/adb/ksu/bin/ksud ]; then
    rmgr="ksu"
    rver=$(/data/adb/ksu/bin/ksud -V 2>/dev/null | head -n1 || true)
  elif command -v ksud >/dev/null 2>&1; then
    rmgr="ksu"
    rver=$(ksud -V 2>/dev/null | head -n1 || true)
  elif [ -x /data/adb/ap/bin/apd ]; then
    rmgr="apatch"
    rver=$(/data/adb/ap/bin/apd -V 2>/dev/null | head -n1 || true)
  elif command -v apd >/dev/null 2>&1; then
    rmgr="apatch"
    rver=$(apd -V 2>/dev/null | head -n1 || true)
  elif command -v magisk >/dev/null 2>&1; then
    rmgr="magisk"
    rver=$(magisk -v 2>/dev/null | head -n1 || true)
  elif [ -d /data/adb/ksu ]; then
    rmgr="ksu"
  elif [ -d /data/adb/ap ]; then
    rmgr="apatch"
  elif [ -d /data/adb/magisk ]; then
    rmgr="magisk"
  fi
  zy=0; zy_prov="none"; ts=0; pif=0; hider=0; susfs=0; shamiko=0; pmods=""
  for p in /data/adb/modules/*; do
    [ -d "$p" ] && [ ! -e "$p/disable" ] && [ ! -e "$p/remove" ] || continue
    mod_id=""
    if [ -f "$p/module.prop" ]; then
      mod_id=$(grep -m1 "^id=" "$p/module.prop" 2>/dev/null | cut -d= -f2 | tr -d "\r\n" | tr "A-Z" "a-z" || true)
    fi
    base=${p##*/}
    base_low=$(printf "%s" "$base" | tr "A-Z" "a-z")
    case "$mod_id:$base_low" in
      *rezygisk*) zy=1; zy_prov="rezygisk" ;;
      *zygisksu*|*zygisknext*|*zygisk_next*) zy=1; [ "$zy_prov" = "none" ] && zy_prov="zygisknext" ;;
    esac
    case "$mod_id:$base_low" in
      *tricky_store*|*trickystore*) ts=1 ;;
    esac
    case "$mod_id:$base_low" in
      *playintegrityfix*|*playintegrity*|*pif*|*playcurl*) pif=1 ;;
    esac
    case "$mod_id:$base_low" in
      *susfs*) susfs=1; hider=1 ;;
    esac
    case "$mod_id:$base_low" in
      *shamiko*) shamiko=1; hider=1 ;;
    esac
    case "$mod_id:$base_low" in
      *zygisk_assistant*) hider=1 ;;
    esac
    case "$mod_id:$base_low" in
      *box_for_root*|*box4root*|*box_for_magisk*|*box4magisk*|*clash*|*mihomo*|*sing-box*|*singbox*|*v2ray*|*xray*|*surfboard*|*nekobox*)
        tok="$mod_id"
        [ -z "$tok" ] && tok="$base_low"
        tok=$(printf "%s" "$tok" | tr -cd "a-z0-9._-")
        if [ -n "$tok" ]; then
          pmods="${pmods}${pmods:+,}${tok}"
        fi
        ;;
    esac
  done
  if [ "$zy" = 0 ] && [ "$rmgr" = "magisk" ]; then
    if magisk --sqlite "SELECT value FROM settings WHERE key='\''zygisk'\''" 2>/dev/null | grep -q "1"; then
      zy=1
      zy_prov="magisk_builtin"
    fi
  fi
  if [ -x /data/adb/ksu/bin/ksu_susfs ] || [ -d /data/adb/susfs4ksu ] || uname -r 2>/dev/null | grep -qi "susfs"; then
    susfs=1
    hider=1
  fi
  if [ "$rmgr" = "ksu" ] || [ "$rmgr" = "apatch" ]; then
    hider=1
  fi
  cg2=0
  if ls /sys/fs/cgroup/uid_*/cgroup.freeze >/dev/null 2>&1 || [ -e /sys/fs/cgroup/uid_0/cgroup.freeze ]; then
    cg2=1
  elif grep -qs "cgroup2" /proc/mounts 2>/dev/null && find /sys/fs/cgroup -maxdepth 2 -name cgroup.freeze 2>/dev/null | grep -q .; then
    cg2=1
  fi
  tp=0
  if grep -qw TPROXY /proc/net/ip_tables_targets 2>/dev/null; then
    tp=1
  elif iptables -t mangle -j TPROXY --help >/dev/null 2>&1; then
    tp=1
  elif iptables -t mangle -L PREROUTING -n >/dev/null 2>&1 && zcat /proc/config.gz 2>/dev/null | grep -Eq "CONFIG_NETFILTER_XT_TARGET_TPROXY=[ym]"; then
    tp=1
  elif command -v nft >/dev/null 2>&1 && zcat /proc/config.gz 2>/dev/null | grep -Eq "CONFIG_NFT_TPROXY=[ym]"; then
    tp=1
  fi
  inst=0
  [ -d /data/adb/modules/sandbox_guard ] || [ -x /data/adb/sandbox_guard/sandbox_guard ] && inst=1
  pdirs=""
  for d in box box_bll clash mihomo sing-box sandbox_proxy; do
    if [ -d "/data/adb/$d" ]; then
      pdirs="${pdirs}${pdirs:+,}${d}"
    fi
  done
  rules4=$(ip -4 rule show 2>/dev/null || true)
  pref2025=0
  printf "%s\n" "$rules4" | grep -Eq "^[[:space:]]*2025:" && pref2025=1
  rt2027=0
  if printf "%s\n" "$rules4" | grep -Eq "lookup[[:space:]]+2027([[:space:]]|$)" || [ -n "$(ip -4 route show table 2027 2>/dev/null || true)" ]; then
    rt2027=1
  fi
  mangle=$(iptables-save -t mangle 2>/dev/null || true)
  fw1a=0
  if printf "%s\n" "$rules4" | grep -Eqi "fwmark[[:space:]]+0x0*1a([[:space:]]|/|$)" || printf "%s\n" "$mangle" | grep -Eqi "(--mark|--set-x?mark)[[:space:]]+(0x0*1a|26)([[:space:]]|/|$)"; then
    fw1a=1
  fi
  p1537=0
  if grep -Eqi "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-Fa-f]+:0601[[:space:]]" /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null; then
    p1537=1
  fi
  mchains=$(printf "%s\n" "$mangle" | grep "^:" | cut -d" " -f1 | tr -d ":")
  mprefix=""
  if printf "%s\n" "$mchains" | grep -Eq "^BOX_"; then
    mprefix="BOX_"
  elif printf "%s\n" "$mchains" | grep -Eq "^CLASH_"; then
    mprefix="CLASH_"
  elif printf "%s\n" "$mchains" | grep -Eq "^MIHOMO_"; then
    mprefix="MIHOMO_"
  elif printf "%s\n" "$mchains" | grep -Eq "^SINGBOX_"; then
    mprefix="SINGBOX_"
  fi
  dpc_root=$(cmd device_policy list-owners 2>/dev/null | tr "\n" "|" | tr -d "\r" || true)
  printf "ROOT=%s\nROOTVER=%s\nZYGISK=%s\nZYGISK_PROVIDER=%s\nSUSFS=%s\nSHAMIKO=%s\nCG2=%s\nTPROXY=%s\nINSTALLED=%s\nTS=%s\nPIF=%s\nHIDER=%s\nPROXY_DIRS=%s\nPROXY_MODS=%s\nPREF2025=%s\nRT2027=%s\nFW1A=%s\nP1537=%s\nMANGLE_PREFIX=%s\nDPC_OWNERS_ROOT=%s\nROOT_DENIED=0\n" "$rmgr" "$rver" "$zy" "$zy_prov" "$susfs" "$shamiko" "$cg2" "$tp" "$inst" "$ts" "$pif" "$hider" "$pdirs" "$pmods" "$pref2025" "$rt2027" "$fw1a" "$p1537" "$mprefix" "$dpc_root"
' 2>/dev/null)
if [ -z "$ROOT_OUT" ]; then
  echo "ROOT=none"
  if command -v su >/dev/null 2>&1 || pm list packages 2>/dev/null | grep -Eq "me\.weishu\.kernelsu|com\.topjohnwu\.magisk|me\.bmax\.apatch|io\.github\.huskydg\.magisk"; then
    echo "ROOT_DENIED=1"
  else
    echo "ROOT_DENIED=0"
  fi
else
  echo "$ROOT_OUT"
fi
'@

$raw = Invoke-AdbShellScript $shellProbe
$kv = @{}
foreach ($line in ($raw -split "`r?`n")) {
    $idx = $line.IndexOf('=')
    if ($idx -gt 0) {
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim()
        $kv[$k] = $v
    }
}

$krel = "$($kv['KREL'])"
$kmaj = 0
$kmin = 0
if ($krel -match '^(\d+)\.(\d+)') {
    $kmaj = [int]$Matches[1]
    $kmin = [int]$Matches[2]
}

$sdk = 0
if ("$($kv['SDK'])" -match '^\d+$') { $sdk = [int]$kv['SDK'] }

$pageSizeBytes = 0
if ("$($kv['PAGESIZE'])" -match '^\d+$') { $pageSizeBytes = [int]$kv['PAGESIZE'] }

$excludedCloneUsers = @(95, 150, 999)
$workUserSet = New-Object 'System.Collections.Generic.SortedSet[int]'
if ($kv['USERS_V']) {
    foreach ($u in ($kv['USERS_V'] -split '\|')) {
        if ($u -match 'id=(\d+).*(MANAGED_PROFILE|profile\.MANAGED)') {
            $uid = [int]$Matches[1]
            if ($uid -gt 0 -and ($excludedCloneUsers -notcontains $uid)) { [void]$workUserSet.Add($uid) }
        }
    }
}
if ($kv['USERS_PM']) {
    foreach ($u in ($kv['USERS_PM'] -split '\|')) {
        if ($u -match 'UserInfo\{(\d+):[^:]*:([0-9a-fA-F]+)\}') {
            $uid = [int]$Matches[1]
            $flags = [Convert]::ToInt32($Matches[2], 16)
            if ($uid -gt 0 -and ($excludedCloneUsers -notcontains $uid) -and (($flags -band 0x20) -ne 0)) {
                [void]$workUserSet.Add($uid)
            }
        }
    }
}
$workUsers = @()
foreach ($uid in $workUserSet) { $workUsers += $uid }

$workProfileDpc = ""
$dpcRaw = if ($kv['DPC_OWNERS_ROOT']) { "$($kv['DPC_OWNERS_ROOT'])" } else { "$($kv['DPC_OWNERS_SHELL'])" }
if ($dpcRaw) {
    $dpcByUser = @{}
    foreach ($row in ($dpcRaw -split '\|')) {
        if ($row -match '^\s*User\s+(\d+):\s+admin=([A-Za-z][A-Za-z0-9_.]*/\.?[A-Za-z0-9_.$]+),([^|]*)$') {
            $dpcUid = [int]$Matches[1]
            $comp = $Matches[2]
            $role = $Matches[3]
            if ($dpcUid -gt 0 -and ($excludedCloneUsers -notcontains $dpcUid) -and ($role -match 'ProfileOwner|ManagedProfileOwner')) {
                if (-not $dpcByUser.ContainsKey($dpcUid)) {
                    $dpcByUser[$dpcUid] = $comp
                }
            }
        }
    }
    if ($workUsers.Count -gt 0 -and $dpcByUser.ContainsKey($workUsers[0])) {
        $workProfileDpc = $dpcByUser[$workUsers[0]]
    } elseif ($dpcByUser.Count -gt 0) {
        $firstKey = ($dpcByUser.Keys | Sort-Object)[0]
        $workProfileDpc = $dpcByUser[$firstKey]
    }
}

$rootMgr = "none"
if ($kv['ROOT'] -and $kv['ROOT'] -ne "") { $rootMgr = "$($kv['ROOT'])" }

$zygiskProvider = "none"
if ($kv['ZYGISK_PROVIDER'] -in @("zygisknext", "rezygisk", "magisk_builtin", "none")) {
    $zygiskProvider = "$($kv['ZYGISK_PROVIDER'])"
}

$allowedProxyDirs = @("box", "box_bll", "clash", "mihomo", "sing-box", "sandbox_proxy")
$proxyDirs = @()
if ($kv['PROXY_DIRS']) {
    foreach ($item in ($kv['PROXY_DIRS'] -split ',')) {
        $tok = $item.Trim()
        if ($tok -in $allowedProxyDirs -and ($proxyDirs -notcontains $tok)) {
            $proxyDirs += $tok
        }
    }
}

$proxyModules = @()
if ($kv['PROXY_MODS']) {
    $modSet = New-Object 'System.Collections.Generic.SortedSet[string]'
    foreach ($item in ($kv['PROXY_MODS'] -split ',')) {
        $tok = $item.Trim()
        if ($tok -match '^[a-z0-9._-]+$') {
            [void]$modSet.Add($tok)
        }
    }
    foreach ($m in $modSet) { $proxyModules += $m }
}

$manglePrefix = ""
if ($kv['MANGLE_PREFIX'] -in @("BOX_", "CLASH_", "MIHOMO_", "SINGBOX_")) {
    $manglePrefix = "$($kv['MANGLE_PREFIX'])"
}

$profile = [ordered]@{
    schema_version = 1
    manufacturer = "$($kv['MFG'])"
    brand = "$($kv['BRAND'])"
    android_sdk = $sdk
    android_release = "$($kv['REL'])"
    cpu_abi = "$($kv['ABI'])"
    page_size_bytes = $pageSizeBytes
    kernel_release = $krel
    kernel_major = $kmaj
    kernel_minor = $kmin
    oem_signals = [ordered]@{
        miui_ui_version = "$($kv['MIUI_UI'])"
        hyperos_version = "$($kv['HYPEROS'])"
        oplusrom = "$($kv['OPLUSROM'])"
        oneui = "$($kv['ONEUI'])"
        build_flavor = "$($kv['FLAVOR'])"
    }
    root_manager = $rootMgr
    root_version = "$($kv['ROOTVER'])"
    root_access_denied = ($kv['ROOT_DENIED'] -eq '1')
    zygisk_detected = ($kv['ZYGISK'] -eq '1')
    zygisk_provider = $zygiskProvider
    susfs_detected = ($kv['SUSFS'] -eq '1')
    trickystore_detected = ($kv['TS'] -eq '1')
    shamiko_detected = ($kv['SHAMIKO'] -eq '1')
    cgroup_v2_freeze = ($kv['CG2'] -eq '1')
    tproxy_capable = ($kv['TPROXY'] -eq '1')
    work_profile_users = @($workUsers)
    work_profile_dpc = $workProfileDpc
    existing_guard_installed = ($kv['INSTALLED'] -eq '1')
    conflicts = [ordered]@{
        proxy_dirs = @($proxyDirs)
        proxy_modules = @($proxyModules)
        ip_rule_pref_2025 = ($kv['PREF2025'] -eq '1')
        route_table_2027 = ($kv['RT2027'] -eq '1')
        fwmark_0x1a = ($kv['FW1A'] -eq '1')
        tproxy_port_1537_in_use = ($kv['P1537'] -eq '1')
        host_proxy_mangle_prefix = $manglePrefix
    }
    real_device_readiness = [ordered]@{
        bootloader_verified_state = "$($kv['VBSTATE'])"
        bootloader_flash_locked = "$($kv['FLOCKED'])"
        build_tags = "$($kv['BTAGS'])"
        adb_enabled = ($kv['ADB_EN'] -eq '1')
        accessibility_services_active = ($kv['ACC_ON'] -eq '1')
        trickystore_detected = ($kv['TS'] -eq '1')
        pif_detected = ($kv['PIF'] -eq '1')
        root_hider_detected = ($kv['HIDER'] -eq '1')
        susfs_detected = ($kv['SUSFS'] -eq '1')
        shamiko_detected = ($kv['SHAMIKO'] -eq '1')
    }
}

$json = $profile | ConvertTo-Json -Depth 4
if ($Out -ne "") {
    if ([System.IO.Path]::IsPathRooted($Out)) {
        $resolvedOut = [System.IO.Path]::GetFullPath($Out)
    } else {
        $resolvedOut = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $Out))
    }
    $outDir = Split-Path -Parent $resolvedOut
    if ($outDir) {
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($resolvedOut, $json.Replace("`r`n", "`n") + "`n", $utf8NoBom)
    Write-Output "Wrote anonymized device profile to $resolvedOut"
} else {
    Write-Output $json
}
