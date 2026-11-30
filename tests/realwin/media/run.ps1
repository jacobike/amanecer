# amanecer real-software case builder. Runs inside a throwaway Windows VM.
# Every container, file system and shadow copy below is written by Windows itself
# (diskpart / virtdisk / NTFS / ReFS / VSS). Ground truth goes to the small FAT32 "OUT" disk.
#
# The evaluation build shuts itself down about an hour after boot once its licence has expired, so
# the work is split into phases. A SYSTEM start-up task runs the next phase on every boot and
# reboots; each case's truth is written to OUT as soon as it exists (O:\case-*.json, O:\host-*.json).
$ErrorActionPreference = "Continue"
$PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'
function DiskOfSize($gib) { Get-Disk | Where-Object { $_.Size -eq [int64]($gib * 1GB) } | Select-Object -First 1 }

if (-not (DiskOfSize 6)) {   # installation boot (system disk only): arm the start-up task, power off
    New-Item -ItemType Directory -Force C:\realwin | Out-Null
    Copy-Item $MyInvocation.MyCommand.Path C:\realwin\run.ps1 -Force
    schtasks /Create /TN realwin /SC ONSTART /RU SYSTEM /RL HIGHEST /F `
        /TR "powershell -NoProfile -ExecutionPolicy Bypass -File C:\realwin\run.ps1" | Out-File C:\realwin\sched.txt
    Stop-Computer -Force; exit
}
Start-Sleep 30
if (-not (Test-Path O:\)) {
    $od = DiskOfSize 0.5
    Initialize-Disk -Number $od.Number -PartitionStyle MBR -ErrorAction SilentlyContinue
    New-Partition -DiskNumber $od.Number -UseMaximumSize -DriveLetter O | Out-Null
    Format-Volume -DriveLetter O -FileSystem FAT32 -NewFileSystemLabel OUT -Confirm:$false | Out-Null
    "0" | Out-File O:\phase.txt
}
$phase = [int](Get-Content O:\phase.txt)
Start-Transcript -Append -Path O:\transcript.txt
"=== phase $phase $(Get-Date -Format o)"
function Save($name, $obj) { $obj | ConvertTo-Json -Depth 6 | Out-File "O:\$name.json" }
function Done { "$($phase + 1)" | Out-File O:\phase.txt; Stop-Transcript; Restart-Computer -Force; exit }

function HostVol($gib, $letter, $fs, $label, [switch]$dev) {
    $d = DiskOfSize $gib
    Initialize-Disk -Number $d.Number -PartitionStyle GPT -ErrorAction SilentlyContinue
    $p = New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter $letter
    if ($dev) { Format-Volume -DriveLetter $letter -DevDrive -NewFileSystemLabel $label -Confirm:$false -Force | Out-Null }
    else { Format-Volume -DriveLetter $letter -FileSystem $fs -NewFileSystemLabel $label -Confirm:$false -Force | Out-Null }
    $v = Get-Volume -DriveLetter $letter
    Save "host-$label" @{ label = $label; disk_size = $d.Size; partition_offset = $p.Offset; fs = $v.FileSystem;
                         cluster = $v.AllocationUnitSize; letter = $letter; dev_drive = [bool]$dev }
    "host $label : $($v.FileSystem) cluster $($v.AllocationUnitSize) partition at $($p.Offset)"
}
# --- deterministic content ---
$WORDS = "table window river stone paper garden letter number colour morning winter summer bridge market corner signal engine harbour".Split(" ")
function Content($rng, $n, $kind) {
    if ($kind -eq 0) {
        $sb = New-Object System.Text.StringBuilder
        while ($sb.Length -lt $n) { [void]$sb.Append($WORDS[$rng.Next($WORDS.Length)]).Append(' ') }
        return [System.Text.Encoding]::ASCII.GetBytes($sb.ToString().Substring(0, $n))
    }
    $b = New-Object byte[] $n; $rng.NextBytes($b); return $b
}
$fillN = 0
function Filler($dir, $mb, $rng) {
    $script:fillN++
    New-Item -ItemType Directory -Force $dir | Out-Null
    $f = Join-Path $dir ("fill{0}_{1:d4}.bin" -f $phase, $script:fillN)
    $b = New-Object byte[] ([int]($mb * 1MB)); $rng.NextBytes($b); [IO.File]::WriteAllBytes($f, $b)
    return $f
}
# write $count files into guest volume $g, a host filler every 3 files (host fragmentation)
function FillGuest($g, $count, $seed, $hostdir, $maxkb) {
    $rng = [System.Random]::new($seed)
    $dirs = "docs", "data", "photos\2024", "archive\old"
    for ($i = 0; $i -lt $count; $i++) {
        $d = Join-Path "${g}:\" $dirs[$i % $dirs.Length]
        New-Item -ItemType Directory -Force $d | Out-Null
        $kind = $i % 3; $n = $rng.Next(600, $maxkb * 1024)
        $ext = @(".txt", ".bin", ".dat")[$kind]
        [IO.File]::WriteAllBytes((Join-Path $d ("f{0}_{1:d4}{2}" -f $seed, $i, $ext)), (Content $rng $n $kind))
        if ($hostdir -and ($i % 3 -eq 2)) { Filler $hostdir ($rng.Next(1, 9)) $rng | Out-Null }
    }
}
function Hashes($g) {
    $h = @{}
    Get-ChildItem -Recurse -File "${g}:\" -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'System Volume Information' } | ForEach-Object {
        $h[$_.FullName.Substring(3).Replace('\', '/')] = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
    }
    return $h
}
function DP($lines) {
    $f = "$env:TEMP\dp.txt"; $lines | Out-File -Encoding ascii $f
    $o = diskpart /s $f; $o | Out-File -Append O:\diskpart.log; return $o
}
function MkVdisk($path, $mb, $type, $parent) {
    if ($parent) { DP @("create vdisk file=`"$path`" parent=`"$parent`"") }
    else { DP @("create vdisk file=`"$path`" maximum=$mb type=$type") }
}
function AttachFormat($path, $letter) {
    DP @("select vdisk file=`"$path`"", "attach vdisk", "convert gpt", "create partition primary", "format fs=ntfs quick label=GUEST", "assign letter=$letter")
}
function Attach($path, $letter) { DP @("select vdisk file=`"$path`"", "attach vdisk"); Start-Sleep 3
    $dn = (Get-DiskImage -ImagePath $path).Number
    Get-Partition -DiskNumber $dn | Where-Object Type -eq Basic | Set-Partition -NewDriveLetter $letter -ErrorAction SilentlyContinue }
function Detach($path) { DP @("select vdisk file=`"$path`"", "detach vdisk") }
function GuestPartOffset($path) {
    $dn = (Get-DiskImage -ImagePath $path).Number
    return (Get-Partition -DiskNumber $dn | Where-Object Type -eq Basic | Select-Object -First 1).Offset
}
function Record($name, $path, $hostlabel, $files, $poff, $extra) {
    $fe = (fsutil file queryextents $path) -join "`n"
    $id = (fsutil file queryfileid $path) -join " "
    $c = @{ path = $path; host = $hostlabel; size = (Get-Item $path).Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLower();
            extents = $fe; file_id = $id; files = $files; partition_offset = $poff }
    if ($extra) { foreach ($k in $extra.Keys) { $c[$k] = $extra[$k] } }
    Save "case-$name" $c
    "case $name : $($c.size) bytes, $($files.Count) files, extents:`n$fe"
}


switch ($phase) {
0 {
    Save "windows" (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture)
    HostVol 6 H NTFS HOSTNTFS
    HostVol 4 R ReFS HOSTREFS
    HostVol 50 V ReFS DEVDRIVE -dev
    fsutil fsinfo ntfsinfo H: | Out-File O:\fsinfo-H.txt
    fsutil fsinfo refsinfo R: | Out-File O:\fsinfo-R.txt
    fsutil fsinfo refsinfo V: | Out-File O:\fsinfo-V.txt
    fsutil devdrv query V: | Out-File O:\devdrv-V.txt
    schtasks /Change /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /Disable | Out-Null
    fsutil behavior set DisableDeleteNotify 1 | Out-Null
    # pre-age the NTFS host: fillers, every other one deleted (holes for the fixed VHD)
    $hr = [System.Random]::new(7)
    $pre = @(); for ($i = 0; $i -lt 60; $i++) { $pre += Filler "H:\pre" ($hr.Next(2, 12)) $hr }
    for ($i = 0; $i -lt 60; $i += 2) { Remove-Item $pre[$i] }
    Done
}
1 {   # dynamic VHDX on NTFS, interleaved growth
    New-Item -ItemType Directory -Force H:\vm | Out-Null
    MkVdisk "H:\vm\dyn.vhdx" 1024 expandable; AttachFormat "H:\vm\dyn.vhdx" G
    FillGuest G 160 11 "H:\age1" 1500
    $poff = GuestPartOffset "H:\vm\dyn.vhdx"; $files = Hashes G; Detach "H:\vm\dyn.vhdx"
    Record "win-vhdx-dynamic-ntfs" "H:\vm\dyn.vhdx" HOSTNTFS $files $poff @{ format = "vhdx" }
    Done
}
2 {   # fixed VHD (preallocated into the holes) and dynamic VHD
    MkVdisk "H:\vm\fixed.vhd" 300 fixed; AttachFormat "H:\vm\fixed.vhd" G
    FillGuest G 90 12 $null 1500
    $poff = GuestPartOffset "H:\vm\fixed.vhd"; $files = Hashes G; Detach "H:\vm\fixed.vhd"
    Record "win-vhd-fixed-ntfs" "H:\vm\fixed.vhd" HOSTNTFS $files $poff @{ format = "vhd-fixed" }
    MkVdisk "H:\vm\dyn.vhd" 512 expandable; AttachFormat "H:\vm\dyn.vhd" G
    FillGuest G 110 13 "H:\age1" 1200
    $poff = GuestPartOffset "H:\vm\dyn.vhd"; $files = Hashes G; Detach "H:\vm\dyn.vhd"
    Record "win-vhd-dynamic-ntfs" "H:\vm\dyn.vhd" HOSTNTFS $files $poff @{ format = "vhd" }
    Done
}
3 {   # differencing chain base.vhdx <- child.avhdx (diskpart parent=)
    MkVdisk "H:\vm\base.vhdx" 512 expandable; AttachFormat "H:\vm\base.vhdx" G
    FillGuest G 70 14 "H:\age1" 1200
    $poff = GuestPartOffset "H:\vm\base.vhdx"; $before = Hashes G; Detach "H:\vm\base.vhdx"
    $bsha = (Get-FileHash -Algorithm SHA256 H:\vm\base.vhdx).Hash.ToLower()
    $bext = (fsutil file queryextents H:\vm\base.vhdx) -join "`n"
    MkVdisk "H:\vm\child.avhdx" 0 x "H:\vm\base.vhdx"; Attach "H:\vm\child.avhdx" G
    FillGuest G 50 15 "H:\age1" 1200
    $rng = [System.Random]::new(99)        # rewrite some parent files in the child
    Get-ChildItem -Recurse -File G:\docs | Select-Object -First 8 | ForEach-Object { [IO.File]::WriteAllBytes($_.FullName, (Content $rng 20000 1)) }
    $files = Hashes G; Detach "H:\vm\child.avhdx"
    Record "win-avhdx-chain-ntfs" "H:\vm\child.avhdx" HOSTNTFS $files $poff @{ format = "vhdx"; chain = $true;
        files_before = $before; parent = @{ path = "H:\vm\base.vhdx"; sha256 = $bsha; extents = $bext } }
    Done
}
{ $_ -in 4, 5 } {   # dynamic VHDX on plain ReFS (4) and on a Dev Drive (5)
    $L, $lab, $name, $seed = @(@("R", "HOSTREFS", "win-vhdx-dynamic-refs", 21), @("V", "DEVDRIVE", "win-vhdx-dynamic-devdrive", 22))[$phase - 4]
    New-Item -ItemType Directory -Force "${L}:\vm" | Out-Null
    $vp = "${L}:\vm\disk.vhdx"
    $rr = [System.Random]::new($seed); for ($i = 0; $i -lt 20; $i++) { Filler "${L}:\pre" ($rr.Next(2, 12)) $rr | Out-Null }
    Get-ChildItem "${L}:\pre" | Where-Object { $_.Name -match '[02468]\.bin$' } | Remove-Item
    MkVdisk $vp 768 expandable; AttachFormat $vp G
    FillGuest G 120 $seed "${L}:\age1" 1500
    $poff = GuestPartOffset $vp; $files = Hashes G; Detach $vp
    Record $name $vp $lab $files $poff @{ format = "vhdx" }
    Done
}
6 {   # Volume Shadow Copy of the NTFS host, then deletion and aging everywhere
    vssadmin resize shadowstorage /for=H: /on=H: /maxsize=1500MB | Out-File O:\vss.txt
    $sc = (Get-WmiObject -List Win32_ShadowCopy).Create("H:\", "ClientAccessible")
    "shadow create: $($sc.ReturnValue) $($sc.ShadowID)" | Out-File -Append O:\vss.txt
    vssadmin list shadows | Out-File -Append O:\vss.txt
    Save "shadow" @{ return = $sc.ReturnValue; id = $sc.ShadowID; taken_before = "deletion of all H: containers" }
    Remove-Item H:\vm\dyn.vhdx, H:\vm\fixed.vhd, H:\vm\dyn.vhd, H:\vm\child.avhdx, H:\vm\base.vhdx
    Remove-Item R:\vm\disk.vhdx, V:\vm\disk.vhdx
    foreach ($L in "H", "R", "V") {
        $ar = [System.Random]::new([int][char]$L)
        $fs = @(); for ($i = 0; $i -lt 25; $i++) { $fs += Filler "${L}:\age2" ($ar.Next(1, 6)) $ar }
        for ($i = 0; $i -lt 25; $i += 3) { Remove-Item $fs[$i] }
    }
    Write-VolumeCache H; Write-VolumeCache R; Write-VolumeCache V
    vssadmin list shadows | Out-File -Append O:\vss.txt
    "7" | Out-File O:\phase.txt
    "DONE" | Out-File O:\DONE.txt
    schtasks /Delete /TN realwin /F | Out-Null
    Stop-Transcript
    Stop-Computer -Force
}
default { Stop-Computer -Force }
}
