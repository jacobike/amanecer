# amanecer ReFS host case builder. Runs inside a throwaway Windows VM (see vm.sh), placed on the
# config CD as run.ps1. Every host file system, container and table page below is written by Windows
# (ReFS / Dev Drive / diskpart / virtdisk). Ground truth goes to the FAT32 "OUT" disk.
#
# Hosts (disk sizes identify the disks):
#   4 GiB   REFS4K   plain ReFS, 4 KiB clusters
#   12 GiB  REFS64K  plain ReFS, 64 KiB clusters
#   50 GiB  DEVDRV   Dev Drive (ReFS), 4 KiB clusters
# Per host: a deleted dynamic VHDX grown between host writes, a second deleted container (fixed or
# dynamic VHD), a live VHDX that stays, live and deleted plain files (truth recorded before deletion),
# integrity-stream files rewritten in place and block-cloned copies (copy-on-write churn), and aging
# writes after the deletion. At the end Windows' own allocation bitmap (FSCTL_GET_VOLUME_BITMAP) and
# the extents of every live file are recorded, then the volumes are dismounted.
#
# The evaluation build shuts down about an hour after boot once its licence has expired, so the work
# is split into phases, one per boot, run by a SYSTEM start-up task. A phase cut off part-way is
# re-run from the start (it removes what it made first).
$ErrorActionPreference = "Continue"
$PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'
function DiskOfSize($gib) { Get-Disk | Where-Object { $_.Size -eq [int64]($gib * 1GB) } | Select-Object -First 1 }

if (-not (DiskOfSize 0.5)) {   # installation boot (system disk only): arm the start-up task, power off
    New-Item -ItemType Directory -Force C:\realwin | Out-Null
    Copy-Item $MyInvocation.MyCommand.Path C:\realwin\run.ps1 -Force
    schtasks /Create /TN realwin /SC ONSTART /RU SYSTEM /RL HIGHEST /F `
        /TR "powershell -NoProfile -ExecutionPolicy Bypass -File C:\realwin\run.ps1" | Out-File C:\realwin\sched.txt
    Stop-Computer -Force; exit
}
Start-Sleep 20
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

function HostVol($gib, $letter, $label, $cluster, [switch]$dev) {
    $d = DiskOfSize $gib
    Initialize-Disk -Number $d.Number -PartitionStyle GPT -ErrorAction SilentlyContinue
    $p = Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | Where-Object Type -eq Basic | Select-Object -First 1
    if (-not $p) { $p = New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter $letter }
    if ($dev) { Format-Volume -DriveLetter $letter -DevDrive -NewFileSystemLabel $label -Confirm:$false -Force | Out-Null }
    else { Format-Volume -DriveLetter $letter -FileSystem ReFS -AllocationUnitSize $cluster -NewFileSystemLabel $label -Confirm:$false -Force | Out-Null }
    $v = Get-Volume -DriveLetter $letter
    Save "host-$label" @{ label = $label; disk_size = $d.Size; partition_offset = $p.Offset; fs = $v.FileSystem;
                         cluster = $v.AllocationUnitSize; letter = $letter; dev_drive = [bool]$dev }
    fsutil fsinfo refsinfo "${letter}:" | Out-File "O:\fsinfo-$label.txt"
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
function MkVdisk($path, $mb, $type) {
    if (Test-Path $path) { DP @("select vdisk file=`"$path`"", "detach vdisk") | Out-Null; Remove-Item -Force $path }
    DP @("create vdisk file=`"$path`" maximum=$mb type=$type") | Out-Null
}
function AttachFormat($path, $letter) {
    DP @("select vdisk file=`"$path`"", "attach vdisk", "convert gpt", "create partition primary", "format fs=ntfs quick label=GUEST", "assign letter=$letter") | Out-Null
}
function Detach($path) { DP @("select vdisk file=`"$path`"", "detach vdisk") | Out-Null }
function GuestPartOffset($path) {
    $dn = (Get-DiskImage -ImagePath $path).Number
    return (Get-Partition -DiskNumber $dn | Where-Object Type -eq Basic | Select-Object -First 1).Offset
}
function Ext($path) { return (fsutil file queryextents $path) -join "`n" }
function Record($name, $path, $hostlabel, $files, $poff, $extra) {
    $c = @{ path = $path; host = $hostlabel; size = (Get-Item $path).Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLower();
            extents = (Ext $path); file_id = ((fsutil file queryfileid $path) -join " "); files = $files; partition_offset = $poff }
    if ($extra) { foreach ($k in $extra.Keys) { $c[$k] = $extra[$k] } }
    Save "case-$name" $c
    "case $name : $($c.size) bytes, $($files.Count) files"
}
function Container($L, $lab, $name, $file, $mb, $type, $seed, $count, $maxkb, $fmt) {
    $vp = "${L}:\vm\$file"
    New-Item -ItemType Directory -Force "${L}:\vm" | Out-Null
    MkVdisk $vp $mb $type; AttachFormat $vp G
    FillGuest G $count $seed ("${L}:\age$phase") $maxkb
    $poff = GuestPartOffset $vp; $files = Hashes G; Detach $vp
    Record $name $vp $lab $files $poff @{ format = $fmt }
}
# plain files with recorded extents and hashes (live ones stay, the "del" ones are deleted in the last phase)
function PlainFiles($L, $lab, $seed) {
    $rng = [System.Random]::new($seed); $rec = @()
    foreach ($sub in "keep", "del") {
        New-Item -ItemType Directory -Force "${L}:\$sub" | Out-Null
        for ($i = 0; $i -lt 12; $i++) {
            $f = "${L}:\$sub\p{0}_{1:d2}.dat" -f $seed, $i
            [IO.File]::WriteAllBytes($f, (Content $rng ($rng.Next(3000, 3MB)) ($i % 2)))
            if ($i % 4 -eq 3) { Filler "${L}:\gap$phase" 1 $rng | Out-Null }
        }
    }
    Write-VolumeCache $L
    foreach ($f in Get-ChildItem -File "${L}:\keep", "${L}:\del") {
        $rec += @{ path = $f.FullName; size = $f.Length; sha256 = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower();
                   extents = (Ext $f.FullName); file_id = ((fsutil file queryfileid $f.FullName) -join " ") }
    }
    Save "plain-$lab" $rec
}
# copy-on-write churn: integrity-stream files rewritten in place, block-cloned copies, renames
function Churn($L, $seed) {
    $rng = [System.Random]::new($seed)
    New-Item -ItemType Directory -Force "${L}:\cow" | Out-Null
    Set-FileIntegrity "${L}:\cow" -Enable $true -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 6; $i++) {
        $f = "${L}:\cow\i$i.bin"
        [IO.File]::WriteAllBytes($f, (Content $rng (4MB) 1))
        for ($k = 0; $k -lt 5; $k++) {
            $s = [IO.File]::Open($f, 'Open', 'ReadWrite'); $s.Position = $rng.Next(0, 3MB)
            $b = Content $rng 300000 1; $s.Write($b, 0, $b.Length); $s.Close()
        }
        Copy-Item $f "${L}:\cow\clone$i.bin"             # block clone on ReFS
    }
    for ($i = 0; $i -lt 40; $i++) {
        $f = "${L}:\cow\small$i.txt"; [IO.File]::WriteAllBytes($f, (Content $rng ($rng.Next(100, 9000)) 0))
        if ($i % 3 -eq 0) { Rename-Item $f "small$i-renamed.txt" }
        if ($i % 5 -eq 0) { Remove-Item "${L}:\cow\small$i*" }
    }
    Write-VolumeCache $L
}
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class VolBitmap {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inb, int ins, byte[] outb, int outs, out int ret, IntPtr ov);
    // FSCTL_GET_VOLUME_BITMAP: output = StartingLcn(8) BitmapSize(8, clusters) Buffer
    public static void Dump(string vol, string outFile) {
        var h = CreateFile(@"\\.\" + vol, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new Exception("open " + Marshal.GetLastWin32Error());
        var fs = File.Create(outFile); long lcn = 0;
        while (true) {
            var inb = BitConverter.GetBytes(lcn); var outb = new byte[1 << 20]; int ret;
            bool ok = DeviceIoControl(h, 0x9006F, inb, 8, outb, outb.Length, out ret, IntPtr.Zero);
            int err = Marshal.GetLastWin32Error();
            if (!ok && err != 234) throw new Exception("ioctl " + err);
            long start = BitConverter.ToInt64(outb, 0), n = BitConverter.ToInt64(outb, 8);
            if (lcn == 0) { fs.Write(outb, 8, 8); }        // file = total clusters (8 bytes) + bitmap
            int bytes = ret - 16; fs.Write(outb, 16, bytes);
            lcn = start + (long)bytes * 8;
            if (ok || lcn >= start + n) break;
        }
        fs.Close(); h.Close();
    }
}
"@
function Final($L, $lab) {
    Write-VolumeCache $L
    try { [VolBitmap]::Dump("${L}:", "O:\bitmap-$lab.bin") } catch { "bitmap $lab : $_" }
    $live = @()
    Get-ChildItem -Recurse -File -Force "${L}:\" -ErrorAction SilentlyContinue | ForEach-Object {
        $live += @{ path = $_.FullName; size = $_.Length; extents = (Ext $_.FullName); file_id = ((fsutil file queryfileid $_.FullName) -join " ") }
    }
    Save "live-$lab" $live
    fsutil fsinfo refsinfo "${L}:" | Out-File "O:\fsinfo-final-$lab.txt"
    fsutil volume allocationreport "${L}:" 2>&1 | Out-File "O:\allocreport-$lab.txt"
    fsutil fsinfo sectorinfo "${L}:" | Out-File "O:\sectorinfo-$lab.txt"
}

# (PowerShell variables are case-insensitive: the loop variable must not be called $h)
$HOSTS = @(@("R", "REFS4K", 4, 4096, $false), @("S", "REFS64K", 12, 65536, $false), @("V", "DEVDRV", 50, 4096, $true))
switch ($phase) {
0 {
    Save "windows" (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture)
    foreach ($hv in $HOSTS) { if ($hv[4]) { HostVol $hv[2] $hv[0] $hv[1] $hv[3] -dev } else { HostVol $hv[2] $hv[0] $hv[1] $hv[3] } }
    schtasks /Change /TN "\Microsoft\Windows\Defrag\ScheduledDefrag" /Disable | Out-Null
    fsutil behavior set DisableDeleteNotify ReFS 1 | Out-Null
    refsutil 2>&1 | Out-File O:\refsutil-help.txt
    foreach ($hv in $HOSTS) {     # pre-age: fillers, every other one deleted
        $r = [System.Random]::new([int][char]$hv[0])
        $pre = @(); for ($i = 0; $i -lt 16; $i++) { $pre += Filler "$($hv[0]):\pre" ($r.Next(2, 12)) $r }
        for ($i = 0; $i -lt 16; $i += 2) { Remove-Item $pre[$i] }
    }
    Done
}
1 { Container R REFS4K "win-refs4k-vhdx-dynamic" "disk.vhdx" 768 expandable 31 120 1500 vhdx
    Container R REFS4K "win-refs4k-vhdx-live" "live.vhdx" 256 expandable 41 20 800 vhdx
    Done }
2 { PlainFiles R REFS4K 51; Churn R 61
    Container R REFS4K "win-refs4k-vhd-fixed" "fixed.vhd" 200 fixed 71 70 1200 vhd-fixed
    Done }
3 { Container S REFS64K "win-refs64k-vhdx-dynamic" "disk.vhdx" 768 expandable 32 120 1500 vhdx
    Container S REFS64K "win-refs64k-vhdx-live" "live.vhdx" 256 expandable 42 20 800 vhdx
    Done }
4 { PlainFiles S REFS64K 52; Churn S 62
    Container S REFS64K "win-refs64k-vhd-dynamic" "dyn.vhd" 512 expandable 72 90 1200 vhd
    Done }
5 { Container V DEVDRV "win-devdrv-vhdx-dynamic" "disk.vhdx" 768 expandable 33 120 1500 vhdx
    Container V DEVDRV "win-devdrv-vhdx-live" "live.vhdx" 256 expandable 43 20 800 vhdx
    Done }
6 { PlainFiles V DEVDRV 53; Churn V 63
    Done }
7 {   # deletion, aging writes, then Windows' own allocation map and live-file extents
    Remove-Item R:\vm\disk.vhdx, R:\vm\fixed.vhd, S:\vm\disk.vhdx, S:\vm\dyn.vhd, V:\vm\disk.vhdx -ErrorAction SilentlyContinue
    foreach ($L in "R", "S", "V") { Remove-Item -Recurse "${L}:\del" -ErrorAction SilentlyContinue }
    foreach ($L in "R", "S", "V") {
        $ar = [System.Random]::new(100 + [int][char]$L)
        $fs = @(); for ($i = 0; $i -lt 25; $i++) { $fs += Filler "${L}:\age9" ($ar.Next(1, 6)) $ar }
        for ($i = 0; $i -lt 25; $i += 3) { Remove-Item $fs[$i] }
        $s = [IO.File]::Open("${L}:\cow\i0.bin", 'Open', 'ReadWrite'); $b = Content $ar 500000 1; $s.Write($b, 0, $b.Length); $s.Close()
    }
    Start-Sleep 60
    foreach ($hv in $HOSTS) { Final $hv[0] $hv[1] }
    foreach ($hv in $HOSTS) { fsutil volume dismount "$($hv[0]):" | Out-File -Append O:\dismount.txt }
    "8" | Out-File O:\phase.txt
    "DONE" | Out-File O:\DONE.txt
    schtasks /Delete /TN realwin /F | Out-Null
    Stop-Transcript
    Stop-Computer -Force
}
default { Stop-Computer -Force }
}
