# The differencing-chain case on its own 2 GiB NTFS host (on the shared host of run.ps1 phase 3,
# diskpart fails with "The file or directory is corrupted and unreadable"). Helpers below come from run.ps1.
$ErrorActionPreference = "Continue"
$PSDefaultParameterValues['Out-File:Encoding'] = 'utf8'
$phase = 9
function DiskOfSize($gib) { Get-Disk | Where-Object { $_.Size -eq [int64]($gib * 1GB) } | Select-Object -First 1 }
Start-Transcript -Append -Path O:\chain-transcript.txt
function Save($name, $obj) { $obj | ConvertTo-Json -Depth 6 | Out-File "O:\$name.json" }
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


HostVol 2 K NTFS HOSTCHAIN
fsutil behavior set DisableDeleteNotify 1 | Out-Null
$hr = [System.Random]::new(9)
$pre = @(); for ($i = 0; $i -lt 30; $i++) { $pre += Filler "K:\pre" ($hr.Next(2, 10)) $hr }
for ($i = 0; $i -lt 30; $i += 2) { Remove-Item $pre[$i] }
New-Item -ItemType Directory -Force K:\vm | Out-Null
MkVdisk "K:\vm\base.vhdx" 512 expandable; AttachFormat "K:\vm\base.vhdx" G
FillGuest G 70 14 "K:\age1" 1200
$poff = GuestPartOffset "K:\vm\base.vhdx"; $before = Hashes G; Detach "K:\vm\base.vhdx"
$bsha = (Get-FileHash -Algorithm SHA256 K:\vm\base.vhdx).Hash.ToLower()
$bext = (fsutil file queryextents K:\vm\base.vhdx) -join "`n"
MkVdisk "K:\vm\child.vhdx" 0 x "K:\vm\base.vhdx"; Attach "K:\vm\child.vhdx" G
FillGuest G 50 15 "K:\age1" 1200
$rng = [System.Random]::new(99)
Get-ChildItem -Recurse -File G:\docs | Select-Object -First 8 | ForEach-Object { [IO.File]::WriteAllBytes($_.FullName, (Content $rng 20000 1)) }
$files = Hashes G; Detach "K:\vm\child.vhdx"
Record "win-vhdx-diff-chain-ntfs" "K:\vm\child.vhdx" HOSTCHAIN $files $poff @{ format = "vhdx"; chain = $true;
    files_before = $before; parent = @{ path = "K:\vm\base.vhdx"; sha256 = $bsha; extents = $bext } }
Remove-Item K:\vm\child.vhdx, K:\vm\base.vhdx
$ar = [System.Random]::new(75); $fs = @(); for ($i = 0; $i -lt 20; $i++) { $fs += Filler "K:\age2" ($ar.Next(1, 6)) $ar }
for ($i = 0; $i -lt 20; $i += 3) { Remove-Item $fs[$i] }
Write-VolumeCache K
"CHAIN DONE" | Out-File O:\CHAIN-DONE.txt
Stop-Transcript
