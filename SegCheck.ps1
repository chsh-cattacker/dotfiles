<#
    SegCheck.ps1 - minimal TCP-connect recon for a segmentation test.
    Pure PowerShell: no Add-Type, no runspaces, no ICMP. Works under FullLanguage
    on a locked-down workstation. Dot-source from your profile:  . .\SegCheck.ps1

    Invoke-PortSweep  - scan the top-100 TCP ports on one host
    Invoke-HostSweep  - find live hosts across a large CIDR (TCP ping)

    State meaning for a segmentation test:
      Open     - reached the host, service listening (boundary let the SYN through)
      Closed   - reached the host, got a RST  (boundary let the SYN through)
      Filtered - no response within timeout    (dropped at the boundary / host down)
    For a seg test, Open AND Closed both prove the boundary is permissive.
#>

# nmap's top 100 TCP ports
$script:Top100 = @(
    7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,
    179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,
    990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,2001,
    2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,
    5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,
    8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157
)


function Invoke-PortSweep {
    <#
    .SYNOPSIS  Scan TCP ports on a single host via async connect.
    .EXAMPLE   Invoke-PortSweep 10.50.0.10
    .EXAMPLE   Invoke-PortSweep -Target 10.50.0.10 -Ports 445,3389,5985 -Timeout 1500
    .EXAMPLE   Invoke-PortSweep 10.50.0.10 | Export-Csv host10.csv -NoTypeInformation
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Target,
        [int[]]$Ports = $script:Top100,
        [int]$Timeout = 1000,
        [switch]$ShowFiltered      # also emit the dropped/no-response ports
    )

    # fire all connects, then wait once
    $pending = foreach ($p in $Ports) {
        $client = [System.Net.Sockets.TcpClient]::new()
        try   { [pscustomobject]@{ Port = $p; Client = $client; Task = $client.ConnectAsync($Target, $p) } }
        catch { [pscustomobject]@{ Port = $p; Client = $client; Task = $null } }
    }
    Start-Sleep -Milliseconds $Timeout

    foreach ($x in $pending) {
        $state =
            if     ($x.Task -and $x.Task.Status -eq 'RanToCompletion') { 'Open' }
            elseif ($x.Task -and $x.Task.IsFaulted -and
                    $x.Task.Exception.InnerException.SocketErrorCode -eq 'ConnectionRefused') { 'Closed' }
            else   { 'Filtered' }
        try { $x.Client.Close() } catch {}

        if ($state -eq 'Open')   { Write-Host ("  {0,-6} OPEN"   -f $x.Port) -ForegroundColor Green }
        if ($state -eq 'Closed') { Write-Host ("  {0,-6} closed" -f $x.Port) -ForegroundColor DarkYellow }

        if ($state -ne 'Filtered' -or $ShowFiltered) {
            [pscustomobject]@{ Host = $Target; Port = $x.Port; State = $state }
        }
    }
}


function Expand-Cidr {
    # Stream usable host IPs of a CIDR to the pipeline (skips network/broadcast for /<31).
    # PowerShell 5.1 safe: no hex literals (0xFFFFFFFF parses as -1 there) and no uint64.
    param([Parameter(Mandatory)][string]$Cidr)
    $ipStr, $bitsStr = $Cidr -split '/'
    $bits = [int]$bitsStr
    if ($bits -lt 8 -or $bits -gt 32) { throw "Expand-Cidr: /$bits unsupported (use /8 - /32)" }
    $bytes = [System.Net.IPAddress]::Parse($ipStr).GetAddressBytes(); [array]::Reverse($bytes)
    $ipNum = [BitConverter]::ToUInt32($bytes, 0)              # [uint32]
    $hostBits = 32 - $bits
    $size = [uint32][math]::Pow(2, $hostBits)                 # addresses in the block (power of two)
    $net  = [uint32]($ipNum - ($ipNum % $size))              # zero the host bits via modulo, no bitmask
    $first = if ($bits -lt 31) { [uint32]1 } else { [uint32]0 }
    $last  = if ($bits -lt 31) { [uint32]($size - 2) } else { [uint32]($size - 1) }
    for ($i = $first; $i -le $last; $i++) {
        $b = [BitConverter]::GetBytes([uint32]($net + $i)); [array]::Reverse($b)
        ([System.Net.IPAddress]::new($b)).IPAddressToString
    }
}


function Invoke-HostSweep {
    <#
    .SYNOPSIS  Find live hosts on a large network by TCP-pinging a few common ports.
    .DESCRIPTION
        ICMP is usually blocked, so liveness = any TCP probe that is answered
        (Open or Closed/RST). Processes the CIDR in batches to stay light.
    .EXAMPLE   Invoke-HostSweep 10.50.0.0/16
    .EXAMPLE   Invoke-HostSweep -Cidr 10.50.0.0/22 -ProbePorts 445,3389,443 -Timeout 800
    .EXAMPLE   Invoke-HostSweep 10.50.0.0/16 | Tee-Object alive.txt
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Cidr,
        [int[]]$ProbePorts = @(445, 139, 3389, 135, 80, 443, 22),
        [int]$Timeout = 1000,
        [int]$BatchSize = 128
    )

    $all = @(Expand-Cidr $Cidr)
    $total = $all.Count
    Write-Host "[*] $Cidr -> $total hosts, probing $($ProbePorts -join ',')" -ForegroundColor Cyan
    $done = 0

    for ($i = 0; $i -lt $total; $i += $BatchSize) {
        $batch = $all[$i..([math]::Min($i + $BatchSize - 1, $total - 1))]
        $jobs = foreach ($h in $batch) {
            $tasks = foreach ($p in $ProbePorts) {
                $c = [System.Net.Sockets.TcpClient]::new()
                try   { [pscustomobject]@{ Client = $c; Task = $c.ConnectAsync($h, $p) } }
                catch { [pscustomobject]@{ Client = $c; Task = $null } }
            }
            [pscustomobject]@{ Host = $h; Probes = $tasks }
        }
        Start-Sleep -Milliseconds $Timeout

        foreach ($j in $jobs) {
            $alive = $false
            foreach ($t in $j.Probes) {
                if ($t.Task -and ($t.Task.Status -eq 'RanToCompletion' -or
                    ($t.Task.IsFaulted -and
                     $t.Task.Exception.InnerException.SocketErrorCode -eq 'ConnectionRefused'))) { $alive = $true }
                try { $t.Client.Close() } catch {}
            }
            if ($alive) {
                Write-Host "  up  $($j.Host)" -ForegroundColor Green
                [pscustomobject]@{ Host = $j.Host; State = 'Up' }
            }
        }
        $done += $batch.Count
        Write-Progress -Activity "Host sweep $Cidr" -Status "$done / $total" -PercentComplete ($done / $total * 100)
    }
    Write-Progress -Activity "Host sweep $Cidr" -Completed
}
