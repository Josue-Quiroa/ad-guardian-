#Requires -Version 5.1
<#
.SYNOPSIS
    Sondas de red y servicio .NET puras de solo lectura contra Domain Controllers.
.DESCRIPTION
    Implementa framing NetBIOS (4 bytes) + parser binario SMB2 NEGOTIATE (SecurityMode & 0x02),
    prueba de bind LDAP sin firma mediante System.DirectoryServices.Protocols.LdapConnection, y
    deteccion de Print Spooler por named pipe \pipe\spoolss, SCM/CIM y Win32_Printer (Shared=True).
    Cualquier fallo o timeout degrada limpiamente a status = "unknown" sin asumir cumplimiento.
#>

Set-StrictMode -Version Latest

function New-NetBiosSmb2NegotiatePacket {
    [CmdletBinding()]
    param()

    # SMB2 Header (64 bytes) + NEGOTIATE Request (36 bytes) + 4 Dialectos (8 bytes) = 108 bytes
    $smb2Len = 108
    $pkt = New-Object byte[] (4 + $smb2Len)

    # NetBIOS Session Service Header (4 bytes): tipo 0x00 + longitud 24-bit big-endian
    $pkt[0] = 0x00
    $pkt[1] = [byte](($smb2Len -shr 16) -band 0xFF)
    $pkt[2] = [byte](($smb2Len -shr 8) -band 0xFF)
    $pkt[3] = [byte]($smb2Len -band 0xFF)

    # SMB2 Header (offset 4..67)
    $pkt[4] = 0xFE; $pkt[5] = 0x53; $pkt[6] = 0x4D; $pkt[7] = 0x42 # 0xFE 'S' 'M' 'B'
    $pkt[8] = 0x40; $pkt[9] = 0x00                                  # StructureSize = 64
    $pkt[16] = 0x00; $pkt[17] = 0x00                                # Command = NEGOTIATE (0)
    $pkt[18] = 0x01; $pkt[19] = 0x00                                # CreditRequest = 1

    # SMB2 NEGOTIATE Request Body (offset 68..111)
    $pkt[68] = 0x24; $pkt[69] = 0x00                                # StructureSize = 36
    $pkt[70] = 0x04; $pkt[71] = 0x00                                # DialectCount = 4
    $pkt[72] = 0x01; $pkt[73] = 0x00                                # SecurityMode = Signing Enabled (0x01)

    # ClientGuid determinista no nulo
    $guidBytes = [Guid]::NewGuid().ToByteArray()
    [System.Buffer]::BlockCopy($guidBytes, 0, $pkt, 80, 16)

    # Dialects (offset 104..111): 0x0202, 0x0210, 0x0300, 0x0302
    $pkt[104] = 0x02; $pkt[105] = 0x02
    $pkt[106] = 0x10; $pkt[107] = 0x02
    $pkt[108] = 0x00; $pkt[109] = 0x03
    $pkt[110] = 0x02; $pkt[111] = 0x03

    return , $pkt
}

function Parse-Smb2NegotiateResponse {
    [CmdletBinding()]
    param(
        [AllowNull()][byte[]]$Buffer
    )

    $failResult = {
        param([string]$Msg)
        return [ordered]@{
            valid            = $false
            status           = 'unknown'
            signing_enabled  = $false
            signing_required = $false
            security_mode    = $null
            dialect          = $null
            nt_status        = $null
            error            = $Msg
        }
    }

    if ($null -eq $Buffer -or $Buffer.Length -lt 4) {
        return (& $failResult 'Buffer vacio o menor a 4 bytes para cabecera NetBIOS.')
    }

    if ($Buffer[0] -ne 0x00) {
        return (& $failResult ("Tipo de mensaje NetBIOS inesperado: 0x{0:X2}." -f $Buffer[0]))
    }

    $nbLength = ([int]$Buffer[1] -shl 16) -bor ([int]$Buffer[2] -shl 8) -bor ([int]$Buffer[3])
    if ($nbLength -le 0) {
        return (& $failResult "Longitud NetBIOS invalida: $nbLength.")
    }
    if ((4 + $nbLength) -gt $Buffer.Length) {
        return (& $failResult "Paquete truncado: cabecera NetBIOS declara $nbLength bytes pero solo hay $($Buffer.Length - 4).")
    }

    # Se requieren al menos 64 bytes de cabecera SMB2 + 6 bytes iniciales del cuerpo NEGOTIATE
    if ($nbLength -lt 70 -or $Buffer.Length -lt 74) {
        return (& $failResult "Respuesta SMB2 NEGOTIATE demasiado corta ($nbLength bytes).")
    }

    # Verificar firma SMB2 (0xFE 'S' 'M' 'B')
    if ($Buffer[4] -eq 0xFF -and $Buffer[5] -eq 0x53 -and $Buffer[6] -eq 0x4D -and $Buffer[7] -eq 0x42) {
        return (& $failResult 'El servidor respondio con SMB1 en lugar de SMB2.')
    }
    if ($Buffer[4] -ne 0xFE -or $Buffer[5] -ne 0x53 -or $Buffer[6] -ne 0x4D -or $Buffer[7] -ne 0x42) {
        return (& $failResult 'Firma de protocolo SMB2 invalida en la respuesta.')
    }

    $hdrStructSize = [System.BitConverter]::ToUInt16($Buffer, 8)
    if ($hdrStructSize -ne 64) {
        return (& $failResult "StructureSize de cabecera SMB2 invalido: $hdrStructSize.")
    }

    $ntStatus = [System.BitConverter]::ToUInt32($Buffer, 12)
    if ($ntStatus -ne 0) {
        return (& $failResult ("SMB2 NEGOTIATE devolvio NTSTATUS 0x{0:X8}." -f $ntStatus))
    }

    $command = [System.BitConverter]::ToUInt16($Buffer, 16)
    if ($command -ne 0) {
        return (& $failResult "Comando SMB2 inesperado en respuesta: $command (se esperaba 0 NEGOTIATE).")
    }

    # Cuerpo SMB2 NEGOTIATE Response inicia en offset 68 (4 NetBIOS + 64 SMB2 Header)
    $bodyStructSize = [System.BitConverter]::ToUInt16($Buffer, 68)
    if ($bodyStructSize -ne 65) {
        return (& $failResult "StructureSize de cuerpo NEGOTIATE invalido: $bodyStructSize (se esperaba 65).")
    }

    $secMode = [int][System.BitConverter]::ToUInt16($Buffer, 70)
    $dialect = [int][System.BitConverter]::ToUInt16($Buffer, 72)

    $signingEnabled = (($secMode -band 0x01) -ne 0)
    $signingRequired = (($secMode -band 0x02) -ne 0)
    $status = if ($signingRequired) { 'required' } else { 'not_required' }

    return [ordered]@{
        valid            = $true
        status           = $status
        signing_enabled  = $signingEnabled
        signing_required = $signingRequired
        security_mode    = $secMode
        dialect          = ("0x{0:X4}" -f $dialect)
        nt_status        = [int64]$ntStatus
        error            = $null
    }
}

function Read-ExactFromStream {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.IO.Stream]$Stream,
        [Parameter(Mandatory = $true)][byte[]]$Buffer,
        [Parameter(Mandatory = $true)][int]$Offset,
        [Parameter(Mandatory = $true)][int]$Count
    )

    $total = 0
    while ($total -lt $Count) {
        $read = $Stream.Read($Buffer, $Offset + $total, $Count - $total)
        if ($read -le 0) {
            return $total
        }
        $total += $read
    }
    return $total
}

function Test-DcSmbSigning {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [int]$TimeoutMs = 3000,
        [AllowNull()][System.Nullable[bool]]$GpoRequireSecuritySignature = $null
    )

    $client = $null
    $stream = $null
    $probeStatus = 'unknown'
    $probeMethod = 'none'
    $err = $null

    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($TargetHost, 445, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $connected) {
            throw "Timeout de conexion TCP/445 tras ${TimeoutMs}ms."
        }
        $client.EndConnect($iar)
        $client.ReceiveTimeout = $TimeoutMs
        $client.SendTimeout = $TimeoutMs

        $stream = $client.GetStream()
        $req = New-NetBiosSmb2NegotiatePacket
        $stream.Write($req, 0, $req.Length)
        $stream.Flush()

        $nbHdr = New-Object byte[] 4
        $hdrRead = Read-ExactFromStream -Stream $stream -Buffer $nbHdr -Offset 0 -Count 4
        if ($hdrRead -lt 4) {
            throw 'Respuesta SMB2 incompleta al leer cabecera NetBIOS.'
        }

        $payloadLen = ([int]$nbHdr[1] -shl 16) -bor ([int]$nbHdr[2] -shl 8) -bor ([int]$nbHdr[3])
        if ($payloadLen -le 0 -or $payloadLen -gt 65536) {
            throw "Longitud de respuesta NetBIOS fuera de rango: $payloadLen bytes."
        }

        $fullBuf = New-Object byte[] (4 + $payloadLen)
        [System.Buffer]::BlockCopy($nbHdr, 0, $fullBuf, 0, 4)
        $bodyRead = Read-ExactFromStream -Stream $stream -Buffer $fullBuf -Offset 4 -Count $payloadLen
        if ($bodyRead -lt $payloadLen) {
            throw "Respuesta SMB2 truncada: recibidos $bodyRead de $payloadLen bytes."
        }

        $parsed = Parse-Smb2NegotiateResponse -Buffer $fullBuf
        if ($parsed.valid) {
            $probeStatus = $parsed.status
            $probeMethod = if ($null -ne $GpoRequireSecuritySignature) { 'combined' } else { 'smb2_negotiate' }
        }
        else {
            $err = $parsed.error
        }
    }
    catch {
        $probeStatus = 'unknown'
        $probeMethod = 'none'
        $err = $_.Exception.Message
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $client) { $client.Close() }
    }

    return [ordered]@{
        status                         = $probeStatus
        probe_method                   = $probeMethod
        gpo_require_security_signature = $GpoRequireSecuritySignature
        error                          = $err
    }
}

function Test-DcLdapSigning {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [int]$TimeoutMs = 5000,
        [AllowNull()][System.Nullable[int]]$GpoLdapServerIntegrity = $null,
        [ValidateSet('always', 'when_supported', 'never', 'unknown')][string]$GpoChannelBinding = 'unknown'
    )

    $status = 'unknown'
    $probeMethod = 'none'
    $err = $null
    $conn = $null

    try {
        Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop
        $ident = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($TargetHost, 389)
        $conn = New-Object System.DirectoryServices.Protocols.LdapConnection($ident)
        $conn.AuthType = [System.DirectoryServices.Protocols.AuthType]::Negotiate
        $conn.Timeout = [TimeSpan]::FromMilliseconds($TimeoutMs)
        $conn.SessionOptions.ProtocolVersion = 3
        $conn.SessionOptions.Signing = $false
        $conn.SessionOptions.Sealing = $false
        $conn.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None

        $conn.Bind()
        # Si el bind sin firma ni cifrado tuvo exito, el DC no exige firma LDAP
        $status = 'not_required'
        $probeMethod = if ($null -ne $GpoLdapServerIntegrity) { 'combined' } else { 'ldap_unsigned_bind' }
    }
    catch [System.DirectoryServices.Protocols.LdapException] {
        $lex = $_.Exception
        # ErrorCode 8 = StrongAuthRequired (00002028: LdapErr: DSID-..., data 0, v..., strong(er) authentication required)
        if ($lex.ErrorCode -eq 8 -or ($lex.Message -match 'strong(er)? authentication|00002028')) {
            $status = 'required'
            $probeMethod = if ($null -ne $GpoLdapServerIntegrity) { 'combined' } else { 'ldap_unsigned_bind' }
        }
        else {
            $status = 'unknown'
            $probeMethod = 'none'
            $err = "LdapException ($($lex.ErrorCode)): $($lex.Message)"
        }
    }
    catch {
        $status = 'unknown'
        $probeMethod = 'none'
        $err = $_.Exception.Message
    }
    finally {
        if ($null -ne $conn) { $conn.Dispose() }
    }

    return [ordered]@{
        status                    = $status
        probe_method              = $probeMethod
        channel_binding           = $GpoChannelBinding
        gpo_ldap_server_integrity = $GpoLdapServerIntegrity
        error                     = $err
    }
}

function Test-DcPrintSpooler {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [int]$TimeoutMs = 3000,
        [ValidateSet('auto', 'manual', 'disabled', 'unknown')][string]$GpoSpoolerStartMode = 'unknown'
    )

    $status = 'unknown'
    $startMode = $GpoSpoolerStartMode
    $detectionMethod = 'none'
    $hasSharedPrinters = $null
    $errors = New-Object 'System.Collections.Generic.List[string]'

    $pipeDetectedRunning = $false
    $pipeConfirmedAbsent = $false
    $pipeClient = $null

    # 1) Sonda rapida a named pipe \pipe\spoolss
    try {
        $pipeClient = New-Object System.IO.Pipes.NamedPipeClientStream($TargetHost, 'spoolss', [System.IO.Pipes.PipeDirection]::InOut)
        $pipeClient.Connect($TimeoutMs)
        $pipeDetectedRunning = $true
        $status = 'running'
        $detectionMethod = 'spoolss_pipe'
    }
    catch [System.UnauthorizedAccessException] {
        # El pipe existe pero el usuario no tiene permiso de apertura: el servicio esta activo
        $pipeDetectedRunning = $true
        $status = 'running'
        $detectionMethod = 'spoolss_pipe'
    }
    catch [System.IO.FileNotFoundException] {
        $pipeConfirmedAbsent = $true
    }
    catch [System.IO.IOException] {
        $msg = $_.Exception.Message
        if ($msg -match 'pipe.*not.*found|cannot find the file|no se puede encontrar el archivo') {
            $pipeConfirmedAbsent = $true
        }
        else {
            $null = $errors.Add("Pipe spoolss: $msg")
        }
    }
    catch {
        $null = $errors.Add("Pipe spoolss: $($_.Exception.Message)")
    }
    finally {
        if ($null -ne $pipeClient) { $pipeClient.Dispose() }
    }

    # 2) Consulta CIM/WMI para StartMode exacto, estado SCM y Win32_Printer (Shared=True)
    $cimSession = $null
    try {
        $secTimeout = [Math]::Max(2, [int][Math]::Ceiling($TimeoutMs / 1000.0))
        $cimSession = New-CimSession -ComputerName $TargetHost -OperationTimeoutSec $secTimeout -ErrorAction Stop
        $svc = Get-CimInstance -CimSession $cimSession -ClassName Win32_Service -Filter "Name='Spooler'" -OperationTimeoutSec $secTimeout -ErrorAction Stop

        if ($null -ne $svc) {
            $cimStart = switch ([string]$svc.StartMode) {
                'Auto' { 'auto' }
                'Manual' { 'manual' }
                'Disabled' { 'disabled' }
                default { $startMode }
            }
            $startMode = $cimStart

            $cimState = ([string]$svc.State).ToLowerInvariant()
            if ($cimState -eq 'running') {
                $status = 'running'
            }
            elseif ($cimState -eq 'stopped') {
                $status = if ($startMode -eq 'disabled') { 'disabled' } else { 'stopped' }
            }

            $detectionMethod = if ($pipeDetectedRunning -or $pipeConfirmedAbsent) { 'combined' } else { 'cim' }
        }

        try {
            $sharedPrinters = @(Get-CimInstance -CimSession $cimSession -ClassName Win32_Printer -Filter 'Shared=True' -OperationTimeoutSec $secTimeout -ErrorAction Stop)
            $hasSharedPrinters = ($sharedPrinters.Count -gt 0)
        }
        catch {
            $null = $errors.Add("Win32_Printer: $($_.Exception.Message)")
        }
    }
    catch {
        $null = $errors.Add("CIM Spooler: $($_.Exception.Message)")
        if ($pipeConfirmedAbsent -and $status -eq 'unknown') {
            $status = if ($startMode -eq 'disabled') { 'disabled' } else { 'stopped' }
            $detectionMethod = if ($GpoSpoolerStartMode -ne 'unknown') { 'combined' } else { 'spoolss_pipe' }
        }
        elseif ($status -eq 'unknown' -and $GpoSpoolerStartMode -ne 'unknown') {
            $detectionMethod = 'gpo_sysvol'
        }
    }
    finally {
        if ($null -ne $cimSession) { $cimSession.Dispose() }
    }

    $errText = if ($errors.Count -gt 0 -and $status -eq 'unknown') { ($errors -join ' | ') } elseif ($errors.Count -gt 0 -and $null -eq $hasSharedPrinters) { ($errors -join ' | ') } else { $null }

    return [ordered]@{
        status              = $status
        start_mode          = $startMode
        detection_method    = $detectionMethod
        has_shared_printers = $hasSharedPrinters
        error               = $errText
    }
}
