#Requires -Version 5.1
<#
.SYNOPSIS
    CuBİ SQL Server Security Assessment - SQL Server güvenlik değerlendirme aracı.

.DESCRIPTION
    Bir veya birden fazla SQL Server instance'ına bağlanır, güvenlik yapılandırmasını
    yalnızca read-only sorgularla kontrol eder ve sonuçları interaktif bir HTML raporu
    olarak sunar. Script hiçbir ayarı değiştirmez. Sonuçlar ayrıca JSON ve CSV olarak
    dışa aktarılabilir.

    Kontrol alanları:
      - Information (system overview, contained availability groups)
      - Surface Area Configuration (xp_cmdshell, CLR, OLE Automation ...)
      - Authentication (Mixed Mode, sa, password policy, zayıf parolalar, NTLM ve SQL Authentication kullanımı ...)
      - Authorization (sysadmin, securityadmin, CONTROL SERVER, public, guest, TRUSTWORTHY ...)
      - Database Configuration (DB_CHAINING, veritabanı sahipliği, AUTO_CLOSE)
      - Encryption (Force Encryption, TDE, sertifikalar, symmetric key algoritmaları ...)
      - Auditing (SQL Server Audit, login auditing, error log sayısı)
      - Server Configuration (sürüm desteği, service account, port, linked server ...)
      - Backup & Recovery (full ve log backup durumu)

    Bu araç yüksek seviyeli güvenlik göstergelerini tespit eder; tam bir security audit
    yerine geçmez.

.PARAMETER SqlInstance
    Kontrol edilecek SQL Server instance adı veya adları.
    Örnek: SQL01, SQL01\INST1, "10.0.0.5,1433"
    Verilmezse grafik bağlantı penceresi açılır.

.PARAMETER Gui
    Bağlantı bilgilerini grafik arayüz (connection dialog) ile almak için kullanılır.
    -SqlInstance verilmediğinde bu pencere zaten otomatik olarak açılır.

.PARAMETER Platform
    Hedef platform: Auto, SqlServer, AwsRds, AzureSqlDb. Varsayılan: Auto.
    Auto modunda platform bağlantı sonrası otomatik algılanır (EngineEdition ve
    rdsadmin veritabanı). Her platform için yalnızca uygulanabilir kontroller çalışır.

.PARAMETER Authentication
    Kimlik doğrulama yöntemi: Auto, Windows, SqlLogin, EntraPassword, EntraIntegrated,
    EntraToken. Varsayılan: Auto (Credential verilmişse SqlLogin, Azure SQL Database
    için EntraToken, diğer durumlarda Windows).
      - EntraPassword / EntraIntegrated: Yalnızca Windows PowerShell 5.1'de desteklenir.
      - EntraToken: Az.Accounts modülündeki Get-AzAccessToken ile alınan token kullanılır.
        Oturum yoksa Connect-AzAccount açılır.

.PARAMETER Database
    Azure SQL Database için değerlendirilecek veritabanları. Verilmezse master üzerinden
    erişilebilen tüm veritabanları değerlendirilir.

.PARAMETER Credential
    SQL Authentication veya Microsoft Entra Password için kullanıcı bilgisi. Verilmezse
    Windows Authentication (Integrated Security) kullanılır.

.PARAMETER Encrypt
    Bağlantıyı TLS ile şifreler. Azure SQL Database bağlantılarında her zaman açıktır.

.PARAMETER TrustServerCertificate
    Sunucu sertifikasını doğrulamadan kabul eder (self-signed sertifikalar için).

.PARAMETER ConnectTimeout
    Bağlantı zaman aşımı (saniye). Varsayılan: 15

.PARAMETER QueryTimeout
    Sorgu zaman aşımı (saniye). Varsayılan: 120

.PARAMETER ExcludeCheck
    Çalıştırılmayacak kontrol Id'leri. Wildcard desteklenir. Örnek: 'BAK-*','SRV-003'

.PARAMETER FromJson
    Daha önce üretilmiş bir JSON sonucundan raporu yeniden oluşturur. Sunucuya bağlanmaz.

.PARAMETER OutputPath
    Raporların yazılacağı klasör. Varsayılan: .\CuBi-SQL-Assessment

.PARAMETER Format
    Üretilecek çıktı türleri: Html, Json, Csv. Varsayılan: Html, Json

.PARAMETER NoOpen
    HTML raporu oluşturulduktan sonra otomatik olarak açılmaz.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1

    Grafik bağlantı penceresini açar. Server, authentication, çıktı klasörü ve rapor
    formatı bu pencereden seçilir; "Bağlantıyı test et" ile yetkiler kontrol edilebilir.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1 -SqlInstance SQL01

    Windows Authentication ile SQL01 instance'ını değerlendirir.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1 -SqlInstance SQL01, 'SQL02\PROD' -Format Html, Csv -OutputPath D:\Reports

    İki instance'ı değerlendirir ve HTML ile CSV çıktısı üretir.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1 -SqlInstance 'sql.contoso.local,1433' -Credential (Get-Credential) -Encrypt -TrustServerCertificate

    SQL Authentication ve şifreli bağlantı ile değerlendirme yapar.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1 -SqlInstance myserver.database.windows.net -Platform AzureSqlDb -Authentication EntraToken

    Azure SQL Database logical server'ını Microsoft Entra token ile değerlendirir.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1 -SqlInstance mydb.abc123.eu-west-1.rds.amazonaws.com -Credential (Get-Credential)

    Amazon RDS for SQL Server instance'ını master user ile değerlendirir.

.EXAMPLE
    .\Invoke-CuBiSqlAssessment.ps1 -FromJson .\CuBi-SQL-Assessment\CuBi-SQL-Assessment_20261203_101500.json

    Kayıtlı JSON sonucundan HTML raporu yeniden üretir.

.NOTES
    Ürün   : CuBİ SQL Server Security Assessment
    Sürüm  : 1.3.0
    Yazar  : Baki Çubuk - https://bakicubuk.com
    Lisans : MIT
    Gereken yetki: En doğru sonuç için sysadmin. Daha düşük yetkilerde bazı kontroller
    eksik sonuç verebilir veya "Error" / "NotApplicable" olarak raporlanır.
#>
[CmdletBinding(DefaultParameterSetName = 'Assess')]
param(
    [Parameter(Position = 0, ParameterSetName = 'Assess')]
    [string[]]$SqlInstance,

    [Parameter(ParameterSetName = 'Assess')]
    [switch]$Gui,

    [Parameter(ParameterSetName = 'Assess')]
    [ValidateSet('Auto', 'SqlServer', 'AwsRds', 'AzureSqlDb')]
    [string]$Platform = 'Auto',

    [Parameter(ParameterSetName = 'Assess')]
    [ValidateSet('Auto', 'Windows', 'SqlLogin', 'EntraPassword', 'EntraIntegrated', 'EntraToken')]
    [string]$Authentication = 'Auto',

    [Parameter(ParameterSetName = 'Assess')]
    [string[]]$Database = @(),

    [Parameter(ParameterSetName = 'Assess')]
    [System.Management.Automation.PSCredential]$Credential,

    [Parameter(ParameterSetName = 'Assess')]
    [switch]$Encrypt,

    [Parameter(ParameterSetName = 'Assess')]
    [switch]$TrustServerCertificate,

    [Parameter(ParameterSetName = 'Assess')]
    [ValidateRange(1, 300)]
    [int]$ConnectTimeout = 15,

    [Parameter(ParameterSetName = 'Assess')]
    [ValidateRange(1, 3600)]
    [int]$QueryTimeout = 120,

    [Parameter(ParameterSetName = 'Assess')]
    [string[]]$ExcludeCheck = @(),

    [Parameter(Mandatory = $true, ParameterSetName = 'FromJson')]
    [string]$FromJson,

    [string]$OutputPath = (Join-Path -Path (Get-Location).Path -ChildPath 'CuBi-SQL-Assessment'),

    [ValidateSet('Html', 'Json', 'Csv')]
    [string[]]$Format = @('Html', 'Json'),

    [switch]$NoOpen
)

$ErrorActionPreference = 'Stop'

$script:ToolName    = 'CuBİ SQL Server Security Assessment'
$script:ToolVersion = '1.3.0'
$script:ToolUrl     = 'https://bakicubuk.com'

foreach ($assemblyName in 'System.Data', 'System.Data.SqlClient') {
    try { Add-Type -AssemblyName $assemblyName -ErrorAction Stop } catch { }
}

#region Yardımcı fonksiyonlar

function ConvertTo-CuBiValue {
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd HH:mm') }
    if ($Value -is [System.DateTimeOffset]) { return $Value.ToString('yyyy-MM-dd HH:mm zzz') }
    if ($Value -is [byte[]]) { return '0x' + (($Value | ForEach-Object { $_.ToString('X2') }) -join '') }
    if ($Value -is [guid]) { return $Value.ToString() }
    return $Value
}

function Get-CuBiErrorMessage {
    param($ErrorRecord)
    $exception = $ErrorRecord.Exception
    while ($exception -is [System.Management.Automation.MethodInvocationException] -and $exception.InnerException) {
        $exception = $exception.InnerException
    }
    return $exception.Message
}

function Test-CuBiAzureName {
    param([string]$Instance)
    return ($Instance -match '\.database\.(windows\.net|chinacloudapi\.cn|usgovcloudapi\.net)')
}

function Resolve-CuBiAuthentication {
    param([string]$Instance)
    if ($Authentication -ne 'Auto') { return $Authentication }
    if ($Credential) { return 'SqlLogin' }
    if ($Platform -eq 'AzureSqlDb' -or (Test-CuBiAzureName $Instance)) { return 'EntraToken' }
    return 'Windows'
}

function Get-CuBiEntraToken {
    if ($script:EntraToken -and $script:EntraTokenExpires -gt (Get-Date).AddMinutes(5)) { return $script:EntraToken }
    if (-not (Get-Command -Name Get-AzAccessToken -ErrorAction SilentlyContinue)) {
        throw 'Microsoft Entra token için Az.Accounts modülü gerekiyor. Kurulum: Install-Module Az.Accounts -Scope CurrentUser'
    }
    if (-not (Get-AzContext -ErrorAction SilentlyContinue)) {
        Connect-AzAccount -ErrorAction Stop | Out-Null
    }
    $token = Get-AzAccessToken -ResourceUrl 'https://database.windows.net/' -ErrorAction Stop
    $value = $token.Token
    if ($value -is [System.Security.SecureString]) {
        $value = (New-Object System.Net.NetworkCredential('', $value)).Password
    }
    $script:EntraToken = $value
    $script:EntraTokenExpires = (Get-Date).AddMinutes(30)
    try { $script:EntraTokenExpires = $token.ExpiresOn.LocalDateTime } catch { }
    return $value
}

function New-CuBiConnection {
    param(
        [string]$Instance,
        [string]$Database = 'master'
    )

    $auth = Resolve-CuBiAuthentication -Instance $Instance
    $isAzure = ($Platform -eq 'AzureSqlDb' -or (Test-CuBiAzureName $Instance))

    $builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $builder['Data Source']            = $Instance
    $builder['Initial Catalog']        = $Database
    $builder['Application Name']       = 'CuBi SQL Server Security Assessment'
    $builder['Connect Timeout']        = $ConnectTimeout
    $builder['Encrypt']                = ([bool]$Encrypt -or $isAzure)
    $builder['TrustServerCertificate'] = [bool]$TrustServerCertificate

    if ($auth -in 'SqlLogin', 'EntraPassword' -and -not $Credential) {
        throw "$auth için kullanıcı adı ve parola gerekiyor."
    }

    if ($auth -in 'EntraPassword', 'EntraIntegrated') {
        try {
            if ($auth -eq 'EntraPassword') {
                $builder['Authentication'] = 'Active Directory Password'
                $builder['User ID'] = $Credential.UserName
                $builder['Password'] = $Credential.GetNetworkCredential().Password
            }
            else {
                $builder['Authentication'] = 'Active Directory Integrated'
            }
        }
        catch {
            throw 'Bu Microsoft Entra yöntemi yalnızca Windows PowerShell 5.1''de desteklenir. PowerShell 7''de "Microsoft Entra (Az PowerShell token)" yöntemini kullanın.'
        }
    }
    elseif ($auth -eq 'Windows') {
        $builder['Integrated Security'] = $true
    }

    $connection = New-Object System.Data.SqlClient.SqlConnection($builder.ConnectionString)
    if ($auth -eq 'SqlLogin') {
        $password = $Credential.Password.Copy()
        $password.MakeReadOnly()
        $connection.Credential = New-Object System.Data.SqlClient.SqlCredential($Credential.UserName, $password)
    }
    elseif ($auth -eq 'EntraToken') {
        $connection.AccessToken = Get-CuBiEntraToken
    }

    $connection.Open()
    return $connection
}

function Get-CuBiDatabaseConnection {
    param($Context, [string]$Database)
    if ($Context.Platform -ne 'AzureSqlDb') { return $Context.Connection }
    if ($Context.Connection.Database -eq $Database) { return $Context.Connection }
    if (-not $Context.DatabaseConnections.ContainsKey($Database)) {
        $Context.DatabaseConnections[$Database] = New-CuBiConnection -Instance $Context.Instance -Database $Database
    }
    return $Context.DatabaseConnections[$Database]
}

function ConvertTo-CuBiIpNumber {
    param([string]$Address)
    $bytes = ([System.Net.IPAddress]::Parse($Address)).GetAddressBytes()
    return ([uint64]$bytes[0] * 16777216) + ([uint64]$bytes[1] * 65536) + ([uint64]$bytes[2] * 256) + [uint64]$bytes[3]
}

function Test-CuBiFirewallRules {
    param($Rules, [string]$Scope)
    $rows = @(foreach ($rule in @($Rules)) {
        $size = (ConvertTo-CuBiIpNumber $rule.EndIp) - (ConvertTo-CuBiIpNumber $rule.StartIp) + 1
        $risk = 'OK'
        if ($rule.StartIp -eq '0.0.0.0' -and $rule.EndIp -eq '0.0.0.0') { $risk = 'Allow Azure services' }
        elseif ($size -ge 16777216) { $risk = 'Çok geniş aralık' }
        elseif ($size -gt 256) { $risk = 'Geniş aralık (> /24)' }
        $item = [ordered]@{}
        foreach ($property in $rule.PSObject.Properties) { $item[$property.Name] = $property.Value }
        $item['Addresses'] = $size
        $item['Risk'] = $risk
        [pscustomobject]$item
    })
    if ($rows.Count -eq 0) { return New-CuBiResult Pass "$Scope firewall kuralı yok." }
    $critical = @($rows | Where-Object { $_.Risk -eq 'Çok geniş aralık' })
    $wide = @($rows | Where-Object { $_.Risk -in 'Geniş aralık (> /24)', 'Allow Azure services' })
    if ($critical.Count -gt 0) { return New-CuBiResult Fail "$($critical.Count) $Scope firewall kuralı internetin çok geniş bir bölümüne izin veriyor." $rows }
    if ($wide.Count -gt 0) { return New-CuBiResult Warning "$($wide.Count) $Scope firewall kuralı geniş erişim veriyor (geniş IP aralığı veya tüm Azure servisleri)." $rows }
    return New-CuBiResult Pass "$($rows.Count) $Scope firewall kuralı var, hiçbiri geniş aralık değil." $rows
}

function Invoke-CuBiQuery {
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$Query,
        [string]$Database = 'master'
    )

    if ($Database -and $Connection.Database -ne $Database) { $Connection.ChangeDatabase($Database) }

    $command = $Connection.CreateCommand()
    $command.CommandText = $Query
    $command.CommandTimeout = $QueryTimeout
    $table = New-Object System.Data.DataTable
    $adapter = New-Object System.Data.SqlClient.SqlDataAdapter($command)
    try { [void]$adapter.Fill($table) }
    finally {
        $adapter.Dispose()
        $command.Dispose()
    }

    foreach ($row in $table.Rows) {
        $item = [ordered]@{}
        foreach ($column in $table.Columns) {
            $item[$column.ColumnName] = ConvertTo-CuBiValue $row[$column]
        }
        [pscustomobject]$item
    }
}

function Invoke-CuBiDatabaseQuery {
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][string]$Query,
        [switch]$IncludeSystem
    )

    $databases = $Context.UserDatabases
    if ($IncludeSystem) { $databases = $Context.AccessibleDatabases }

    foreach ($database in $databases) {
        try {
            $connection = Get-CuBiDatabaseConnection -Context $Context -Database $database
            Invoke-CuBiQuery -Connection $connection -Query $Query -Database $database
        }
        catch { [void]$Context.Messages.Add("[$database] $(Get-CuBiErrorMessage $_)") }
    }
}

function Invoke-CuBiMasterQuery {
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][string]$Query)
    if (-not $Context.HasMaster) { throw 'master veritabanına erişim yok.' }
    Invoke-CuBiQuery -Connection $Context.Connection -Query $Query -Database 'master'
}

function New-CuBiResult {
    param(
        [ValidateSet('Pass', 'Fail', 'Warning', 'Info', 'NotApplicable')]
        [string]$Status,
        [string]$Details,
        $Data
    )
    [pscustomobject]@{
        Status  = $Status
        Details = $Details
        Data    = @($Data | Where-Object { $null -ne $_ })
    }
}

function Test-CuBiConfiguration {
    param(
        $Context,
        [string]$Name,
        [int]$Expected,
        [string]$FailStatus = 'Fail'
    )

    $option = $Context.Configuration | Where-Object { $_.name -eq $Name } | Select-Object -First 1
    if (-not $option) {
        return New-CuBiResult NotApplicable "'$Name' seçeneği bu SQL Server sürümünde bulunmuyor."
    }

    $data = [pscustomobject]@{
        Option          = $Name
        ConfiguredValue = $option.value
        RunningValue    = $option.value_in_use
        ExpectedValue   = $Expected
    }

    if ([int]$option.value_in_use -eq $Expected -and [int]$option.value -eq $Expected) {
        return New-CuBiResult Pass "'$Name' değeri beklendiği gibi: $Expected" $data
    }
    if ([int]$option.value_in_use -eq $Expected) {
        return New-CuBiResult Warning "'$Name' şu an $Expected olarak çalışıyor fakat configured value $($option.value). RECONFIGURE veya restart sonrası değer değişecek." $data
    }
    return New-CuBiResult $FailStatus "'$Name' = $($option.value_in_use) (beklenen: $Expected)" $data
}

function Get-CuBiScore {
    param($Results)
    $weights = @{ High = 10; Medium = 5; Low = 2 }
    $total = 0.0
    $earned = 0.0
    foreach ($result in $Results) {
        if (-not $weights.ContainsKey([string]$result.Severity)) { continue }
        $weight = $weights[[string]$result.Severity]
        if ($result.Status -eq 'Pass') { $total += $weight; $earned += $weight }
        elseif ($result.Status -eq 'Warning') { $total += $weight; $earned += $weight / 2 }
        elseif ($result.Status -eq 'Fail') { $total += $weight }
    }
    if ($total -eq 0) { return $null }
    return [int][math]::Round(100 * $earned / $total)
}

#endregion

#region Kontrol tanımları

$script:Checks = New-Object System.Collections.Generic.List[object]

function Add-CuBiCheck {
    param([hashtable]$Definition)
    foreach ($key in 'Remediation', 'Reference') {
        if (-not $Definition.ContainsKey($key)) { $Definition[$key] = '' }
    }
    # Platforms: kontrolün çalıştığı platformlar. NotApplicableOn: platform => N/A açıklaması.
    if (-not $Definition.ContainsKey('Platforms')) { $Definition['Platforms'] = @('SqlServer', 'AwsRds') }
    if (-not $Definition.ContainsKey('NotApplicableOn')) { $Definition['NotApplicableOn'] = @{} }
    $script:Checks.Add([pscustomobject]$Definition)
}

# Kullanıcı oturumlarını authentication scheme'e göre gruplar (AUTH-008 ve AUTH-009 kullanır)
function Get-CuBiSessionAuth {
    param($Context)
    Invoke-CuBiQuery -Connection $Context.Connection -Query @'
SELECT c.auth_scheme AS AuthScheme, c.net_transport AS Transport, s.login_name AS LoginName,
       s.host_name AS HostName, s.program_name AS ProgramName, COUNT(*) AS Sessions
FROM sys.dm_exec_connections AS c
JOIN sys.dm_exec_sessions AS s ON s.session_id = c.session_id
WHERE s.is_user_process = 1 AND c.session_id <> @@SPID
GROUP BY c.auth_scheme, c.net_transport, s.login_name, s.host_name, s.program_name;
'@
}

function Get-CuBiSum {
    param($Rows, [string]$Property)
    $sum = ($Rows | Measure-Object -Property $Property -Sum).Sum
    if ($null -eq $sum) { return 0 }
    return [int]$sum
}

# ----------------------------------------------------------------- Information

Add-CuBiCheck @{
    Id             = 'INFO-001'
    Category       = 'Information'
    Severity       = 'Info'
    Title          = 'System overview'
    Description    = 'Instance sürümü, patch seviyesi, edition, işletim sistemi, donanım ve çalışma süresi gibi bağlam bilgileri. Diğer bulguları yorumlarken referans olarak kullanılır.'
    Recommendation = 'SQL Server''ı en güncel Cumulative Update ve güvenlik güncellemeleri ile güncel tutun. Contained Availability Group kullanıyorsanız AG listener''ına bağlanarak ayrıca değerlendirin.'
    Reference      = 'https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates'
    Platforms      = @('SqlServer', 'AwsRds', 'AzureSqlDb')
    Test           = {
        param($c)
        $s = $c.Server
        $rows = New-Object System.Collections.Generic.List[object]
        $add = { param($name, $value) if ($null -ne $value -and "$value" -ne '') { $rows.Add([pscustomobject]@{ Property = $name; Value = "$value" }) } }
        & $add 'Server name' $s.ServerName
        & $add 'Platform' $script:PlatformNames[$c.Platform]
        & $add 'Product version' $s.ProductVersion
        & $add 'Product level' ((@($s.ProductLevel, $s.ProductUpdateLevel) | Where-Object { $_ }) -join ' ')
        & $add 'Edition' $s.Edition
        if ($c.Platform -eq 'AzureSqlDb') {
            & $add 'Değerlendirilen veritabanı sayısı' @($c.UserDatabases).Count
            return New-CuBiResult Info "$($s.Edition) $($s.ProductVersion)" $rows
        }
        $authMode = if ([int]$s.IsIntegratedSecurityOnly -eq 1) { 'Windows Authentication' } else { 'Mixed Mode' }
        & $add 'Authentication mode' $authMode
        & $add 'Failover Cluster' $(if ([int]$s.IsClustered -eq 1) { 'Evet' } else { 'Hayır' })
        & $add 'Always On (HADR)' $(if ([int]$s.IsHadrEnabled -eq 1) { 'Etkin' } else { 'Kapalı' })
        try {
            $extra = @(Invoke-CuBiQuery -Connection $c.Connection -Query "SELECT CAST(SERVERPROPERTY('Collation') AS nvarchar(128)) AS Collation, CAST(SERVERPROPERTY('MachineName') AS nvarchar(128)) AS MachineName;")[0]
            & $add 'Machine name' $extra.MachineName
            & $add 'Server collation' $extra.Collation
        }
        catch { }
        try {
            $os = @(Invoke-CuBiQuery -Connection $c.Connection -Query 'SELECT host_platform AS HostPlatform, host_distribution AS HostDistribution, host_release AS HostRelease FROM sys.dm_os_host_info;')[0]
            & $add 'Operating system' "$($os.HostDistribution) ($($os.HostPlatform) $($os.HostRelease))"
        }
        catch { }
        try {
            $sys = @(Invoke-CuBiQuery -Connection $c.Connection -Query 'SELECT cpu_count AS CpuCount, CAST(physical_memory_kb / 1024 AS bigint) AS MemoryMB, sqlserver_start_time AS StartTime FROM sys.dm_os_sys_info;')[0]
            & $add 'CPU (logical)' $sys.CpuCount
            & $add 'Memory (MB)' $sys.MemoryMB
            if ($sys.StartTime) {
                $days = [math]::Floor(((Get-Date) - [datetime]$sys.StartTime).TotalDays)
                & $add 'SQL Server start time' "$($sys.StartTime) ($days gün)"
            }
        }
        catch { }
        & $add 'Veritabanı sayısı (kullanıcı)' @($c.Databases | Where-Object { [int]$_.database_id -gt 4 }).Count
        return New-CuBiResult Info "$($s.Edition) $($s.ProductVersion) $($s.ProductUpdateLevel)".Trim() $rows
    }
}

Add-CuBiCheck @{
    Id              = 'INFO-002'
    Category        = 'Information'
    Severity        = 'Info'
    Title           = 'Contained Availability Groups'
    Description     = 'SQL Server 2022 ile gelen contained availability group''lar kendi master ve msdb veritabanlarını taşır. Bu AG''lerdeki login''ler, yetkiler ve job''lar instance seviyesinde görünmez.'
    Recommendation  = 'Contained AG varsa, AG listener''ına bağlanarak bu değerlendirmeyi ayrıca çalıştırın. Orphaned kullanıcı gibi kontroller host instance üzerinden doğru sonuç vermez.'
    Reference       = 'https://learn.microsoft.com/en-us/sql/database-engine/availability-groups/windows/contained-availability-groups-overview'
    NotApplicableOn = @{ AwsRds = 'Amazon RDS''te availability group''lar Multi-AZ kapsamında AWS tarafından yönetilir.' }
    Test            = {
        param($c)
        $major = [int](([string]$c.Server.ProductVersion).Split('.')[0])
        if ($major -lt 16) { return New-CuBiResult NotApplicable 'Contained availability group SQL Server 2022 (16.x) ve sonrasında bulunur.' }
        if ([int]$c.Server.IsHadrEnabled -ne 1) { return New-CuBiResult Info 'Always On availability groups etkin değil; contained AG yok.' }
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT ag.name AS AvailabilityGroup, ag.is_contained AS IsContained,
       (SELECT COUNT(*) FROM sys.availability_replicas AS r WHERE r.group_id = ag.group_id) AS Replicas,
       (SELECT COUNT(*) FROM sys.availability_databases_cluster AS d WHERE d.group_id = ag.group_id) AS Databases
FROM sys.availability_groups AS ag
ORDER BY ag.name;
'@)
        $contained = @($rows | Where-Object { [bool]$_.IsContained })
        if ($contained.Count -eq 0) { return New-CuBiResult Info "$($rows.Count) availability group var; contained AG yok." $rows }
        return New-CuBiResult Info "$($contained.Count) contained availability group bulundu. Her birini listener üzerinden ayrıca değerlendirin." $rows
    }
}

# ---------------------------------------------------------------- Surface Area

Add-CuBiCheck @{
    Id             = 'CFG-001'
    Category       = 'Surface Area'
    Severity       = 'High'
    Title          = 'xp_cmdshell disabled'
    Description    = 'xp_cmdshell, SQL Server üzerinden işletim sistemi komutu çalıştırılmasına izin verir. Yetkisi ele geçirilen bir login ile sunucunun tamamı ele geçirilebilir.'
    Recommendation = 'Gerçekten ihtiyaç yoksa xp_cmdshell kapatılmalıdır. Gerekiyorsa yalnızca sysadmin kullanımına bırakın ve proxy account yetkilerini kısıtlayın.'
    Remediation    = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE;`nEXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'xp_cmdshell' 0 }
}

Add-CuBiCheck @{
    Id             = 'CFG-002'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'Ole Automation Procedures disabled'
    Description    = 'OLE Automation Procedures (sp_OACreate vb.) T-SQL içinden COM nesneleri oluşturulmasına ve dosya sistemi ile işletim sistemine erişilmesine izin verir.'
    Recommendation = 'Kullanılmıyorsa kapatın.'
    Remediation    = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE;`nEXEC sp_configure 'Ole Automation Procedures', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/ole-automation-procedures-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'Ole Automation Procedures' 0 }
}

Add-CuBiCheck @{
    Id             = 'CFG-003'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'CLR integration ve clr strict security'
    Description    = 'CLR integration, .NET assembly''lerinin SQL Server içinde çalışmasına izin verir. SQL Server 2017 ve sonrasında clr strict security kapatılırsa SAFE işaretli assembly''ler bile sınırsız yetki ile çalışabilir.'
    Recommendation = 'CLR kullanılmıyorsa clr enabled = 0 olmalıdır. Kullanılıyorsa clr strict security = 1 kalmalı ve assembly''ler imzalanmalıdır.'
    Remediation    = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE;`nEXEC sp_configure 'clr enabled', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/clr-strict-security'
    Test           = {
        param($c)
        $clr = $c.Configuration | Where-Object { $_.name -eq 'clr enabled' } | Select-Object -First 1
        $strict = $c.Configuration | Where-Object { $_.name -eq 'clr strict security' } | Select-Object -First 1
        $data = @(
            [pscustomobject]@{ Option = 'clr enabled'; RunningValue = $clr.value_in_use }
            if ($strict) { [pscustomobject]@{ Option = 'clr strict security'; RunningValue = $strict.value_in_use } }
        )
        if ([int]$clr.value_in_use -eq 0) { return New-CuBiResult Pass 'CLR integration kapalı.' $data }
        if ($strict -and [int]$strict.value_in_use -eq 0) {
            return New-CuBiResult Fail 'CLR integration açık ve clr strict security kapalı.' $data
        }
        return New-CuBiResult Warning 'CLR integration açık. İhtiyaç olup olmadığını ve yüklü assembly''leri gözden geçirin.' $data
    }
}

Add-CuBiCheck @{
    Id             = 'CFG-004'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'Ad Hoc Distributed Queries disabled'
    Description    = 'Ad Hoc Distributed Queries açıkken OPENROWSET ve OPENDATASOURCE ile linked server tanımlamadan uzak veri kaynaklarına erişilebilir.'
    Recommendation = 'Kullanılmıyorsa kapatın.'
    Remediation    = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE;`nEXEC sp_configure 'Ad Hoc Distributed Queries', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/ad-hoc-distributed-queries-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'Ad Hoc Distributed Queries' 0 }
}

Add-CuBiCheck @{
    Id             = 'CFG-005'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'Cross DB Ownership Chaining disabled'
    Description    = 'Instance seviyesinde cross db ownership chaining açık olduğunda, bir veritabanındaki kullanıcı ownership chain üzerinden başka bir veritabanındaki nesnelere yetkisiz erişebilir.'
    Recommendation = 'Instance seviyesinde kapatın, gerekiyorsa sadece ilgili veritabanlarında açın.'
    Remediation    = "EXEC sp_configure 'cross db ownership chaining', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/cross-db-ownership-chaining-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'cross db ownership chaining' 0 }
}

Add-CuBiCheck @{
    Id             = 'CFG-006'
    Category       = 'Surface Area'
    Severity       = 'Low'
    Title          = 'Remote Access disabled'
    Description    = 'remote access seçeneği eski remote server özelliği ile stored procedure çağrılmasına izin verir. Deprecated bir özelliktir.'
    Recommendation = 'Kullanılmıyorsa kapatın. Değişiklik için service restart gerekir.'
    Remediation    = "EXEC sp_configure 'remote access', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-the-remote-access-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'remote access' 0 'Warning' }
}

Add-CuBiCheck @{
    Id             = 'CFG-007'
    Category       = 'Surface Area'
    Severity       = 'Low'
    Title          = 'Remote Dedicated Admin Connection (DAC)'
    Description    = 'remote admin connections açık olduğunda Dedicated Admin Connection uzaktan kullanılabilir. Failover Cluster ortamlarında önerilir, standalone sunucularda saldırı yüzeyini artırır.'
    Recommendation = 'Cluster değilse ve uzaktan DAC ihtiyacı yoksa kapalı tutun.'
    Remediation    = "EXEC sp_configure 'remote admin connections', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/remote-admin-connections-server-configuration-option'
    Test           = {
        param($c)
        if ([int]$c.Server.IsClustered -eq 1) {
            return New-CuBiResult Info 'Instance Failover Cluster üzerinde; remote DAC açık tutulabilir.'
        }
        Test-CuBiConfiguration $c 'remote admin connections' 0 'Warning'
    }
}

Add-CuBiCheck @{
    Id             = 'CFG-008'
    Category       = 'Surface Area'
    Severity       = 'Low'
    Title          = 'Database Mail XPs'
    Description    = 'Database Mail, SQL Server''dan e-posta gönderilmesini sağlar. Kötüye kullanılırsa veri dışarı sızdırma kanalı olabilir.'
    Recommendation = 'Database Mail kullanılıyorsa sorun yoktur; kullanılmıyorsa kapatın ve DatabaseMailUserRole üyeliklerini kontrol edin.'
    Remediation    = "EXEC sp_configure 'Database Mail XPs', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/database-mail-xps-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'Database Mail XPs' 0 'Warning' }
}

Add-CuBiCheck @{
    Id             = 'CFG-009'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'Startup procedures'
    Description    = 'scan for startup procs açıkken master veritabanında startup olarak işaretlenmiş procedure''ler servis her başladığında sysadmin yetkisiyle çalışır. Kalıcılık (persistence) için kullanılabilir.'
    Recommendation = 'Startup procedure listesini gözden geçirin; bilinmeyen procedure varsa inceleyin.'
    Remediation    = "EXEC sp_procoption @ProcName = N'<procedure_adi>', @OptionName = 'startup', @OptionValue = 'off';"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-the-scan-for-startup-procs-server-configuration-option'
    Test           = {
        param($c)
        $procs = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT SCHEMA_NAME(schema_id) AS SchemaName, name AS ProcedureName, create_date AS CreateDate, modify_date AS ModifyDate
FROM master.sys.procedures
WHERE OBJECTPROPERTY(object_id, 'ExecIsStartup') = 1;
'@)
        $option = $c.Configuration | Where-Object { $_.name -eq 'scan for startup procs' } | Select-Object -First 1
        if ($procs.Count -eq 0) {
            return New-CuBiResult Pass "Startup procedure yok (scan for startup procs = $($option.value_in_use))."
        }
        return New-CuBiResult Warning "$($procs.Count) adet startup procedure bulundu. Her birinin amacı doğrulanmalı." $procs
    }
}

Add-CuBiCheck @{
    Id             = 'CFG-010'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'Contained Database Authentication'
    Description    = 'Contained database kullanıcıları instance seviyesinde login olmadan doğrudan veritabanında kimlik doğrular. Bu kullanıcılar instance güvenlik politikalarının dışında kalabilir.'
    Recommendation = 'Contained database kullanılmıyorsa kapatın. Kullanılıyorsa contained database''lerin AUTO_CLOSE ayarını kapalı tutun.'
    Remediation    = "EXEC sp_configure 'contained database authentication', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/databases/security-best-practices-with-contained-databases'
    Test           = { param($c) Test-CuBiConfiguration $c 'contained database authentication' 0 'Warning' }
}

Add-CuBiCheck @{
    Id             = 'CFG-011'
    Category       = 'Surface Area'
    Severity       = 'Low'
    Title          = 'Default Trace enabled'
    Description    = 'Default Trace; login, yetki ve yapılandırma değişiklikleri gibi olayları kaydeder. Olay sonrası inceleme (forensics) için değerli bir kaynaktır.'
    Recommendation = 'Default Trace açık kalmalıdır.'
    Remediation    = "EXEC sp_configure 'show advanced options', 1; RECONFIGURE;`nEXEC sp_configure 'default trace enabled', 1; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/default-trace-enabled-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'default trace enabled' 1 }
}

Add-CuBiCheck @{
    Id             = 'CFG-012'
    Category       = 'Surface Area'
    Severity       = 'Medium'
    Title          = 'External Scripts disabled'
    Description    = 'external scripts enabled açıkken sp_execute_external_script ile R veya Python kodu çalıştırılabilir.'
    Recommendation = 'Machine Learning Services kullanılmıyorsa kapatın.'
    Remediation    = "EXEC sp_configure 'external scripts enabled', 0; RECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/external-scripts-enabled-server-configuration-option'
    Test           = { param($c) Test-CuBiConfiguration $c 'external scripts enabled' 0 }
}

# ------------------------------------------------------------- Authentication

Add-CuBiCheck @{
    Id             = 'AUTH-001'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'Authentication Mode'
    Description    = 'Windows Authentication; Kerberos, merkezi parola politikası ve hesap kilitleme gibi Active Directory kontrollerinden faydalanır. Mixed Mode, SQL login''lerine brute-force saldırı yüzeyi açar.'
    Recommendation = 'Mümkünse yalnızca Windows Authentication kullanın. SQL login gerekiyorsa password policy ve audit kontrollerini sıkı tutun.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/choose-an-authentication-mode'
    Test           = {
        param($c)
        if ([int]$c.Server.IsIntegratedSecurityOnly -eq 1) {
            return New-CuBiResult Pass 'Instance yalnızca Windows Authentication kullanıyor.'
        }
        $count = @(Invoke-CuBiQuery -Connection $c.Connection -Query "SELECT COUNT(*) AS SqlLogins FROM sys.sql_logins WHERE name NOT LIKE N'##%' AND is_disabled = 0;")[0].SqlLogins
        return New-CuBiResult Warning "Mixed Mode Authentication açık. Etkin SQL login sayısı: $count."
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-002'
    Category       = 'Authentication'
    Severity       = 'High'
    Title          = 'sa login'
    Description    = 'sa, adı herkes tarafından bilinen ve sysadmin yetkisine sahip yerleşik bir login''dir. Brute-force saldırılarının ilk hedefidir.'
    Recommendation = 'sa login''ini disable edin ve mümkünse yeniden adlandırın. Yönetim için kişiye özel login''ler kullanın.'
    Remediation    = "ALTER LOGIN [sa] DISABLE;`nALTER LOGIN [sa] WITH NAME = [<yeni_ad>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/choose-an-authentication-mode#sa-account'
    Test           = {
        param($c)
        $sa = @(Invoke-CuBiQuery -Connection $c.Connection -Query 'SELECT name AS LoginName, is_disabled AS IsDisabled, create_date AS CreateDate, modify_date AS ModifyDate FROM sys.server_principals WHERE sid = 0x01;')
        if ($sa.Count -eq 0) { return New-CuBiResult NotApplicable 'sid 0x01 login''i görüntülenemedi.' }
        $row = $sa[0]
        $renamed = $row.LoginName -ne 'sa'
        if ([bool]$row.IsDisabled -and $renamed) { return New-CuBiResult Pass "sa login'i disable edilmiş ve '$($row.LoginName)' olarak yeniden adlandırılmış." $row }
        if ([bool]$row.IsDisabled) { return New-CuBiResult Pass 'sa login''i disable edilmiş. Ek önlem olarak yeniden adlandırılabilir.' $row }
        if ($renamed) { return New-CuBiResult Warning "sa login'i '$($row.LoginName)' olarak yeniden adlandırılmış fakat hala enabled." $row }
        return New-CuBiResult Fail 'sa login''i enabled ve varsayılan adıyla duruyor.' $row
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-003'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'SQL login CHECK_POLICY'
    Description    = 'CHECK_POLICY = OFF olan SQL login''lerinde Windows parola karmaşıklığı ve hesap kilitleme (lockout) politikası uygulanmaz.'
    Recommendation = 'Tüm SQL login''lerinde CHECK_POLICY = ON olmalıdır.'
    Remediation    = 'ALTER LOGIN [<login_adi>] WITH CHECK_POLICY = ON;'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/password-policy'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS LoginName, is_disabled AS IsDisabled, is_policy_checked AS CheckPolicy, is_expiration_checked AS CheckExpiration,
       LOGINPROPERTY(name, 'PasswordLastSetTime') AS PasswordLastSet
FROM sys.sql_logins
WHERE is_policy_checked = 0 AND name NOT LIKE N'##%';
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Tüm SQL login''lerinde CHECK_POLICY açık.' }
        return New-CuBiResult Fail "$($rows.Count) SQL login'inde CHECK_POLICY kapalı." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-004'
    Category       = 'Authentication'
    Severity       = 'Low'
    Title          = 'Privileged SQL login CHECK_EXPIRATION'
    Description    = 'sysadmin yetkili SQL login''lerinin parolasının süresiz geçerli olması, ele geçirilmiş bir parolanın uzun süre kullanılabilmesine yol açar.'
    Recommendation = 'sysadmin üyesi SQL login''lerinde CHECK_EXPIRATION = ON kullanın veya parolaları düzenli olarak değiştirin.'
    Remediation    = 'ALTER LOGIN [<login_adi>] WITH CHECK_EXPIRATION = ON;'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/password-policy'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS LoginName, is_disabled AS IsDisabled, is_expiration_checked AS CheckExpiration,
       LOGINPROPERTY(name, 'PasswordLastSetTime') AS PasswordLastSet
FROM sys.sql_logins
WHERE is_expiration_checked = 0 AND name NOT LIKE N'##%' AND IS_SRVROLEMEMBER('sysadmin', name) = 1;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'CHECK_EXPIRATION kapalı sysadmin SQL login''i yok.' }
        return New-CuBiResult Warning "$($rows.Count) sysadmin SQL login'inde CHECK_EXPIRATION kapalı." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-005'
    Category       = 'Authentication'
    Severity       = 'High'
    Title          = 'Weak SQL login passwords'
    Description    = 'PWDCOMPARE ile SQL login''lerinin boş parola, login adı ile aynı parola veya yaygın zayıf parolalardan birini kullanıp kullanmadığı kontrol edilir. Parolalar raporda gösterilmez.'
    Recommendation = 'Zayıf parolalı login''lerin parolasını hemen değiştirin ve CHECK_POLICY = ON yapın.'
    Remediation    = "ALTER LOGIN [<login_adi>] WITH PASSWORD = N'<guclu_parola>', CHECK_POLICY = ON;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/functions/pwdcompare-transact-sql'
    Test           = {
        param($c)
        if ([int]$c.Server.HasControlServer -ne 1) {
            return New-CuBiResult NotApplicable 'Parola hash''lerini okumak için CONTROL SERVER yetkisi gerekiyor; kontrol atlandı.'
        }
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT l.name AS LoginName, l.is_disabled AS IsDisabled,
       CASE WHEN PWDCOMPARE(N'', l.password_hash) = 1 THEN N'Boş parola'
            WHEN PWDCOMPARE(l.name, l.password_hash) = 1 THEN N'Parola login adı ile aynı'
            ELSE N'Yaygın zayıf parola listesinde' END AS Issue
FROM sys.sql_logins AS l
WHERE l.name NOT LIKE N'##%'
  AND (PWDCOMPARE(N'', l.password_hash) = 1
       OR PWDCOMPARE(l.name, l.password_hash) = 1
       OR EXISTS (SELECT 1
                  FROM (VALUES (N'password'), (N'Password1'), (N'P@ssw0rd'), (N'Passw0rd'), (N'123456'), (N'12345678'),
                               (N'123456789'), (N'qwerty'), (N'sa'), (N'admin'), (N'sql'), (N'sqlserver'), (N'test')) AS w(pwd)
                  WHERE PWDCOMPARE(w.pwd, l.password_hash) = 1));
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Zayıf parola kullanan SQL login''i bulunmadı.' }
        return New-CuBiResult Fail "$($rows.Count) SQL login'i zayıf parola kullanıyor." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-006'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'Login auditing (failed logins)'
    Description    = 'Login auditing en az başarısız login denemelerini SQL Server error log''a yazmalıdır. Aksi halde brute-force denemeleri fark edilmez.'
    Recommendation = 'Server Properties > Security > Login auditing ayarını "Failed logins only" veya "Both failed and successful logins" yapın.'
    Remediation    = "EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'AuditLevel', REG_DWORD, 2;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/ssms/configure-login-auditing-sql-server-management-studio'
    Test           = {
        param($c)
        $row = @(Invoke-CuBiQuery -Connection $c.Connection -Query "EXEC master.sys.xp_loginconfig 'audit level';") | Select-Object -First 1
        if (-not $row) { return New-CuBiResult NotApplicable 'Audit level okunamadı.' }
        $level = [string]$row.config_value
        if ($level -in 'failure', 'all') { return New-CuBiResult Pass "Login auditing: $level" $row }
        return New-CuBiResult Fail "Login auditing: $level. Başarısız login denemeleri kaydedilmiyor." $row
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-007'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'Broad Windows group logins'
    Description    = 'BUILTIN\Administrators, BUILTIN\Users, Authenticated Users veya Everyone gibi geniş kapsamlı Windows grupları için login tanımlamak, istenmeyen çok sayıda hesaba erişim verir. NT AUTHORITY\SYSTEM''in sysadmin olması da sunucudaki her servise yetki verir.'
    Recommendation = 'Geniş kapsamlı grup login''lerini kaldırın, yetkiyi amaca özel AD grupları üzerinden verin.'
    Remediation    = 'DROP LOGIN [BUILTIN\Administrators];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/securing-sql-server'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS LoginName, type_desc AS LoginType, is_disabled AS IsDisabled, IS_SRVROLEMEMBER('sysadmin', name) AS IsSysadmin
FROM sys.server_principals
WHERE type IN ('U', 'G')
  AND (name LIKE N'BUILTIN\%'
       OR name IN (N'NT AUTHORITY\Authenticated Users', N'Everyone', N'NT AUTHORITY\INTERACTIVE', N'NT AUTHORITY\NETWORK')
       OR (name = N'NT AUTHORITY\SYSTEM' AND IS_SRVROLEMEMBER('sysadmin', name) = 1));
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Geniş kapsamlı Windows grup login''i bulunmadı.' }
        $admins = @($rows | Where-Object { [int]$_.IsSysadmin -eq 1 -and -not [bool]$_.IsDisabled })
        if ($admins.Count -gt 0) { return New-CuBiResult Fail "$($admins.Count) geniş kapsamlı login sysadmin yetkisine sahip." $rows }
        return New-CuBiResult Warning "$($rows.Count) geniş kapsamlı Windows login'i bulundu." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-008'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'SQL Authentication usage'
    Description    = 'Aktif kullanıcı oturumlarının ne kadarının SQL Authentication ile açıldığını gösterir. SQL login parolaları uygulama yapılandırmalarında saklanır ve Active Directory hesap politikalarının dışında kalır.'
    Recommendation = 'SQL Authentication kullanan uygulamaları tespit edin ve mümkün olanları Windows Authentication (gMSA / service account) ile bağlanacak şekilde taşıyın. Kalan SQL login''lerinde CHECK_POLICY açık olsun.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/choose-an-authentication-mode'
    Test           = {
        param($c)
        if ([int]$c.Server.IsIntegratedSecurityOnly -eq 1) { return New-CuBiResult Pass 'Instance yalnızca Windows Authentication kabul ediyor.' }
        if ([int]$c.Server.HasViewServerState -ne 1) { return New-CuBiResult NotApplicable 'Diğer oturumları görmek için VIEW SERVER STATE yetkisi gerekiyor.' }
        $sessions = @(Get-CuBiSessionAuth $c)
        $total = Get-CuBiSum $sessions 'Sessions'
        if ($total -eq 0) { return New-CuBiResult NotApplicable 'Değerlendirme anında başka kullanıcı oturumu yoktu.' }
        $sql = @($sessions | Where-Object { $_.AuthScheme -eq 'SQL' })
        $sqlCount = Get-CuBiSum $sql 'Sessions'
        $percent = [math]::Round(100 * $sqlCount / $total, 1)
        $data = @($sql | Sort-Object { [int]$_.Sessions } -Descending | Select-Object LoginName, HostName, ProgramName, Sessions)
        $text = "$total kullanıcı oturumunun $sqlCount adedi (%$percent) SQL Authentication kullanıyor."
        if ($sqlCount -eq 0) { return New-CuBiResult Pass "$total kullanıcı oturumunun hiçbiri SQL Authentication kullanmıyor." }
        if ($percent -lt 10) { return New-CuBiResult Info $text $data }
        return New-CuBiResult Warning $text $data
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-009'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'NTLM Authentication usage'
    Description    = 'Windows Authentication ile açılan oturumların Kerberos yerine NTLM kullanıp kullanmadığını gösterir. NTLM; relay ve pass-the-hash saldırılarına açıktır ve Microsoft tarafından kullanımdan kaldırılma sürecindedir. Uzak bağlantılarda NTLM görülmesi genellikle eksik veya hatalı SPN kaydına işaret eder.'
    Recommendation = 'SQL Server servis hesabı için MSSQLSvc SPN kayıtlarını kontrol edin, istemcilerin IP veya alias yerine FQDN ile bağlanmasını sağlayın ve NTLM kullanan istemcileri Kerberos''a taşıyın. Shared memory (yerel) bağlantılar değerlendirmeye dahil edilmez.'
    Remediation    = "setspn -L <DOMAIN\sql_service_account>`nsetspn -Q MSSQLSvc/<sunucu_fqdn>:1433`nsetspn -S MSSQLSvc/<sunucu_fqdn>:1433 <DOMAIN\sql_service_account>`nsetspn -S MSSQLSvc/<sunucu_fqdn> <DOMAIN\sql_service_account>"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/register-a-service-principal-name-for-kerberos-connections'
    Test           = {
        param($c)
        if ([int]$c.Server.HasViewServerState -ne 1) { return New-CuBiResult NotApplicable 'Diğer oturumları görmek için VIEW SERVER STATE yetkisi gerekiyor.' }
        $sessions = @(Get-CuBiSessionAuth $c | Where-Object { $_.AuthScheme -in 'NTLM', 'KERBEROS' -and $_.Transport -ne 'Shared memory' })
        $total = Get-CuBiSum $sessions 'Sessions'
        if ($total -eq 0) { return New-CuBiResult NotApplicable 'Değerlendirme anında uzak Windows Authentication oturumu yoktu.' }
        $ntlm = @($sessions | Where-Object { $_.AuthScheme -eq 'NTLM' })
        $ntlmCount = Get-CuBiSum $ntlm 'Sessions'
        $percent = [math]::Round(100 * $ntlmCount / $total, 1)
        $data = @($ntlm | Sort-Object { [int]$_.Sessions } -Descending | Select-Object LoginName, HostName, ProgramName, Transport, Sessions)
        if ($ntlmCount -eq 0) { return New-CuBiResult Pass "$total uzak Windows Authentication oturumunun tamamı Kerberos kullanıyor." }
        $text = "$total uzak Windows Authentication oturumunun $ntlmCount adedi (%$percent) NTLM kullanıyor."
        if ($percent -ge 25) { return New-CuBiResult Fail $text $data }
        return New-CuBiResult Warning $text $data
    }
}

Add-CuBiCheck @{
    Id             = 'AUTH-010'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'Orphaned Windows logins'
    Description    = 'Active Directory''de artık bulunmayan Windows kullanıcı ve grupları için tanımlı login''ler. Bu login''ler artık kullanılmaz ama yetkileri tanımlı kalır; yetki gözden geçirmesini zorlaştırır ve gereksiz saldırı yüzeyi oluşturur.'
    Recommendation = 'Listelenen login''lerin AD''de gerçekten silindiğini doğrulayın, sahip olduğu nesne ve veritabanlarını devrettikten sonra login''i kaldırın.'
    Remediation    = 'DROP LOGIN [<DOMAIN\login>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sp-validatelogins-transact-sql'
    Test           = {
        param($c)
        try { $raw = @(Invoke-CuBiQuery -Connection $c.Connection -Query 'EXEC sys.sp_validatelogins;') }
        catch { return New-CuBiResult NotApplicable "sp_validatelogins çalıştırılamadı (sysadmin veya securityadmin gerekir): $(Get-CuBiErrorMessage $_)" }
        $rows = @($raw | ForEach-Object { [pscustomobject]@{ LoginName = $_.'NT Login'; Sid = $_.SID } })
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Tüm Windows login''leri Active Directory''de çözümlenebiliyor.' }
        return New-CuBiResult Warning "$($rows.Count) Windows login'i Active Directory'de bulunamadı." $rows
    }
}

# -------------------------------------------------------------- Authorization

Add-CuBiCheck @{
    Id             = 'PRIV-001'
    Category       = 'Authorization'
    Severity       = 'High'
    Title          = 'sysadmin role members'
    Description    = 'sysadmin rolü instance üzerinde sınırsız yetki verir. Üye sayısı mümkün olduğunca az tutulmalı ve düzenli olarak gözden geçirilmelidir.'
    Recommendation = 'Least privilege prensibini uygulayın. Uygulama login''lerine sysadmin yetkisi vermeyin, yetkiyi ihtiyaca göre daha dar rollerle tanımlayın.'
    Remediation    = "ALTER SERVER ROLE [sysadmin] DROP MEMBER [<login_adi>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/server-level-roles'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT m.name AS LoginName, m.type_desc AS LoginType, m.is_disabled AS IsDisabled, m.create_date AS CreateDate
FROM sys.server_role_members AS rm
JOIN sys.server_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals AS m ON m.principal_id = rm.member_principal_id
WHERE r.name = N'sysadmin' AND m.name NOT LIKE N'##%' AND m.name NOT LIKE N'NT SERVICE\%'
ORDER BY m.name;
'@)
        if ($c.Platform -eq 'AwsRds') { $rows = @($rows | Where-Object { $_.LoginName -ne 'rdsa' }) }
        $enabled = @($rows | Where-Object { -not [bool]$_.IsDisabled })
        if ($enabled.Count -gt 3) { return New-CuBiResult Warning "$($enabled.Count) etkin sysadmin üyesi var. Her birinin gerekliliğini doğrulayın." $rows }
        $note = ''
        if ($c.Platform -eq 'AwsRds') { $note = ' (AWS tarafından yönetilen rdsa hesabı hariç)' }
        return New-CuBiResult Info "$($enabled.Count) etkin sysadmin üyesi var$note." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-002'
    Category       = 'Authorization'
    Severity       = 'High'
    Title          = 'High-impact server permissions'
    Description    = 'CONTROL SERVER, ALTER ANY LOGIN, ALTER ANY SERVER ROLE ve IMPERSONATE ANY LOGIN gibi izinler sysadmin''e eşdeğer veya ona yükselmeye imkan veren yetkilerdir ve rol üyeliği listelerinde görünmez.'
    Recommendation = 'Bu izinlerin kimde olduğunu doğrulayın, gereksiz olanları REVOKE edin.'
    Remediation    = 'REVOKE CONTROL SERVER FROM [<login_adi>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/permissions-database-engine'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT pr.name AS Grantee, pr.type_desc AS GranteeType, pe.permission_name AS Permission, pe.state_desc AS State
FROM sys.server_permissions AS pe
JOIN sys.server_principals AS pr ON pr.principal_id = pe.grantee_principal_id
WHERE pe.class = 100
  AND pe.permission_name IN (N'CONTROL SERVER', N'ALTER ANY LOGIN', N'ALTER ANY SERVER ROLE', N'IMPERSONATE ANY LOGIN', N'ALTER ANY CREDENTIAL', N'ALTER SETTINGS')
  AND pe.state IN ('G', 'W')
  AND pr.name NOT LIKE N'##%' AND pr.name NOT LIKE N'NT SERVICE\%'
ORDER BY pr.name, pe.permission_name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Doğrudan verilmiş yüksek etkili server izni bulunmadı.' }
        return New-CuBiResult Warning "$($rows.Count) adet yüksek etkili server izni doğrudan verilmiş." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-003'
    Category       = 'Authorization'
    Severity       = 'Medium'
    Title          = 'public server role permissions'
    Description    = 'Her login public server rolünün üyesidir. public rolüne verilen her ek izin, instance üzerindeki tüm login''lere verilmiş olur.'
    Recommendation = 'public rolünde yalnızca varsayılan izinler (VIEW ANY DATABASE ve varsayılan endpoint''ler üzerinde CONNECT) kalmalıdır.'
    Remediation    = 'REVOKE <izin> FROM [public];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/server-level-roles'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT pe.class_desc AS Class, pe.permission_name AS Permission, pe.state_desc AS State,
       CASE pe.class WHEN 105 THEN e.name WHEN 101 THEN sp.name ELSE N'SERVER' END AS Target
FROM sys.server_permissions AS pe
LEFT JOIN sys.endpoints AS e ON pe.class = 105 AND e.endpoint_id = pe.major_id
LEFT JOIN sys.server_principals AS sp ON pe.class = 101 AND sp.principal_id = pe.major_id
WHERE pe.grantee_principal_id = 2
  AND pe.state IN ('G', 'W')
  AND NOT (pe.class = 100 AND pe.permission_name = N'VIEW ANY DATABASE')
  AND NOT (pe.class = 105 AND pe.permission_name = N'CONNECT' AND pe.major_id BETWEEN 2 AND 5);
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'public server rolünde yalnızca varsayılan izinler var.' }
        return New-CuBiResult Fail "public server rolüne $($rows.Count) ek izin verilmiş." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-004'
    Category       = 'Authorization'
    Severity       = 'High'
    Title          = 'IMPERSONATE LOGIN grants'
    Description    = 'Bir login''e başka bir login üzerinde IMPERSONATE izni verilmesi EXECUTE AS LOGIN ile o login''in tüm yetkilerinin kullanılmasını sağlar. Hedef sysadmin ise privilege escalation oluşur.'
    Recommendation = 'IMPERSONATE izinlerini gözden geçirin; özellikle sysadmin login''leri üzerindeki izinleri kaldırın.'
    Remediation    = 'REVOKE IMPERSONATE ON LOGIN::[<hedef_login>] FROM [<login_adi>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/grant-server-principal-permissions-transact-sql'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT grantee.name AS Grantee, target.name AS CanImpersonate, pe.state_desc AS State,
       IS_SRVROLEMEMBER('sysadmin', target.name) AS TargetIsSysadmin
FROM sys.server_permissions AS pe
JOIN sys.server_principals AS grantee ON grantee.principal_id = pe.grantee_principal_id
JOIN sys.server_principals AS target ON target.principal_id = pe.major_id
WHERE pe.class = 101 AND pe.permission_name = N'IMPERSONATE' AND pe.state IN ('G', 'W');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Login seviyesinde IMPERSONATE izni bulunmadı.' }
        if (@($rows | Where-Object { [int]$_.TargetIsSysadmin -eq 1 }).Count -gt 0) {
            return New-CuBiResult Fail 'sysadmin üyesi login''ler üzerinde IMPERSONATE izni var (privilege escalation riski).' $rows
        }
        return New-CuBiResult Warning "$($rows.Count) adet IMPERSONATE LOGIN izni bulundu." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-005'
    Category       = 'Authorization'
    Severity       = 'Low'
    Title          = 'Orphaned database users'
    Description    = 'Login''i silinmiş veya SID''i eşleşmeyen (orphaned) kullanıcılar, aynı ada sahip yeni bir login oluşturulduğunda beklenmeyen erişimlere yol açabilir.'
    Recommendation = 'Orphaned kullanıcıları ya doğru login ile eşleştirin ya da veritabanından kaldırın.'
    Remediation    = "ALTER USER [<kullanici>] WITH LOGIN = [<login>];`n-- veya`nDROP USER [<kullanici>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/sql-server/failover-clusters/troubleshoot-orphaned-users-sql-server'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT DB_NAME() AS DatabaseName, dp.name AS UserName, dp.type_desc AS UserType, dp.create_date AS CreateDate
FROM sys.database_principals AS dp
LEFT JOIN sys.server_principals AS sp ON sp.sid = dp.sid
WHERE sp.sid IS NULL
  AND dp.type IN ('S', 'U', 'G')
  AND dp.authentication_type_desc = N'INSTANCE'
  AND dp.principal_id > 4;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Orphaned kullanıcı bulunmadı.' }
        return New-CuBiResult Warning "$($rows.Count) orphaned kullanıcı bulundu." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-006'
    Category       = 'Authorization'
    Severity       = 'Medium'
    Title          = 'guest user access in user databases'
    Description    = 'guest kullanıcısında CONNECT izni açık olduğunda, veritabanında kullanıcısı olmayan her login bu veritabanına guest olarak bağlanabilir.'
    Recommendation = 'Kullanıcı veritabanlarında guest için CONNECT iznini kaldırın (master, tempdb ve msdb hariç).'
    Remediation    = "USE [<veritabani>];`nREVOKE CONNECT FROM guest;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/policy-based-management/guest-permissions-on-user-databases'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT DB_NAME() AS DatabaseName, pe.permission_name AS Permission, pe.state_desc AS State
FROM sys.database_permissions AS pe
WHERE pe.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'guest')
  AND pe.permission_name = N'CONNECT' AND pe.state IN ('G', 'W');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Kullanıcı veritabanlarında guest erişimi kapalı.' }
        return New-CuBiResult Fail "$($rows.Count) kullanıcı veritabanında guest erişimi açık." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-007'
    Category       = 'Authorization'
    Severity       = 'Info'
    Title          = 'db_owner role members'
    Description    = 'db_owner rolü veritabanı içinde tam yetki verir. Bu liste yetki gözden geçirmesi (access review) için sunulur.'
    Recommendation = 'Uygulama kullanıcılarını db_owner yerine db_datareader, db_datawriter veya amaca özel rollerle yetkilendirin.'
    Remediation    = "ALTER ROLE [db_owner] DROP MEMBER [<kullanici>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/database-level-roles'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT DB_NAME() AS DatabaseName, m.name AS MemberName, m.type_desc AS MemberType
FROM sys.database_role_members AS rm
JOIN sys.database_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.database_principals AS m ON m.principal_id = rm.member_principal_id
WHERE r.name = N'db_owner' AND m.name <> N'dbo';
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Info 'Kullanıcı veritabanlarında dbo dışında db_owner üyesi yok.' }
        return New-CuBiResult Info "$($rows.Count) db_owner üyeliği listelendi." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-008'
    Category       = 'Authorization'
    Severity       = 'High'
    Title          = 'TRUSTWORTHY databases'
    Description    = 'TRUSTWORTHY = ON olan ve sahibi sysadmin olan bir veritabanında db_owner yetkisine sahip bir kullanıcı instance seviyesinde sysadmin yetkisi elde edebilir.'
    Recommendation = 'msdb dışındaki veritabanlarında TRUSTWORTHY kapalı olmalıdır. Gerekiyorsa assembly''leri sertifika ile imzalayın.'
    Remediation    = 'ALTER DATABASE [<veritabani>] SET TRUSTWORTHY OFF;'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/trustworthy-database-property'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, SUSER_SNAME(owner_sid) AS Owner, IS_SRVROLEMEMBER('sysadmin', SUSER_SNAME(owner_sid)) AS OwnerIsSysadmin
FROM sys.databases
WHERE is_trustworthy_on = 1 AND name NOT IN (N'msdb', N'rdsadmin');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'msdb dışında TRUSTWORTHY açık veritabanı yok.' }
        if (@($rows | Where-Object { [int]$_.OwnerIsSysadmin -eq 1 }).Count -gt 0) {
            return New-CuBiResult Fail 'Sahibi sysadmin olan TRUSTWORTHY veritabanı var (privilege escalation riski).' $rows
        }
        return New-CuBiResult Warning "$($rows.Count) veritabanında TRUSTWORTHY açık." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-009'
    Category       = 'Authorization'
    Severity       = 'Low'
    Title          = 'Database ownership'
    Description    = 'Sahibi bulunamayan (silinmiş login) veya kişisel hesaplara ait veritabanları yönetim ve güvenlik açısından sorun yaratabilir.'
    Recommendation = 'Veritabanı sahipliğini sysadmin olmayan, disable edilmiş ve yalnızca bu amaçla kullanılan bir login''e devredin.'
    Remediation    = 'ALTER AUTHORIZATION ON DATABASE::[<veritabani>] TO [<db_owner_login>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/alter-authorization-transact-sql'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, SUSER_SNAME(owner_sid) AS Owner
FROM sys.databases
WHERE database_id > 4 AND source_database_id IS NULL AND name <> N'rdsadmin' AND (SUSER_SNAME(owner_sid) IS NULL);
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Tüm veritabanlarının sahibi geçerli bir login.' }
        return New-CuBiResult Warning "$($rows.Count) veritabanının sahibi geçerli bir login değil." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-011'
    Category       = 'Authorization'
    Severity       = 'High'
    Title          = 'Server roles with direct elevation-of-privilege risk'
    Description    = 'securityadmin üyeleri server seviyesinde izin verebilir ve kendilerini fiilen sysadmin seviyesine yükseltebilir. CONTROL SERVER veya IMPERSONATE ANY LOGIN verilmiş server rollerinin üyeleri de rol listesinde sysadmin olarak görünmeden sysadmin''e eşdeğer yetki taşır.'
    Recommendation = 'securityadmin rolünü sysadmin kadar hassas kabul edin ve üyelerini en aza indirin. Rollere CONTROL SERVER veya IMPERSONATE ANY LOGIN vermek yerine ihtiyaca özel dar izinler kullanın.'
    Remediation    = "ALTER SERVER ROLE [securityadmin] DROP MEMBER [<login_adi>];`nREVOKE CONTROL SERVER FROM [<rol_adi>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/server-level-roles'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT r.name AS RoleName, m.name AS MemberName, m.type_desc AS MemberType, m.is_disabled AS IsDisabled,
       CASE WHEN r.name = N'securityadmin' THEN N'securityadmin üyeliği'
            ELSE N'Role CONTROL SERVER / IMPERSONATE ANY LOGIN verilmiş' END AS Risk
FROM sys.server_role_members AS rm
JOIN sys.server_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals AS m ON m.principal_id = rm.member_principal_id
WHERE (r.name = N'securityadmin'
       OR EXISTS (SELECT 1 FROM sys.server_permissions AS pe
                  WHERE pe.grantee_principal_id = r.principal_id AND pe.class = 100 AND pe.state IN ('G', 'W')
                    AND pe.permission_name IN (N'CONTROL SERVER', N'IMPERSONATE ANY LOGIN')))
  AND m.name NOT LIKE N'##%' AND m.name NOT LIKE N'NT SERVICE\%' AND m.name <> N'rdsa'
ORDER BY r.name, m.name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Doğrudan yetki yükseltme riski taşıyan server rol üyeliği bulunmadı.' }
        $enabled = @($rows | Where-Object { -not [bool]$_.IsDisabled })
        if ($enabled.Count -gt 0) { return New-CuBiResult Fail "$($enabled.Count) etkin login, yetki yükseltme riski taşıyan bir server rolünün üyesi." $rows }
        return New-CuBiResult Warning "$($rows.Count) disable edilmiş login, yetki yükseltme riski taşıyan bir server rolünün üyesi." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-012'
    Category       = 'Authorization'
    Severity       = 'Medium'
    Title          = 'sysadmin members: individual accounts'
    Description    = 'sysadmin rolüne grup yerine tek tek kullanıcı hesaplarının (Windows user veya SQL login) eklenmesi yetki yönetimini zorlaştırır; personel ayrıldığında veya görev değiştiğinde yetki kalıntıları oluşur.'
    Recommendation = 'Yönetici yetkisini kişisel hesaplar yerine amaca özel AD grupları üzerinden verin. Günlük kullanılan hesaplar ile yönetici hesaplarını ayırın. sa (sid 0x01) bu kontrolde değil, AUTH-002''de değerlendirilir.'
    Remediation    = "ALTER SERVER ROLE [sysadmin] ADD MEMBER [<DOMAIN\SQL_Admins>];`nALTER SERVER ROLE [sysadmin] DROP MEMBER [<login_adi>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/securing-sql-server'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT m.name AS LoginName, m.type_desc AS LoginType, m.create_date AS CreateDate
FROM sys.server_role_members AS rm
JOIN sys.server_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals AS m ON m.principal_id = rm.member_principal_id
WHERE r.name = N'sysadmin' AND m.type IN ('S', 'U') AND m.is_disabled = 0 AND m.sid <> 0x01
  AND m.name NOT LIKE N'##%' AND m.name NOT LIKE N'NT SERVICE\%' AND m.name NOT LIKE N'NT AUTHORITY\%' AND m.name <> N'rdsa'
ORDER BY m.name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'sysadmin rolünde kişisel hesap yok; yetki gruplar üzerinden veriliyor.' }
        return New-CuBiResult Warning "sysadmin rolünde $($rows.Count) etkin kişisel hesap (Windows user / SQL login) var." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-013'
    Category       = 'Authorization'
    Severity       = 'Low'
    Title          = 'Powerful server roles: individual accounts'
    Description    = 'serveradmin, setupadmin, processadmin, diskadmin, dbcreator, bulkadmin ve ##MS_DatabaseManager## / ##MS_LoginManager## / ##MS_ServerStateManager## gibi roller instance üzerinde geniş yetki verir. Bu rollerin kişisel hesaplara doğrudan atanması takibi zorlaştırır.'
    Recommendation = 'Bu rollere üyelikleri gözden geçirin, gerekli olanları AD grupları üzerinden verin ve kullanılmayanları kaldırın.'
    Remediation    = 'ALTER SERVER ROLE [<rol_adi>] DROP MEMBER [<login_adi>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/server-level-roles'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT r.name AS RoleName, m.name AS LoginName, m.type_desc AS LoginType, m.is_disabled AS IsDisabled
FROM sys.server_role_members AS rm
JOIN sys.server_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals AS m ON m.principal_id = rm.member_principal_id
WHERE r.name IN (N'serveradmin', N'setupadmin', N'processadmin', N'diskadmin', N'dbcreator', N'bulkadmin',
                 N'##MS_DatabaseManager##', N'##MS_LoginManager##', N'##MS_ServerStateManager##')
  AND m.type IN ('S', 'U')
  AND m.name NOT LIKE N'##%' AND m.name NOT LIKE N'NT SERVICE\%' AND m.name NOT LIKE N'NT AUTHORITY\%' AND m.name <> N'rdsa'
ORDER BY r.name, m.name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Güçlü server rollerinde kişisel hesap yok.' }
        $note = ''
        if ($c.Platform -eq 'AwsRds') { $note = ' Amazon RDS master user''ı bazı rollere AWS tarafından eklenir.' }
        return New-CuBiResult Warning "Güçlü server rollerinde $($rows.Count) kişisel hesap üyeliği var.$note" $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-014'
    Category       = 'Authorization'
    Severity       = 'Low'
    Title          = 'Server permissions granted to logins and roles'
    Description    = 'Server seviyesinde login''lere veya kullanıcı tanımlı rollere doğrudan verilmiş izinler (varsayılan CONNECT SQL hariç). Rol üyeliği listelerinde görünmedikleri için gözden kaçabilirler.'
    Recommendation = 'Her iznin hangi ihtiyaç için verildiğini doğrulayın. İzinleri kişilere değil, amaca özel kullanıcı tanımlı server rollerine verin.'
    Remediation    = 'REVOKE <izin> FROM [<login_adi>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/permissions-database-engine'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT pr.name AS Grantee, pr.type_desc AS GranteeType, pe.permission_name AS Permission, pe.state_desc AS State
FROM sys.server_permissions AS pe
JOIN sys.server_principals AS pr ON pr.principal_id = pe.grantee_principal_id
WHERE pe.class = 100 AND pe.state IN ('G', 'W')
  AND pe.permission_name <> N'CONNECT SQL'
  AND pr.principal_id <> 2
  AND pr.name NOT LIKE N'##%' AND pr.name NOT LIKE N'NT SERVICE\%' AND pr.name NOT LIKE N'NT AUTHORITY\%' AND pr.name <> N'rdsa'
ORDER BY pr.name, pe.permission_name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Login''lere veya rollere doğrudan verilmiş ek server izni yok.' }
        $grantees = @($rows | Select-Object -ExpandProperty Grantee -Unique).Count
        return New-CuBiResult Warning "$grantees principal'a toplam $($rows.Count) server izni doğrudan verilmiş." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-015'
    Category       = 'Authorization'
    Severity       = 'Low'
    Title          = 'Custom server roles without members'
    Description    = 'Üyesi olmayan kullanıcı tanımlı server rolleri genellikle eski yapılandırmalardan kalır. İzin taşıyorlarsa, ileride bir login''in eklenmesiyle fark edilmeden yetki verilmesine yol açabilir.'
    Recommendation = 'Kullanılmayan rolleri ve izinlerini kaldırın.'
    Remediation    = 'DROP SERVER ROLE [<rol_adi>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/drop-server-role-transact-sql'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT r.name AS RoleName, r.create_date AS CreateDate,
       (SELECT COUNT(*) FROM sys.server_permissions AS pe WHERE pe.grantee_principal_id = r.principal_id) AS Permissions
FROM sys.server_principals AS r
WHERE r.type = 'R' AND r.is_fixed_role = 0 AND r.principal_id <> 2 AND r.name NOT LIKE N'##%'
  AND NOT EXISTS (SELECT 1 FROM sys.server_role_members AS rm WHERE rm.role_principal_id = r.principal_id)
ORDER BY r.name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Üyesi olmayan kullanıcı tanımlı server rolü yok.' }
        return New-CuBiResult Warning "$($rows.Count) kullanıcı tanımlı server rolünün üyesi yok." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'PRIV-016'
    Category       = 'Authorization'
    Severity       = 'Low'
    Title          = 'Custom database roles without members'
    Description    = 'Üyesi olmayan kullanıcı tanımlı veritabanı rolleri genellikle eski uygulama sürümlerinden kalır. İzin taşıyorlarsa ileride fark edilmeden yetki verilmesine yol açabilir.'
    Recommendation = 'Kullanılmayan veritabanı rollerini ve izinlerini kaldırın.'
    Remediation    = "USE [<veritabani>];`nDROP ROLE [<rol_adi>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/drop-role-transact-sql'
    Platforms      = @('SqlServer', 'AwsRds', 'AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT DB_NAME() AS DatabaseName, r.name AS RoleName, r.create_date AS CreateDate,
       (SELECT COUNT(*) FROM sys.database_permissions AS pe WHERE pe.grantee_principal_id = r.principal_id) AS Permissions
FROM sys.database_principals AS r
WHERE r.type = 'R' AND r.is_fixed_role = 0 AND r.principal_id > 0
  AND NOT EXISTS (SELECT 1 FROM sys.database_role_members AS rm WHERE rm.role_principal_id = r.principal_id);
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Kullanıcı veritabanlarında üyesi olmayan özel rol yok.' }
        return New-CuBiResult Warning "$($rows.Count) kullanıcı tanımlı veritabanı rolünün üyesi yok." $rows
    }
}

# ----------------------------------------------------- Database Configuration

Add-CuBiCheck @{
    Id             = 'DB-001'
    Category       = 'Database Configuration'
    Severity       = 'Medium'
    Title          = 'Database-level cross database ownership chaining'
    Description    = 'Veritabanı seviyesinde DB_CHAINING açık olduğunda ownership chain veritabanı sınırını aşar; bir veritabanındaki kullanıcı, diğer veritabanındaki nesnelere doğrudan izni olmadan erişebilir.'
    Recommendation = 'master, msdb ve tempdb dışındaki veritabanlarında DB_CHAINING kapalı olmalıdır. Veritabanları arası erişim için module signing kullanın.'
    Remediation    = 'ALTER DATABASE [<veritabani>] SET DB_CHAINING OFF;'
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/cross-db-ownership-chaining-server-configuration-option'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, SUSER_SNAME(owner_sid) AS Owner, is_trustworthy_on AS IsTrustworthy
FROM sys.databases
WHERE is_db_chaining_on = 1 AND name NOT IN (N'master', N'msdb', N'tempdb', N'rdsadmin');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Kullanıcı veritabanlarında DB_CHAINING kapalı.' }
        return New-CuBiResult Fail "$($rows.Count) veritabanında cross database ownership chaining açık." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'DB-002'
    Category       = 'Database Configuration'
    Severity       = 'Low'
    Title          = 'User database owned by sysadmin login'
    Description    = 'Veritabanının sahibi sysadmin ise, veritabanındaki dbo kullanıcısı instance seviyesinde sysadmin login''ine eşlenir. TRUSTWORTHY, DB_CHAINING veya EXECUTE AS ile birleştiğinde db_owner yetkisi olan bir kullanıcı sysadmin yetkisine ulaşabilir.'
    Recommendation = 'Kullanıcı veritabanlarının sahipliğini sysadmin olmayan, disable edilmiş ve yalnızca bu amaçla kullanılan bir login''e devredin.'
    Remediation    = 'ALTER AUTHORIZATION ON DATABASE::[<veritabani>] TO [<db_owner_login>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/trustworthy-database-property'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, SUSER_SNAME(owner_sid) AS Owner, is_trustworthy_on AS IsTrustworthy, is_db_chaining_on AS IsDbChaining
FROM sys.databases
WHERE database_id > 4 AND source_database_id IS NULL AND state_desc = N'ONLINE' AND name <> N'rdsadmin'
  AND IS_SRVROLEMEMBER('sysadmin', SUSER_SNAME(owner_sid)) = 1
ORDER BY name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Sahibi sysadmin olan kullanıcı veritabanı yok.' }
        return New-CuBiResult Warning "$($rows.Count) kullanıcı veritabanının sahibi sysadmin yetkili bir login." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'DB-003'
    Category       = 'Database Configuration'
    Severity       = 'Low'
    Title          = 'User database owned by Windows account'
    Description    = 'Sahibi kişisel bir Windows hesabı olan veritabanları, hesap kapatıldığında veya silindiğinde sahipsiz kalır; bazı işlemler (EXECUTE AS, job, replication) hata vermeye başlar ve sahiplik yetkisi kişiye bağlı kalır.'
    Recommendation = 'Sahipliği kişisel hesaplar yerine, sysadmin olmayan ve disable edilmiş özel bir login''e devredin.'
    Remediation    = 'ALTER AUTHORIZATION ON DATABASE::[<veritabani>] TO [<db_owner_login>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/alter-authorization-transact-sql'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT d.name AS DatabaseName, sp.name AS Owner, sp.is_disabled AS OwnerDisabled
FROM sys.databases AS d
JOIN sys.server_principals AS sp ON sp.sid = d.owner_sid
WHERE d.database_id > 4 AND d.source_database_id IS NULL AND d.name <> N'rdsadmin' AND sp.type = 'U'
ORDER BY d.name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Sahibi kişisel Windows hesabı olan kullanıcı veritabanı yok.' }
        return New-CuBiResult Warning "$($rows.Count) kullanıcı veritabanının sahibi bir Windows kullanıcı hesabı." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'DB-004'
    Category       = 'Database Configuration'
    Severity       = 'Low'
    Title          = 'AUTO_CLOSE enabled'
    Description    = 'AUTO_CLOSE açık veritabanları son kullanıcı çıktığında kapanır ve her bağlantıda yeniden açılır. Contained veritabanlarında her login denemesi veritabanını açtırdığı için parola deneme ve denial-of-service saldırılarını kolaylaştırır; ayrıca performans sorunlarına yol açar.'
    Recommendation = 'Kullanıcı veritabanlarında AUTO_CLOSE kapalı olmalıdır.'
    Remediation    = 'ALTER DATABASE [<veritabani>] SET AUTO_CLOSE OFF;'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/databases/security-best-practices-with-contained-databases'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, containment_desc AS Containment, state_desc AS State
FROM sys.databases
WHERE database_id > 4 AND is_auto_close_on = 1 AND name <> N'rdsadmin'
ORDER BY name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'AUTO_CLOSE açık kullanıcı veritabanı yok.' }
        $contained = @($rows | Where-Object { $_.Containment -ne 'NONE' })
        if ($contained.Count -gt 0) { return New-CuBiResult Fail "$($rows.Count) veritabanında AUTO_CLOSE açık; $($contained.Count) tanesi contained database." $rows }
        return New-CuBiResult Warning "$($rows.Count) veritabanında AUTO_CLOSE açık." $rows
    }
}

# ----------------------------------------------------------------- Encryption

Add-CuBiCheck @{
    Id             = 'ENC-001'
    Category       = 'Encryption'
    Severity       = 'Medium'
    Title          = 'Connection encryption (TLS)'
    Description    = 'Şifresiz bağlantılarda login bilgileri dışındaki tüm sorgu ve veri trafiği ağ üzerinde açık metin olarak taşınır.'
    Recommendation = 'Geçerli bir sertifika ile Force Encryption açın veya istemcilerin Encrypt=True ile bağlanmasını sağlayın.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption'
    Test           = {
        param($c)
        $connections = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT net_transport AS Transport, auth_scheme AS AuthScheme, encrypt_option AS Encrypted, COUNT(*) AS Connections
FROM sys.dm_exec_connections
GROUP BY net_transport, auth_scheme, encrypt_option;
'@)
        $plain = @($connections | Where-Object { $_.Transport -eq 'TCP' -and [string]$_.Encrypted -eq 'FALSE' })
        if ($c.Platform -eq 'AwsRds') {
            if ($plain.Count -gt 0) {
                $total = ($plain | Measure-Object -Property Connections -Sum).Sum
                return New-CuBiResult Fail "$total adet şifresiz TCP bağlantısı var. DB parameter group'ta rds.force_ssl = 1 yapın." $connections
            }
            return New-CuBiResult Pass 'Aktif TCP bağlantılarının tamamı şifreli. rds.force_ssl = 1 olduğunu parameter group''tan doğrulayın.' $connections
        }
        $force = @(Invoke-CuBiQuery -Connection $c.Connection -Query "SELECT CAST(value_data AS nvarchar(50)) AS ForceEncryption FROM sys.dm_server_registry WHERE value_name = N'ForceEncryption';")
        $forceOn = ($force.Count -gt 0 -and [string]$force[0].ForceEncryption -eq '1')
        if ($forceOn) { return New-CuBiResult Pass 'Force Encryption açık.' $connections }
        if ($plain.Count -gt 0) {
            $total = ($plain | Measure-Object -Property Connections -Sum).Sum
            return New-CuBiResult Fail "Force Encryption kapalı ve $total adet şifresiz TCP bağlantısı var." $connections
        }
        return New-CuBiResult Warning 'Force Encryption kapalı. Şu an şifresiz TCP bağlantısı görünmüyor.' $connections
    }
}

Add-CuBiCheck @{
    Id             = 'ENC-002'
    Category       = 'Encryption'
    Severity       = 'Medium'
    Title          = 'Transparent Data Encryption (TDE)'
    Description    = 'TDE; data, log ve backup dosyalarını disk üzerinde şifreler (encryption at rest). Dosyalar veya backup''lar çalınırsa veriler okunamaz.'
    Recommendation = 'Hassas veri içeren veritabanlarında TDE kullanın ve TDE sertifikasını private key ile birlikte yedekleyin.'
    Remediation    = "USE [<veritabani>];`nCREATE DATABASE ENCRYPTION KEY WITH ALGORITHM = AES_256 ENCRYPTION BY SERVER CERTIFICATE [<sertifika>];`nALTER DATABASE [<veritabani>] SET ENCRYPTION ON;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/transparent-data-encryption'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT d.name AS DatabaseName, d.is_encrypted AS IsEncrypted, k.encryption_state AS EncryptionState, k.key_algorithm AS KeyAlgorithm, k.key_length AS KeyLength
FROM sys.databases AS d
LEFT JOIN sys.dm_database_encryption_keys AS k ON k.database_id = d.database_id
WHERE d.database_id > 4 AND d.source_database_id IS NULL AND d.name <> N'rdsadmin';
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult NotApplicable 'Kullanıcı veritabanı yok.' }
        $plain = @($rows | Where-Object { -not [bool]$_.IsEncrypted })
        if ($plain.Count -eq 0) { return New-CuBiResult Pass 'Tüm kullanıcı veritabanları TDE ile şifreli.' $rows }
        return New-CuBiResult Warning "$($plain.Count) / $($rows.Count) kullanıcı veritabanı TDE ile şifrelenmemiş. Hassas veri içerenleri değerlendirin." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'ENC-003'
    Category       = 'Encryption'
    Severity       = 'Medium'
    Title          = 'Certificate expiration'
    Description    = 'master veritabanındaki süresi dolmuş veya 90 gün içinde dolacak sertifikalar (TDE, backup encryption, endpoint sertifikaları) planlı yenileme gerektirir.'
    Recommendation = 'Sertifikaları süreleri dolmadan yenileyin ve private key ile birlikte güvenli bir yere yedekleyin.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/create-certificate-transact-sql'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS CertificateName, subject AS Subject, expiry_date AS ExpiryDate, pvt_key_encryption_type_desc AS PrivateKeyProtection,
       DATEDIFF(DAY, GETUTCDATE(), expiry_date) AS DaysLeft
FROM master.sys.certificates
WHERE name NOT LIKE N'##%' AND expiry_date < DATEADD(DAY, 90, GETUTCDATE());
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass '90 gün içinde süresi dolacak sertifika yok.' }
        return New-CuBiResult Warning "$($rows.Count) sertifikanın süresi dolmuş veya 90 gün içinde dolacak." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'ENC-004'
    Category       = 'Encryption'
    Severity       = 'Medium'
    Title          = 'Weak symmetric key algorithms'
    Description    = 'DES, TRIPLE_DES, RC2 ve RC4 gibi algoritmalar artık güvenli kabul edilmez. SQL Server 2016 öncesinde oluşturulan database master key''ler TRIPLE_DES kullanır.'
    Recommendation = 'Anahtarları AES_256 ile yeniden oluşturun. Database master key için ALTER MASTER KEY REGENERATE kullanılabilir.'
    Remediation    = "ALTER MASTER KEY REGENERATE WITH ENCRYPTION BY PASSWORD = N'<guclu_parola>';"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/encryption/choose-an-encryption-algorithm'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -IncludeSystem -Query @'
SELECT DB_NAME() AS DatabaseName, name AS KeyName, algorithm_desc AS Algorithm, key_length AS KeyLength
FROM sys.symmetric_keys
WHERE algorithm_desc IN (N'DES', N'DESX', N'TRIPLE_DES', N'TRIPLE_DES_3KEY', N'RC2', N'RC4', N'RC4_128');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Zayıf algoritma kullanan symmetric key bulunmadı.' }
        return New-CuBiResult Fail "$($rows.Count) symmetric key zayıf algoritma kullanıyor." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'ENC-005'
    Category       = 'Encryption'
    Severity       = 'Low'
    Title          = 'Backup encryption'
    Description    = 'Şifresiz backup dosyaları başka bir sunucuya restore edilerek tüm verinin okunmasını sağlar. Son 30 günün backup''ları kontrol edilir.'
    Recommendation = 'BACKUP ... WITH ENCRYPTION kullanın veya veritabanlarını TDE ile şifreleyin (TDE veritabanlarının backup''ları zaten şifrelidir).'
    Remediation    = "BACKUP DATABASE [<veritabani>] TO DISK = N'<yol>' WITH ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = [<sertifika>]);"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/backup-restore/backup-encryption'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT b.database_name AS DatabaseName, COUNT(*) AS Backups,
       SUM(CASE WHEN b.key_algorithm IS NULL THEN 0 ELSE 1 END) AS EncryptedBackups,
       MAX(CAST(ISNULL(d.is_encrypted, 0) AS int)) AS TdeEnabled,
       MAX(b.backup_finish_date) AS LastBackup
FROM msdb.dbo.backupset AS b
LEFT JOIN sys.databases AS d ON d.name = b.database_name COLLATE DATABASE_DEFAULT
WHERE b.backup_finish_date > DATEADD(DAY, -30, GETDATE())
GROUP BY b.database_name;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult NotApplicable 'Son 30 günde msdb''de kayıtlı backup yok.' }
        $plain = @($rows | Where-Object { [int]$_.EncryptedBackups -lt [int]$_.Backups -and [int]$_.TdeEnabled -eq 0 })
        if ($plain.Count -eq 0) { return New-CuBiResult Pass 'Son 30 günün backup''ları şifreli (backup encryption veya TDE).' $rows }
        return New-CuBiResult Warning "$($plain.Count) veritabanının şifresiz backup'ı var." $rows
    }
}

# ------------------------------------------------------------------- Auditing

Add-CuBiCheck @{
    Id             = 'AUD-001'
    Category       = 'Auditing'
    Severity       = 'Medium'
    Title          = 'SQL Server Audit'
    Description    = 'SQL Server Audit, güvenlikle ilgili olayların (login, yetki değişikliği, rol üyeliği vb.) kalıcı ve değiştirilmesi zor bir şekilde kaydedilmesini sağlar.'
    Recommendation = 'En az bir server audit tanımlayın, etkinleştirin ve hedefini (file, Security log) merkezi log sistemine (SIEM) aktarın.'
    Remediation    = @'
CREATE SERVER AUDIT [CuBi_Security_Audit] TO FILE (FILEPATH = N'<audit_klasoru>', MAXSIZE = 256 MB, MAX_ROLLOVER_FILES = 20);
ALTER SERVER AUDIT [CuBi_Security_Audit] WITH (STATE = ON);
'@
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/auditing/sql-server-audit-database-engine'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT a.name AS AuditName, a.type_desc AS Target, a.on_failure_desc AS OnFailure, a.is_state_enabled AS IsEnabled,
       s.status_desc AS Status, s.audit_file_path AS FilePath
FROM sys.server_audits AS a
LEFT JOIN sys.dm_server_audit_status AS s ON s.audit_id = a.audit_id;
'@)
        $active = @($rows | Where-Object { [bool]$_.IsEnabled })
        if ($active.Count -gt 0) { return New-CuBiResult Pass "$($active.Count) etkin server audit var." $rows }
        if ($rows.Count -gt 0) { return New-CuBiResult Fail 'Server audit tanımlı fakat hiçbiri etkin değil.' $rows }
        return New-CuBiResult Fail 'Tanımlı server audit yok.'
    }
}

Add-CuBiCheck @{
    Id             = 'AUD-002'
    Category       = 'Auditing'
    Severity       = 'Medium'
    Title          = 'Server audit specification coverage'
    Description    = 'Etkin bir server audit specification''ın temel güvenlik olay gruplarını (başarısız/başarılı login, rol ve yetki değişiklikleri, audit değişiklikleri) kapsayıp kapsamadığı kontrol edilir.'
    Recommendation = 'Eksik audit action group''larını etkin bir server audit specification''a ekleyin.'
    Remediation    = @'
CREATE SERVER AUDIT SPECIFICATION [CuBi_Security_Audit_Spec] FOR SERVER AUDIT [CuBi_Security_Audit]
    ADD (FAILED_LOGIN_GROUP), ADD (SUCCESSFUL_LOGIN_GROUP), ADD (AUDIT_CHANGE_GROUP),
    ADD (SERVER_ROLE_MEMBER_CHANGE_GROUP), ADD (SERVER_PRINCIPAL_CHANGE_GROUP),
    ADD (SERVER_PERMISSION_CHANGE_GROUP), ADD (DATABASE_ROLE_MEMBER_CHANGE_GROUP)
WITH (STATE = ON);
'@
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/auditing/sql-server-audit-action-groups-and-actions'
    Test           = {
        param($c)
        $required = 'FAILED_LOGIN_GROUP', 'SUCCESSFUL_LOGIN_GROUP', 'AUDIT_CHANGE_GROUP', 'SERVER_ROLE_MEMBER_CHANGE_GROUP',
                    'SERVER_PRINCIPAL_CHANGE_GROUP', 'SERVER_PERMISSION_CHANGE_GROUP', 'DATABASE_ROLE_MEMBER_CHANGE_GROUP'
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT s.name AS SpecificationName, a.name AS AuditName, d.audit_action_name AS ActionGroup
FROM sys.server_audit_specifications AS s
JOIN sys.server_audits AS a ON a.audit_guid = s.audit_guid
JOIN sys.server_audit_specification_details AS d ON d.server_specification_id = s.server_specification_id
WHERE s.is_state_enabled = 1 AND a.is_state_enabled = 1;
'@)
        $covered = @($rows | ForEach-Object { [string]$_.ActionGroup })
        $missing = @($required | Where-Object { $covered -notcontains $_ })
        $data = @($required | ForEach-Object { [pscustomobject]@{ ActionGroup = $_; Covered = ($covered -contains $_) } })
        if ($missing.Count -eq 0) { return New-CuBiResult Pass 'Temel güvenlik olay grupları etkin bir audit ile izleniyor.' $data }
        if ($missing.Count -eq $required.Count) { return New-CuBiResult Fail 'Temel güvenlik olay gruplarının hiçbiri izlenmiyor.' $data }
        return New-CuBiResult Warning ("Eksik audit action group'ları: " + ($missing -join ', ')) $data
    }
}

Add-CuBiCheck @{
    Id             = 'AUD-003'
    Category       = 'Auditing'
    Severity       = 'Low'
    Title          = 'Number of error log files'
    Description    = 'Varsayılan olarak yalnızca 6 adet SQL Server error log saklanır. Sık restart veya log cycle yapılan sunucularda olay kayıtları hızla kaybolabilir.'
    Recommendation = 'Error log dosya sayısını en az 12 yapın.'
    Remediation    = "EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'NumErrorLogs', REG_DWORD, 12;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/scm-services-configure-sql-server-error-logs'
    Test           = {
        param($c)
        $row = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
DECLARE @logs int;
EXEC master.dbo.xp_instance_regread N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'NumErrorLogs', @logs OUTPUT;
SELECT ISNULL(@logs, 6) AS NumErrorLogs;
'@)[0]
        if ([int]$row.NumErrorLogs -ge 12) { return New-CuBiResult Pass "Error log sayısı: $($row.NumErrorLogs)" $row }
        return New-CuBiResult Warning "Error log sayısı: $($row.NumErrorLogs) (önerilen: en az 12)" $row
    }
}

# -------------------------------------------------------- Server Configuration

Add-CuBiCheck @{
    Id             = 'SRV-007'
    Category       = 'Server Configuration'
    Severity       = 'Low'
    Title          = 'Pending configuration changes'
    Description    = 'sp_configure ile değiştirilmiş fakat henüz RECONFIGURE veya restart ile devreye alınmamış ayarlar. Çalışan değer ile yapılandırılmış değer farklı olduğunda, bir sonraki RECONFIGURE veya restart sonrası güvenlik ayarları beklenmedik şekilde değişebilir.'
    Recommendation = 'Bekleyen her değişikliğin bilinçli yapıldığını doğrulayın. İstenen değişiklikleri RECONFIGURE (dinamik ayarlar) veya planlı bir restart (statik ayarlar) ile devreye alın, istenmeyenleri geri alın.'
    Remediation    = "EXEC sp_configure '<ayar_adi>', <calisan_deger>;`nRECONFIGURE;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/server-configuration-options-sql-server'
    Test           = {
        param($c)
        $rows = @($c.Configuration | Where-Object { [int]$_.value -ne [int]$_.value_in_use } |
            ForEach-Object { [pscustomobject]@{ Option = $_.name; ConfiguredValue = $_.value; RunningValue = $_.value_in_use } })
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Bekleyen yapılandırma değişikliği yok.' }
        return New-CuBiResult Warning "$($rows.Count) ayarın yapılandırılmış değeri çalışan değerden farklı." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'SRV-001'
    Category       = 'Server Configuration'
    Severity       = 'High'
    Title          = 'SQL Server version support'
    Description    = 'Desteği sona ermiş SQL Server sürümleri güvenlik güncellemesi almaz. Desteklenen sürümlerde de en güncel Cumulative Update (CU) ve güvenlik güncellemeleri uygulanmalıdır.'
    Recommendation = 'Desteklenen bir sürüme yükseltin ve en son CU / GDR güncellemelerini düzenli olarak uygulayın.'
    Reference      = 'https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates'
    Test           = {
        param($c)
        $version = [version][string]$c.Server.ProductVersion
        $names = @{ 9 = 'SQL Server 2005'; 10 = 'SQL Server 2008 / 2008 R2'; 11 = 'SQL Server 2012'; 12 = 'SQL Server 2014'
                    13 = 'SQL Server 2016'; 14 = 'SQL Server 2017'; 15 = 'SQL Server 2019'; 16 = 'SQL Server 2022'; 17 = 'SQL Server 2025' }
        $extendedEnd = @{ 11 = '2022-07-12'; 12 = '2024-07-09'; 13 = '2026-07-14'; 14 = '2027-10-12'; 15 = '2030-01-08'; 16 = '2033-01-11' }
        $product = $names[$version.Major]
        if (-not $product) { $product = "SQL Server (major version $($version.Major))" }
        $level = (@($c.Server.ProductLevel, $c.Server.ProductUpdateLevel) | Where-Object { $_ }) -join ' '
        $endText = $extendedEnd[$version.Major]
        $data = [pscustomobject]@{
            Product            = $product
            ProductVersion     = [string]$c.Server.ProductVersion
            Level              = $level
            Edition            = $c.Server.Edition
            ExtendedSupportEnd = $endText
        }
        if ($version.Major -lt 11) { return New-CuBiResult Fail "$product için Microsoft desteği yıllar önce sona ermiş." $data }
        if ($endText) {
            $end = [datetime]::ParseExact($endText, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
            if ($end -lt (Get-Date)) { return New-CuBiResult Fail "$product extended support $endText tarihinde sona erdi. Güvenlik güncellemesi alınmıyor (ESU hariç)." $data }
            if ($end -lt (Get-Date).AddMonths(12)) { return New-CuBiResult Warning "$product extended support $endText tarihinde sona eriyor. Yükseltme planlayın." $data }
        }
        return New-CuBiResult Pass "$product $level ($($c.Server.ProductVersion)) destekleniyor. En son CU uygulandığını doğrulayın." $data
    }
}

Add-CuBiCheck @{
    Id             = 'SRV-002'
    Category       = 'Server Configuration'
    Severity       = 'Medium'
    Title          = 'Service accounts'
    Description    = 'SQL Server servislerinin LocalSystem gibi yüksek yetkili hesaplarla çalışması, SQL Server ele geçirildiğinde işletim sisteminin de tamamen ele geçirilmesine yol açar.'
    Recommendation = 'Servisler için virtual account (NT SERVICE\...), Managed Service Account (MSA/gMSA) veya düşük yetkili domain hesabı kullanın.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-windows-service-accounts-and-permissions'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query 'SELECT servicename AS ServiceName, service_account AS ServiceAccount, startup_type_desc AS StartupType, status_desc AS Status FROM sys.dm_server_services;')
        if ($rows.Count -eq 0) { return New-CuBiResult NotApplicable 'Servis bilgisi okunamadı.' }
        $system = @($rows | Where-Object { $_.ServiceAccount -in 'LocalSystem', 'NT AUTHORITY\SYSTEM', '.\LocalSystem' })
        $network = @($rows | Where-Object { $_.ServiceAccount -in 'NT AUTHORITY\NETWORK SERVICE', 'NT AUTHORITY\NetworkService' })
        if ($system.Count -gt 0) { return New-CuBiResult Fail "$($system.Count) servis LocalSystem ile çalışıyor." $rows }
        if ($network.Count -gt 0) { return New-CuBiResult Warning "$($network.Count) servis NETWORK SERVICE ile çalışıyor." $rows }
        return New-CuBiResult Pass 'Servis hesapları LocalSystem veya NETWORK SERVICE değil. Domain hesaplarının yetkilerini ayrıca doğrulayın.' $rows
    }
}

Add-CuBiCheck @{
    Id             = 'SRV-003'
    Category       = 'Server Configuration'
    Severity       = 'Low'
    Title          = 'Default TCP port'
    Description    = 'Varsayılan 1433 portu otomatik taramaların ilk hedefidir. Port değiştirmek tek başına bir güvenlik önlemi değildir, ancak gürültü seviyesini azaltır.'
    Recommendation = 'Ortamınızın politikasına göre default instance için farklı bir statik port kullanmayı ve firewall ile erişimi kısıtlamayı değerlendirin.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-a-server-to-listen-on-a-specific-tcp-port'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query 'SELECT DISTINCT local_tcp_port AS TcpPort FROM sys.dm_exec_connections WHERE local_tcp_port IS NOT NULL;')
        if ($rows.Count -eq 0) { return New-CuBiResult NotApplicable 'Aktif TCP bağlantısı yok; port tespit edilemedi.' }
        if (@($rows | Where-Object { [int]$_.TcpPort -eq 1433 }).Count -gt 0) { return New-CuBiResult Warning 'Instance varsayılan 1433 portunu kullanıyor.' $rows }
        return New-CuBiResult Pass ('Kullanılan port: ' + (($rows | ForEach-Object { $_.TcpPort }) -join ', ')) $rows
    }
}

Add-CuBiCheck @{
    Id             = 'SRV-004'
    Category       = 'Server Configuration'
    Severity       = 'Low'
    Title          = 'Sample databases'
    Description    = 'AdventureWorks, Northwind, pubs ve WideWorldImporters gibi örnek veritabanları iyi bilinen nesne ve kullanıcılar içerir ve production sunucularda gereksiz saldırı yüzeyi oluşturur.'
    Recommendation = 'Production sunuculardan örnek veritabanlarını kaldırın.'
    Remediation    = 'DROP DATABASE [<ornek_veritabani>];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/securing-sql-server'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, create_date AS CreateDate
FROM sys.databases
WHERE name LIKE N'AdventureWorks%' OR name LIKE N'WideWorldImporters%' OR name IN (N'Northwind', N'pubs');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Örnek veritabanı bulunmadı.' }
        return New-CuBiResult Warning "$($rows.Count) örnek veritabanı bulundu." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'SRV-005'
    Category       = 'Server Configuration'
    Severity       = 'High'
    Title          = 'Linked server login mappings'
    Description    = 'Tüm login''ler için sabit bir uzak kullanıcı (özellikle sa veya yüksek yetkili hesap) ile eşlenmiş linked server''lar, yetkisi düşük bir kullanıcının uzak sunucuda yüksek yetkiyle işlem yapmasına imkan verir.'
    Recommendation = 'Linked server''larda mümkünse "Be made using the login''s current security context" (self credential / Kerberos delegation) kullanın. Sabit kimlik gerekiyorsa en düşük yetkili hesabı kullanın ve yalnızca belirli login''lere eşleyin.'
    Remediation    = "EXEC sp_droplinkedsrvlogin @rmtsrvname = N'<linked_server>', @locallogin = NULL;"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/linked-servers/create-linked-servers-sql-server-database-engine'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT s.name AS LinkedServer, s.product AS Product, s.provider AS Provider, s.data_source AS DataSource,
       s.is_rpc_out_enabled AS RpcOut, ISNULL(lp.name, N'(tüm loginler)') AS LocalLogin,
       ll.uses_self_credential AS UsesSelfCredential, ll.remote_name AS RemoteLogin
FROM sys.servers AS s
JOIN sys.linked_logins AS ll ON ll.server_id = s.server_id
LEFT JOIN sys.server_principals AS lp ON lp.principal_id = ll.local_principal_id
WHERE s.is_linked = 1;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Linked server login eşlemesi yok.' }
        $risky = @($rows | Where-Object { $_.LocalLogin -eq '(tüm loginler)' -and -not [bool]$_.UsesSelfCredential -and $_.RemoteLogin })
        $sa = @($rows | Where-Object { $_.RemoteLogin -eq 'sa' })
        if ($sa.Count -gt 0 -or $risky.Count -gt 0) {
            return New-CuBiResult Fail "$($risky.Count) linked server tüm login'leri sabit bir uzak hesaba eşliyor; $($sa.Count) eşleme uzak sunucuda sa kullanıyor." $rows
        }
        return New-CuBiResult Info "$($rows.Count) linked server login eşlemesi listelendi." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'SRV-006'
    Category       = 'Server Configuration'
    Severity       = 'Medium'
    Title          = 'Endpoint encryption'
    Description    = 'Database Mirroring / Availability Group ve Service Broker endpoint''lerinde şifrelemenin kapalı olması veya RC4 kullanılması, replikasyon trafiğinin okunmasına veya değiştirilmesine yol açabilir.'
    Recommendation = 'Endpoint''lerde ENCRYPTION = REQUIRED ALGORITHM AES kullanın.'
    Remediation    = 'ALTER ENDPOINT [<endpoint>] FOR DATABASE_MIRRORING (ENCRYPTION = REQUIRED ALGORITHM AES);'
    Reference      = 'https://learn.microsoft.com/en-us/sql/database-engine/database-mirroring/transport-security-database-mirroring-always-on-availability'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS EndpointName, type_desc AS EndpointType, state_desc AS State, encryption_algorithm_desc AS Encryption
FROM sys.database_mirroring_endpoints
UNION ALL
SELECT name, type_desc, state_desc, encryption_algorithm_desc
FROM sys.service_broker_endpoints;
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult NotApplicable 'Database Mirroring / Service Broker endpoint''i yok.' }
        $weak = @($rows | Where-Object { [string]$_.Encryption -like '*NONE*' -or [string]$_.Encryption -like '*RC4*' })
        if ($weak.Count -gt 0) { return New-CuBiResult Fail "$($weak.Count) endpoint şifresiz veya RC4 kullanıyor." $rows }
        return New-CuBiResult Pass 'Tüm endpoint''ler AES ile şifreli.' $rows
    }
}

# ---------------------------------------------------------- Backup & Recovery

Add-CuBiCheck @{
    Id             = 'BAK-001'
    Category       = 'Backup & Recovery'
    Severity       = 'Medium'
    Title          = 'Recent full backups'
    Description    = 'Ransomware ve veri bozulması senaryolarında son savunma hattı güncel backup''lardır. Son 7 gün içinde full backup''ı olmayan veritabanları listelenir.'
    Recommendation = 'Tüm veritabanları için düzenli full backup alın ve restore testleri yapın. Backup''ları farklı bir lokasyonda, değiştirilemez (immutable) depolamada tutun. Availability Group secondary''lerinde veya 3rd party backup araçlarında msdb geçmişi eksik olabilir.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/backup-restore/back-up-and-restore-of-sql-server-databases'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT d.name AS DatabaseName, d.recovery_model_desc AS RecoveryModel, MAX(b.backup_finish_date) AS LastFullBackup
FROM sys.databases AS d
LEFT JOIN msdb.dbo.backupset AS b ON b.database_name COLLATE DATABASE_DEFAULT = d.name COLLATE DATABASE_DEFAULT AND b.type = 'D'
WHERE d.database_id <> 2 AND d.state = 0 AND d.source_database_id IS NULL
GROUP BY d.name, d.recovery_model_desc
HAVING MAX(b.backup_finish_date) IS NULL OR MAX(b.backup_finish_date) < DATEADD(DAY, -7, GETDATE());
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Tüm veritabanlarının son 7 gün içinde full backup''ı var.' }
        return New-CuBiResult Fail "$($rows.Count) veritabanının son 7 gün içinde full backup'ı yok." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'BAK-002'
    Category       = 'Backup & Recovery'
    Severity       = 'Medium'
    Title          = 'Transaction log backups'
    Description    = 'FULL veya BULK_LOGGED recovery model''deki veritabanlarında log backup alınmazsa point-in-time restore yapılamaz ve transaction log sürekli büyür.'
    Recommendation = 'RPO hedefinize uygun aralıklarla log backup alın veya point-in-time restore gerekmiyorsa recovery model''i SIMPLE yapın.'
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/backup-restore/transaction-log-backups-sql-server'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT d.name AS DatabaseName, d.recovery_model_desc AS RecoveryModel, MAX(b.backup_finish_date) AS LastLogBackup
FROM sys.databases AS d
LEFT JOIN msdb.dbo.backupset AS b ON b.database_name COLLATE DATABASE_DEFAULT = d.name COLLATE DATABASE_DEFAULT AND b.type = 'L'
WHERE d.recovery_model_desc IN (N'FULL', N'BULK_LOGGED') AND d.state = 0 AND d.database_id > 3 AND d.source_database_id IS NULL
GROUP BY d.name, d.recovery_model_desc
HAVING MAX(b.backup_finish_date) IS NULL OR MAX(b.backup_finish_date) < DATEADD(HOUR, -24, GETDATE());
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'FULL recovery model''deki veritabanlarının son 24 saatte log backup''ı var.' }
        return New-CuBiResult Warning "$($rows.Count) veritabanının son 24 saatte log backup'ı yok." $rows
    }
}

# ------------------------------------------------- Tüm platformlar (veritabanı)

Add-CuBiCheck @{
    Id             = 'PRIV-010'
    Category       = 'Authorization'
    Severity       = 'Medium'
    Title          = 'public database role permissions'
    Description    = 'Veritabanındaki her kullanıcı public rolünün üyesidir. public rolüne nesne veya veritabanı seviyesinde verilen izinler, veritabanına bağlanabilen herkese verilmiş olur.'
    Recommendation = 'public rolüne verilmiş izinleri kaldırın ve yetkiyi amaca özel rollere verin. sys ve INFORMATION_SCHEMA altındaki varsayılan izinler kontrol dışında tutulur.'
    Remediation    = "USE [<veritabani>];`nREVOKE <izin> ON <nesne> FROM [public];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/authentication-access/database-level-roles'
    Platforms      = @('SqlServer', 'AwsRds', 'AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT DB_NAME() AS DatabaseName, pe.class_desc AS Class, pe.permission_name AS Permission, pe.state_desc AS State,
       CASE WHEN pe.class = 1 THEN OBJECT_SCHEMA_NAME(pe.major_id) + N'.' + OBJECT_NAME(pe.major_id)
            WHEN pe.class = 3 THEN SCHEMA_NAME(pe.major_id)
            ELSE N'DATABASE' END AS Target
FROM sys.database_permissions AS pe
WHERE pe.grantee_principal_id = 0
  AND pe.state IN ('G', 'W')
  AND NOT (pe.class = 0 AND pe.permission_name IN (N'VIEW ANY COLUMN ENCRYPTION KEY DEFINITION', N'VIEW ANY COLUMN MASTER KEY DEFINITION'))
  AND NOT (pe.class = 1 AND OBJECT_SCHEMA_NAME(pe.major_id) IN (N'sys', N'INFORMATION_SCHEMA'))
  AND NOT (pe.class = 3 AND SCHEMA_NAME(pe.major_id) IN (N'sys', N'INFORMATION_SCHEMA'));
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Kullanıcı veritabanlarında public rolüne ek izin verilmemiş.' }
        return New-CuBiResult Warning "public rolüne $($rows.Count) ek izin verilmiş." $rows
    }
}

# ------------------------------------------------------ Azure SQL Database

Add-CuBiCheck @{
    Id             = 'AZ-001'
    Category       = 'Network Security'
    Severity       = 'High'
    Title          = 'Server-level firewall rules'
    Description    = 'Logical server seviyesindeki firewall kuralları, server üzerindeki tüm veritabanlarına erişimi belirler. 0.0.0.0 - 255.255.255.255 gibi geniş aralıklar veritabanlarını internete açar. 0.0.0.0 - 0.0.0.0 kuralı ("Allow Azure services") başka tenant''lardaki Azure kaynakları dahil tüm Azure IP''lerine izin verir.'
    Recommendation = 'Geniş IP aralıklarını kaldırın, mümkünse Private Endpoint kullanın ve Public network access''i kapatın. "Allow Azure services" yerine VNet rule veya Private Endpoint tercih edin.'
    Remediation    = "-- master veritabanında`nEXEC sp_delete_firewall_rule @name = N'<kural_adi>';"
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/firewall-configure'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rules = @(Invoke-CuBiMasterQuery -Context $c -Query 'SELECT name AS RuleName, start_ip_address AS StartIp, end_ip_address AS EndIp, modify_date AS ModifyDate FROM sys.firewall_rules;')
        Test-CuBiFirewallRules -Rules $rules -Scope 'server-level'
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-002'
    Category       = 'Network Security'
    Severity       = 'High'
    Title          = 'Database-level firewall rules'
    Description    = 'Database-level firewall kuralları yalnızca ilgili veritabanına erişim verir ve veritabanı ile birlikte taşınır. Geniş aralıklar veritabanını internete açar.'
    Recommendation = 'Geniş IP aralıklarını kaldırın; erişimi Private Endpoint veya dar IP aralıklarıyla sınırlandırın.'
    Remediation    = "USE [<veritabani>];`nEXEC sp_delete_database_firewall_rule @name = N'<kural_adi>';"
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/firewall-configure'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rules = @(Invoke-CuBiDatabaseQuery -Context $c -Query 'SELECT DB_NAME() AS DatabaseName, name AS RuleName, start_ip_address AS StartIp, end_ip_address AS EndIp, modify_date AS ModifyDate FROM sys.database_firewall_rules;')
        Test-CuBiFirewallRules -Rules $rules -Scope 'database-level'
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-003'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'SQL authentication logins'
    Description    = 'SQL authentication login''leri Microsoft Entra''daki MFA, Conditional Access ve merkezi hesap yönetimi kontrollerinden faydalanamaz.'
    Recommendation = 'Microsoft Entra-only authentication''ı etkinleştirin. SQL login gerekiyorsa sayısını en aza indirin ve server admin parolasını güvenli bir kasada (Key Vault) saklayın.'
    Remediation    = 'az sql server ad-only-auth enable --resource-group <rg> --name <server>'
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/authentication-azure-ad-only-authentication'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiMasterQuery -Context $c -Query "SELECT name AS LoginName, is_disabled AS IsDisabled, create_date AS CreateDate, modify_date AS ModifyDate FROM sys.sql_logins WHERE name NOT LIKE N'##%';")
        $enabled = @($rows | Where-Object { -not [bool]$_.IsDisabled })
        if ($enabled.Count -eq 0) { return New-CuBiResult Pass 'Etkin SQL authentication login''i yok.' $rows }
        if ($enabled.Count -eq 1) { return New-CuBiResult Info 'Yalnızca bir etkin SQL login var (büyük olasılıkla server admin). Entra-only authentication değerlendirilebilir.' $rows }
        return New-CuBiResult Warning "$($enabled.Count) etkin SQL authentication login'i var." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-004'
    Category       = 'Authentication'
    Severity       = 'Medium'
    Title          = 'Contained users with passwords'
    Description    = 'Parolalı contained database kullanıcıları veritabanı içinde kimlik doğrular. Server seviyesindeki politikaların dışında kalır ve Entra güvenlik kontrollerinden faydalanmaz.'
    Recommendation = 'Parolalı contained kullanıcılar yerine Microsoft Entra kullanıcıları veya managed identity kullanın.'
    Remediation    = "CREATE USER [kullanici@contoso.com] FROM EXTERNAL PROVIDER;`nDROP USER [<parolali_kullanici>];"
    Reference      = 'https://learn.microsoft.com/en-us/sql/relational-databases/security/contained-database-users-making-your-database-portable'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query "SELECT DB_NAME() AS DatabaseName, name AS UserName, type_desc AS UserType, create_date AS CreateDate FROM sys.database_principals WHERE type = 'S' AND authentication_type_desc = N'DATABASE';")
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Parolalı contained kullanıcı yok.' }
        return New-CuBiResult Warning "$($rows.Count) parolalı contained kullanıcı var." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-005'
    Category       = 'Authorization'
    Severity       = 'High'
    Title          = 'dbmanager and loginmanager members'
    Description    = 'master veritabanındaki dbmanager rolü veritabanı oluşturma/silme, loginmanager rolü login oluşturma/silme yetkisi verir.'
    Recommendation = 'Bu rollerin üyelerini gözden geçirin, gereksiz üyelikleri kaldırın.'
    Remediation    = "-- master veritabanında`nALTER ROLE [dbmanager] DROP MEMBER [<kullanici>];"
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/logins-create-manage'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiMasterQuery -Context $c -Query @'
SELECT r.name AS RoleName, m.name AS MemberName, m.type_desc AS MemberType
FROM sys.database_role_members AS rm
JOIN sys.database_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.database_principals AS m ON m.principal_id = rm.member_principal_id
WHERE r.name IN (N'dbmanager', N'loginmanager');
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'dbmanager veya loginmanager üyesi yok.' }
        if ($rows.Count -gt 3) { return New-CuBiResult Warning "$($rows.Count) dbmanager / loginmanager üyeliği var." $rows }
        return New-CuBiResult Info "$($rows.Count) dbmanager / loginmanager üyeliği listelendi." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-006'
    Category       = 'Authentication'
    Severity       = 'Info'
    Title          = 'Database principals by authentication type'
    Description    = 'Her veritabanındaki kullanıcıların kimlik doğrulama türlerine göre dağılımı (Microsoft Entra, contained, login tabanlı). Access review için sunulur.'
    Recommendation = 'Mümkün olduğunca Microsoft Entra kullanıcıları ve grupları kullanın.'
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/authentication-aad-overview'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT DB_NAME() AS DatabaseName, type_desc AS PrincipalType, authentication_type_desc AS AuthenticationType, COUNT(*) AS Principals
FROM sys.database_principals
WHERE type IN ('S', 'U', 'G', 'E', 'X') AND principal_id > 4
GROUP BY type_desc, authentication_type_desc;
'@)
        return New-CuBiResult Info "$(@($rows | Measure-Object -Property Principals -Sum).Sum) veritabanı kullanıcısı listelendi." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-007'
    Category       = 'Encryption'
    Severity       = 'Medium'
    Title          = 'Transparent Data Encryption (TDE)'
    Description    = 'Azure SQL Database''de TDE varsayılan olarak açıktır. Kapatılmış veritabanlarının verisi ve backup''ları disk üzerinde şifresiz tutulur.'
    Recommendation = 'TDE''yi tüm veritabanlarında açık tutun. Daha fazla kontrol için customer-managed key (BYOK) değerlendirin.'
    Remediation    = 'ALTER DATABASE [<veritabani>] SET ENCRYPTION ON;'
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/transparent-data-encryption-tde-overview'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiDatabaseQuery -Context $c -Query @'
SELECT d.name AS DatabaseName, d.is_encrypted AS IsEncrypted, k.encryption_state AS EncryptionState, k.key_algorithm AS KeyAlgorithm, k.key_length AS KeyLength
FROM sys.databases AS d
LEFT JOIN sys.dm_database_encryption_keys AS k ON k.database_id = d.database_id
WHERE d.database_id = DB_ID();
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult NotApplicable 'Veritabanı bilgisi okunamadı.' }
        $plain = @($rows | Where-Object { -not [bool]$_.IsEncrypted })
        if ($plain.Count -eq 0) { return New-CuBiResult Pass 'Tüm veritabanlarında TDE açık.' $rows }
        return New-CuBiResult Fail "$($plain.Count) veritabanında TDE kapalı." $rows
    }
}

Add-CuBiCheck @{
    Id             = 'AZ-008'
    Category       = 'Azure Configuration'
    Severity       = 'Info'
    Title          = 'Azure resource settings (manuel doğrulama)'
    Description    = 'Auditing, Microsoft Defender for SQL, Entra-only authentication, Public network access ve Minimum TLS version gibi ayarlar Azure Resource Manager seviyesindedir ve T-SQL ile okunamaz.'
    Recommendation = 'Bu ayarları Azure portal, Azure CLI veya Azure Policy ile doğrulayın. Detay tablosunda önerilen değerler ve kontrol komutları listelenir.'
    Remediation    = @'
az sql server audit-policy show --resource-group <rg> --name <server>
az sql server ad-only-auth get --resource-group <rg> --name <server>
az sql server show --resource-group <rg> --name <server> --query "{publicNetworkAccess:publicNetworkAccess, minimalTlsVersion:minimalTlsVersion}"
az security pricing show --name SqlServers
'@
    Reference      = 'https://learn.microsoft.com/en-us/azure/azure-sql/database/security-best-practice'
    Platforms      = @('AzureSqlDb')
    Test           = {
        param($c)
        $data = @(
            [pscustomobject]@{ Setting = 'Auditing'; Recommended = 'Enabled (Log Analytics / Storage / Event Hub)' }
            [pscustomobject]@{ Setting = 'Microsoft Defender for SQL'; Recommended = 'On' }
            [pscustomobject]@{ Setting = 'Microsoft Entra-only authentication'; Recommended = 'Enabled' }
            [pscustomobject]@{ Setting = 'Public network access'; Recommended = 'Disabled (Private Endpoint)' }
            [pscustomobject]@{ Setting = 'Minimum TLS version'; Recommended = '1.2 veya üzeri' }
            [pscustomobject]@{ Setting = 'TDE protector'; Recommended = 'Customer-managed key (gerekiyorsa)' }
        )
        return New-CuBiResult Info 'Bu ayarlar T-SQL ile okunamaz; Azure tarafında doğrulanmalıdır.' $data
    }
}

# Platform eşlemeleri: RDS'te uygulanamayan kontroller ve tüm platformlarda çalışan veritabanı kontrolleri
$script:RdsNotApplicable = @{
    'CFG-007'  = 'Amazon RDS''te Dedicated Admin Connection AWS tarafından yönetilir.'
    'AUTH-002' = 'Amazon RDS''te sysadmin yetkili yerleşik hesap (rdsa) AWS tarafından yönetilir; master user sysadmin değildir.'
    'AUTH-006' = 'Amazon RDS''te login auditing registry üzerinden yönetilemez. Error log''ları CloudWatch Logs''a aktararak başarısız login denemelerini izleyin.'
    'AUD-003'  = 'Amazon RDS''te error log saklama süresi AWS tarafından yönetilir. Uzun süreli saklama için CloudWatch Logs kullanın.'
    'SRV-002'  = 'Amazon RDS''te servis hesapları AWS tarafından yönetilir.'
    'ENC-005'  = 'Amazon RDS automated backup ve snapshot''ları msdb geçmişinde görünmez. Snapshot şifrelemesini (KMS) AWS console''dan doğrulayın.'
    'BAK-001'  = 'Amazon RDS automated backup ve snapshot''ları msdb geçmişinde görünmez. Backup retention ve snapshot''ları AWS console veya AWS Backup üzerinden doğrulayın.'
    'BAK-002'  = 'Amazon RDS transaction log backup''larını otomatik alır (point-in-time restore). Backup retention süresini AWS console''dan doğrulayın.'
}
foreach ($check in $script:Checks) {
    if ($script:RdsNotApplicable.ContainsKey($check.Id)) { $check.NotApplicableOn['AwsRds'] = $script:RdsNotApplicable[$check.Id] }
    if ($check.Id -in 'PRIV-006', 'PRIV-007', 'ENC-004') { $check.Platforms = @('SqlServer', 'AwsRds', 'AzureSqlDb') }
}

#endregion

#region Değerlendirme

$script:PlatformNames = @{ SqlServer = 'SQL Server'; AwsRds = 'Amazon RDS for SQL Server'; AzureSqlDb = 'Azure SQL Database' }
$script:AuthNames = @{ Windows = 'Windows Authentication'; SqlLogin = 'SQL Server Authentication'; EntraPassword = 'Microsoft Entra Password'; EntraIntegrated = 'Microsoft Entra Integrated'; EntraToken = 'Microsoft Entra (access token)' }

function Get-CuBiContext {
    param($Connection, [string]$Instance)

    $currentDatabase = $Connection.Database
    $server = @(Invoke-CuBiQuery -Connection $Connection -Database $currentDatabase -Query @'
SELECT CAST(SERVERPROPERTY('ServerName') AS nvarchar(256))         AS ServerName,
       CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64))      AS ProductVersion,
       CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(64))        AS ProductLevel,
       CAST(SERVERPROPERTY('ProductUpdateLevel') AS nvarchar(64))  AS ProductUpdateLevel,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128))            AS Edition,
       CAST(SERVERPROPERTY('EngineEdition') AS int)                AS EngineEdition,
       CAST(ISNULL(SERVERPROPERTY('IsIntegratedSecurityOnly'), 0) AS int) AS IsIntegratedSecurityOnly,
       CAST(ISNULL(SERVERPROPERTY('IsClustered'), 0) AS int)       AS IsClustered,
       CAST(ISNULL(SERVERPROPERTY('IsHadrEnabled'), 0) AS int)     AS IsHadrEnabled,
       SUSER_SNAME()                                               AS ConnectedAs,
       CAST(CASE WHEN DB_ID(N'rdsadmin') IS NULL THEN 0 ELSE 1 END AS int) AS HasRdsAdmin;
'@)[0]

    # Yetki bilgisi (Azure SQL Database'de server seviyesindeki fonksiyonlar farklı davranabilir)
    $permissions = [pscustomobject]@{ IsSysadmin = 0; HasControlServer = 0; HasViewServerState = 0 }
    try {
        $permissions = @(Invoke-CuBiQuery -Connection $Connection -Database $currentDatabase -Query @'
SELECT ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) AS IsSysadmin,
       ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER'), 0) AS HasControlServer,
       ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE'), 0) AS HasViewServerState;
'@)[0]
    }
    catch { }
    foreach ($property in $permissions.PSObject.Properties) {
        $server | Add-Member -NotePropertyName $property.Name -NotePropertyValue $property.Value -Force
    }

    $detected = 'SqlServer'
    if ([int]$server.EngineEdition -eq 5) { $detected = 'AzureSqlDb' }
    elseif ([int]$server.HasRdsAdmin -eq 1) { $detected = 'AwsRds' }

    $context = [pscustomobject]@{
        Instance            = $Instance
        Platform            = $detected
        Connection          = $Connection
        HasMaster           = ($currentDatabase -eq 'master')
        Server              = $server
        Configuration       = @()
        Databases           = @()
        AccessibleDatabases = @()
        UserDatabases       = @()
        DatabaseConnections = @{}
        Messages            = New-Object System.Collections.Generic.List[string]
    }

    if ($detected -eq 'AzureSqlDb') {
        if ($context.HasMaster) {
            $context.Databases = @(Invoke-CuBiQuery -Connection $Connection -Query "SELECT name, database_id, state_desc FROM sys.databases WHERE name <> N'master';")
            $names = @($context.Databases | Where-Object { $_.state_desc -eq 'ONLINE' } | ForEach-Object { $_.name })
        }
        else {
            $names = @($currentDatabase)
            $context.Databases = @([pscustomobject]@{ name = $currentDatabase; database_id = 0; state_desc = 'ONLINE' })
        }
        if ($Database.Count -gt 0) { $names = @($names | Where-Object { $Database -contains $_ }) }
        if ($Database.Count -gt 0 -and -not $context.HasMaster) { $names = @($Database) }
        $context.UserDatabases = $names
        $context.AccessibleDatabases = $names
        return $context
    }

    $context.Configuration = @(Invoke-CuBiQuery -Connection $Connection -Query 'SELECT name, CAST(value AS int) AS value, CAST(value_in_use AS int) AS value_in_use FROM sys.configurations;')
    $context.Databases = @(Invoke-CuBiQuery -Connection $Connection -Query "SELECT name, database_id, state_desc, CAST(HAS_DBACCESS(name) AS int) AS has_access FROM sys.databases WHERE source_database_id IS NULL AND name <> N'rdsadmin';")
    $context.AccessibleDatabases = @($context.Databases | Where-Object { $_.state_desc -eq 'ONLINE' -and [int]$_.has_access -eq 1 } | ForEach-Object { $_.name })
    $context.UserDatabases = @($context.Databases | Where-Object { [int]$_.database_id -gt 4 -and $_.state_desc -eq 'ONLINE' -and [int]$_.has_access -eq 1 } | ForEach-Object { $_.name })
    return $context
}

function Invoke-CuBiInstanceAssessment {
    param([string]$Instance)

    Write-Host "[$Instance] Bağlanılıyor..." -ForegroundColor Cyan
    try {
        try { $connection = New-CuBiConnection -Instance $Instance }
        catch {
            # Azure SQL Database'de yalnızca belirli bir veritabanına yetkisi olan kullanıcılar master'a bağlanamaz.
            if ($Database.Count -gt 0) { $connection = New-CuBiConnection -Instance $Instance -Database $Database[0] }
            else { throw }
        }
    }
    catch {
        Write-Warning "[$Instance] Bağlantı kurulamadı: $(Get-CuBiErrorMessage $_)"
        return [pscustomobject]@{ Instance = $Instance; Connected = $false; Error = (Get-CuBiErrorMessage $_); Results = @() }
    }

    $context = $null
    try {
        $context = Get-CuBiContext -Connection $connection -Instance $Instance
        $server = $context.Server
        $platform = $context.Platform

        if ($Platform -ne 'Auto' -and $Platform -ne $platform) {
            Write-Warning "[$Instance] Seçilen platform '$($script:PlatformNames[$Platform])' fakat algılanan platform '$($script:PlatformNames[$platform])'. Algılanan platform kullanılıyor."
        }
        Write-Host "[$Instance] Platform: $($script:PlatformNames[$platform])" -ForegroundColor Cyan
        if ($platform -eq 'SqlServer' -and [int]$server.IsSysadmin -ne 1) {
            Write-Warning "[$Instance] '$($server.ConnectedAs)' sysadmin değil. Bazı kontroller eksik sonuç verebilir."
        }
        if ($platform -eq 'AzureSqlDb' -and -not $context.HasMaster) {
            Write-Warning "[$Instance] master veritabanına erişilemedi; server seviyesindeki kontroller N/A olarak raporlanacak."
        }

        $results = New-Object System.Collections.Generic.List[object]
        $checks = @($script:Checks | Where-Object {
            $id = $_.Id
            ($_.Platforms -contains $platform) -and -not ($ExcludeCheck | Where-Object { $id -like $_ })
        })

        $index = 0
        foreach ($check in $checks) {
            $index++
            Write-Progress -Activity "CuBİ SQL Server Security Assessment - $Instance" -Status "$($check.Id) $($check.Title)" -PercentComplete (100 * $index / $checks.Count)

            $before = $context.Messages.Count
            try {
                if ($check.NotApplicableOn.ContainsKey($platform)) {
                    $result = New-CuBiResult NotApplicable $check.NotApplicableOn[$platform]
                }
                else {
                    $output = @(& $check.Test $context)
                    $result = $output[-1]
                }
                if ($null -eq $result) { throw 'Kontrol sonuç döndürmedi.' }
                $status = [string]$result.Status
                $details = [string]$result.Details
                $data = @($result.Data)
            }
            catch {
                $status = 'Error'
                $details = "Kontrol çalıştırılamadı: $(Get-CuBiErrorMessage $_)"
                $data = @()
                if ($_.Exception.Message -eq 'master veritabanına erişim yok.') {
                    $status = 'NotApplicable'
                    $details = 'master veritabanına erişim olmadığı için kontrol çalıştırılamadı.'
                }
            }
            if ($context.Messages.Count -gt $before) {
                $skipped = @($context.Messages | Select-Object -Skip $before)
                $details += " (Bazı veritabanlarında sorgu çalıştırılamadı: " + ($skipped -join ' | ') + ')'
            }

            $results.Add([pscustomobject]@{
                Id             = $check.Id
                Category       = $check.Category
                Severity       = $check.Severity
                Title          = $check.Title
                Status         = $status
                Details        = $details
                Description    = $check.Description
                Recommendation = $check.Recommendation
                Remediation    = $check.Remediation
                Reference      = $check.Reference
                Data           = $data
            })
        }
        Write-Progress -Activity "CuBİ SQL Server Security Assessment - $Instance" -Completed

        $authMode = 'Mixed Mode'
        if ([int]$server.IsIntegratedSecurityOnly -eq 1) { $authMode = 'Windows Authentication' }
        if ($platform -eq 'AzureSqlDb') { $authMode = $script:AuthNames[(Resolve-CuBiAuthentication -Instance $Instance)] }

        return [pscustomobject]@{
            Instance           = $Instance
            Connected          = $true
            Error              = $null
            Platform           = $platform
            PlatformName       = $script:PlatformNames[$platform]
            ServerName         = $server.ServerName
            ProductVersion     = $server.ProductVersion
            ProductLevel       = (@($server.ProductLevel, $server.ProductUpdateLevel) | Where-Object { $_ }) -join ' '
            Edition            = $server.Edition
            AuthenticationMode = $authMode
            IsClustered        = [bool][int]$server.IsClustered
            IsHadrEnabled      = [bool][int]$server.IsHadrEnabled
            ConnectedAs        = $server.ConnectedAs
            IsSysadmin         = ([int]$server.IsSysadmin -eq 1)
            DatabaseCount      = $context.Databases.Count
            Score              = Get-CuBiScore -Results $results
            Results            = $results.ToArray()
        }
    }
    finally {
        if ($context) { foreach ($extra in $context.DatabaseConnections.Values) { try { $extra.Dispose() } catch { } } }
        $connection.Dispose()
    }
}

#endregion

#region Rapor

$script:HtmlTemplate = @'
<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CuBİ SQL Server Security Assessment</title>
<style>
:root{--bg:#f3f5f9;--card:#fff;--text:#1b2333;--muted:#5f6b7f;--border:#e2e6ee;--accent:#0f5ea8;--head:#1b2a44;
--Fail:#c62828;--Error:#7b3fe4;--Warning:#c76a00;--Info:#2463d6;--Pass:#1c8a4c;--NotApplicable:#8792a6;
--High:#c62828;--Medium:#c76a00;--Low:#2463d6;--SevInfo:#8792a6}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;background:var(--bg);color:var(--text);font-size:14px;line-height:1.5}
header{background:linear-gradient(135deg,#0a2240 0%,#11365f 55%,#165089 100%);color:#fff;padding:24px 32px 22px}
header .wrap{max-width:1320px;margin:0 auto;display:flex;justify-content:space-between;align-items:flex-end;gap:24px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:14px}
.logo{width:46px;height:46px;border-radius:12px;background:rgba(255,255,255,.12);display:grid;place-items:center;font-weight:700;font-size:15px;border:1px solid rgba(255,255,255,.25)}
header h1{margin:0;font-size:22px;font-weight:600}
header .sub{opacity:.78;font-size:13px;margin-top:2px}
.meta{font-size:12.5px;opacity:.85;text-align:right}
main{max-width:1320px;margin:0 auto;padding:22px 32px 40px}
.panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px 22px;margin-top:18px;box-shadow:0 1px 2px rgba(16,24,40,.04)}
.panel-head{display:flex;justify-content:space-between;align-items:baseline;gap:16px;flex-wrap:wrap;margin-bottom:14px}
.panel-head h2{margin:0;font-size:17px;font-weight:600}
.panel-head .note{color:var(--muted);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(230px,100%),1fr));gap:14px}
.tile{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:14px 18px}
.tile .k{font-size:11.5px;letter-spacing:.6px;text-transform:uppercase;color:var(--muted)}
.tile .v{font-size:17px;font-weight:600;margin-top:2px;word-break:break-word}
.tile .s{font-size:12.5px;color:var(--muted);margin-top:2px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(360px,100%),1fr));gap:14px;margin-top:18px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 18px;cursor:pointer;transition:border-color .15s,box-shadow .15s}
.card:hover{border-color:#b9c6da;box-shadow:0 4px 14px rgba(16,24,40,.08)}
.card.selected{border-color:var(--accent);box-shadow:0 0 0 2px rgba(15,94,168,.18)}
.card.down{border-color:#f0c2c2;background:#fff8f8;cursor:default}
.card.down .err{color:var(--Fail);margin-top:6px;font-size:13px}
.card-top{display:flex;gap:16px;align-items:center}
.ring{width:78px;height:78px;border-radius:50%;flex:none;display:grid;place-items:center}
.ring span{width:62px;height:62px;border-radius:50%;background:#fff;display:grid;place-items:center;text-align:center;font-size:19px;font-weight:700;line-height:1.1}
.ring small{display:block;font-size:10px;font-weight:500;color:var(--muted)}
.card h3{margin:0 0 2px;font-size:15.5px;word-break:break-all}
.card .ver{color:var(--muted);font-size:12.5px}
.kv{display:grid;grid-template-columns:auto 1fr;gap:1px 12px;margin-top:10px;font-size:12.5px}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
.outcomes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(150px,100%),1fr));gap:12px}
.oc{border:1px solid var(--border);border-radius:10px;padding:12px 14px;cursor:pointer;background:#fff;text-align:left;font-family:inherit;color:inherit}
.oc:hover{border-color:#b9c6da}
.oc.active{border-color:var(--head);box-shadow:0 0 0 1px var(--head)}
.oc .n{font-size:28px;font-weight:700;margin:6px 0 2px;line-height:1}
.oc .d{font-size:12.5px;color:var(--muted)}
.badge{display:inline-block;font-size:11.5px;font-weight:700;padding:2px 9px;border-radius:5px;text-align:center;color:#fff;letter-spacing:.3px;white-space:nowrap}
.st-Fail{background:var(--Fail)}.st-Error{background:var(--Error)}.st-Warning{background:var(--Warning)}
.st-Info{background:var(--Info)}.st-Pass{background:var(--Pass)}.st-NotApplicable{background:var(--NotApplicable)}
.sv{background:#fff;border:1px solid;font-weight:600}
.sv-High{color:var(--High);border-color:var(--High)}.sv-Medium{color:var(--Medium);border-color:var(--Medium)}
.sv-Low{color:var(--Low);border-color:var(--Low)}.sv-Info{color:var(--SevInfo);border-color:var(--SevInfo)}
.bar{display:flex;height:26px;border-radius:6px;overflow:hidden;margin-top:18px;background:#e8ecf2}
.bar div{display:grid;place-items:center;color:#fff;font-size:12px;font-weight:700;min-width:22px;border-right:2px solid #fff}
.bar div:last-child{border-right:0}
.bar-cap{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;font-size:12.5px;color:var(--muted);margin-top:8px}
.bar-cap b{color:var(--text)}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.filters .lbl{font-size:13px;color:var(--muted);margin-right:4px}
.fbtn{border:1px solid var(--border);background:#fff;border-radius:8px;padding:6px 13px;font-size:13px;cursor:pointer;color:var(--text);font-family:inherit;font-weight:600}
.fbtn:hover{border-color:#9fb0c9}
.fbtn.on{background:var(--head);color:#fff;border-color:var(--head)}
.fbtn[disabled]{opacity:.45;cursor:default}
.row2{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:12px}
select,input[type=search]{border:1px solid var(--border);border-radius:8px;padding:6px 10px;font-size:13px;background:#fff;font-family:inherit;color:var(--text)}
input[type=search]{min-width:240px;flex:1;max-width:380px}
.count{margin-left:auto;font-size:12.5px;color:var(--muted)}
table{border-collapse:collapse;width:100%}
.matrix th,.matrix td{padding:9px 12px;border-bottom:1px solid #edf0f5;text-align:center;font-size:13.5px}
.matrix th{background:var(--head);color:#fff;font-weight:600;font-size:12.5px;letter-spacing:.3px}
.matrix th:first-child,.matrix td:first-child{text-align:left}
.matrix tbody tr:hover{background:#f7f9fc}
.matrix td a{color:var(--text);text-decoration:none;border-bottom:1px dotted #8792a6;font-weight:600;cursor:pointer}
.matrix td a:hover{color:var(--accent);border-bottom-color:var(--accent)}
.matrix .z{color:#b4bccb}.matrix .c-Fail{color:var(--Fail);font-weight:700}.matrix .c-Warning{color:var(--Warning);font-weight:700}
.matrix .c-Error{color:var(--Error);font-weight:700}.matrix .nz{font-weight:600}
.matrix tfoot td{font-weight:700;border-top:2px solid var(--border);border-bottom:0}
.legend{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(250px,100%),1fr));gap:12px 20px;margin-top:16px;padding-top:16px;border-top:1px solid var(--border)}
.legend div{display:flex;gap:10px;align-items:flex-start;font-size:12.5px;color:var(--muted)}
.legend .badge{min-width:76px}
.cat{margin-top:26px}
.cat-head{display:flex;align-items:center;gap:12px;border-bottom:2px solid #dde3ec;padding-bottom:8px;margin-bottom:10px;scroll-margin-top:12px}
.cat-head button{all:unset;cursor:pointer;display:flex;align-items:center;gap:10px;font-size:19px;font-weight:700;color:#1d2b45}
.cat-head button:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.chev{display:inline-block;transition:transform .15s;color:#8792a6;font-size:14px}
.cat.closed .chev{transform:rotate(-90deg)}
.cat.closed .cat-body{display:none}
.cat-counts{display:flex;gap:5px;flex-wrap:wrap}
.cat-counts .badge{font-size:11px;padding:1px 7px}
.top{margin-left:auto;font-size:12.5px;color:var(--muted);text-decoration:none;white-space:nowrap}
.top:hover{color:var(--accent)}
.cat-body{display:flex;flex-direction:column;gap:8px}
details.check{background:var(--card);border:1px solid var(--border);border-left:5px solid var(--NotApplicable);border-radius:8px;box-shadow:0 1px 2px rgba(16,24,40,.04)}
details.check.s-Fail{border-left-color:var(--Fail)}details.check.s-Error{border-left-color:var(--Error)}
details.check.s-Warning{border-left-color:var(--Warning)}details.check.s-Info{border-left-color:var(--Info)}
details.check.s-Pass{border-left-color:var(--Pass)}
summary{list-style:none;cursor:pointer;padding:12px 16px;display:grid;grid-template-columns:82px minmax(0,1fr) auto 76px 92px 18px;gap:14px;align-items:center}
summary::-webkit-details-marker{display:none}
summary .cid{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px;color:#5f6b7f}
summary .ttl{font-weight:600;min-width:0}
summary .ttl .det{display:block;font-weight:400;color:var(--muted);font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
summary .inst{font-size:12px;color:var(--muted);white-space:nowrap;max-width:230px;overflow:hidden;text-overflow:ellipsis}
summary .badge{justify-self:start}
summary .arrow{color:#8792a6;font-size:12px;transition:transform .15s}
details[open] summary .arrow{transform:rotate(180deg)}
.body{padding:4px 18px 18px;border-top:1px solid var(--border)}
.body h4{margin:14px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
.body p{margin:0}
.finding{background:#f7f9fc;border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-top:12px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:20px}
pre{background:#0f1b2d;color:#e3ecfa;border-radius:8px;padding:12px 14px;overflow:auto;font-size:12.5px;margin:0;position:relative;white-space:pre-wrap}
.copy{position:absolute;top:8px;right:8px;font-size:11px;padding:2px 8px;border-radius:5px;border:1px solid #3c4c66;background:#1d2b42;color:#cfe0f7;cursor:pointer}
.tablewrap{overflow:auto;max-height:360px;border:1px solid var(--border);border-radius:8px}
.data th,.data td{padding:6px 10px;border-bottom:1px solid #edf0f5;text-align:left;vertical-align:top;font-size:12.5px}
.data th{background:#f3f6fa;position:sticky;top:0;font-weight:600;color:#3a4760}
a{color:var(--accent)}
.empty{padding:30px;text-align:center;color:var(--muted);background:#fff;border:1px dashed var(--border);border-radius:10px;margin-top:18px}
footer{max-width:1320px;margin:0 auto;padding:0 32px 32px;font-size:12px;color:var(--muted)}
footer .disc{border-top:1px solid var(--border);padding-top:14px}
@media (max-width:860px){summary{grid-template-columns:minmax(0,1fr) 76px 18px}summary .cid,summary .inst,summary .sv{display:none}.cols{grid-template-columns:1fr}main,header{padding-left:16px;padding-right:16px}.matrix th,.matrix td{padding:7px 6px}}
@media print{.filters-panel,.copy,.top{display:none}header,.badge,.bar div,.matrix th{-webkit-print-color-adjust:exact;print-color-adjust:exact}.cat.closed .cat-body{display:flex}details.check{break-inside:avoid}.tablewrap{max-height:none}}
</style>
</head>
<body>
<header id="top"><div class="wrap">
  <div class="brand"><div class="logo">CuBİ</div><div><h1>CuBİ SQL Server Security Assessment</h1><div class="sub">SQL Server güvenlik değerlendirme raporu</div></div></div>
  <div class="meta" id="meta"></div>
</div></header>
<main>
  <div class="tiles" id="tiles"></div>
  <div class="cards" id="cards"></div>

  <section class="panel">
    <div class="panel-head"><h2>Sonuç özeti</h2><span class="note" id="sumNote"></span></div>
    <div class="outcomes" id="outcomes"></div>
    <div class="bar" id="bar"></div>
    <div class="bar-cap"><span>Skora dahil kontrollerin dağılımı, en kötü sonuç başta</span><span id="barText"></span></div>
  </section>

  <section class="panel filters-panel">
    <div class="filters" id="statusFilters"><span class="lbl">Status'a göre filtrele</span></div>
    <div class="row2">
      <select id="fInstance" aria-label="Instance"></select>
      <select id="fSeverity" aria-label="Severity"></select>
      <select id="fCategory" aria-label="Category"></select>
      <input type="search" id="fSearch" placeholder="Ara (Id, başlık, bulgu...)">
      <button class="fbtn" id="expandAll">Tümünü aç</button>
      <button class="fbtn" id="collapseAll">Tümünü kapat</button>
      <span class="count" id="count"></span>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Kategori ve status dağılımı</h2><span class="note">Kategori adına tıklayarak ilgili bölüme gidin</span></div>
    <div style="overflow:auto"><table class="matrix" id="matrix"></table></div>
    <div class="legend" id="legend"></div>
  </section>

  <div id="groups"></div>
</main>
<footer><div class="disc" id="footer"></div></footer>
<script type="application/json" id="cubi-data">__CUBI_DATA__</script>
<script>
(function () {
  'use strict';
  var report = JSON.parse(document.getElementById('cubi-data').textContent);
  function arr(v) { return Array.isArray(v) ? v : (v === null || v === undefined ? [] : [v]); }
  function esc(s) {
    return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function el(id) { return document.getElementById(id); }
  function slug(s) { return 'cat-' + String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-'); }

  var STATUS = ['Fail', 'Warning', 'Error', 'Info', 'Pass', 'NotApplicable'];
  var LABEL = { NotApplicable: 'N/A' };
  var DESC = {
    Fail: 'Net güvenlik riski. Öncelikli aksiyon gerekir.',
    Warning: 'Güvenlikle ilgili bulgu. İncelenmeli, büyük olasılıkla düzeltilmeli.',
    Error: 'Kontrol çalıştırılamadı. Detayda hata mesajı yer alır.',
    Info: 'Bilgi amaçlı liste. Skora dahil değildir.',
    Pass: 'Kontrol beklenen kurala uyuyor.',
    NotApplicable: 'Bu ortamda uygulanamaz veya yetki yetersiz.'
  };
  var SEVERITY = ['High', 'Medium', 'Low', 'Info'];
  var SCORED = ['Fail', 'Warning', 'Pass'];
  function lbl(s) { return LABEL[s] || s; }
  function isScored(r) { return SCORED.indexOf(r.Status) >= 0 && r.Severity !== 'Info'; }

  var instances = arr(report.Instances);
  var rows = [];
  var categories = [];
  instances.forEach(function (inst, i) {
    arr(inst.Results).forEach(function (r) {
      var o = Object.assign({}, r); o._i = i; o._inst = inst.Instance; rows.push(o);
      if (categories.indexOf(r.Category) < 0) categories.push(r.Category);
    });
  });
  var connected = instances.filter(function (x) { return x.Connected; });
  var multi = instances.length > 1;

  var state = { instance: 'all', status: 'all', severity: 'all', category: 'all', q: '' };

  function scope() { return rows.filter(function (r) { return state.instance === 'all' || String(r._i) === state.instance; }); }
  function countBy(list, key) { var m = {}; list.forEach(function (r) { m[r[key]] = (m[r[key]] || 0) + 1; }); return m; }
  function scoreColor(s) { return s >= 80 ? 'var(--Pass)' : (s >= 60 ? 'var(--Warning)' : 'var(--Fail)'); }

  el('meta').innerHTML =
    '<div>Rapor tarihi: <b>' + esc(report.GeneratedAt) + '</b></div>' +
    '<div>Çalıştıran: ' + esc(report.GeneratedBy) + ' @ ' + esc(report.ComputerName) + '</div>' +
    '<div>' + esc(report.Tool) + ' v' + esc(report.Version) + '</div>';
  el('footer').innerHTML = esc(report.Tool) + ' v' + esc(report.Version) +
    ' &middot; <a href="https://bakicubuk.com" target="_blank" rel="noopener">bakicubuk.com</a><br>' +
    'Bu rapor yalnızca read-only sorgularla üretilmiştir ve yüksek seviyeli güvenlik göstergelerini içerir; tam bir security audit veya penetration test yerine geçmez. ' +
    'Önerilen değişiklikleri uygulamadan önce test ortamında doğrulayın.';

  function renderTiles() {
    var list = scope();
    var target = state.instance === 'all' ? instances.map(function (x) { return x.ServerName || x.Instance; }).join(', ') : (instances[+state.instance].ServerName || instances[+state.instance].Instance);
    var platforms = {};
    (state.instance === 'all' ? connected : [instances[+state.instance]]).forEach(function (x) { if (x.PlatformName) platforms[x.PlatformName] = 1; });
    var scored = list.filter(isScored).length;
    var cats = {}; list.forEach(function (r) { cats[r.Category] = 1; });
    el('tiles').innerHTML =
      '<div class="tile"><div class="k">Hedef</div><div class="v">' + esc(target) + '</div><div class="s">' + instances.length + ' instance, ' + connected.length + ' bağlantı başarılı</div></div>' +
      '<div class="tile"><div class="k">Platform</div><div class="v">' + esc(Object.keys(platforms).join(', ') || '-') + '</div></div>' +
      '<div class="tile"><div class="k">Rapor tarihi</div><div class="v">' + esc(report.GeneratedAt) + '</div></div>' +
      '<div class="tile"><div class="k">Kontroller</div><div class="v">' + list.length + '</div><div class="s">' + scored + ' skora dahil &middot; ' + (list.length - scored) + ' bilgi / N/A / Error &middot; ' + Object.keys(cats).length + ' kategori</div></div>';
  }

  function renderCards() {
    el('cards').innerHTML = instances.map(function (inst, i) {
      if (!inst.Connected) {
        return '<div class="card down"><h3>' + esc(inst.Instance) + '</h3><div class="err">Bağlantı / değerlendirme başarısız: ' + esc(inst.Error) + '</div></div>';
      }
      var res = arr(inst.Results);
      var highFails = res.filter(function (r) { return r.Status === 'Fail' && r.Severity === 'High'; }).length;
      var score = (inst.Score === null || inst.Score === undefined) ? null : inst.Score;
      var p = score || 0;
      var sel = state.instance === String(i) ? ' selected' : '';
      var who = esc(inst.ConnectedAs) + (inst.IsSysadmin ? ' (sysadmin)' : '');
      return '<div class="card' + sel + '" data-i="' + i + '" title="Bu instance\'a filtrele">' +
        '<div class="card-top"><div class="ring" style="background:conic-gradient(' + scoreColor(p) + ' ' + (p * 3.6) + 'deg,#e8ecf2 0)"><span><div>' + (score === null ? '-' : score) + '<small>Skor</small></div></span></div>' +
        '<div><h3>' + esc(inst.ServerName || inst.Instance) + '</h3><div class="ver">' + esc(inst.PlatformName) + ' &middot; ' + esc(inst.Edition) + '</div><div class="ver">' + esc(inst.ProductVersion) + ' ' + esc(inst.ProductLevel) + '</div></div></div>' +
        '<dl class="kv"><dt>Bağlantı</dt><dd>' + esc(inst.Instance) + '</dd>' +
        '<dt>Authentication</dt><dd>' + esc(inst.AuthenticationMode) + '</dd>' +
        '<dt>Bağlanan login</dt><dd>' + who + '</dd>' +
        '<dt>Veritabanı sayısı</dt><dd>' + esc(inst.DatabaseCount) + '</dd>' +
        '<dt>High severity Fail</dt><dd><b style="color:' + (highFails ? 'var(--Fail)' : 'var(--Pass)') + '">' + highFails + '</b></dd></dl></div>';
    }).join('');
    Array.prototype.forEach.call(document.querySelectorAll('.card[data-i]'), function (c) {
      c.addEventListener('click', function () {
        var i = c.getAttribute('data-i');
        state.instance = state.instance === i ? 'all' : i;
        el('fInstance').value = state.instance;
        renderAll();
      });
    });
  }

  function renderSummary() {
    var list = scope();
    var st = countBy(list, 'Status');
    var scored = list.filter(isScored);
    var sc = countBy(scored, 'Status');
    el('sumNote').textContent = scored.length + ' kontrol skora dahil. Info, N/A ve Error sonuçları skora dahil değildir.';
    el('outcomes').innerHTML = STATUS.filter(function (s) { return s !== 'Error' || st.Error; }).map(function (s) {
      return '<button class="oc' + (state.status === s ? ' active' : '') + '" data-s="' + s + '"><span class="badge st-' + s + '">' + esc(lbl(s)).toUpperCase() + '</span>' +
        '<div class="n">' + (st[s] || 0) + '</div><div class="d">' + esc(DESC[s]) + '</div></button>';
    }).join('');
    Array.prototype.forEach.call(document.querySelectorAll('.oc'), function (b) {
      b.addEventListener('click', function () { setStatus(state.status === b.getAttribute('data-s') ? 'all' : b.getAttribute('data-s')); });
    });
    var total = scored.length || 1;
    el('bar').innerHTML = SCORED.filter(function (s) { return sc[s]; }).map(function (s) {
      return '<div class="st-' + s + '" style="flex:' + sc[s] + ' 1 0" title="' + lbl(s) + ': ' + sc[s] + '">' + sc[s] + '</div>';
    }).join('');
    var action = (sc.Fail || 0) + (sc.Warning || 0);
    el('barText').innerHTML = '<b>' + action + ' / ' + scored.length + '</b> kontrol aksiyon gerektiriyor (' + (sc.Fail || 0) + ' Fail, ' + (sc.Warning || 0) + ' Warning)';
  }

  function renderStatusFilters() {
    var list = scope();
    var st = countBy(list, 'Status');
    var box = el('statusFilters');
    box.innerHTML = '<span class="lbl">Status\'a göre filtrele</span>' +
      '<button class="fbtn' + (state.status === 'all' ? ' on' : '') + '" data-s="all">Tümü (' + list.length + ')</button>' +
      STATUS.map(function (s) {
        var n = st[s] || 0;
        return '<button class="fbtn' + (state.status === s ? ' on' : '') + '" data-s="' + s + '"' + (n ? '' : ' disabled') + '>' + esc(lbl(s)) + ' (' + n + ')</button>';
      }).join('');
    Array.prototype.forEach.call(box.querySelectorAll('.fbtn'), function (b) {
      b.addEventListener('click', function () { setStatus(b.getAttribute('data-s')); });
    });
  }

  function renderMatrix() {
    var list = scope();
    var head = '<thead><tr><th>Category</th>' + STATUS.map(function (s) { return '<th>' + esc(lbl(s)).toUpperCase() + '</th>'; }).join('') + '<th>TOPLAM</th></tr></thead>';
    var totals = {};
    var body = categories.map(function (cat) {
      var items = list.filter(function (r) { return r.Category === cat; });
      if (!items.length) return '';
      var c = countBy(items, 'Status');
      return '<tr><td><a data-cat="' + esc(cat) + '">' + esc(cat) + '</a></td>' + STATUS.map(function (s) {
        var n = c[s] || 0; totals[s] = (totals[s] || 0) + n;
        var cls = n === 0 ? 'z' : ((s === 'Fail' || s === 'Warning' || s === 'Error') ? 'c-' + s : 'nz');
        return '<td class="' + cls + '">' + n + '</td>';
      }).join('') + '<td>' + items.length + '</td></tr>';
    }).join('');
    var foot = '<tfoot><tr><td>Toplam</td>' + STATUS.map(function (s) { return '<td>' + (totals[s] || 0) + '</td>'; }).join('') + '<td>' + list.length + '</td></tr></tfoot>';
    el('matrix').innerHTML = head + '<tbody>' + body + '</tbody>' + foot;
    Array.prototype.forEach.call(el('matrix').querySelectorAll('a[data-cat]'), function (a) {
      a.addEventListener('click', function () {
        var sec = el(slug(a.getAttribute('data-cat')));
        if (!sec) { state.category = 'all'; state.status = 'all'; state.severity = 'all'; state.q = ''; syncControls(); renderAll(); sec = el(slug(a.getAttribute('data-cat'))); }
        if (sec) { sec.classList.remove('closed'); sec.scrollIntoView(); }
      });
    });
  }

  function renderLegend() {
    el('legend').innerHTML = STATUS.map(function (s) {
      return '<div><span class="badge st-' + s + '">' + esc(lbl(s)).toUpperCase() + '</span><span>' + esc(DESC[s]) + '</span></div>';
    }).join('');
  }

  function dataTable(data) {
    data = arr(data);
    if (!data.length) return '';
    var cols = [];
    data.forEach(function (r) { Object.keys(r || {}).forEach(function (k) { if (cols.indexOf(k) < 0) cols.push(k); }); });
    var fmt = function (v) { if (v === true) return 'True'; if (v === false) return 'False'; return esc(v); };
    return '<h4>Detay (' + data.length + ')</h4><div class="tablewrap"><table class="data"><thead><tr>' +
      cols.map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead><tbody>' +
      data.map(function (r) { return '<tr>' + cols.map(function (c) { return '<td>' + fmt(r[c]) + '</td>'; }).join('') + '</tr>'; }).join('') +
      '</tbody></table></div>';
  }
  function safeUrl(u) { return /^https?:\/\//i.test(u || '') ? u : null; }

  function filtered() {
    var q = state.q.trim().toLocaleLowerCase('tr');
    return scope().filter(function (r) {
      if (state.status !== 'all' && r.Status !== state.status) return false;
      if (state.severity !== 'all' && r.Severity !== state.severity) return false;
      if (state.category !== 'all' && r.Category !== state.category) return false;
      if (q) {
        var hay = [r.Id, r.Title, r.Category, r.Details, r.Description, r.Recommendation, r._inst].join(' ').toLocaleLowerCase('tr');
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    });
  }

  function checkHtml(r) {
    var ref = safeUrl(r.Reference);
    return '<details class="check s-' + esc(r.Status) + '"><summary>' +
      '<span class="cid">' + esc(r.Id) + '</span>' +
      '<span class="ttl">' + esc(r.Title) + '<span class="det">' + esc(r.Details) + '</span></span>' +
      '<span class="inst">' + (multi ? esc(r._inst) : '') + '</span>' +
      '<span class="badge sv sv-' + esc(r.Severity) + '">' + esc(r.Severity) + '</span>' +
      '<span class="badge st-' + esc(r.Status) + '">' + esc(lbl(r.Status)).toUpperCase() + '</span>' +
      '<span class="arrow">&#9660;</span>' +
      '</summary><div class="body">' +
      '<div class="finding"><h4 style="margin-top:0">Bulgu</h4><p>' + esc(r.Details) + '</p></div>' +
      '<div class="cols"><div><h4>Açıklama</h4><p>' + esc(r.Description) + '</p></div>' +
      '<div><h4>Öneri</h4><p>' + esc(r.Recommendation) + '</p></div></div>' +
      (r.Remediation ? '<h4>Örnek komut</h4><pre><button class="copy">Kopyala</button><code>' + esc(r.Remediation) + '</code></pre>' : '') +
      dataTable(r.Data) +
      (ref ? '<h4>Referans</h4><p><a href="' + esc(ref) + '" target="_blank" rel="noopener noreferrer">' + esc(ref) + '</a></p>' : '') +
      '</div></details>';
  }

  var closedCats = {};
  function renderGroups() {
    var list = filtered().sort(function (a, b) {
      return (STATUS.indexOf(a.Status) - STATUS.indexOf(b.Status)) ||
             (SEVERITY.indexOf(a.Severity) - SEVERITY.indexOf(b.Severity)) ||
             String(a.Id).localeCompare(String(b.Id)) || (a._i - b._i);
    });
    el('count').textContent = list.length + ' / ' + scope().length + ' kontrol gösteriliyor';
    if (!list.length) { el('groups').innerHTML = '<div class="empty">Filtrelere uyan kontrol yok.</div>'; return; }
    el('groups').innerHTML = categories.map(function (cat) {
      var items = list.filter(function (r) { return r.Category === cat; });
      if (!items.length) return '';
      var c = countBy(items, 'Status');
      var counts = STATUS.filter(function (s) { return c[s]; }).map(function (s) {
        return '<span class="badge st-' + s + '" title="' + lbl(s) + '">' + c[s] + '</span>';
      }).join('');
      return '<section class="cat' + (closedCats[cat] ? ' closed' : '') + '" id="' + slug(cat) + '" data-cat="' + esc(cat) + '">' +
        '<div class="cat-head"><button type="button" aria-expanded="' + (!closedCats[cat]) + '"><span class="chev">&#9660;</span>' + esc(cat) + '</button>' +
        '<span class="cat-counts">' + counts + '</span><a class="top" href="#top">Başa dön &uarr;</a></div>' +
        '<div class="cat-body">' + items.map(checkHtml).join('') + '</div></section>';
    }).join('');

    Array.prototype.forEach.call(document.querySelectorAll('.cat-head button'), function (b) {
      b.addEventListener('click', function () {
        var sec = b.closest('.cat');
        var cat = sec.getAttribute('data-cat');
        sec.classList.toggle('closed');
        closedCats[cat] = sec.classList.contains('closed');
        b.setAttribute('aria-expanded', String(!closedCats[cat]));
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('.copy'), function (b) {
      b.addEventListener('click', function (e) {
        e.preventDefault();
        var code = b.parentNode.querySelector('code').textContent;
        if (navigator.clipboard) {
          navigator.clipboard.writeText(code).then(function () {
            b.textContent = 'Kopyalandı'; setTimeout(function () { b.textContent = 'Kopyala'; }, 1500);
          }, function () {});
        }
      });
    });
  }

  function setStatus(s) { state.status = s; renderSummary(); renderStatusFilters(); renderGroups(); }

  function syncControls() {
    el('fInstance').value = state.instance; el('fSeverity').value = state.severity;
    el('fCategory').value = state.category; el('fSearch').value = state.q;
  }

  function buildControls() {
    var fi = el('fInstance');
    fi.innerHTML = '<option value="all">Tüm instance\'lar</option>' + instances.map(function (inst, i) {
      return inst.Connected ? '<option value="' + i + '">' + esc(inst.Instance) + '</option>' : '';
    }).join('');
    if (!multi) fi.style.display = 'none';
    fi.addEventListener('change', function () { state.instance = fi.value; renderAll(); });

    var fs = el('fSeverity');
    fs.innerHTML = '<option value="all">Tüm severity\'ler</option>' + SEVERITY.map(function (s) { return '<option value="' + s + '">' + s + '</option>'; }).join('');
    fs.addEventListener('change', function () { state.severity = fs.value; renderGroups(); });

    var fc = el('fCategory');
    fc.innerHTML = '<option value="all">Tüm kategoriler</option>' + categories.map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('');
    fc.addEventListener('change', function () { state.category = fc.value; renderGroups(); });

    el('fSearch').addEventListener('input', function (e) { state.q = e.target.value; renderGroups(); });

    el('expandAll').addEventListener('click', function () {
      closedCats = {};
      Array.prototype.forEach.call(document.querySelectorAll('.cat'), function (s) { s.classList.remove('closed'); });
      Array.prototype.forEach.call(document.querySelectorAll('details.check'), function (d) { d.open = true; });
    });
    el('collapseAll').addEventListener('click', function () {
      Array.prototype.forEach.call(document.querySelectorAll('details.check'), function (d) { d.open = false; });
    });
  }

  function renderAll() { renderTiles(); renderCards(); renderSummary(); renderStatusFilters(); renderMatrix(); renderGroups(); }

  window.addEventListener('beforeprint', function () {
    Array.prototype.forEach.call(document.querySelectorAll('details.check'), function (d) { d.open = true; });
  });

  buildControls();
  renderLegend();
  renderAll();
})();
</script>
</body>
</html>
'@

function Export-CuBiReport {
    param($Report, [string]$Directory, [string[]]$Formats)

    $Directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Directory)
    if (-not (Test-Path -LiteralPath $Directory)) { New-Item -ItemType Directory -Path $Directory -Force | Out-Null }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $base = Join-Path -Path $Directory -ChildPath "CuBi-SQL-Assessment_$stamp"
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $files = [ordered]@{}

    if ($Formats -contains 'Json') {
        $path = "$base.json"
        [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $Report -Depth 12), $utf8)
        $files['Json'] = $path
    }

    if ($Formats -contains 'Html') {
        $path = "$base.html"
        $json = (ConvertTo-Json -InputObject $Report -Depth 12 -Compress).Replace('</', '<\/')
        [System.IO.File]::WriteAllText($path, $script:HtmlTemplate.Replace('__CUBI_DATA__', $json), $utf8)
        $files['Html'] = $path
    }

    if ($Formats -contains 'Csv') {
        $path = "$base.csv"
        $flat = foreach ($instance in @($Report.Instances)) {
            if (-not $instance.Connected) {
                [pscustomobject]@{ Instance = $instance.Instance; Platform = ''; Id = ''; Category = ''; Severity = ''; Status = 'Error'; Title = 'Bağlantı'; Details = $instance.Error; Recommendation = ''; Reference = ''; DetailRows = 0 }
                continue
            }
            foreach ($result in @($instance.Results)) {
                [pscustomobject]@{
                    Instance       = $instance.Instance
                    Platform       = $instance.PlatformName
                    Id             = $result.Id
                    Category       = $result.Category
                    Severity       = $result.Severity
                    Status         = $result.Status
                    Title          = $result.Title
                    Details        = $result.Details
                    Recommendation = $result.Recommendation
                    Reference      = $result.Reference
                    DetailRows     = @($result.Data).Count
                }
            }
        }
        $csvParams = @{ LiteralPath = $path; Encoding = 'UTF8'; UseCulture = $true }
        if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams['NoTypeInformation'] = $true }
        $flat | Export-Csv @csvParams
        $files['Csv'] = $path
    }

    return $files
}

function Write-CuBiSummary {
    param($Report)
    foreach ($instance in @($Report.Instances)) {
        Write-Host ''
        if (-not $instance.Connected) {
            Write-Host "  $($instance.Instance): değerlendirilemedi - $($instance.Error)" -ForegroundColor Red
            continue
        }
        $results = @($instance.Results)
        $count = { param($s) @($results | Where-Object { $_.Status -eq $s }).Count }
        $highFails = @($results | Where-Object { $_.Status -eq 'Fail' -and $_.Severity -eq 'High' })
        Write-Host ("  {0}  ({1} {2})" -f $instance.ServerName, $instance.ProductVersion, $instance.Edition) -ForegroundColor White
        Write-Host ("    Skor: {0}   Fail: {1}   Warning: {2}   Pass: {3}   Info: {4}   N/A: {5}   Error: {6}" -f `
            $instance.Score, (& $count 'Fail'), (& $count 'Warning'), (& $count 'Pass'), (& $count 'Info'), (& $count 'NotApplicable'), (& $count 'Error'))
        foreach ($finding in $highFails) {
            Write-Host ("    [High] {0} {1}: {2}" -f $finding.Id, $finding.Title, $finding.Details) -ForegroundColor Red
        }
    }
    Write-Host ''
}

#endregion

#region Bağlantı penceresi (GUI)

function Show-CuBiConnectionDialog {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw 'Grafik arayüz yalnızca Windows üzerinde çalışır. -SqlInstance parametresini kullanın.'
    }
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $navy    = [System.Drawing.Color]::FromArgb(10, 34, 64)
    $accent  = [System.Drawing.Color]::FromArgb(15, 94, 168)
    $muted   = [System.Drawing.Color]::FromArgb(95, 107, 127)
    $okColor = [System.Drawing.Color]::FromArgb(28, 138, 76)
    $wnColor = [System.Drawing.Color]::FromArgb(199, 106, 0)
    $erColor = [System.Drawing.Color]::FromArgb(198, 40, 40)
    $footBg  = [System.Drawing.Color]::FromArgb(243, 245, 249)
    $lineCol = [System.Drawing.Color]::FromArgb(226, 230, 238)
    $font    = New-Object System.Drawing.Font('Segoe UI', 10)
    $small   = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $bold    = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $labelWidth = 150
    $inputWidth = 390

    $authOptions = @{
        SqlServer  = @(
            @{ Text = 'Windows Authentication'; Value = 'Windows' }
            @{ Text = 'SQL Server Authentication'; Value = 'SqlLogin' }
        )
        AwsRds     = @(
            @{ Text = 'SQL Server Authentication'; Value = 'SqlLogin' }
            @{ Text = 'Windows Authentication (AWS Managed AD)'; Value = 'Windows' }
        )
        AzureSqlDb = @(
            @{ Text = 'Microsoft Entra (Az PowerShell token)'; Value = 'EntraToken' }
            @{ Text = 'Microsoft Entra Password'; Value = 'EntraPassword' }
            @{ Text = 'Microsoft Entra Integrated'; Value = 'EntraIntegrated' }
            @{ Text = 'SQL Server Authentication'; Value = 'SqlLogin' }
        )
    }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "$script:ToolName v$script:ToolVersion"
    $form.Font = $font
    $form.BackColor = [System.Drawing.Color]::White
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.ShowIcon = $false
    $form.AutoSize = $true
    $form.AutoSizeMode = 'GrowAndShrink'

    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.ColumnCount = 1
    $root.AutoSize = $true
    $root.Dock = 'Fill'
    $form.Controls.Add($root)

    $newGrid = {
        param([System.Windows.Forms.Padding]$Padding)
        $grid = New-Object System.Windows.Forms.TableLayoutPanel
        $grid.ColumnCount = 3
        $grid.AutoSize = $true
        $grid.Dock = 'Fill'
        $grid.Padding = $Padding
        $grid.Margin = New-Object System.Windows.Forms.Padding(0)
        [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, $labelWidth)))
        [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, $inputWidth)))
        [void]$grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
        $grid | Add-Member -NotePropertyName NextRow -NotePropertyValue 0
        return $grid
    }

    $addRow = {
        param($Grid, [string]$Text, $Control, $Extra)
        $label = New-Object System.Windows.Forms.Label
        $label.Text = $Text
        $label.AutoSize = $true
        $label.ForeColor = $muted
        $label.Anchor = 'Left'
        $label.Margin = New-Object System.Windows.Forms.Padding(0, 6, 10, 6)
        $Grid.Controls.Add($label, 0, $Grid.NextRow)
        $Control.Anchor = 'Left, Right'
        $Control.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 4)
        $Grid.Controls.Add($Control, 1, $Grid.NextRow)
        if ($Extra) {
            $Extra.Margin = New-Object System.Windows.Forms.Padding(8, 3, 0, 3)
            $Grid.Controls.Add($Extra, 2, $Grid.NextRow)
        }
        $Grid.NextRow++
        return $label
    }

    $addHint = {
        param($Grid, [string]$Text)
        $hint = New-Object System.Windows.Forms.Label
        $hint.Text = $Text
        $hint.Font = $small
        $hint.ForeColor = $muted
        $hint.AutoSize = $true
        $hint.MaximumSize = New-Object System.Drawing.Size(($inputWidth + 110), 0)
        $hint.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)
        $Grid.Controls.Add($hint, 1, $Grid.NextRow)
        $Grid.SetColumnSpan($hint, 2)
        $Grid.NextRow++
        return $hint
    }

    # Başlık
    $header = New-Object System.Windows.Forms.TableLayoutPanel
    $header.ColumnCount = 2
    $header.AutoSize = $true
    $header.Dock = 'Fill'
    $header.BackColor = $navy
    $header.Padding = New-Object System.Windows.Forms.Padding(18, 14, 18, 14)
    $header.Margin = New-Object System.Windows.Forms.Padding(0)
    $logo = New-Object System.Windows.Forms.Label
    $logo.Text = 'CuBİ'
    $logo.Font = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
    $logo.ForeColor = [System.Drawing.Color]::White
    $logo.BackColor = [System.Drawing.Color]::FromArgb(36, 62, 98)
    $logo.TextAlign = 'MiddleCenter'
    $logo.Size = New-Object System.Drawing.Size(54, 54)
    $logo.Margin = New-Object System.Windows.Forms.Padding(0, 0, 14, 0)
    $header.Controls.Add($logo, 0, 0)
    $titles = New-Object System.Windows.Forms.FlowLayoutPanel
    $titles.FlowDirection = 'TopDown'
    $titles.AutoSize = $true
    $titles.WrapContents = $false
    $titles.Anchor = 'Left'
    $titles.Margin = New-Object System.Windows.Forms.Padding(0)
    $title = New-Object System.Windows.Forms.Label
    $title.Text = "SQL Server'a bağlan"
    $title.Font = New-Object System.Drawing.Font('Segoe UI', 15, [System.Drawing.FontStyle]::Bold)
    $title.ForeColor = [System.Drawing.Color]::White
    $title.AutoSize = $true
    $subtitle = New-Object System.Windows.Forms.Label
    $subtitle.Text = "$script:ToolName v$script:ToolVersion  ·  read-only güvenlik değerlendirmesi"
    $subtitle.ForeColor = [System.Drawing.Color]::FromArgb(200, 214, 233)
    $subtitle.Font = $small
    $subtitle.AutoSize = $true
    $titles.Controls.AddRange(@($title, $subtitle))
    $header.Controls.Add($titles, 1, 0)
    $root.Controls.Add($header)

    # Ana alanlar
    $body = & $newGrid (New-Object System.Windows.Forms.Padding(18, 14, 18, 4))
    $root.Controls.Add($body)

    $serverBox = New-Object System.Windows.Forms.TextBox
    $serverBox.Text = 'localhost'
    if ($SqlInstance) { $serverBox.Text = ($SqlInstance -join '; ') }
    [void](& $addRow $body 'Server:' $serverBox)
    [void](& $addHint $body 'Birden fazla instance için ; ile ayırın. Örnek: SQL01; SQL02\PROD; myserver.database.windows.net')

    $platformPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $platformPanel.AutoSize = $true
    $platformPanel.WrapContents = $false
    $radios = [ordered]@{}
    foreach ($item in @(@('SqlServer', 'SQL Server'), @('AwsRds', 'AWS RDS'), @('AzureSqlDb', 'Azure SQL Database'))) {
        $radio = New-Object System.Windows.Forms.RadioButton
        $radio.Text = $item[1]
        $radio.Tag = $item[0]
        $radio.AutoSize = $true
        $radio.Margin = New-Object System.Windows.Forms.Padding(0, 3, 14, 3)
        $radios[$item[0]] = $radio
        $platformPanel.Controls.Add($radio)
    }
    [void](& $addRow $body 'Platform:' $platformPanel)

    $authCombo = New-Object System.Windows.Forms.ComboBox
    $authCombo.DropDownStyle = 'DropDownList'
    [void](& $addRow $body 'Authentication:' $authCombo)

    $winUser = New-Object System.Windows.Forms.Label
    $winUser.Text = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $winUser.AutoSize = $true
    $winUserLabel = & $addRow $body 'Windows user:' $winUser

    $userBox = New-Object System.Windows.Forms.TextBox
    if ($Credential) { $userBox.Text = $Credential.UserName }
    [void](& $addRow $body 'Username:' $userBox)

    $passBox = New-Object System.Windows.Forms.TextBox
    $passBox.UseSystemPasswordChar = $true
    [void](& $addRow $body 'Password:' $passBox)

    # Açılır-kapanır bölümler
    $sections = New-Object System.Windows.Forms.FlowLayoutPanel
    $sections.AutoSize = $true
    $sections.WrapContents = $false
    $sections.Dock = 'Fill'
    $sections.Padding = New-Object System.Windows.Forms.Padding(14, 2, 18, 2)
    $sections.Margin = New-Object System.Windows.Forms.Padding(0)
    $root.Controls.Add($sections)

    $newExpander = {
        param([string]$Text)
        $button = New-Object System.Windows.Forms.Button
        $button.Text = "▸  $Text"
        $button.Tag = $Text
        $button.AutoSize = $true
        $button.FlatStyle = 'Flat'
        $button.FlatAppearance.BorderSize = 0
        $button.FlatAppearance.MouseOverBackColor = $footBg
        $button.ForeColor = $accent
        $button.Font = $bold
        $button.TextAlign = 'MiddleLeft'
        $button.Cursor = [System.Windows.Forms.Cursors]::Hand
        $button.Margin = New-Object System.Windows.Forms.Padding(0, 2, 16, 2)
        $sections.Controls.Add($button)
        return $button
    }
    $connExpander = & $newExpander 'Bağlantı ayarları'
    $reportExpander = & $newExpander 'Rapor ayarları'

    # Bağlantı ayarları
    $connPanel = & $newGrid (New-Object System.Windows.Forms.Padding(18, 2, 18, 4))
    $connPanel.Visible = $false
    $root.Controls.Add($connPanel)

    $connOptions = New-Object System.Windows.Forms.FlowLayoutPanel
    $connOptions.AutoSize = $true
    $connOptions.WrapContents = $false
    $chkEncrypt = New-Object System.Windows.Forms.CheckBox
    $chkEncrypt.Text = 'Encrypt connection'
    $chkEncrypt.AutoSize = $true
    $chkEncrypt.Checked = [bool]$Encrypt
    $chkTrust = New-Object System.Windows.Forms.CheckBox
    $chkTrust.Text = 'Trust server certificate'
    $chkTrust.AutoSize = $true
    $chkTrust.Checked = [bool]$TrustServerCertificate
    $connOptions.Controls.AddRange(@($chkEncrypt, $chkTrust))
    [void](& $addRow $connPanel 'TLS:' $connOptions)

    $timeoutBox = New-Object System.Windows.Forms.NumericUpDown
    $timeoutBox.Minimum = 1
    $timeoutBox.Maximum = 300
    $timeoutBox.Value = $ConnectTimeout
    $timeoutBox.Width = 80
    $timeoutBox.Anchor = 'Left'
    [void](& $addRow $connPanel 'Timeout (sn):' $timeoutBox)
    $timeoutBox.Anchor = 'Left'

    $databaseBox = New-Object System.Windows.Forms.TextBox
    $databaseBox.Text = ($Database -join '; ')
    [void](& $addRow $connPanel 'Database:' $databaseBox)
    [void](& $addHint $connPanel 'Yalnızca Azure SQL Database için. Boş bırakılırsa erişilebilen tüm veritabanları değerlendirilir.')

    # Rapor ayarları
    $reportPanel = & $newGrid (New-Object System.Windows.Forms.Padding(18, 2, 18, 4))
    $reportPanel.Visible = $false
    $root.Controls.Add($reportPanel)

    $outBox = New-Object System.Windows.Forms.TextBox
    $outBox.Text = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $browse = New-Object System.Windows.Forms.Button
    $browse.Text = 'Gözat...'
    $browse.AutoSize = $true
    [void](& $addRow $reportPanel 'Çıktı klasörü:' $outBox $browse)
    [void](& $addHint $reportPanel 'Klasör yoksa oluşturulur.')

    $formatPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $formatPanel.AutoSize = $true
    $formatPanel.WrapContents = $false
    $chkHtml = New-Object System.Windows.Forms.CheckBox
    $chkHtml.Text = 'HTML'; $chkHtml.AutoSize = $true; $chkHtml.Checked = ($Format -contains 'Html')
    $chkJson = New-Object System.Windows.Forms.CheckBox
    $chkJson.Text = 'JSON'; $chkJson.AutoSize = $true; $chkJson.Checked = ($Format -contains 'Json')
    $chkCsv = New-Object System.Windows.Forms.CheckBox
    $chkCsv.Text = 'CSV'; $chkCsv.AutoSize = $true; $chkCsv.Checked = ($Format -contains 'Csv')
    $formatPanel.Controls.AddRange(@($chkHtml, $chkJson, $chkCsv))
    [void](& $addRow $reportPanel 'Format:' $formatPanel)

    $chkOpen = New-Object System.Windows.Forms.CheckBox
    $chkOpen.Text = 'Değerlendirme bitince HTML raporunu aç'
    $chkOpen.AutoSize = $true
    $chkOpen.Checked = -not $NoOpen
    [void](& $addRow $reportPanel 'Açılış:' $chkOpen)

    # Durum satırı
    $statusPanel = New-Object System.Windows.Forms.Panel
    $statusPanel.AutoSize = $true
    $statusPanel.Dock = 'Fill'
    $statusPanel.Padding = New-Object System.Windows.Forms.Padding(18, 6, 18, 10)
    $statusPanel.Margin = New-Object System.Windows.Forms.Padding(0)
    $status = New-Object System.Windows.Forms.Label
    $status.AutoSize = $true
    $status.MaximumSize = New-Object System.Drawing.Size(($labelWidth + $inputWidth + 110), 0)
    $status.ForeColor = $muted
    $status.Text = 'Script yalnızca read-only sorgular çalıştırır. En doğru sonuç için sysadmin yetkisi önerilir.'
    $statusPanel.Controls.Add($status)
    $root.Controls.Add($statusPanel)

    # Butonlar
    $footer = New-Object System.Windows.Forms.FlowLayoutPanel
    $footer.FlowDirection = 'RightToLeft'
    $footer.AutoSize = $true
    $footer.Dock = 'Fill'
    $footer.BackColor = $footBg
    $footer.Padding = New-Object System.Windows.Forms.Padding(18, 12, 18, 12)
    $footer.Margin = New-Object System.Windows.Forms.Padding(0)
    $start = New-Object System.Windows.Forms.Button
    $start.Text = 'Değerlendirmeyi başlat'
    $start.AutoSize = $true
    $start.Padding = New-Object System.Windows.Forms.Padding(10, 4, 10, 4)
    $start.BackColor = $accent
    $start.ForeColor = [System.Drawing.Color]::White
    $start.FlatStyle = 'Flat'
    $start.FlatAppearance.BorderSize = 0
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = 'İptal'
    $cancel.AutoSize = $true
    $cancel.Padding = New-Object System.Windows.Forms.Padding(10, 4, 10, 4)
    $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $test = New-Object System.Windows.Forms.Button
    $test.Text = 'Bağlantıyı test et'
    $test.AutoSize = $true
    $test.Padding = New-Object System.Windows.Forms.Padding(10, 4, 10, 4)
    $footer.Controls.AddRange(@($start, $cancel, $test))
    $root.Controls.Add($footer)

    $form.AcceptButton = $start
    $form.CancelButton = $cancel

    # Davranışlar
    $getPlatform = { foreach ($key in $radios.Keys) { if ($radios[$key].Checked) { return $key } }; return 'SqlServer' }
    $getAuth = {
        $selected = & $getPlatform
        if ($authCombo.SelectedIndex -lt 0) { return $authOptions[$selected][0].Value }
        return $authOptions[$selected][$authCombo.SelectedIndex].Value
    }

    $refreshAuthFields = {
        $auth = & $getAuth
        $needsUser = ($auth -in 'SqlLogin', 'EntraPassword')
        $userBox.Enabled = $needsUser
        $passBox.Enabled = $needsUser
        $winUser.Enabled = ($auth -in 'Windows', 'EntraIntegrated')
        $script:dialogAuth = $auth
    }

    $refreshPlatform = {
        $selected = & $getPlatform
        $previous = $script:dialogAuth
        $authCombo.Items.Clear()
        foreach ($option in $authOptions[$selected]) { [void]$authCombo.Items.Add($option.Text) }
        $index = 0
        $values = @($authOptions[$selected] | ForEach-Object { $_.Value })
        $wanted = $previous
        if ($Authentication -ne 'Auto' -and -not $script:dialogInitialized) { $wanted = $Authentication }
        elseif (-not $script:dialogInitialized -and $Credential) { $wanted = 'SqlLogin' }
        if ($values -contains $wanted) { $index = [array]::IndexOf($values, $wanted) }
        $authCombo.SelectedIndex = $index

        $isAzure = ($selected -eq 'AzureSqlDb')
        if ($isAzure) { $chkEncrypt.Checked = $true }
        $chkEncrypt.Enabled = -not $isAzure
        $databaseBox.Enabled = $isAzure
        & $refreshAuthFields
    }

    $initialPlatform = $Platform
    if ($initialPlatform -eq 'Auto') {
        $initialPlatform = 'SqlServer'
        if (Test-CuBiAzureName $serverBox.Text) { $initialPlatform = 'AzureSqlDb' }
        elseif ($serverBox.Text -match '\.rds\.amazonaws\.com') { $initialPlatform = 'AwsRds' }
    }
    $script:dialogInitialized = $false
    $script:dialogAuth = $null
    $radios[$initialPlatform].Checked = $true
    & $refreshPlatform
    $script:dialogInitialized = $true

    foreach ($radio in $radios.Values) {
        $radio.Add_CheckedChanged({ if ($this.Checked) { & $refreshPlatform } })
    }
    $authCombo.Add_SelectedIndexChanged({ & $refreshAuthFields })
    $serverBox.Add_Leave({
        if ((Test-CuBiAzureName $serverBox.Text) -and -not $radios['AzureSqlDb'].Checked) { $radios['AzureSqlDb'].Checked = $true }
        elseif ($serverBox.Text -match '\.rds\.amazonaws\.com' -and -not $radios['AwsRds'].Checked) { $radios['AwsRds'].Checked = $true }
    })

    $toggle = {
        param($Button, $Panel)
        $Panel.Visible = -not $Panel.Visible
        $arrow = '▸'
        if ($Panel.Visible) { $arrow = '▾' }
        $Button.Text = "$arrow  $($Button.Tag)"
    }
    $connExpander.Add_Click({ & $toggle $connExpander $connPanel })
    $reportExpander.Add_Click({ & $toggle $reportExpander $reportPanel })

    $setStatus = {
        param([string]$Text, $Color)
        $status.Text = $Text
        $status.ForeColor = $Color
        $form.Refresh()
    }

    $browse.Add_Click({
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
        $dialog.Description = 'Raporların kaydedileceği klasörü seçin'
        if (Test-Path -LiteralPath $outBox.Text) { $dialog.SelectedPath = $outBox.Text }
        if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) { $outBox.Text = $dialog.SelectedPath }
        $dialog.Dispose()
    })

    # Form değerlerini script parametrelerine aktarır; hata varsa mesaj döndürür.
    $apply = {
        $instances = @($serverBox.Text -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($instances.Count -eq 0) { return 'En az bir server adı girin.' }
        $formats = @()
        if ($chkHtml.Checked) { $formats += 'Html' }
        if ($chkJson.Checked) { $formats += 'Json' }
        if ($chkCsv.Checked) { $formats += 'Csv' }
        if ($formats.Count -eq 0) { return 'En az bir rapor formatı seçin (Rapor ayarları).' }
        if (-not $outBox.Text.Trim()) { return 'Çıktı klasörünü belirtin (Rapor ayarları).' }

        $auth = & $getAuth
        if ($auth -in 'SqlLogin', 'EntraPassword') {
            if (-not $userBox.Text.Trim()) { return 'Seçilen authentication yöntemi için username girin.' }
            $secure = New-Object System.Security.SecureString
            foreach ($character in $passBox.Text.ToCharArray()) { $secure.AppendChar($character) }
            $secure.MakeReadOnly()
            $script:Credential = New-Object System.Management.Automation.PSCredential($userBox.Text.Trim(), $secure)
        }
        else {
            $script:Credential = $null
        }

        $script:SqlInstance = $instances
        $script:Platform = & $getPlatform
        $script:Authentication = $auth
        $script:Database = @($databaseBox.Text -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($script:Platform -ne 'AzureSqlDb') { $script:Database = @() }
        $script:ConnectTimeout = [int]$timeoutBox.Value
        $script:Encrypt = [switch]$chkEncrypt.Checked
        $script:TrustServerCertificate = [switch]$chkTrust.Checked
        $script:OutputPath = $outBox.Text.Trim()
        $script:Format = $formats
        $script:NoOpen = [switch](-not $chkOpen.Checked)
        return $null
    }

    $test.Add_Click({
        $problem = & $apply
        if ($problem) { & $setStatus $problem $erColor; return }

        & $setStatus 'Bağlantı test ediliyor...' $muted
        $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        $lines = @()
        $color = $okColor
        foreach ($instance in $script:SqlInstance) {
            try {
                try { $connection = New-CuBiConnection -Instance $instance }
                catch {
                    if ($script:Database.Count -gt 0) { $connection = New-CuBiConnection -Instance $instance -Database $script:Database[0] }
                    else { throw }
                }
                try {
                    $info = @(Invoke-CuBiQuery -Connection $connection -Database $connection.Database -Query @'
SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)) AS ProductVersion,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) AS Edition,
       CAST(SERVERPROPERTY('EngineEdition') AS int) AS EngineEdition,
       CAST(CASE WHEN DB_ID(N'rdsadmin') IS NULL THEN 0 ELSE 1 END AS int) AS HasRdsAdmin,
       SUSER_SNAME() AS LoginName,
       ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) AS IsSysadmin;
'@)[0]
                }
                finally { $connection.Dispose() }

                $detected = 'SqlServer'
                if ([int]$info.EngineEdition -eq 5) { $detected = 'AzureSqlDb' }
                elseif ([int]$info.HasRdsAdmin -eq 1) { $detected = 'AwsRds' }
                $platformText = $script:PlatformNames[$detected]
                $mismatch = ''
                if ($detected -ne $script:Platform) {
                    $mismatch = " Seçilen platform farklı; algılanan platform kullanılacak."
                    if ($color -ne $erColor) { $color = $wnColor }
                }

                if ($detected -eq 'SqlServer' -and [int]$info.IsSysadmin -ne 1) {
                    $lines += "⚠ ${instance}: $platformText $($info.ProductVersion) - $($info.LoginName) sysadmin değil, bazı kontroller eksik sonuç verebilir.$mismatch"
                    if ($color -ne $erColor) { $color = $wnColor }
                }
                else {
                    $role = ''
                    if ([int]$info.IsSysadmin -eq 1) { $role = ' (sysadmin)' }
                    $lines += "✔ ${instance}: $platformText $($info.ProductVersion), $($info.Edition) - $($info.LoginName)$role$mismatch"
                }
            }
            catch {
                $lines += "✖ ${instance}: $(Get-CuBiErrorMessage $_)"
                $color = $erColor
            }
        }
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
        & $setStatus ($lines -join [Environment]::NewLine) $color
    })

    $start.Add_Click({
        $problem = & $apply
        if ($problem) { & $setStatus $problem $erColor; return }
        $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $form.Close()
    })

    $form.Add_Shown({ $form.Activate(); $serverBox.Focus(); $serverBox.SelectAll() })

    try {
        $dialogResult = $form.ShowDialog()
        return ($dialogResult -eq [System.Windows.Forms.DialogResult]::OK)
    }
    finally {
        $passBox.Text = ''
        $form.Dispose()
    }
}

#endregion

#region Ana akış

if ($PSCmdlet.ParameterSetName -eq 'Assess' -and ($Gui -or -not $SqlInstance)) {
    if (-not (Show-CuBiConnectionDialog)) {
        Write-Host 'Değerlendirme iptal edildi.' -ForegroundColor Yellow
        return
    }
}

if ($PSCmdlet.ParameterSetName -eq 'FromJson') {
    $report = Get-Content -LiteralPath $FromJson -Raw -Encoding UTF8 | ConvertFrom-Json
}
else {
    $instanceResults = foreach ($instance in $SqlInstance) { Invoke-CuBiInstanceAssessment -Instance $instance }
    $report = [pscustomobject]@{
        Tool         = $script:ToolName
        Version      = $script:ToolVersion
        GeneratedAt  = (Get-Date).ToString('yyyy-MM-dd HH:mm')
        GeneratedBy  = "$env:USERDOMAIN\$env:USERNAME"
        ComputerName = $env:COMPUTERNAME
        Instances    = @($instanceResults)
    }
}

Write-Host ''
Write-Host "  $($script:ToolName) v$($script:ToolVersion)" -ForegroundColor Cyan
Write-CuBiSummary -Report $report

$files = Export-CuBiReport -Report $report -Directory $OutputPath -Formats $Format
foreach ($key in $files.Keys) { Write-Host ("  {0,-5} raporu: {1}" -f $key, $files[$key]) -ForegroundColor Green }

if (-not $NoOpen -and $files.Contains('Html')) {
    try { Invoke-Item -LiteralPath $files['Html'] } catch { }
}

#endregion
