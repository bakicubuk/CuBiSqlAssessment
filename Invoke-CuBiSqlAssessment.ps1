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
      - Surface Area Configuration (xp_cmdshell, CLR, OLE Automation ...)
      - Authentication (Mixed Mode, sa, password policy, zayıf parolalar ...)
      - Authorization (sysadmin, CONTROL SERVER, public, guest, TRUSTWORTHY ...)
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

.PARAMETER Credential
    SQL Authentication için kullanıcı bilgisi. Verilmezse Windows Authentication
    (Integrated Security) kullanılır.

.PARAMETER Encrypt
    Bağlantıyı TLS ile şifreler.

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
    .\Invoke-CuBiSqlAssessment.ps1 -FromJson .\CuBi-SQL-Assessment\CuBi-SQL-Assessment_20261203_101500.json

    Kayıtlı JSON sonucundan HTML raporu yeniden üretir.

.NOTES
    Ürün   : CuBİ SQL Server Security Assessment
    Sürüm  : 1.1.0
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
$script:ToolVersion = '1.1.0'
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

function New-CuBiConnection {
    param([string]$Instance)

    $builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $builder['Data Source']            = $Instance
    $builder['Initial Catalog']        = 'master'
    $builder['Application Name']       = 'CuBi SQL Server Security Assessment'
    $builder['Connect Timeout']        = $ConnectTimeout
    $builder['Encrypt']                = [bool]$Encrypt
    $builder['TrustServerCertificate'] = [bool]$TrustServerCertificate

    if ($Credential) {
        $connection = New-Object System.Data.SqlClient.SqlConnection($builder.ConnectionString)
        $password = $Credential.Password.Copy()
        $password.MakeReadOnly()
        $connection.Credential = New-Object System.Data.SqlClient.SqlCredential($Credential.UserName, $password)
    }
    else {
        $builder['Integrated Security'] = $true
        $connection = New-Object System.Data.SqlClient.SqlConnection($builder.ConnectionString)
    }

    $connection.Open()
    return $connection
}

function Invoke-CuBiQuery {
    param(
        [Parameter(Mandatory = $true)]$Connection,
        [Parameter(Mandatory = $true)][string]$Query,
        [string]$Database = 'master'
    )

    if ($Connection.Database -ne $Database) { $Connection.ChangeDatabase($Database) }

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
        try { Invoke-CuBiQuery -Connection $Context.Connection -Query $Query -Database $database }
        catch { [void]$Context.Messages.Add("[$database] $(Get-CuBiErrorMessage $_)") }
    }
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
    $script:Checks.Add([pscustomobject]$Definition)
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
        $enabled = @($rows | Where-Object { -not [bool]$_.IsDisabled })
        if ($enabled.Count -gt 3) { return New-CuBiResult Warning "$($enabled.Count) etkin sysadmin üyesi var. Her birinin gerekliliğini doğrulayın." $rows }
        return New-CuBiResult Info "$($enabled.Count) etkin sysadmin üyesi var." $rows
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
WHERE is_trustworthy_on = 1 AND name <> N'msdb';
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
    Recommendation = 'Veritabanı sahipliğini disable edilmiş özel bir login''e veya sa''ya (disable edilmiş) devredin.'
    Remediation    = 'ALTER AUTHORIZATION ON DATABASE::[<veritabani>] TO [sa];'
    Reference      = 'https://learn.microsoft.com/en-us/sql/t-sql/statements/alter-authorization-transact-sql'
    Test           = {
        param($c)
        $rows = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT name AS DatabaseName, SUSER_SNAME(owner_sid) AS Owner
FROM sys.databases
WHERE database_id > 4 AND source_database_id IS NULL AND (SUSER_SNAME(owner_sid) IS NULL);
'@)
        if ($rows.Count -eq 0) { return New-CuBiResult Pass 'Tüm veritabanlarının sahibi geçerli bir login.' }
        return New-CuBiResult Warning "$($rows.Count) veritabanının sahibi geçerli bir login değil." $rows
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
        $force = @(Invoke-CuBiQuery -Connection $c.Connection -Query "SELECT CAST(value_data AS nvarchar(50)) AS ForceEncryption FROM sys.dm_server_registry WHERE value_name = N'ForceEncryption';")
        $connections = @(Invoke-CuBiQuery -Connection $c.Connection -Query @'
SELECT net_transport AS Transport, auth_scheme AS AuthScheme, encrypt_option AS Encrypted, COUNT(*) AS Connections
FROM sys.dm_exec_connections
GROUP BY net_transport, auth_scheme, encrypt_option;
'@)
        $forceOn = ($force.Count -gt 0 -and [string]$force[0].ForceEncryption -eq '1')
        $plain = @($connections | Where-Object { $_.Transport -eq 'TCP' -and [string]$_.Encrypted -eq 'FALSE' })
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
WHERE d.database_id > 4 AND d.source_database_id IS NULL;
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

#endregion

#region Değerlendirme

function Get-CuBiContext {
    param($Connection)

    $server = @(Invoke-CuBiQuery -Connection $Connection -Query @'
SELECT CAST(SERVERPROPERTY('ServerName') AS nvarchar(256))         AS ServerName,
       CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64))      AS ProductVersion,
       CAST(SERVERPROPERTY('ProductLevel') AS nvarchar(64))        AS ProductLevel,
       CAST(SERVERPROPERTY('ProductUpdateLevel') AS nvarchar(64))  AS ProductUpdateLevel,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128))            AS Edition,
       CAST(SERVERPROPERTY('EngineEdition') AS int)                AS EngineEdition,
       CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int)     AS IsIntegratedSecurityOnly,
       CAST(ISNULL(SERVERPROPERTY('IsClustered'), 0) AS int)       AS IsClustered,
       CAST(ISNULL(SERVERPROPERTY('IsHadrEnabled'), 0) AS int)     AS IsHadrEnabled,
       SUSER_SNAME()                                               AS ConnectedAs,
       IS_SRVROLEMEMBER('sysadmin')                                AS IsSysadmin,
       HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER')             AS HasControlServer,
       HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE')          AS HasViewServerState;
'@)[0]

    $configuration = @(Invoke-CuBiQuery -Connection $Connection -Query 'SELECT name, CAST(value AS int) AS value, CAST(value_in_use AS int) AS value_in_use FROM sys.configurations;')
    $databases = @(Invoke-CuBiQuery -Connection $Connection -Query 'SELECT name, database_id, state_desc, CAST(HAS_DBACCESS(name) AS int) AS has_access FROM sys.databases WHERE source_database_id IS NULL;')

    $accessible = @($databases | Where-Object { $_.state_desc -eq 'ONLINE' -and [int]$_.has_access -eq 1 } | ForEach-Object { $_.name })
    $user = @($databases | Where-Object { [int]$_.database_id -gt 4 -and $_.state_desc -eq 'ONLINE' -and [int]$_.has_access -eq 1 } | ForEach-Object { $_.name })

    [pscustomobject]@{
        Connection          = $Connection
        Server              = $server
        Configuration       = $configuration
        Databases           = $databases
        AccessibleDatabases = $accessible
        UserDatabases       = $user
        Messages            = New-Object System.Collections.Generic.List[string]
    }
}

function Invoke-CuBiInstanceAssessment {
    param([string]$Instance)

    Write-Host "[$Instance] Bağlanılıyor..." -ForegroundColor Cyan
    try { $connection = New-CuBiConnection -Instance $Instance }
    catch {
        Write-Warning "[$Instance] Bağlantı kurulamadı: $(Get-CuBiErrorMessage $_)"
        return [pscustomobject]@{ Instance = $Instance; Connected = $false; Error = (Get-CuBiErrorMessage $_); Results = @() }
    }

    try {
        $context = Get-CuBiContext -Connection $connection
        $server = $context.Server

        if ([int]$server.EngineEdition -eq 5) {
            $message = 'Azure SQL Database desteklenmiyor. Bu araç SQL Server ve Azure SQL Managed Instance için tasarlanmıştır.'
            Write-Warning "[$Instance] $message"
            return [pscustomobject]@{ Instance = $Instance; Connected = $false; Error = $message; Results = @() }
        }
        if ([int]$server.IsSysadmin -ne 1) {
            Write-Warning "[$Instance] '$($server.ConnectedAs)' sysadmin değil. Bazı kontroller eksik sonuç verebilir."
        }

        $results = New-Object System.Collections.Generic.List[object]
        $checks = @($script:Checks | Where-Object {
            $id = $_.Id
            -not ($ExcludeCheck | Where-Object { $id -like $_ })
        })

        $index = 0
        foreach ($check in $checks) {
            $index++
            Write-Progress -Activity "CuBİ SQL Server Security Assessment - $Instance" -Status "$($check.Id) $($check.Title)" -PercentComplete (100 * $index / $checks.Count)

            $before = $context.Messages.Count
            try {
                $output = @(& $check.Test $context)
                $result = $output[-1]
                if ($null -eq $result) { throw 'Kontrol sonuç döndürmedi.' }
                $status = [string]$result.Status
                $details = [string]$result.Details
                $data = @($result.Data)
            }
            catch {
                $status = 'Error'
                $details = "Kontrol çalıştırılamadı: $(Get-CuBiErrorMessage $_)"
                $data = @()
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

        return [pscustomobject]@{
            Instance           = $Instance
            Connected          = $true
            Error              = $null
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
:root{--bg:#f3f5f9;--card:#fff;--text:#1b2333;--muted:#5f6b7f;--border:#e2e6ee;--accent:#0f5ea8;
--fail:#c62828;--error:#7b3fe4;--warn:#c76a00;--info:#2463d6;--pass:#1c8a4c;--na:#8792a6;
--high:#c62828;--medium:#c76a00;--low:#2463d6;--sevinfo:#8792a6}
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;background:var(--bg);color:var(--text);font-size:14px;line-height:1.5}
header{background:linear-gradient(135deg,#0a2240 0%,#11365f 55%,#165089 100%);color:#fff;padding:28px 32px 24px}
header .wrap{max-width:1320px;margin:0 auto;display:flex;justify-content:space-between;align-items:flex-end;gap:24px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:14px}
.logo{width:46px;height:46px;border-radius:12px;background:rgba(255,255,255,.12);display:grid;place-items:center;font-weight:700;font-size:15px;letter-spacing:.5px;border:1px solid rgba(255,255,255,.25)}
header h1{margin:0;font-size:22px;font-weight:600;letter-spacing:.2px}
header .sub{opacity:.78;font-size:13px;margin-top:2px}
.meta{font-size:12.5px;opacity:.85;text-align:right}
.meta div{margin:1px 0}
main{max-width:1320px;margin:0 auto;padding:24px 32px 40px}
h2{font-size:16px;font-weight:600;margin:28px 0 12px;color:#25324a}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(380px,100%),1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;box-shadow:0 1px 2px rgba(16,24,40,.04)}
.card.clickable{cursor:pointer;transition:border-color .15s,box-shadow .15s}
.card.clickable:hover{border-color:#b9c6da;box-shadow:0 4px 14px rgba(16,24,40,.08)}
.card.selected{border-color:var(--accent);box-shadow:0 0 0 2px rgba(15,94,168,.18)}
.card-top{display:flex;gap:16px;align-items:center}
.ring{--p:0;--c:var(--pass);width:84px;height:84px;border-radius:50%;flex:none;display:grid;place-items:center;
background:conic-gradient(var(--c) calc(var(--p)*1%),#e8ecf2 0)}
.ring span{width:66px;height:66px;border-radius:50%;background:#fff;display:grid;place-items:center;font-size:20px;font-weight:700}
.ring small{display:block;font-size:10px;font-weight:500;color:var(--muted);margin-top:-6px}
.card h3{margin:0 0 2px;font-size:16px;word-break:break-all}
.card .ver{color:var(--muted);font-size:12.5px}
.kv{display:grid;grid-template-columns:auto 1fr;gap:2px 12px;margin-top:12px;font-size:12.5px}
.kv dt{color:var(--muted)}.kv dd{margin:0}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:12px}
.chip{font-size:12px;padding:2px 9px;border-radius:999px;border:1px solid var(--border);background:#f8f9fc}
.chip b{font-weight:600}
.card.down{border-color:#f0c2c2;background:#fff8f8}
.card.down .err{color:var(--fail);margin-top:8px;font-size:13px}
.toolbar{position:sticky;top:0;z-index:5;background:var(--bg);padding:10px 0;display:flex;flex-wrap:wrap;gap:10px;align-items:center;border-bottom:1px solid var(--border)}
.group{display:flex;gap:4px;flex-wrap:wrap;align-items:center}
.group label{font-size:12px;color:var(--muted);margin-right:2px}
.tbtn{border:1px solid var(--border);background:#fff;border-radius:7px;padding:4px 10px;font-size:12.5px;cursor:pointer;color:var(--text);font-family:inherit}
.tbtn.on{background:#1b2a44;color:#fff;border-color:#1b2a44}
.tbtn:hover{border-color:#9fb0c9}
select,input[type=search]{border:1px solid var(--border);border-radius:7px;padding:5px 9px;font-size:13px;background:#fff;font-family:inherit;color:var(--text)}
input[type=search]{min-width:230px}
.count{margin-left:auto;font-size:12.5px;color:var(--muted)}
.list{margin-top:14px;display:flex;flex-direction:column;gap:8px}
details.check{background:var(--card);border:1px solid var(--border);border-left:4px solid var(--na);border-radius:9px}
details.check.s-Fail{border-left-color:var(--fail)}details.check.s-Error{border-left-color:var(--error)}
details.check.s-Warning{border-left-color:var(--warn)}details.check.s-Info{border-left-color:var(--info)}
details.check.s-Pass{border-left-color:var(--pass)}
summary{list-style:none;cursor:pointer;padding:11px 14px;display:grid;grid-template-columns:86px 74px 78px minmax(0,1fr) auto;gap:10px;align-items:center}
summary .ttl{min-width:0}
summary::-webkit-details-marker{display:none}
summary .ttl{font-weight:600}
summary .ttl .det{display:block;font-weight:400;color:var(--muted);font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
summary .right{text-align:right;font-size:12px;color:var(--muted);white-space:nowrap}
.badge{display:inline-block;font-size:11.5px;font-weight:600;padding:2px 8px;border-radius:6px;text-align:center;color:#fff}
.st-Fail{background:var(--fail)}.st-Error{background:var(--error)}.st-Warning{background:var(--warn)}
.st-Info{background:var(--info)}.st-Pass{background:var(--pass)}.st-NotApplicable{background:var(--na)}
.sv{background:#fff;border:1px solid}
.sv-High{color:var(--high);border-color:var(--high)}.sv-Medium{color:var(--medium);border-color:var(--medium)}
.sv-Low{color:var(--low);border-color:var(--low)}.sv-Info{color:var(--sevinfo);border-color:var(--sevinfo)}
.cid{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px;color:#3a4760}
.body{padding:4px 18px 18px;border-top:1px solid var(--border)}
.body h4{margin:14px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
.body p{margin:0}
.finding{background:#f7f9fc;border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-top:12px}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:20px}
pre{background:#0f1b2d;color:#e3ecfa;border-radius:8px;padding:12px 14px;overflow:auto;font-size:12.5px;margin:0;position:relative;white-space:pre-wrap}
.copy{position:absolute;top:8px;right:8px;font-size:11px;padding:2px 8px;border-radius:5px;border:1px solid #3c4c66;background:#1d2b42;color:#cfe0f7;cursor:pointer}
.tablewrap{overflow:auto;max-height:360px;border:1px solid var(--border);border-radius:8px}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{padding:6px 10px;border-bottom:1px solid #edf0f5;text-align:left;vertical-align:top}
th{background:#f3f6fa;position:sticky;top:0;font-weight:600;color:#3a4760}
a{color:var(--accent)}
.empty{padding:30px;text-align:center;color:var(--muted);background:#fff;border:1px dashed var(--border);border-radius:10px}
footer{max-width:1320px;margin:0 auto;padding:0 32px 32px;font-size:12px;color:var(--muted)}
footer .disc{border-top:1px solid var(--border);padding-top:14px}
@media (max-width:820px){summary{grid-template-columns:76px 66px minmax(0,1fr)}summary .cid,summary .right{display:none}.cols{grid-template-columns:1fr}main,header{padding-left:16px;padding-right:16px}}
@media print{.toolbar,.copy{display:none}header{-webkit-print-color-adjust:exact;print-color-adjust:exact}details.check{break-inside:avoid}.tablewrap{max-height:none}}
</style>
</head>
<body>
<header><div class="wrap">
  <div class="brand"><div class="logo">CuBİ</div><div><h1>CuBİ SQL Server Security Assessment</h1><div class="sub">SQL Server güvenlik değerlendirme raporu</div></div></div>
  <div class="meta" id="meta"></div>
</div></header>
<main>
  <h2>Instance özeti</h2>
  <div class="cards" id="cards"></div>
  <h2>Kontroller</h2>
  <div class="toolbar">
    <div class="group"><label>Instance</label><select id="fInstance"></select></div>
    <div class="group" id="fStatus"><label>Status</label></div>
    <div class="group" id="fSeverity"><label>Severity</label></div>
    <div class="group"><label>Category</label><select id="fCategory"></select></div>
    <input type="search" id="fSearch" placeholder="Ara (Id, başlık, bulgu...)">
    <button class="tbtn" id="toggleAll">Tümünü aç</button>
    <span class="count" id="count"></span>
  </div>
  <div class="list" id="list"></div>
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

  var STATUS = ['Fail', 'Error', 'Warning', 'Info', 'Pass', 'NotApplicable'];
  var STATUS_LABEL = { NotApplicable: 'N/A' };
  var SEVERITY = ['High', 'Medium', 'Low', 'Info'];
  var instances = arr(report.Instances);
  var rows = [];
  instances.forEach(function (inst, i) {
    arr(inst.Results).forEach(function (r) {
      var o = Object.assign({}, r);
      o._i = i; o._inst = inst.Instance; rows.push(o);
    });
  });

  var state = { instance: 'all', status: new Set(STATUS), severity: new Set(SEVERITY), category: 'all', q: '' };

  el('meta').innerHTML =
    '<div>Rapor tarihi: <b>' + esc(report.GeneratedAt) + '</b></div>' +
    '<div>Çalıştıran: ' + esc(report.GeneratedBy) + ' @ ' + esc(report.ComputerName) + '</div>' +
    '<div>' + esc(report.Tool) + ' v' + esc(report.Version) + '</div>';

  el('footer').innerHTML = esc(report.Tool) + ' v' + esc(report.Version) +
    ' &middot; <a href="https://bakicubuk.com" target="_blank" rel="noopener">bakicubuk.com</a><br>' +
    'Bu rapor yalnızca read-only sorgularla üretilmiştir ve yüksek seviyeli güvenlik göstergelerini içerir; tam bir security audit veya penetration test yerine geçmez. ' +
    'Bulguları uygulamadan önce test ortamında doğrulayın.';

  function countBy(list, key) {
    var m = {}; list.forEach(function (r) { m[r[key]] = (m[r[key]] || 0) + 1; }); return m;
  }
  function scoreColor(s) { return s >= 80 ? 'var(--pass)' : (s >= 60 ? 'var(--warn)' : 'var(--fail)'); }

  function renderCards() {
    el('cards').innerHTML = instances.map(function (inst, i) {
      if (!inst.Connected) {
        return '<div class="card down"><h3>' + esc(inst.Instance) + '</h3><div class="err">Bağlantı / değerlendirme başarısız: ' + esc(inst.Error) + '</div></div>';
      }
      var res = arr(inst.Results);
      var st = countBy(res, 'Status');
      var highFails = res.filter(function (r) { return r.Status === 'Fail' && r.Severity === 'High'; }).length;
      var score = (inst.Score === null || inst.Score === undefined) ? null : inst.Score;
      var chips = STATUS.filter(function (s) { return st[s]; }).map(function (s) {
        return '<span class="chip"><span class="badge st-' + s + '" style="padding:0 6px;margin-right:5px">' + esc(STATUS_LABEL[s] || s) + '</span><b>' + st[s] + '</b></span>';
      }).join('');
      var sel = state.instance === String(i) ? ' selected' : '';
      return '<div class="card clickable' + sel + '" data-i="' + i + '" title="Bu instance\'a filtrele">' +
        '<div class="card-top"><div class="ring" style="--p:' + (score || 0) + ';--c:' + scoreColor(score || 0) + '"><span><div style="text-align:center">' + (score === null ? '-' : score) + '<small>Skor</small></div></span></div>' +
        '<div><h3>' + esc(inst.ServerName || inst.Instance) + '</h3><div class="ver">' + esc(inst.Edition) + '</div><div class="ver">' + esc(inst.ProductVersion) + ' ' + esc(inst.ProductLevel) + '</div></div></div>' +
        '<dl class="kv"><dt>Bağlantı</dt><dd>' + esc(inst.Instance) + '</dd>' +
        '<dt>Authentication</dt><dd>' + esc(inst.AuthenticationMode) + '</dd>' +
        '<dt>Bağlanan login</dt><dd>' + esc(inst.ConnectedAs) + (inst.IsSysadmin ? ' (sysadmin)' : ' <span style="color:var(--warn)">(sysadmin değil, sonuçlar eksik olabilir)</span>') + '</dd>' +
        '<dt>Veritabanı sayısı</dt><dd>' + esc(inst.DatabaseCount) + '</dd>' +
        '<dt>High severity Fail</dt><dd><b style="color:' + (highFails ? 'var(--fail)' : 'var(--pass)') + '">' + highFails + '</b></dd></dl>' +
        '<div class="chips">' + chips + '</div></div>';
    }).join('');
    Array.prototype.forEach.call(document.querySelectorAll('.card.clickable'), function (c) {
      c.addEventListener('click', function () {
        var i = c.getAttribute('data-i');
        state.instance = state.instance === i ? 'all' : i;
        el('fInstance').value = state.instance;
        renderCards(); renderList();
      });
    });
  }

  function buildFilters() {
    var fi = el('fInstance');
    fi.innerHTML = '<option value="all">Tümü</option>' + instances.map(function (inst, i) {
      return inst.Connected ? '<option value="' + i + '">' + esc(inst.Instance) + '</option>' : '';
    }).join('');
    fi.addEventListener('change', function () { state.instance = fi.value; renderCards(); renderList(); });

    var cats = Array.from(new Set(rows.map(function (r) { return r.Category; }))).sort();
    var fc = el('fCategory');
    fc.innerHTML = '<option value="all">Tümü</option>' + cats.map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('');
    fc.addEventListener('change', function () { state.category = fc.value; renderList(); });

    function toggles(containerId, values, set) {
      var box = el(containerId);
      values.forEach(function (v) {
        var b = document.createElement('button');
        b.className = 'tbtn on'; b.textContent = STATUS_LABEL[v] || v;
        b.addEventListener('click', function () {
          if (set.has(v)) { set.delete(v); b.classList.remove('on'); } else { set.add(v); b.classList.add('on'); }
          renderList();
        });
        box.appendChild(b);
      });
    }
    toggles('fStatus', STATUS, state.status);
    toggles('fSeverity', SEVERITY, state.severity);

    el('fSearch').addEventListener('input', function (e) { state.q = e.target.value; renderList(); });
    el('toggleAll').addEventListener('click', function () {
      var items = document.querySelectorAll('details.check');
      var open = this.textContent === 'Tümünü aç';
      Array.prototype.forEach.call(items, function (d) { d.open = open; });
      this.textContent = open ? 'Tümünü kapat' : 'Tümünü aç';
    });
  }

  function dataTable(data) {
    data = arr(data);
    if (!data.length) return '';
    var cols = [];
    data.forEach(function (r) { Object.keys(r || {}).forEach(function (k) { if (cols.indexOf(k) < 0) cols.push(k); }); });
    var fmt = function (v) {
      if (v === true) return 'True'; if (v === false) return 'False';
      return esc(v);
    };
    return '<h4>Detay (' + data.length + ')</h4><div class="tablewrap"><table><thead><tr>' +
      cols.map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead><tbody>' +
      data.map(function (r) { return '<tr>' + cols.map(function (c) { return '<td>' + fmt(r[c]) + '</td>'; }).join('') + '</tr>'; }).join('') +
      '</tbody></table></div>';
  }

  function safeUrl(u) { return /^https?:\/\//i.test(u || '') ? u : null; }

  function renderList() {
    var q = state.q.trim().toLocaleLowerCase('tr');
    var list = rows.filter(function (r) {
      if (state.instance !== 'all' && String(r._i) !== state.instance) return false;
      if (!state.status.has(r.Status) || !state.severity.has(r.Severity)) return false;
      if (state.category !== 'all' && r.Category !== state.category) return false;
      if (q) {
        var hay = [r.Id, r.Title, r.Category, r.Details, r.Description, r.Recommendation, r._inst].join(' ').toLocaleLowerCase('tr');
        if (hay.indexOf(q) < 0) return false;
      }
      return true;
    }).sort(function (a, b) {
      return (STATUS.indexOf(a.Status) - STATUS.indexOf(b.Status)) ||
             (SEVERITY.indexOf(a.Severity) - SEVERITY.indexOf(b.Severity)) ||
             String(a.Id).localeCompare(String(b.Id)) || (a._i - b._i);
    });

    el('count').textContent = list.length + ' / ' + rows.length + ' kontrol gösteriliyor';
    if (!list.length) { el('list').innerHTML = '<div class="empty">Filtrelere uyan kontrol yok.</div>'; return; }

    el('list').innerHTML = list.map(function (r, n) {
      var ref = safeUrl(r.Reference);
      return '<details class="check s-' + esc(r.Status) + '"><summary>' +
        '<span class="badge st-' + esc(r.Status) + '">' + esc(STATUS_LABEL[r.Status] || r.Status) + '</span>' +
        '<span class="badge sv sv-' + esc(r.Severity) + '">' + esc(r.Severity) + '</span>' +
        '<span class="cid">' + esc(r.Id) + '</span>' +
        '<span class="ttl">' + esc(r.Title) + '<span class="det">' + esc(r.Details) + '</span></span>' +
        '<span class="right">' + esc(r.Category) + (instances.length > 1 ? '<br>' + esc(r._inst) : '') + '</span>' +
        '</summary><div class="body">' +
        '<div class="finding"><h4 style="margin-top:0">Bulgu</h4><p>' + esc(r.Details) + '</p></div>' +
        '<div class="cols"><div><h4>Açıklama</h4><p>' + esc(r.Description) + '</p></div>' +
        '<div><h4>Öneri</h4><p>' + esc(r.Recommendation) + '</p></div></div>' +
        (r.Remediation ? '<h4>Örnek T-SQL</h4><pre><button class="copy" data-n="' + n + '">Kopyala</button><code>' + esc(r.Remediation) + '</code></pre>' : '') +
        dataTable(r.Data) +
        (ref ? '<h4>Referans</h4><p><a href="' + esc(ref) + '" target="_blank" rel="noopener noreferrer">' + esc(ref) + '</a></p>' : '') +
        '</div></details>';
    }).join('');

    Array.prototype.forEach.call(document.querySelectorAll('.copy'), function (b) {
      b.addEventListener('click', function (e) {
        e.preventDefault();
        var code = b.parentNode.querySelector('code').textContent;
        var done = function () { b.textContent = 'Kopyalandı'; setTimeout(function () { b.textContent = 'Kopyala'; }, 1500); };
        if (navigator.clipboard) { navigator.clipboard.writeText(code).then(done, function () {}); }
      });
    });
  }

  window.addEventListener('beforeprint', function () {
    Array.prototype.forEach.call(document.querySelectorAll('details.check'), function (d) { d.open = true; });
  });

  buildFilters();
  renderCards();
  renderList();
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
                [pscustomobject]@{ Instance = $instance.Instance; Id = ''; Category = ''; Severity = ''; Status = 'Error'; Title = 'Bağlantı'; Details = $instance.Error; Recommendation = ''; Reference = ''; DetailRows = 0 }
                continue
            }
            foreach ($result in @($instance.Results)) {
                [pscustomobject]@{
                    Instance       = $instance.Instance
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
    $font    = New-Object System.Drawing.Font('Segoe UI', 10)
    $small   = New-Object System.Drawing.Font('Segoe UI', 8.5)
    $inputWidth = 380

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

    # Form alanları
    $body = New-Object System.Windows.Forms.TableLayoutPanel
    $body.ColumnCount = 3
    $body.AutoSize = $true
    $body.Dock = 'Fill'
    $body.Padding = New-Object System.Windows.Forms.Padding(18, 14, 18, 6)
    [void]$body.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$body.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, $inputWidth)))
    [void]$body.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $root.Controls.Add($body)

    $row = 0
    $addRow = {
        param([string]$Text, $Control, $Extra)
        $label = New-Object System.Windows.Forms.Label
        $label.Text = $Text
        $label.AutoSize = $true
        $label.ForeColor = $muted
        $label.Anchor = 'Left'
        $label.Margin = New-Object System.Windows.Forms.Padding(0, 6, 14, 6)
        $body.Controls.Add($label, 0, $script:dialogRow)
        $Control.Anchor = 'Left, Right'
        $Control.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 4)
        $body.Controls.Add($Control, 1, $script:dialogRow)
        if ($Extra) {
            $Extra.Margin = New-Object System.Windows.Forms.Padding(8, 3, 0, 3)
            $body.Controls.Add($Extra, 2, $script:dialogRow)
        }
        $script:dialogRow++
    }
    $script:dialogRow = $row

    $serverBox = New-Object System.Windows.Forms.TextBox
    $serverBox.Text = 'localhost'
    if ($SqlInstance) { $serverBox.Text = ($SqlInstance -join '; ') }
    & $addRow 'Server:' $serverBox

    $hint = New-Object System.Windows.Forms.Label
    $hint.Text = 'Birden fazla instance için ; ile ayırın. Örnek: SQL01; SQL02\PROD; 10.0.0.5,1433'
    $hint.Font = $small
    $hint.ForeColor = $muted
    $hint.AutoSize = $true
    $hint.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)
    $body.Controls.Add($hint, 1, $script:dialogRow)
    $body.SetColumnSpan($hint, 2)
    $script:dialogRow++

    $authCombo = New-Object System.Windows.Forms.ComboBox
    $authCombo.DropDownStyle = 'DropDownList'
    [void]$authCombo.Items.AddRange(@('Windows Authentication', 'SQL Server Authentication'))
    $authCombo.SelectedIndex = 0
    if ($Credential) { $authCombo.SelectedIndex = 1 }
    & $addRow 'Authentication:' $authCombo

    $winUser = New-Object System.Windows.Forms.Label
    $winUser.Text = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $winUser.AutoSize = $true
    & $addRow 'Windows user:' $winUser

    $userBox = New-Object System.Windows.Forms.TextBox
    if ($Credential) { $userBox.Text = $Credential.UserName }
    & $addRow 'Username:' $userBox

    $passBox = New-Object System.Windows.Forms.TextBox
    $passBox.UseSystemPasswordChar = $true
    & $addRow 'Password:' $passBox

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
    & $addRow 'Bağlantı:' $connOptions

    $outBox = New-Object System.Windows.Forms.TextBox
    $outBox.Text = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $browse = New-Object System.Windows.Forms.Button
    $browse.Text = 'Gözat...'
    $browse.AutoSize = $true
    & $addRow 'Çıktı klasörü:' $outBox $browse

    $formatPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $formatPanel.AutoSize = $true
    $formatPanel.WrapContents = $false
    $chkHtml = New-Object System.Windows.Forms.CheckBox
    $chkHtml.Text = 'HTML'; $chkHtml.AutoSize = $true; $chkHtml.Checked = ($Format -contains 'Html')
    $chkJson = New-Object System.Windows.Forms.CheckBox
    $chkJson.Text = 'JSON'; $chkJson.AutoSize = $true; $chkJson.Checked = ($Format -contains 'Json')
    $chkCsv = New-Object System.Windows.Forms.CheckBox
    $chkCsv.Text = 'CSV'; $chkCsv.AutoSize = $true; $chkCsv.Checked = ($Format -contains 'Csv')
    $chkOpen = New-Object System.Windows.Forms.CheckBox
    $chkOpen.Text = 'Bitince raporu aç'; $chkOpen.AutoSize = $true; $chkOpen.Checked = -not $NoOpen
    $chkOpen.Margin = New-Object System.Windows.Forms.Padding(16, 3, 3, 3)
    $formatPanel.Controls.AddRange(@($chkHtml, $chkJson, $chkCsv, $chkOpen))
    & $addRow 'Rapor:' $formatPanel

    $status = New-Object System.Windows.Forms.Label
    $status.AutoSize = $true
    $status.MaximumSize = New-Object System.Drawing.Size(($inputWidth + 220), 0)
    $status.Margin = New-Object System.Windows.Forms.Padding(0, 8, 0, 4)
    $status.ForeColor = $muted
    $status.Text = 'Script yalnızca read-only sorgular çalıştırır. En doğru sonuç için sysadmin yetkisi önerilir.'
    $body.Controls.Add($status, 0, $script:dialogRow)
    $body.SetColumnSpan($status, 3)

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
    $setAuth = {
        $sqlAuth = ($authCombo.SelectedIndex -eq 1)
        $userBox.Enabled = $sqlAuth
        $passBox.Enabled = $sqlAuth
    }
    & $setAuth
    $authCombo.Add_SelectedIndexChanged($setAuth)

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
        if ($formats.Count -eq 0) { return 'En az bir rapor formatı seçin.' }
        if (-not $outBox.Text.Trim()) { return 'Çıktı klasörünü belirtin.' }

        if ($authCombo.SelectedIndex -eq 1) {
            if (-not $userBox.Text.Trim()) { return 'SQL Server Authentication için username girin.' }
            $secure = New-Object System.Security.SecureString
            foreach ($character in $passBox.Text.ToCharArray()) { $secure.AppendChar($character) }
            $secure.MakeReadOnly()
            $script:Credential = New-Object System.Management.Automation.PSCredential($userBox.Text.Trim(), $secure)
        }
        else {
            $script:Credential = $null
        }

        $script:SqlInstance = $instances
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
                $connection = New-CuBiConnection -Instance $instance
                try {
                    $info = @(Invoke-CuBiQuery -Connection $connection -Query @'
SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(64)) AS ProductVersion,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128)) AS Edition,
       CAST(SERVERPROPERTY('EngineEdition') AS int) AS EngineEdition,
       SUSER_SNAME() AS LoginName,
       IS_SRVROLEMEMBER('sysadmin') AS IsSysadmin;
'@)[0]
                }
                finally { $connection.Dispose() }

                if ([int]$info.EngineEdition -eq 5) {
                    $lines += "✖ ${instance}: Azure SQL Database desteklenmiyor."
                    $color = $erColor
                }
                elseif ([int]$info.IsSysadmin -eq 1) {
                    $lines += "✔ ${instance}: $($info.ProductVersion), $($info.Edition) - $($info.LoginName) (sysadmin)"
                }
                else {
                    $lines += "⚠ ${instance}: $($info.ProductVersion) - $($info.LoginName) sysadmin değil, bazı kontroller eksik sonuç verebilir."
                    if ($color -ne $erColor) { $color = $wnColor }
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
