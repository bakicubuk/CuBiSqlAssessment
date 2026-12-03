# CuBİ SQL Server Security Assessment

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![SQL Server](https://img.shields.io/badge/SQL%20Server-2012%2B-CC2927?logo=microsoftsqlserver&logoColor=white)
![Platforms](https://img.shields.io/badge/platforms-SQL%20Server%20%7C%20AWS%20RDS%20%7C%20Azure%20SQL%20DB-0078D4)
![Checks](https://img.shields.io/badge/checks-69-0f5ea8)
![License](https://img.shields.io/badge/license-MIT-green)

**CuBİ SQL Server Security Assessment**, SQL Server instance'larının güvenlik yapılandırmasını hızlıca değerlendiren, tek dosyalık bir PowerShell aracıdır. Bir veya birden fazla instance'a bağlanır, **yalnızca read-only sorgular** çalıştırır ve sonuçları interaktif bir **HTML raporu** olarak sunar. Sonuçlar ayrıca JSON ve CSV olarak dışa aktarılabilir.

> Bu araç yüksek seviyeli güvenlik göstergelerini tespit eder. Tam bir security audit veya penetration test yerine geçmez.

## Özellikler

- **69 güvenlik kontrolü**: 11 kategori altında toplanır. Platforma göre uygun kontroller otomatik seçilir.
- **Üç platform**: SQL Server (on-premises / VM / Azure SQL Managed Instance), **Amazon RDS for SQL Server** ve **Azure SQL Database**. Platform otomatik algılanır.
- **Microsoft Entra authentication**: Azure SQL Database için Entra Password, Entra Integrated ve Az PowerShell access token desteği.
- **Grafik bağlantı penceresi**: Parametresiz çalıştırınca veya `Start-CuBiSqlAssessment.cmd` dosyasına çift tıklayınca açılır. Platform seçimi, açılır-kapanır **Bağlantı ayarları** ve **Rapor ayarları** bölümleri, bağlantı ve yetki testi.
- **Read-only**: Script hiçbir ayarı değiştirmez. Önerilen düzeltmeler raporda örnek T-SQL veya Azure CLI komutu olarak verilir.
- **Tek dosya, bağımlılık yok**: Modül kurulumu gerekmez, .NET içindeki `System.Data.SqlClient` kullanılır. (Yalnızca `EntraToken` yöntemi Az.Accounts modülü ister.)
- **Interaktif HTML raporu**:
  - Instance bazlı güvenlik skoru ve özet kutuları
  - **Sonuç özeti**: status kartları, dağılım çubuğu ve "X / Y kontrol aksiyon gerektiriyor" göstergesi
  - Sayaçlı status filtre butonları, instance / severity / category filtreleri ve arama
  - **Kategori ve status dağılımı** matrisi ve status açıklamaları (legend)
  - Kategoriye göre gruplanmış, açılır-kapanır bulgular; **Tümünü aç / Tümünü kapat** ve **Başa dön** bağlantıları
  - Detay tabloları, kopyalanabilir T-SQL ve Microsoft Learn referansları
- **Çoklu instance**: Tek çalıştırmada birden fazla instance (farklı platformlar dahil) değerlendirilir. Bağlanılamayan instance'lar raporda ayrıca gösterilir.
- **JSON / CSV çıktısı**: Sonuçları arşivleyebilir, Excel'de açabilir veya `-FromJson` ile raporu sonradan yeniden üretebilirsiniz.
- **Windows PowerShell 5.1 ve PowerShell 7+** ile çalışır.

## Ekran görüntüleri

Bağlantı penceresi (varsayılan, ayar bölümleri kapalı):

![Bağlantı penceresi](images/connection-dialog.png)

Azure SQL Database seçili, **Bağlantı ayarları** ve **Rapor ayarları** açık:

![Bağlantı penceresi - Azure SQL Database](images/connection-dialog-azure.png)

Özet kutuları, instance skorları, sonuç özeti ve filtreler:

![Rapor özeti](images/report-summary.png)

Kategori ve status dağılımı:

![Kategori ve status dağılımı](images/report-matrix.png)

Kategoriye göre gruplanmış bulgular; açıklama, öneri, örnek komut, detay tablosu ve referans (NTLM Authentication usage açık):

![Bulgu detayı](images/report-findings.png)

> Ekran görüntüleri örnek (demo) veriyle oluşturulmuştur.

## Gereksinimler

| Gereksinim | Açıklama |
|---|---|
| PowerShell | Windows PowerShell 5.1 veya PowerShell 7.x |
| Platform | SQL Server 2012 ve sonrası, Azure SQL Managed Instance, Amazon RDS for SQL Server, Azure SQL Database |
| Yetki | SQL Server için en doğru sonuç **sysadmin** ile alınır. Amazon RDS'te **master user**, Azure SQL Database'de **server admin** veya **Microsoft Entra admin** önerilir. Daha düşük yetkilerde bazı kontroller `Error` veya `NotApplicable` döner. |
| Ağ | Çalıştırılan makineden SQL Server portuna (varsayılan 1433) erişim. Azure SQL Database için istemci IP'si firewall'da izinli olmalıdır. |
| Entra token | `EntraToken` yöntemi için [Az.Accounts](https://learn.microsoft.com/powershell/azure/install-azure-powershell) modülü ve `Connect-AzAccount` ile oturum açılmış olmalıdır. |

## Kurulum

Repoyu indirin veya klonlayın:

```powershell
git clone https://github.com/bakicubuk/CuBiSqlAssessment.git
cd CuBiSqlAssessment
```

İnternetten indirilen dosyalar için engeli kaldırın:

```powershell
Unblock-File .\Invoke-CuBiSqlAssessment.ps1
```

## Kullanım

### Grafik arayüz ile

En kolay yol `Start-CuBiSqlAssessment.cmd` dosyasına çift tıklamaktır. Alternatif olarak script parametresiz çalıştırılabilir:

```powershell
.\Invoke-CuBiSqlAssessment.ps1
```

Açılan pencerede:

1. **Server** alanına instance adını yazın. Birden fazla instance için `;` ile ayırın: `SQL01; SQL02\PROD; 10.0.0.5,1433`
2. **Platform** olarak SQL Server, AWS RDS veya Azure SQL Database seçin. `*.database.windows.net` veya `*.rds.amazonaws.com` adresleri yazıldığında platform otomatik seçilir.
3. **Authentication** yöntemini seçin. Liste platforma göre değişir (Azure SQL Database için Microsoft Entra seçenekleri gelir).
4. Gerekirse **▸ Bağlantı ayarları** bölümünü açın:
   - **Encrypt connection** ve **Trust server certificate** (Azure SQL Database'de şifreleme zorunludur)
   - **Timeout** (saniye)
   - **Database**: Yalnızca Azure SQL Database için. Boş bırakılırsa erişilebilen tüm veritabanları değerlendirilir.
5. Gerekirse **▸ Rapor ayarları** bölümünü açın: çıktı klasörü, rapor formatları ve "bitince raporu aç" seçeneği.
6. **Bağlantıyı test et** ile her instance için algılanan platformu, sürümü ve yetkiyi kontrol edin.
7. **Değerlendirmeyi başlat** ile değerlendirmeyi çalıştırın. İlerleme PowerShell penceresinde görünür, bitince HTML raporu açılır.

Çıktı klasörü yoksa otomatik oluşturulur. Varsayılan klasör, script'in çalıştırıldığı konumdaki `CuBi-SQL-Assessment` klasörüdür.

### Komut satırı ile

Windows Authentication ile tek instance:

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance SQL01
```

Birden fazla instance, HTML ve CSV çıktısı:

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance SQL01, 'SQL02\PROD' -Format Html, Csv -OutputPath D:\Reports
```

SQL Authentication ve şifreli bağlantı:

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance 'sql.contoso.local,1433' -Credential (Get-Credential) -Encrypt -TrustServerCertificate
```

Amazon RDS for SQL Server (master user ile):

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance 'mydb.abc123.eu-central-1.rds.amazonaws.com,1433' -Credential (Get-Credential admin) -Encrypt
```

Azure SQL Database, SQL authentication ile belirli veritabanları:

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance myserver.database.windows.net -Credential (Get-Credential sqladmin) -Database SalesDb, HRDb
```

Azure SQL Database, Az PowerShell oturumundan alınan Entra token ile:

```powershell
Connect-AzAccount
```

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance myserver.database.windows.net -Authentication EntraToken
```

Belirli kontrolleri hariç tutma (wildcard desteklenir):

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance SQL01 -ExcludeCheck 'BAK-*', 'SRV-003'
```

Kayıtlı bir JSON sonucundan raporu yeniden üretme (sunucuya bağlanmaz):

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -FromJson .\CuBi-SQL-Assessment\CuBi-SQL-Assessment_20261204_101500.json
```

### Parametreler

| Parametre | Açıklama |
|---|---|
| `-SqlInstance` | Değerlendirilecek instance adı veya adları. Örnek: `SQL01`, `SQL01\INST1`, `"10.0.0.5,1433"`, `myserver.database.windows.net`. Verilmezse bağlantı penceresi açılır. |
| `-Gui` | Parametrelerle birlikte verilse bile bağlantı penceresini açar; verilen değerler pencerede varsayılan olarak gelir. |
| `-Platform` | `Auto`, `SqlServer`, `AwsRds`, `AzureSqlDb`. Varsayılan: `Auto`. Bağlantıdan sonra algılanan platform esas alınır; seçilen platform farklıysa uyarı verilir. |
| `-Authentication` | `Auto`, `Windows`, `SqlLogin`, `EntraPassword`, `EntraIntegrated`, `EntraToken`. Varsayılan: `Auto` (`-Credential` verilirse SqlLogin, verilmezse Windows; Azure SQL Database için Windows yerine EntraToken). |
| `-Credential` | SQL Authentication veya `EntraPassword` için kullanıcı bilgisi. |
| `-Database` | Yalnızca Azure SQL Database için değerlendirilecek veritabanları. Verilmezse erişilebilen tüm veritabanları değerlendirilir. |
| `-Encrypt` | Bağlantıyı TLS ile şifreler. Azure SQL Database'de her zaman açıktır. |
| `-TrustServerCertificate` | Sunucu sertifikasını doğrulamadan kabul eder (self-signed sertifikalar için). |
| `-ConnectTimeout` | Bağlantı zaman aşımı, saniye. Varsayılan: `15` |
| `-QueryTimeout` | Sorgu zaman aşımı, saniye. Varsayılan: `120` |
| `-ExcludeCheck` | Çalıştırılmayacak kontrol Id'leri. Wildcard desteklenir. |
| `-FromJson` | JSON sonucundan raporu yeniden üretir. |
| `-OutputPath` | Çıktı klasörü. Yoksa oluşturulur. Varsayılan: `.\CuBi-SQL-Assessment` |
| `-Format` | `Html`, `Json`, `Csv`. Varsayılan: `Html, Json` |
| `-NoOpen` | HTML raporu otomatik olarak açılmaz. |

### Authentication yöntemleri

| Yöntem | Platform | Not |
|---|---|---|
| `Windows` | SQL Server, AWS RDS (AWS Managed AD) | Çalıştıran Windows kullanıcısı ile bağlanır. |
| `SqlLogin` | Tümü | `-Credential` gerekir. |
| `EntraPassword` | Azure SQL Database | Microsoft Entra kullanıcı adı ve parolası. MFA zorunlu hesaplarda çalışmaz. Yalnızca Windows PowerShell 5.1. |
| `EntraIntegrated` | Azure SQL Database | Entra'ya bağlı (joined / hybrid joined) makinede oturum açmış kullanıcı. Yalnızca Windows PowerShell 5.1. |
| `EntraToken` | Azure SQL Database | `Get-AzAccessToken` ile alınan access token. MFA destekler; PowerShell 5.1 ve 7+ ile çalışır. |

## Platform desteği

| Platform | Kontrol sayısı | Not |
|---|---|---|
| SQL Server | 61 | On-premises, VM ve Azure SQL Managed Instance |
| Amazon RDS for SQL Server | 61 | AWS'nin yönettiği 9 kontrol `N/A` olarak işaretlenir (aşağıdaki tablolarda **RDS N/A**). `rdsa` ve `rdsadmin` gibi AWS tarafından yönetilen nesneler bulgulardan hariç tutulur. |
| Azure SQL Database | 14 | System overview, veritabanı seviyesindeki kontroller ve Azure'a özel kontroller (AZ-001 - AZ-008). Her veritabanı için ayrı bağlantı açılır. |

## Kontroller

**Platform** sütunu: **Tümü** = SQL Server, AWS RDS ve Azure SQL Database. Belirtilmeyen kontroller SQL Server ve AWS RDS'te çalışır.

### Information

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| INFO-001 | System overview (sürüm, patch seviyesi, edition, işletim sistemi, CPU / bellek, çalışma süresi) | Info | Tümü |
| INFO-002 | Contained Availability Groups (SQL Server 2022+) | Info | RDS N/A |

### Surface Area

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| CFG-001 | xp_cmdshell disabled | High | |
| CFG-002 | Ole Automation Procedures disabled | Medium | |
| CFG-003 | CLR integration ve clr strict security | Medium | |
| CFG-004 | Ad Hoc Distributed Queries disabled | Medium | |
| CFG-005 | Cross DB Ownership Chaining disabled | Medium | |
| CFG-006 | Remote Access disabled | Low | |
| CFG-007 | Remote Dedicated Admin Connection (DAC) | Low | RDS N/A |
| CFG-008 | Database Mail XPs | Low | |
| CFG-009 | Startup procedures | Medium | |
| CFG-010 | Contained Database Authentication | Medium | |
| CFG-011 | Default Trace enabled | Low | |
| CFG-012 | External Scripts disabled | Medium | |

### Authentication

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| AUTH-001 | Authentication Mode (Windows / Mixed) | Medium | |
| AUTH-002 | sa login (disabled / renamed) | High | RDS N/A |
| AUTH-003 | SQL login CHECK_POLICY | Medium | |
| AUTH-004 | Privileged SQL login CHECK_EXPIRATION | Low | |
| AUTH-005 | Weak SQL login passwords (boş, login adı ile aynı, yaygın parolalar) | High | |
| AUTH-006 | Login auditing (failed logins) | Medium | RDS N/A |
| AUTH-007 | Broad Windows group logins (BUILTIN, Everyone, SYSTEM) | Medium | |
| AUTH-008 | SQL Authentication usage (aktif oturumların yüzdesi) | Medium | |
| AUTH-009 | NTLM Authentication usage (uzak Windows oturumlarında NTLM / Kerberos oranı) | Medium | |
| AUTH-010 | Orphaned Windows logins (AD'de bulunmayan hesaplar) | Medium | |
| AZ-003 | SQL authentication logins | Medium | Azure SQL DB |
| AZ-004 | Contained users with passwords | Medium | Azure SQL DB |
| AZ-006 | Database principals by authentication type | Info | Azure SQL DB |

### Authorization

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| PRIV-001 | sysadmin role members | High | |
| PRIV-002 | High-impact server permissions (CONTROL SERVER vb.) | High | |
| PRIV-003 | public server role permissions | Medium | |
| PRIV-004 | IMPERSONATE LOGIN grants | High | |
| PRIV-005 | Orphaned database users | Low | |
| PRIV-006 | guest user access in user databases | Medium | Tümü |
| PRIV-007 | db_owner role members | Info | Tümü |
| PRIV-008 | TRUSTWORTHY databases | High | |
| PRIV-009 | Database ownership | Low | |
| PRIV-010 | public database role permissions | Medium | Tümü |
| PRIV-011 | Server roles with direct elevation-of-privilege risk (securityadmin, CONTROL SERVER verilmiş roller) | High | |
| PRIV-012 | sysadmin members: individual accounts | Medium | |
| PRIV-013 | Powerful server roles: individual accounts | Low | |
| PRIV-014 | Server permissions granted to logins and roles | Low | |
| PRIV-015 | Custom server roles without members | Low | |
| PRIV-016 | Custom database roles without members | Low | Tümü |
| AZ-005 | dbmanager and loginmanager members | High | Azure SQL DB |

### Database Configuration

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| DB-001 | Database-level cross database ownership chaining | Medium | |
| DB-002 | User database owned by sysadmin login | Low | |
| DB-003 | User database owned by Windows account | Low | |
| DB-004 | AUTO_CLOSE enabled | Low | |

### Encryption

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| ENC-001 | Connection encryption (TLS / Force Encryption; RDS'te `rds.force_ssl`) | Medium | |
| ENC-002 | Transparent Data Encryption (TDE) | Medium | |
| ENC-003 | Certificate expiration (90 gün) | Medium | |
| ENC-004 | Weak symmetric key algorithms | Medium | Tümü |
| ENC-005 | Backup encryption (son 30 gün) | Low | RDS N/A |
| AZ-007 | Transparent Data Encryption (TDE) | Medium | Azure SQL DB |

### Auditing

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| AUD-001 | SQL Server Audit | Medium | |
| AUD-002 | Server audit specification coverage | Medium | |
| AUD-003 | Number of error log files | Low | RDS N/A |

### Server Configuration

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| SRV-001 | SQL Server version support (End of Support) | High | |
| SRV-002 | Service accounts (LocalSystem / NETWORK SERVICE) | Medium | RDS N/A |
| SRV-003 | Default TCP port | Low | |
| SRV-004 | Sample databases | Low | |
| SRV-005 | Linked server login mappings | High | |
| SRV-006 | Endpoint encryption (Mirroring / AG / Service Broker) | Medium | |
| SRV-007 | Pending configuration changes (configured value ile running value farkı) | Low | |

### Backup & Recovery

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| BAK-001 | Recent full backups (7 gün) | Medium | RDS N/A |
| BAK-002 | Transaction log backups (24 saat) | Medium | RDS N/A |

### Network Security

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| AZ-001 | Server-level firewall rules ("Allow Azure services", geniş IP aralıkları) | High | Azure SQL DB |
| AZ-002 | Database-level firewall rules | High | Azure SQL DB |

### Azure Configuration

| Id | Kontrol | Severity | Platform |
|---|---|---|---|
| AZ-008 | Azure resource settings (manuel doğrulama: Entra-only authentication, public network access, minimal TLS, Defender for SQL, auditing) | Info | Azure SQL DB |

> AZ-008 T-SQL ile okunamayan Azure ayarlarını listeler. Raporda her ayar için doğrulama amaçlı `az` CLI komutu verilir.

## Sonuçları yorumlama

| Status | Anlamı |
|---|---|
| **Fail** | Net güvenlik riski veya önerilen yapılandırmaya aykırı ayar. Öncelikli aksiyon gerekir. |
| **Warning** | Güvenlikle ilgili bulgu. İncelenmeli, büyük olasılıkla düzeltilmeli. |
| **Pass** | Kontrol beklenen kurala uyuyor. |
| **Info** | Bilgi amaçlı liste, örneğin access review için. Skora dahil değildir. |
| **N/A** | Kontrol bu ortamda uygulanamaz veya yetki yetersiz. |
| **Error** | Kontrol çalıştırılamadı (yetki, sürüm uyumsuzluğu vb.). Bulgu detayında hata mesajı yer alır. |

**Güvenlik skoru**, `Pass`, `Warning` ve `Fail` sonuçlarının Severity ağırlıklarına göre hesaplanır (High = 10, Medium = 5, Low = 2; Warning yarım puan alır). `Info`, `N/A` ve `Error` sonuçları skora dahil edilmez. Skor bir karşılaştırma göstergesidir, tek başına bir uyumluluk (compliance) ölçüsü değildir.

## Güvenlik notları

- Script yalnızca `SELECT`, sistem view'ları ve `xp_loginconfig` / `xp_instance_regread` gibi okuma amaçlı extended procedure'ler kullanır.
- **AUTH-008** ve **AUTH-009** kontrolleri değerlendirme anındaki aktif oturumlara (sys.dm_exec_connections) bakar; geçmiş bağlantıları göremez. Sonuçların anlamlı olması için değerlendirmeyi uygulamaların çalıştığı saatlerde yapın. VIEW SERVER STATE yetkisi gerekir.
- **AUTH-010** kontrolü sp_validatelogins ile Windows login'lerini Active Directory'de sorgular; sysadmin veya securityadmin yetkisi gerekir.
- **AUTH-005** kontrolü `PWDCOMPARE` ile parola hash'lerini yerel olarak karşılaştırır. Parolalar ve hash'ler rapora yazılmaz. Bu kontrol `CONTROL SERVER` yetkisi gerektirir.
- Entra access token yalnızca bellekte tutulur, rapora veya diske yazılmaz.
- Rapor; login adları, veritabanı adları, firewall kuralları ve yapılandırma detayları içerir. **Raporu hassas veri olarak saklayın** ve yalnızca yetkili kişilerle paylaşın.
- Önerilen T-SQL değişikliklerini production ortamına uygulamadan önce test ortamında doğrulayın.

## Lisans

[MIT License](LICENSE)

---

**Baki Çubuk** · [bakicubuk.com](https://bakicubuk.com)
