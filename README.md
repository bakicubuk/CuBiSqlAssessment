# CuBİ SQL Server Security Assessment

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![SQL Server](https://img.shields.io/badge/SQL%20Server-2012%2B-CC2927?logo=microsoftsqlserver&logoColor=white)
![Checks](https://img.shields.io/badge/checks-44-0f5ea8)
![License](https://img.shields.io/badge/license-MIT-green)

**CuBİ SQL Server Security Assessment**, SQL Server instance'larının güvenlik yapılandırmasını hızlıca değerlendiren, tek dosyalık bir PowerShell aracıdır. Bir veya birden fazla instance'a bağlanır, **yalnızca read-only sorgular** çalıştırır ve sonuçları interaktif bir **HTML raporu** olarak sunar. Sonuçlar ayrıca JSON ve CSV olarak dışa aktarılabilir.

> Bu araç yüksek seviyeli güvenlik göstergelerini tespit eder. Tam bir security audit veya penetration test yerine geçmez.

## Özellikler

- **44 güvenlik kontrolü**: 7 kategori altında toplanır.
- **Grafik bağlantı penceresi**: Parametresiz çalıştırınca veya `Start-CuBiSqlAssessment.cmd` dosyasına çift tıklayınca açılır. Bağlantı ve yetki testi yapılabilir.
- **Read-only**: Script hiçbir ayarı değiştirmez. Önerilen düzeltmeler raporda örnek T-SQL olarak verilir.
- **Tek dosya, bağımlılık yok**: Modül kurulumu gerekmez, .NET içindeki `System.Data.SqlClient` kullanılır.
- **Interaktif HTML raporu**: Instance bazlı güvenlik skoru, Status / Severity / Category filtreleri, arama, detay tabloları, kopyalanabilir T-SQL ve Microsoft Learn referansları.
- **Çoklu instance**: Tek çalıştırmada birden fazla instance değerlendirilir. Bağlanılamayan instance'lar raporda ayrıca gösterilir.
- **JSON / CSV çıktısı**: Sonuçları arşivleyebilir, Excel'de açabilir veya `-FromJson` ile raporu sonradan yeniden üretebilirsiniz.
- **Windows PowerShell 5.1 ve PowerShell 7+** ile çalışır.

## Ekran görüntüleri

Bağlantı penceresi:

![Bağlantı penceresi](images/connection-dialog.png)

Instance özeti, güvenlik skoru ve filtreler:

![Rapor özeti](images/report-summary.png)

Bulgu detayı; açıklama, öneri, örnek T-SQL ve referans:

![Bulgu detayı](images/report-findings.png)

> Ekran görüntüleri örnek (demo) veriyle oluşturulmuştur.

## Gereksinimler

| Gereksinim | Açıklama |
|---|---|
| PowerShell | Windows PowerShell 5.1 veya PowerShell 7.x |
| SQL Server | SQL Server 2012 ve sonrası, Azure SQL Managed Instance. Azure SQL Database desteklenmez. |
| Yetki | En doğru sonuç için **sysadmin**. Daha düşük yetkilerde bazı kontroller `Error` veya `NotApplicable` döner. |
| Ağ | Çalıştırılan makineden SQL Server portuna (varsayılan 1433) erişim |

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
2. **Authentication** olarak Windows Authentication veya SQL Server Authentication seçin.
3. Gerekirse **Encrypt connection** ve **Trust server certificate** seçeneklerini işaretleyin.
4. **Çıktı klasörü** ve **Rapor** formatlarını seçin.
5. **Bağlantıyı test et** ile her instance için bağlantıyı, sürümü ve sysadmin yetkisini kontrol edin.
6. **Değerlendirmeyi başlat** ile değerlendirmeyi çalıştırın. İlerleme PowerShell penceresinde görünür, bitince HTML raporu açılır.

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

Belirli kontrolleri hariç tutma (wildcard desteklenir):

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -SqlInstance SQL01 -ExcludeCheck 'BAK-*', 'SRV-003'
```

Kayıtlı bir JSON sonucundan raporu yeniden üretme (sunucuya bağlanmaz):

```powershell
.\Invoke-CuBiSqlAssessment.ps1 -FromJson .\CuBi-SQL-Assessment\CuBi-SQL-Assessment_20261203_101500.json
```

### Parametreler

| Parametre | Açıklama |
|---|---|
| `-SqlInstance` | Değerlendirilecek instance adı veya adları. Örnek: `SQL01`, `SQL01\INST1`, `"10.0.0.5,1433"`. Verilmezse bağlantı penceresi açılır. |
| `-Gui` | Parametrelerle birlikte verilse bile bağlantı penceresini açar; verilen değerler pencerede varsayılan olarak gelir. |
| `-Credential` | SQL Authentication için kullanıcı bilgisi. Verilmezse Windows Authentication kullanılır. |
| `-Encrypt` | Bağlantıyı TLS ile şifreler. |
| `-TrustServerCertificate` | Sunucu sertifikasını doğrulamadan kabul eder (self-signed sertifikalar için). |
| `-ConnectTimeout` | Bağlantı zaman aşımı, saniye. Varsayılan: `15` |
| `-QueryTimeout` | Sorgu zaman aşımı, saniye. Varsayılan: `120` |
| `-ExcludeCheck` | Çalıştırılmayacak kontrol Id'leri. Wildcard desteklenir. |
| `-FromJson` | JSON sonucundan raporu yeniden üretir. |
| `-OutputPath` | Çıktı klasörü. Varsayılan: `.\CuBi-SQL-Assessment` |
| `-Format` | `Html`, `Json`, `Csv`. Varsayılan: `Html, Json` |
| `-NoOpen` | HTML raporu otomatik olarak açılmaz. |

## Kontroller

### Surface Area

| Id | Kontrol | Severity |
|---|---|---|
| CFG-001 | xp_cmdshell disabled | High |
| CFG-002 | Ole Automation Procedures disabled | Medium |
| CFG-003 | CLR integration ve clr strict security | Medium |
| CFG-004 | Ad Hoc Distributed Queries disabled | Medium |
| CFG-005 | Cross DB Ownership Chaining disabled | Medium |
| CFG-006 | Remote Access disabled | Low |
| CFG-007 | Remote Dedicated Admin Connection (DAC) | Low |
| CFG-008 | Database Mail XPs | Low |
| CFG-009 | Startup procedures | Medium |
| CFG-010 | Contained Database Authentication | Medium |
| CFG-011 | Default Trace enabled | Low |
| CFG-012 | External Scripts disabled | Medium |

### Authentication

| Id | Kontrol | Severity |
|---|---|---|
| AUTH-001 | Authentication Mode (Windows / Mixed) | Medium |
| AUTH-002 | sa login (disabled / renamed) | High |
| AUTH-003 | SQL login CHECK_POLICY | Medium |
| AUTH-004 | Privileged SQL login CHECK_EXPIRATION | Low |
| AUTH-005 | Weak SQL login passwords (boş, login adı ile aynı, yaygın parolalar) | High |
| AUTH-006 | Login auditing (failed logins) | Medium |
| AUTH-007 | Broad Windows group logins (BUILTIN, Everyone, SYSTEM) | Medium |

### Authorization

| Id | Kontrol | Severity |
|---|---|---|
| PRIV-001 | sysadmin role members | High |
| PRIV-002 | High-impact server permissions (CONTROL SERVER vb.) | High |
| PRIV-003 | public server role permissions | Medium |
| PRIV-004 | IMPERSONATE LOGIN grants | High |
| PRIV-005 | Orphaned database users | Low |
| PRIV-006 | guest user access in user databases | Medium |
| PRIV-007 | db_owner role members | Info |
| PRIV-008 | TRUSTWORTHY databases | High |
| PRIV-009 | Database ownership | Low |

### Encryption

| Id | Kontrol | Severity |
|---|---|---|
| ENC-001 | Connection encryption (TLS / Force Encryption) | Medium |
| ENC-002 | Transparent Data Encryption (TDE) | Medium |
| ENC-003 | Certificate expiration (90 gün) | Medium |
| ENC-004 | Weak symmetric key algorithms | Medium |
| ENC-005 | Backup encryption (son 30 gün) | Low |

### Auditing

| Id | Kontrol | Severity |
|---|---|---|
| AUD-001 | SQL Server Audit | Medium |
| AUD-002 | Server audit specification coverage | Medium |
| AUD-003 | Number of error log files | Low |

### Server Configuration

| Id | Kontrol | Severity |
|---|---|---|
| SRV-001 | SQL Server version support (End of Support) | High |
| SRV-002 | Service accounts (LocalSystem / NETWORK SERVICE) | Medium |
| SRV-003 | Default TCP port | Low |
| SRV-004 | Sample databases | Low |
| SRV-005 | Linked server login mappings | High |
| SRV-006 | Endpoint encryption (Mirroring / AG / Service Broker) | Medium |

### Backup & Recovery

| Id | Kontrol | Severity |
|---|---|---|
| BAK-001 | Recent full backups (7 gün) | Medium |
| BAK-002 | Transaction log backups (24 saat) | Medium |

## Sonuçları yorumlama

| Status | Anlamı |
|---|---|
| **Fail** | Güvenlik açığı veya önerilen yapılandırmaya aykırı ayar tespit edildi. |
| **Warning** | Riskli olabilecek bir durum var. Ortamınıza göre değerlendirilmesi gerekir. |
| **Pass** | Kontrol başarılı. |
| **Info** | Bilgi amaçlı liste, örneğin access review için. |
| **N/A** | Kontrol bu ortamda geçerli değil veya yetki yetersiz. |
| **Error** | Kontrol çalıştırılamadı (yetki, sürüm uyumsuzluğu vb.). Bulgu detayında hata mesajı yer alır. |

**Güvenlik skoru**, `Pass`, `Warning` ve `Fail` sonuçlarının Severity ağırlıklarına göre hesaplanır (High = 10, Medium = 5, Low = 2; Warning yarım puan alır). `Info`, `N/A` ve `Error` sonuçları skora dahil edilmez. Skor bir karşılaştırma göstergesidir, tek başına bir uyumluluk (compliance) ölçüsü değildir.

## Güvenlik notları

- Script yalnızca `SELECT`, sistem view'ları ve `xp_loginconfig` / `xp_instance_regread` gibi okuma amaçlı extended procedure'ler kullanır.
- **AUTH-005** kontrolü `PWDCOMPARE` ile parola hash'lerini yerel olarak karşılaştırır. Parolalar ve hash'ler rapora yazılmaz. Bu kontrol `CONTROL SERVER` yetkisi gerektirir.
- Rapor; login adları, veritabanı adları ve yapılandırma detayları içerir. **Raporu hassas veri olarak saklayın** ve yalnızca yetkili kişilerle paylaşın.
- Önerilen T-SQL değişikliklerini production ortamına uygulamadan önce test ortamında doğrulayın.

## Lisans

[MIT License](LICENSE)

---

**Baki Çubuk** · [bakicubuk.com](https://bakicubuk.com)
