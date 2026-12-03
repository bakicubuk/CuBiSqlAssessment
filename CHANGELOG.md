# Changelog

## [1.3.0] - 2026-12-04

### Eklenenler

- 16 yeni kontrol; SQL Server ve Amazon RDS'te 61, Azure SQL Database'de 14 kontrol
- **Information** kategorisi
  - INFO-001 System overview: sürüm, patch seviyesi, edition, işletim sistemi, CPU / bellek, çalışma süresi
  - INFO-002 Contained Availability Groups (SQL Server 2022+)
- **Authentication**
  - AUTH-008 SQL Authentication usage: aktif oturumların ne kadarının SQL Authentication kullandığı
  - AUTH-009 NTLM Authentication usage: uzak Windows oturumlarında NTLM / Kerberos oranı, NTLM kullanan login / host / program listesi ve SPN kontrol komutları
  - AUTH-010 Orphaned Windows logins (`sp_validatelogins`)
- **Authorization**
  - PRIV-011 Server roles with direct elevation-of-privilege risk
  - PRIV-012 sysadmin members: individual accounts
  - PRIV-013 Powerful server roles: individual accounts
  - PRIV-014 Server permissions granted to logins and roles
  - PRIV-015 Custom server roles without members
  - PRIV-016 Custom database roles without members (tüm platformlar)
- **Database Configuration** kategorisi
  - DB-001 Database-level cross database ownership chaining
  - DB-002 User database owned by sysadmin login
  - DB-003 User database owned by Windows account
  - DB-004 AUTO_CLOSE enabled
- **Server Configuration**: SRV-007 Pending configuration changes

### Değişenler

- PRIV-009 önerisi güncellendi: veritabanı sahipliği sa yerine sysadmin olmayan, disable edilmiş özel bir login'e devredilmeli

## [1.2.0] - 2026-12-04

### Eklenenler

- **Amazon RDS for SQL Server** desteği
  - Platform otomatik algılanır (`rdsadmin` veritabanı)
  - AWS tarafından yönetilen 8 kontrol `N/A` olarak işaretlenir (CFG-007, AUTH-002, AUTH-006, AUD-003, SRV-002, ENC-005, BAK-001, BAK-002)
  - `rdsa` ve `rdsadmin` gibi AWS nesneleri bulgulardan hariç tutulur
  - ENC-001 RDS'te şifresiz bağlantıları kontrol eder ve `rds.force_ssl` önerir
- **Azure SQL Database** desteği
  - Her veritabanı için ayrı bağlantı; master erişimi yoksa doğrudan veritabanına bağlanma
  - Yeni kontroller: AZ-001 - AZ-008 (firewall kuralları, SQL authentication logins, contained users, dbmanager / loginmanager, principal türleri, TDE, Azure tarafında doğrulanacak ayarlar)
  - Microsoft Entra authentication: `EntraPassword`, `EntraIntegrated` ve `EntraToken` (Az.Accounts)
- Yeni kontrol: PRIV-010 public database role permissions (tüm platformlar)
- Yeni parametreler: `-Platform`, `-Authentication`, `-Database`
- Bağlantı penceresi
  - Platform seçimi (SQL Server / AWS RDS / Azure SQL Database), sunucu adından otomatik platform seçimi
  - Platforma göre değişen Authentication listesi
  - Açılır-kapanır **Bağlantı ayarları** (TLS, Timeout, Database) ve **Rapor ayarları** (çıktı klasörü, format, raporu aç) bölümleri
  - "Bağlantıyı test et" algılanan platformu da gösterir
- HTML raporu
  - Hedef, platform, rapor tarihi ve kontrol sayısı özet kutuları
  - **Sonuç özeti**: tıklanabilir status kartları, dağılım çubuğu ve "X / Y kontrol aksiyon gerektiriyor"
  - Sayaçlı status filtre butonları, **Tümünü aç / Tümünü kapat**
  - **Kategori ve status dağılımı** matrisi ve status açıklamaları
  - Kategoriye göre gruplanmış, açılır-kapanır bulgular ve **Başa dön** bağlantıları
- CSV çıktısına Platform sütunu

### Değişenler

- PRIV-006, PRIV-007 ve ENC-004 artık Azure SQL Database'de de çalışır

## [1.1.0] - 2026-12-03

### Eklenenler

- Grafik bağlantı penceresi (WinForms): `-SqlInstance` verilmeden çalıştırıldığında veya `-Gui` ile açılır
  - Çoklu instance (`;` ile ayrılmış), Windows / SQL Server Authentication, Encrypt ve Trust server certificate seçenekleri
  - Çıktı klasörü, rapor formatı ve "bitince raporu aç" seçimi
  - "Bağlantıyı test et": her instance için sürüm, bağlanan login ve sysadmin yetkisini gösterir
- Çift tıklama ile başlatmak için `Start-CuBiSqlAssessment.cmd`

### Değişenler

- Bağlantı ve sorgu hata mesajları sadeleştirildi (PowerShell wrapper mesajı yerine SQL Server'ın asıl hata mesajı gösterilir)

## [1.0.0] - 2026-12-03

İlk sürüm.

### Eklenenler

- 7 kategoride 44 güvenlik kontrolü: Surface Area, Authentication, Authorization, Encryption, Auditing, Server Configuration, Backup & Recovery
- Instance bazlı güvenlik skoru içeren interaktif HTML raporu (filtreler, arama, detay tabloları, kopyalanabilir T-SQL, Microsoft Learn referansları)
- JSON ve CSV çıktısı
- `-FromJson` ile kayıtlı sonuçtan raporu yeniden üretme
- `-ExcludeCheck` ile wildcard destekli kontrol hariç tutma
- Windows Authentication ve SQL Authentication, TLS bağlantı desteği
- Windows PowerShell 5.1 ve PowerShell 7+ uyumluluğu
