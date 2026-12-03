# Changelog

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
