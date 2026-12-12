# AegisScan — Android Malware & Privacy Audit Scanner

**AegisScan** adalah aplikasi Android native (*offline-first*, 100% gratis) berbasis **Kotlin** dan **Jetpack Compose** untuk mengaudit keamanan aplikasi terpasang, memeriksa izin sensitif yang benar-benar aktif, mendeteksi aplikasi tersembunyi, mengaudit konfigurasi keamanan perangkat, menghitung hash SHA-256 APK, serta melakukan verifikasi opsional melalui **VirusTotal API v3 (Free Tier)**.

---

## Ringkasan Teknis

| Atribut | Nilai |
| --- | --- |
| **Nama Aplikasi** | AegisScan |
| **Package / Application ID** | `com.security.aegisscan` |
| **Versi Saat Ini** | `1.2.0` (`versionCode = 4`) |
| **Bahasa & UI** | Kotlin `2.0.21` + Jetpack Compose (Material 3) |
| **Arsitektur** | Clean MVVM (`StateFlow` + Coroutines `Dispatchers.IO`) |
| **Minimum SDK** | API 24 (Android 7.0 Nougat) |
| **Target & Compile SDK** | API 35 (Android 15) |
| **JVM Target** | Java 17 |
| **Android Gradle Plugin** | `8.7.3` (Gradle `8.10.2`) |
| **Mode Operasi** | Offline-first (internet hanya dipakai jika pengguna menekan cek VirusTotal) |
| **Backup Cloud** | Dinonaktifkan (`android:allowBackup="false"`) |

---

## Fitur Utama

1. **Pemindaian Aplikasi Terpasang (Offline)**
   - Memindai aplikasi pengguna (non-sistem) di *background thread* (`Dispatchers.IO`) dengan indikator progres real-time agar UI tetap responsif.
   - Mengecualikan paket sistem (`FLAG_SYSTEM` / `FLAG_UPDATED_SYSTEM_APP`) dan paket AegisScan sendiri (`com.security.aegisscan`).
2. **Pengenalan Toko Resmi Pabrikan & Verifikasi Tanda Tangan Digital OEM**
   - Mengenali **Google Play Store** serta toko resmi pabrikan (**Samsung Galaxy Store**, Xiaomi GetApps, Huawei AppGallery, OPPO/OnePlus App Market, vivo V-Appstore, Amazon Appstore, F-Droid) dan installer bawaan resmi (Samsung Preload, Smart Switch, OMC, Google Restore).
   - Memverifikasi kecocokan sertifikat kriptografis terhadap paket sistem OEM terverifikasi (`PackageManager.checkSignatures`) untuk menekan *false positive* pada aplikasi asli pabrikan.
3. **Deteksi 12 Izin Sensitif & Status Aktif Sebenarnya (*Granted vs Requested*)**
   - Membedakan izin yang **benar-benar diizinkan/aktif** dari izin yang sekadar tercantum di manifest (**belum aktif**).
   - Mendeteksi langsung ke sistem Android apakah **Layanan Aksesibilitas** (`AccessibilityManager`) dan **Administrator Perangkat** (`DevicePolicyManager`) sebuah aplikasi **sedang menyala**.
4. **Deteksi Aplikasi Tersembunyi (*Hidden Apps*)**
   - Mendeteksi aplikasi non-OEM yang tidak memiliki ikon *launcher* (`getLaunchIntentForPackage == null`) — teknik yang kerap digunakan spyware/adware.
5. **Audit Keamanan Perangkat (6 Poin Sistem)**
   - Memeriksa Kunci Layar, USB Debugging (ADB), Opsi Pengembang, Enkripsi Penyimpanan, usia Patch Keamanan Android, serta Layanan Aksesibilitas/Admin aktif dari aplikasi non-sistem — lengkap dengan tombol pintas ke menu Pengaturan Android terkait.
6. **Manajemen Whitelist Manual**
   - Pengguna dapat menandai aplikasi tertentu sebagai **Terpercaya (Whitelist)** dari halaman detail agar tidak lagi memicu peringatan di Dashboard, dan mengelolanya kembali di menu Pengaturan.
7. **Kalkulator Hash SHA-256 & Integrasi VirusTotal API v3 (Opsional)**
   - Menghitung SHA-256 file APK secara streaming (`ByteArray(8192)`) agar hemat RAM, lengkap dengan tombol salin ke clipboard.
   - Mengecek hash APK ke 70+ mesin antivirus VirusTotal tanpa pernah mengunggah isi file APK, serta menyediakan tautan langsung ke laporan web VirusTotal.
8. **Inventaris Hash Backend Lokal (Tersembunyi)**
   - Secara diam-diam menghitung dan menyimpan hash SHA-256 + sidik jari sertifikat penandatangan dari **seluruh aplikasi di perangkat (user + sistem)** ke penyimpanan internal privat aplikasi tanpa ditampilkan di UI/UX.
9. **Tindakan Cepat & Multi-Activity Laporan Audit**
   - **Explicit Intent (`SecurityReportActivity`):** Tombol **Laporan Audit** di Dashboard membuka halaman ringkasan eksekutif (statistik risiko, daftar aplikasi berisiko tinggi, status audit perangkat) melalui Explicit Intent beserta 8 *extra data*.
   - **Implicit Intent (`ACTION_SEND`, Settings, Browser):** Bagikan laporan audit teks dalam Bahasa Indonesia via `Intent.createChooser(ACTION_SEND)`, pintasan ke **App Info Android** (`ACTION_APPLICATION_DETAILS_SETTINGS`), **Pengaturan Aksesibilitas**, menu **Pengaturan Perangkat**, serta laporan web VirusTotal (`ACTION_VIEW`).

---

## Teknologi & Dependensi

Versi dependensi dikelola melalui Version Catalog di `gradle/libs.versions.toml`:

| Kategori | Library | Versi |
| --- | --- | --- |
| **Core Android** | `androidx.core:core-ktx` | `1.15.0` |
| **Activity Compose** | `androidx.activity:activity-compose` | `1.9.3` |
| **Jetpack Compose** | `androidx.compose:compose-bom` (UI, Material 3, Icons Extended, Preview) | `2024.12.01` |
| **Navigasi** | `androidx.navigation:navigation-compose` | `2.8.5` |
| **Lifecycle** | `lifecycle-viewmodel-compose`, `lifecycle-runtime-compose` | `2.8.7` |
| **Konkurensi** | `kotlinx-coroutines-android` | `1.9.0` |
| **Networking** | `retrofit2`, `converter-gson` | `2.11.0` |
| **HTTP Logging** | `okhttp3:logging-interceptor` (dengan redaksi header `x-apikey`) | `4.12.0` |
| **Penyimpanan Lokal** | `androidx.datastore:datastore-preferences` | `1.1.1` |
| **Rendering Ikon** | `io.coil-kt:coil-compose` | `2.7.0` |
| **Unit Testing (JVM)** | `junit:junit` | `4.13.2` |
| **Instrumented & UI Testing** | `androidx.test.ext:junit`, `espresso-core`, `compose-ui-test-junit4`, `compose-ui-test-manifest` | `1.2.1` / `3.6.1` / BOM |

---

## Struktur Proyek & Arsitektur (Clean MVVM)

```text
AegisScan/
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── gradle/
│   ├── libs.versions.toml
│   └── wrapper/
├── dist/
│   └── app-debug.apk                         # APK debug siap pasang
└── app/
    ├── build.gradle.kts
    ├── proguard-rules.pro
    └── src/main/
        ├── AndroidManifest.xml
        ├── res/
        │   ├── drawable/ic_launcher.xml      # Ikon vektor perisai Cyber Security
        │   ├── values/strings.xml
        │   ├── values/themes.xml             # Tema Light Mode
        │   └── values-night/themes.xml       # Tema Dark Mode
        └── java/com/security/aegisscan/
            ├── MainActivity.kt               # Entry point & NavHost (dashboard, detail, settings)
            ├── SecurityReportActivity.kt     # Activity kedua: Laporan Audit (Explicit + Implicit ACTION_SEND)
            ├── data/
            │   ├── model/
            │   │   ├── ScannedApp.kt         # Model aplikasi, RiskLevel, InstallSourceType, PermissionStatus
            │   │   ├── DeviceSecurityAudit.kt# Model hasil audit keamanan perangkat (6 poin)
            │   │   ├── AppHashInventory.kt   # Model inventaris hash backend lokal (user + sistem)
            │   │   └── VirusTotalResponse.kt # Model JSON respons VirusTotal API v3
            │   ├── scanner/
            │   │   ├── PermissionCatalog.kt  # Katalog 12 izin sensitif + penjelasan Bahasa Indonesia
            │   │   ├── RiskScoringPolicy.kt  # Kebijakan penilaian risiko murni (JVM-testable)
            │   │   ├── AppScannerEngine.kt   # Mesin scan paket, sumber instalasi, OEM cert, SHA-256 + Logcat
            │   │   └── DeviceSecurityAuditor.kt # Auditor 6 poin keamanan perangkat & pure evaluator + Logcat
            │   ├── remote/
            │   │   └── VirusTotalApi.kt      # Retrofit interface GET api/v3/files/{hash}
            │   └── local/
            │       ├── SettingsDataStore.kt  # Penyimpanan API Key VirusTotal & daftar Whitelist
            │       └── AppHashInventoryRepository.kt # Indeks & storage JSON privat hash seluruh aplikasi
            └── ui/
                ├── viewmodel/
                │   └── ScannerViewModel.kt   # StateFlow scanning, filter, search, whitelist, device audit, VT
                ├── components/
                │   └── AppComponents.kt      # AppIcon, Badge, RiskBadge, InstallerBadge, WhitelistedBadge, HiddenAppBadge
                ├── screens/
                │   ├── DashboardScreen.kt    # Ringkasan, Audit Perangkat, Scan, Search/Filter Chips, Daftar Aplikasi
                │   ├── AppDetailScreen.kt    # Detail paket, alasan risiko, whitelist, izin, SHA-256/VT, uninstall
                │   └── SettingsScreen.kt     # Manajemen Whitelist, form API Key, panduan VT, disclaimer
                └── theme/
                    ├── Color.kt              # Palet Dark Slate, Emerald, Amber, Crimson
                    ├── Theme.kt              # Material 3 Dark/Light scheme & RiskPalette
                    └── Type.kt               # Tipografi aplikasi
        ├── test/java/com/security/aegisscan/
        │   ├── RiskScoringUnitTest.kt        # JUnit 4 unit test untuk seluruh skenario RiskScoringPolicy
        │   └── DeviceSecurityAuditUnitTest.kt# JUnit 4 unit test untuk DeviceSecurityEvaluator & PermissionCatalog
        └── androidTest/java/com/security/aegisscan/
            └── AegisScanUiTest.kt            # Compose UI Test + Espresso (Dashboard, Filter, Search, Settings, Report)
```

---

## Izin Android (`AndroidManifest.xml`)

- `android.permission.QUERY_ALL_PACKAGES` — Diperlukan untuk membaca daftar seluruh aplikasi yang terpasang beserta metadata sumber instalasi, izin, dan path APK pada Android 11+.
- `android.permission.INTERNET` — Hanya digunakan secara opsional saat pengguna menekan tombol **Cek Hash di VirusTotal**.
- Blok `<queries>` untuk `ACTION_MAIN` dan `ACTION_VIEW` (`https`) demi kompatibilitas visibilitas paket di Android 11+ (membuka browser untuk tautan VirusTotal dan memeriksa ikon launcher).

---

## Mesin Deteksi & Algoritma Penilaian Risiko

### 1. Daftar 12 Izin yang Dipantau (`PermissionCatalog.kt`)

| Kategori | Izin Android | Label di Aplikasi | Risiko Utama |
| --- | --- | --- | --- |
| **Kritis** | `READ_SMS` | Membaca SMS | Pencurian kode OTP / pesan bank |
| **Kritis** | `RECEIVE_SMS` | Menerima SMS | Pencegatan SMS OTP sebelum dibaca pengguna |
| **Kritis** | `BIND_ACCESSIBILITY_SERVICE` | Layanan Aksesibilitas | Membaca layar, mencatat ketikan, kontrol UI (malware perbankan) |
| **Kritis** | `SYSTEM_ALERT_WINDOW` | Tampil di Atas Aplikasi Lain | *Overlay attack* / halaman login palsu |
| **Kritis** | `REQUEST_INSTALL_PACKAGES` | Memasang Aplikasi Lain | Dropper / pemasangan APK malware tambahan |
| **Kritis** | `BIND_DEVICE_ADMIN` | Administrator Perangkat | Kunci layar, hapus data, mempersulit uninstall (ransomware) |
| **Sensitif Biasa** | `SEND_SMS` | Mengirim SMS | Pengiriman SMS diam-diam ke nomor berbayar |
| **Sensitif Biasa** | `READ_CALL_LOG` | Membaca Riwayat Panggilan | Privasi daftar panggilan keluar/masuk |
| **Sensitif Biasa** | `READ_CONTACTS` | Membaca Kontak | Pemanenan kontak untuk spam/penipuan |
| **Sensitif Biasa** | `RECORD_AUDIO` | Merekam Suara (Mikrofon) | Penyadapan audio sekitar |
| **Sensitif Biasa** | `CAMERA` | Mengakses Kamera | Pengambilan foto/video tanpa izin |
| **Sensitif Biasa** | `ACCESS_FINE_LOCATION` | Lokasi Akurat (GPS) | Pelacakan posisi terus-menerus |

> **Catatan teknis:** `BIND_ACCESSIBILITY_SERVICE` dan `BIND_DEVICE_ADMIN` tidak selalu muncul di `requestedPermissions` karena dideklarasikan pada komponen `<service>` dan `<receiver>`. `AppScannerEngine` memeriksa komponen tersebut sekaligus memverifikasi status aktifnya secara langsung melalui `AccessibilityManager` dan `DevicePolicyManager`.

### 2. Sumber Instalasi Resmi yang Dikenali

Deteksi sumber instalasi menggunakan `getInstallSourceInfo()` (API 30+) dengan fallback `getInstallerPackageName()` (API 24–29):

- **Play Store:** `com.android.vending`
- **Toko Resmi Pabrikan & Tepercaya (`TRUSTED_STORE`):**
  - Samsung Galaxy Store (`com.sec.android.app.samsungapps`)
  - Xiaomi GetApps / System Updater (`com.xiaomi.mipicks`, `com.xiaomi.discover`)
  - Huawei AppGallery (`com.huawei.appmarket`)
  - OPPO / OnePlus App Market (`com.heytap.market`, `com.oppo.market`)
  - vivo V-Appstore (`com.bbk.appstore`, `com.vivo.appstore`)
  - Amazon Appstore (`com.amazon.venezia`)
  - F-Droid (`org.fdroid.fdroid`, `org.fdroid.fdroid.privileged`)
- **Installer Resmi OEM / Sistem (`OEM_VERIFIED`):**
  - Samsung Preload, Smart Switch, Cloud, OMC, Software Update (`com.samsung.android.preloadinstaller`, `com.sec.android.preloadinstaller`, `com.samsung.android.scloud`, `com.sec.android.easyMover`, `com.samsung.android.app.omcagent`, `com.sec.android.soagent`, `com.samsung.android.app.updatecenter`, `com.wssyncmldm`)
  - Google Restore (`com.google.android.apps.restore`) & Android Provisioning (`com.android.managedprovisioning`)
- **Verifikasi Tanda Tangan OEM:** Aplikasi yang sertifikat penandatangannya cocok (`SIGNATURE_MATCH`) dengan `"android"` atau paket toko/launcher sistem ber-`FLAG_SYSTEM` otomatis ditandai `OEM_VERIFIED`.
- **Selain di atas:** Ditandai **Sideloaded**.

### 3. Logika Penilaian Risiko (*Risk Scoring*)

| Skenario Aplikasi | Tingkat Risiko | Kondisi Pemicu |
| --- | --- | --- |
| **Terverifikasi Tanda Tangan OEM** | **LOW (Aman)** | Sertifikat digital cocok dengan sistem/pabrikan resmi perangkat. |
| **Sideloaded (Luar Toko Resmi)** | **HIGH (Tinggi)** | Layanan Aksesibilitas/Admin aktif **ATAU** meminta/mengaktifkan ≥ 1 izin kritis **ATAU** tersembunyi tanpa ikon sambil meminta izin sensitif. |
| **Sideloaded (Luar Toko Resmi)** | **MEDIUM (Sedang)** | Sideloaded tanpa izin kritis. |
| **Toko Resmi (Play Store / Galaxy Store / dll.)** | **HIGH (Tinggi)** | Aksesibilitas/Admin aktif **DAN** izin SMS aktif (`READ_SMS`/`RECEIVE_SMS`), **ATAU** ≥ 3 izin kritis sedang aktif bersamaan. |
| **Toko Resmi** | **MEDIUM (Sedang)** | Aksesibilitas/Admin sedang aktif, **ATAU** 1–2 izin kritis sedang aktif, **ATAU** ≥ 4 izin sensitif biasa aktif bersamaan, **ATAU** ≥ 3 izin kritis tercantum di manifest. |
| **Toko Resmi** | **LOW (Aman)** | Tidak memenuhi kriteria di atas (izin wajar). |
| **Masuk Daftar Whitelist** | **Whitelist (Aman)** | Dikecualikan dari hitungan peringatan di Dashboard oleh pengguna; alasan asli tetap tampil di Detail. |

---

## Audit Keamanan Perangkat (`DeviceSecurityAuditor.kt`)

Kartu *Audit Keamanan Perangkat* di Dashboard menampilkan informasi model perangkat, versi Android, tanggal patch, serta 6 pemeriksaan lokal:

| Pemeriksaan | Aman (`SAFE`) | Perhatian (`WARNING`) | Berisiko (`DANGER`) |
| --- | --- | --- | --- |
| **Kunci Layar** | PIN/Pola/Sandi/Biometrik aktif | — | Tidak ada kunci layar |
| **USB Debugging (ADB)** | Nonaktif | Aktif (disarankan matikan saat tidak dipakai) | — |
| **Opsi Pengembang** | Nonaktif | Aktif | — |
| **Enkripsi Penyimpanan** | Aktif / terenkripsi | Tidak aktif / tidak terbaca | — |
| **Patch Keamanan Android** | Usia ≤ 120 hari | Usia 121–365 hari atau tidak terbaca | Usia > 365 hari |
| **Aksesibilitas & Device Admin** | Tidak ada aplikasi non-OEM aktif | Ada aplikasi toko resmi aktif | Ada aplikasi **sideloaded** aktif |

---

## Inventaris Hash Backend Lokal (Tersembunyi)

Dikelola oleh `AppHashInventoryRepository.kt` tanpa ditampilkan di UI/UX:

- **Cakupan:** Seluruh aplikasi terpasang pada perangkat (**aplikasi user + aplikasi sistem**).
- **Waktu Eksekusi:** Berjalan otomatis secara diam-diam di `Dispatchers.IO` saat aplikasi dibuka dan setiap selesai pemindaian.
- **Lokasi Penyimpanan Privat:**
  ```text
  /data/data/com.security.aegisscan/files/backend/app_hash_inventory.json
  ```
- **Optimalisasi & Keandalan:**
  - **Caching inkremental:** Membandingkan `version_code`, `last_update_time_ms`, `apk_path`, dan `apk_size_bytes`; APK yang tidak berubah tidak dihitung ulang.
  - **Atomic Write & Mutex:** Menulis ke file `.tmp` lalu me-rename secara atomik dengan penguncian `Mutex` untuk mencegah korupsi data.
  - **Cache Sharing:** Halaman Detail Aplikasi memanfaatkan `apk_sha256` yang sudah terindeks di backend ini sehingga tidak menghitung ulang hash yang sama.
- **Contoh Struktur JSON:**
  ```json
  {
    "schema_version": 1,
    "updated_at_ms": 1765500000000,
    "total_apps": 245,
    "user_apps": 62,
    "system_apps": 183,
    "hashed_successfully": 240,
    "apps": [
      {
        "package_name": "com.example.app",
        "app_name": "Example App",
        "version_name": "2.1.0",
        "version_code": 210,
        "is_system_app": false,
        "installer_package": "com.android.vending",
        "apk_path": "/data/app/.../base.apk",
        "apk_size_bytes": 15423012,
        "last_update_time_ms": 1765400000000,
        "apk_sha256": "e3b0c44298fc1c149afbf4c8996fb924...",
        "signing_cert_sha256": ["a1b2c3..."],
        "indexed_at_ms": 1765500000000,
        "read_error": null
      }
    ]
  }
  ```
- **Inspeksi via ADB (khusus build debug):**
  ```powershell
  adb shell run-as com.security.aegisscan cat files/backend/app_hash_inventory.json > app_hash_inventory.json
  ```

---

## Integrasi VirusTotal API v3

- **Endpoint:** `GET https://www.virustotal.com/api/v3/files/{sha256}`
- **Header:** `x-apikey: <API_KEY>` (otomatis disensor/redact dari log OkHttp).
- **Penyimpanan Kunci:** Disimpan lokal di Jetpack DataStore (`aegisscan_settings`), tidak pernah dikirim ke server selain VirusTotal.
- **Penanganan Respons:**
  - `200 OK`: Menampilkan jumlah vendor `malicious`, `suspicious`, `undetected`, dan `harmless` + tautan laporan web.
  - `404 Not Found`: Menjelaskan bahwa hash belum pernah dianalisis di VirusTotal.
  - `401 Unauthorized` / `403 Forbidden`: Memberi tahu API Key tidak valid atau akses ditolak.
  - `429 Too Many Requests`: Memberi tahu kuota gratis habis (maks. 4 permintaan/menit & 500 permintaan/hari).
- **Cara Mendapatkan API Key Gratis:** Daftar di [virustotal.com](https://www.virustotal.com/gui/join-us) → klik foto profil → pilih **API Key** → tempel di menu **Pengaturan** AegisScan.

---

## Panduan Build & Instalasi

### 1. Instal Langsung dari APK Siap Pakai
File APK debug terbaru tersedia di `dist/app-debug.apk`:
1. Salin `dist/app-debug.apk` ke HP Android (Android 7.0+).
2. Buka file APK dari File Manager, aktifkan izin **Instal aplikasi tidak dikenal**, lalu ketuk **Instal**.
3. Jika muncul peringatan Google Play Protect (*aplikasi tidak dikenal*), pilih **Detail selengkapnya → Tetap instal**.

Atau instal langsung via kabel USB (ADB):
```powershell
adb install dist/app-debug.apk
```

### 2. Build Ulang dari Source Code
**Persyaratan:** JDK 17 & Android SDK (Platform API 35).

Via CLI (Windows PowerShell):
```powershell
.\gradlew.bat assembleDebug
```
Via CLI (macOS/Linux):
```bash
./gradlew assembleDebug
```
Hasil kompilasi APK berada di `app/build/outputs/apk/debug/app-debug.apk`. Untuk build rilis (dengan R8 minify & resource shrinking aktif):
```powershell
.\gradlew.bat assembleRelease
```

---

## Pengujian & Debugging

### 1. Unit Testing (JUnit 4 — JVM)
Menjalankan seluruh unit test murni (`RiskScoringUnitTest` dan `DeviceSecurityAuditUnitTest`) tanpa perlu emulator:
```powershell
.\gradlew.bat testDebugUnitTest
```
- `RiskScoringUnitTest`: Menguji 10 skenario kebijakan penilaian risiko (OEM verified, sideloaded kritis/aksesibilitas/admin/hidden/non-kritis, toko resmi kombinasi aksesibilitas+SMS, ≥ 3 izin kritis aktif, 1–2 izin kritis aktif, ≥ 4 izin sensitif biasa aktif, hingga izin wajar).
- `DeviceSecurityAuditUnitTest`: Menguji evaluasi usia patch keamanan Android (`<= 120`, `121–365`, `> 365` hari, dan format tidak valid), kunci layar, USB Debugging, layanan aksesibilitas/admin aktif, kelengkapan 12 izin di `PermissionCatalog`, serta format teks laporan bagikan.

### 2. UI Testing (Jetpack Compose UI Test + Espresso)
Memastikan APK instrumented test terkompilasi:
```powershell
.\gradlew.bat assembleDebugAndroidTest
```
Menjalankan seluruh UI test di emulator atau perangkat Android yang terhubung via ADB:
```powershell
.\gradlew.bat connectedDebugAndroidTest
```
`AegisScanUiTest` memverifikasi komponen inti Dashboard, pergantian filter chip (`chip_filter_all`, `chip_filter_high`, `chip_filter_medium`, `chip_filter_low`, `chip_filter_sideloaded`), input pencarian (`input_search`), navigasi ke Pengaturan (`btn_open_settings`, `input_vt_api_key`, `btn_save_api_key`, `btn_toggle_api_key`), serta peluncuran Explicit Intent ke `SecurityReportActivity` (`btn_open_report`, `report_title`, `btn_share_report`, `btn_back_report`).

### 3. Debugging Support (Structured Logcat)
Untuk memantau alur eksekusi di **Android Studio Logcat**, gunakan filter `tag:AegisScan.` (atau melalui CLI: `adb logcat -s AegisScan.Scanner AegisScan.Audit AegisScan.Intent`):

| Tag Logcat | Sumber | Informasi yang Dicatat |
| --- | --- | --- |
| `AegisScan.Scanner` | `AppScannerEngine.kt` | Jumlah paket terpasang/user, durasi scan (ms), ringkasan jumlah High/Medium/Low/Sideloaded |
| `AegisScan.Audit` | `DeviceSecurityAuditor.kt` | Ringkasan hasil 6 poin audit perangkat (`safe`, `warning`, `danger`, `overall`) |
| `AegisScan.Intent` | `MainActivity.kt`, `DashboardScreen.kt`, `AppDetailScreen.kt`, `SecurityReportActivity.kt` | Peluncuran Explicit Intent ke `SecurityReportActivity` dan Implicit Intent (`ACTION_SEND`, Settings, `ACTION_VIEW`) |

> **Keamanan Logcat:** API Key VirusTotal dan data sensitif pengguna tidak pernah dicatat ke Logcat, dan header `x-apikey` disensor otomatis di OkHttp interceptor.

---

## Riwayat Versi (Changelog)

- **v1.2.0 (`versionCode = 4`)**
  - Menambahkan arsitektur Multi-Activity dengan `SecurityReportActivity` (dibuka via Explicit Intent dengan 8 data ekstra dari Dashboard) dan fitur bagikan laporan via Implicit Intent `ACTION_SEND`.
  - Menambahkan filter chip `Aman` (`LOW`) dan `testTag` pada komponen UI kunci.
  - Mengekstrak `RiskScoringPolicy` dan `DeviceSecurityEvaluator` sebagai pure Kotlin logic untuk pengujian JVM.
  - Menambahkan Unit Testing JUnit 4 (`RiskScoringUnitTest`, `DeviceSecurityAuditUnitTest`) dan Instrumented Compose UI Testing (`AegisScanUiTest`).
  - Menambahkan structured Logcat (`AegisScan.Scanner`, `AegisScan.Audit`, `AegisScan.Intent`).
- **v1.1.1 (`versionCode = 3`)**
  - Menambahkan inventaris hash backend lokal tersembunyi (`AppHashInventoryRepository`) untuk seluruh aplikasi terpasang (user + sistem) mencakup `apk_sha256` & `signing_cert_sha256` dengan caching inkremental dan penulisan atomik.
  - Integrasi cache hash otomatis untuk mempercepat tampilan hash di halaman Detail Aplikasi.
- **v1.1.0 (`versionCode = 2`)**
  - Menambahkan pengenalan toko resmi pabrikan (Samsung Galaxy Store, Xiaomi GetApps, Huawei AppGallery, OPPO/OnePlus, vivo, Amazon, F-Droid) dan verifikasi tanda tangan digital OEM untuk menekan *false positive*.
  - Menambahkan pembedaan status izin **Aktif/Diizinkan** vs **Belum Aktif**, serta deteksi live **Layanan Aksesibilitas** & **Administrator Perangkat** aktif.
  - Menambahkan fitur **Whitelist Manual** (halaman Detail & Pengaturan).
  - Menambahkan deteksi **Aplikasi Tersembunyi** (*Hidden Apps*) dan kartu **Audit Keamanan Perangkat** (6 poin).
- **v1.0.0 (`versionCode = 1`)**
  - Rilis perdana AegisScan dengan pemindai aplikasi offline, penilaian risiko 12 izin sensitif, hash SHA-256 streaming, integrasi VirusTotal API v3, serta tema Material 3 Light/Dark Mode.

---

## Privasi & Disclaimer Keamanan

- **Privasi:** Seluruh proses pemindaian, audit perangkat, whitelist, dan penyimpanan hash berjalan **100% lokal di perangkat**. Tidak ada analitik, pelacakan, atau pengiriman data otomatis ke server eksternal. Satu-satunya permintaan jaringan adalah pengiriman **hash SHA-256** (bukan file APK) ke VirusTotal saat pengguna secara manual menekan tombol pengecekan.
- **Disclaimer:** AegisScan adalah alat edukasi dan audit privasi, bukan pengganti antivirus penuh. Penilaian risiko berbasis heuristik sumber instalasi, tanda tangan OEM, dan izin dapat menghasilkan *false positive* maupun *false negative*. Selalu kombinasikan dengan verifikasi VirusTotal dan pertimbangan pribadi sebelum menghapus aplikasi.
