package com.security.aegisscan.data.scanner

/** Katalog izin sensitif beserta penjelasan bahayanya (Bahasa Indonesia). */
object PermissionCatalog {

    data class Info(
        val permission: String,
        val label: String,
        val description: String,
        val critical: Boolean
    )

    const val READ_SMS = "android.permission.READ_SMS"
    const val RECEIVE_SMS = "android.permission.RECEIVE_SMS"
    const val SEND_SMS = "android.permission.SEND_SMS"
    const val BIND_ACCESSIBILITY_SERVICE = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    const val SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
    const val REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    const val READ_CALL_LOG = "android.permission.READ_CALL_LOG"
    const val READ_CONTACTS = "android.permission.READ_CONTACTS"
    const val RECORD_AUDIO = "android.permission.RECORD_AUDIO"
    const val CAMERA = "android.permission.CAMERA"
    const val ACCESS_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
    const val BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"

    val all: List<Info> = listOf(
        Info(
            READ_SMS, "Membaca SMS",
            "Dapat membaca seluruh isi SMS, termasuk kode OTP dan pesan dari bank. Sering disalahgunakan untuk mencuri OTP.",
            critical = true
        ),
        Info(
            RECEIVE_SMS, "Menerima SMS",
            "Dapat mencegat SMS yang masuk sebelum Anda melihatnya, termasuk kode verifikasi (OTP).",
            critical = true
        ),
        Info(
            BIND_ACCESSIBILITY_SERVICE, "Layanan Aksesibilitas",
            "Dapat membaca isi layar, mencatat ketikan, dan mengontrol aplikasi lain atas nama Anda. Izin favorit malware perbankan.",
            critical = true
        ),
        Info(
            SYSTEM_ALERT_WINDOW, "Tampil di Atas Aplikasi Lain",
            "Dapat menampilkan jendela di atas aplikasi lain, sehingga bisa dipakai membuat halaman login palsu (overlay attack).",
            critical = true
        ),
        Info(
            REQUEST_INSTALL_PACKAGES, "Memasang Aplikasi Lain",
            "Dapat meminta pemasangan APK lain, sehingga berpotensi mengunduh dan memasang malware tambahan.",
            critical = true
        ),
        Info(
            BIND_DEVICE_ADMIN, "Administrator Perangkat",
            "Dapat mengunci layar, menghapus data, dan menyulitkan proses uninstall. Sering dipakai ransomware.",
            critical = true
        ),
        Info(
            SEND_SMS, "Mengirim SMS",
            "Dapat mengirim SMS tanpa sepengetahuan Anda, misalnya ke nomor premium yang menguras pulsa.",
            critical = false
        ),
        Info(
            READ_CALL_LOG, "Membaca Riwayat Panggilan",
            "Dapat melihat siapa saja yang Anda telepon atau yang menelepon Anda.",
            critical = false
        ),
        Info(
            READ_CONTACTS, "Membaca Kontak",
            "Dapat membaca seluruh daftar kontak Anda, yang bisa dipakai untuk spam atau penipuan.",
            critical = false
        ),
        Info(
            RECORD_AUDIO, "Merekam Suara (Mikrofon)",
            "Dapat merekam suara di sekitar Anda, termasuk percakapan pribadi.",
            critical = false
        ),
        Info(
            CAMERA, "Mengakses Kamera",
            "Dapat mengambil foto atau video menggunakan kamera perangkat.",
            critical = false
        ),
        Info(
            ACCESS_FINE_LOCATION, "Lokasi Akurat (GPS)",
            "Dapat melacak posisi Anda secara akurat dan terus-menerus.",
            critical = false
        )
    )

    val byName: Map<String, Info> = all.associateBy { it.permission }

    /** Izin kritis yang dipakai dalam algoritma risiko tinggi. */
    val criticalPermissions: Set<String> = all.filter { it.critical }.map { it.permission }.toSet()

    /** Izin sensitif biasa (kamera, mikrofon, kontak, lokasi, dll). */
    val regularPermissions: Set<String> = all.filterNot { it.critical }.map { it.permission }.toSet()

    /** Izin yang dideklarasikan pada komponen (service/receiver), bukan `uses-permission`. */
    val componentPermissions: Set<String> = setOf(BIND_ACCESSIBILITY_SERVICE, BIND_DEVICE_ADMIN)

    /** Izin khusus AppOps yang statusnya dikelola di Pengaturan Khusus Android. */
    val specialPermissions: Set<String> = setOf(SYSTEM_ALERT_WINDOW, REQUEST_INSTALL_PACKAGES)

    fun labelOf(permission: String): String =
        byName[permission]?.label ?: permission.substringAfterLast('.')

    fun infoOf(permission: String): Info =
        byName[permission] ?: Info(
            permission,
            permission.substringAfterLast('.'),
            "Izin sensitif yang perlu diperhatikan.",
            critical = false
        )
}
