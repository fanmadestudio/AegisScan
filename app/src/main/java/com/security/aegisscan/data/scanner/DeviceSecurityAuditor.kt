package com.security.aegisscan.data.scanner

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.util.Log
import com.security.aegisscan.data.model.CheckStatus
import com.security.aegisscan.data.model.DeviceSecurityAudit
import com.security.aegisscan.data.model.ScannedApp
import com.security.aegisscan.data.model.SecurityCheckItem
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Fungsi evaluasi murni untuk 6 poin audit keamanan perangkat (tanpa ketergantungan Android Context).
 */
internal object DeviceSecurityEvaluator {

    fun evaluateScreenLock(isSecure: Boolean): SecurityCheckItem =
        if (isSecure) {
            SecurityCheckItem(
                id = "screen_lock",
                title = "Kunci Layar Perangkat",
                summary = "PIN, Pola, Kata Sandi, atau Biometrik aktif.",
                status = CheckStatus.SAFE
            )
        } else {
            SecurityCheckItem(
                id = "screen_lock",
                title = "Kunci Layar Tidak Aktif",
                summary = "Perangkat belum dilindungi PIN, Pola, atau Biometrik.",
                recommendation = "Aktifkan kunci layar di Pengaturan Keamanan agar data tidak mudah diakses orang lain.",
                status = CheckStatus.DANGER,
                settingsAction = Settings.ACTION_SECURITY_SETTINGS
            )
        }

    fun evaluateUsbDebugging(adbEnabled: Boolean): SecurityCheckItem =
        if (adbEnabled) {
            SecurityCheckItem(
                id = "usb_debugging",
                title = "USB Debugging (ADB) Aktif",
                summary = "Perangkat mengizinkan perintah ADB melalui kabel USB.",
                recommendation = "Matikan USB Debugging jika sedang tidak melakukan pengembangan atau transfer via ADB (mencegah risiko juice jacking).",
                status = CheckStatus.WARNING,
                settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            )
        } else {
            SecurityCheckItem(
                id = "usb_debugging",
                title = "USB Debugging (ADB)",
                summary = "Nonaktif (aman dari akses ADB yang tidak diinginkan).",
                status = CheckStatus.SAFE
            )
        }

    fun evaluateDeveloperOptions(devEnabled: Boolean): SecurityCheckItem =
        if (devEnabled) {
            SecurityCheckItem(
                id = "dev_options",
                title = "Opsi Pengembang Aktif",
                summary = "Menu Opsi Pengembang sedang dinyalakan.",
                recommendation = "Jika tidak dibutuhkan sehari-hari, Anda bisa menonaktifkannya untuk meminimalkan celah konfigurasi.",
                status = CheckStatus.WARNING,
                settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            )
        } else {
            SecurityCheckItem(
                id = "dev_options",
                title = "Opsi Pengembang",
                summary = "Nonaktif.",
                status = CheckStatus.SAFE
            )
        }

    fun evaluateStorageEncryption(isEncrypted: Boolean): SecurityCheckItem =
        if (isEncrypted) {
            SecurityCheckItem(
                id = "encryption",
                title = "Enkripsi Penyimpanan",
                summary = "Data internal perangkat terenkripsi.",
                status = CheckStatus.SAFE
            )
        } else {
            SecurityCheckItem(
                id = "encryption",
                title = "Enkripsi Penyimpanan",
                summary = "Status enkripsi tidak aktif atau tidak terbaca.",
                recommendation = "Pastikan enkripsi perangkat dan kunci layar aktif di Pengaturan Keamanan.",
                status = CheckStatus.WARNING,
                settingsAction = Settings.ACTION_SECURITY_SETTINGS
            )
        }

    fun evaluateSecurityPatch(
        patch: String,
        nowMillis: Long = System.currentTimeMillis()
    ): SecurityCheckItem {
        val trimmed = patch.trim()
        if (trimmed.isEmpty()) {
            return SecurityCheckItem(
                id = "security_patch",
                title = "Patch Keamanan Android",
                summary = "Tanggal patch keamanan tidak tersedia.",
                recommendation = "Periksa Pembaruan Perangkat Lunak di Pengaturan perangkat Anda.",
                status = CheckStatus.WARNING,
                settingsAction = Settings.ACTION_SETTINGS
            )
        }

        val parsedDate = runCatching {
            val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }
            sdf.parse(trimmed)
        }.getOrNull()

        if (parsedDate == null) {
            return SecurityCheckItem(
                id = "security_patch",
                title = "Patch Keamanan Android",
                summary = "Format tanggal patch tidak valid ($trimmed).",
                recommendation = "Periksa versi keamanan di Pengaturan perangkat.",
                status = CheckStatus.WARNING,
                settingsAction = Settings.ACTION_SETTINGS
            )
        }

        val daysOld = TimeUnit.MILLISECONDS.toDays(nowMillis - parsedDate.time)

        return when {
            daysOld <= 120 -> SecurityCheckItem(
                id = "security_patch",
                title = "Patch Keamanan Android",
                summary = "Terbaru ($trimmed).",
                status = CheckStatus.SAFE
            )

            daysOld <= 365 -> SecurityCheckItem(
                id = "security_patch",
                title = "Patch Keamanan Agak Lama",
                summary = "Patch terakhir $trimmed (sekitar ${daysOld / 30} bulan lalu).",
                recommendation = "Periksa Pembaruan Perangkat Lunak di Pengaturan untuk mendapatkan perbaikan celah keamanan terbaru.",
                status = CheckStatus.WARNING,
                settingsAction = Settings.ACTION_SETTINGS
            )

            else -> SecurityCheckItem(
                id = "security_patch",
                title = "Patch Keamanan Kedaluwarsa",
                summary = "Patch terakhir $trimmed (> 1 tahun lalu).",
                recommendation = "Perangkat lebih rentan terhadap eksploit lama. Hindari memasang APK dari luar toko resmi.",
                status = CheckStatus.DANGER,
                settingsAction = Settings.ACTION_SETTINGS
            )
        }
    }

    fun evaluateActivePrivilegedServices(
        activeSideloadedNames: List<String>,
        activeOfficialNames: List<String>
    ): SecurityCheckItem = when {
        activeSideloadedNames.isNotEmpty() -> SecurityCheckItem(
            id = "active_privileged",
            title = "Layanan Aksesibilitas / Admin Berisiko",
            summary = "${activeSideloadedNames.size} aplikasi sideloaded sedang aktif menggunakan Aksesibilitas/Admin: " +
                activeSideloadedNames.joinToString(", ") + ".",
            recommendation = "Segera periksa dan nonaktifkan di Pengaturan Aksesibilitas jika Anda tidak mengenalinya.",
            status = CheckStatus.DANGER,
            settingsAction = Settings.ACTION_ACCESSIBILITY_SETTINGS
        )

        activeOfficialNames.isNotEmpty() -> SecurityCheckItem(
            id = "active_privileged",
            title = "Layanan Aksesibilitas / Admin Aktif",
            summary = "${activeOfficialNames.size} aplikasi pengguna sedang aktif: " +
                activeOfficialNames.joinToString(", ") + ".",
            recommendation = "Pastikan hanya aplikasi tepercaya yang diizinkan mengakses layar Anda.",
            status = CheckStatus.WARNING,
            settingsAction = Settings.ACTION_ACCESSIBILITY_SETTINGS
        )

        else -> SecurityCheckItem(
            id = "active_privileged",
            title = "Aksesibilitas & Admin Perangkat",
            summary = "Tidak ada aplikasi non-sistem berisiko yang aktif menggunakan Aksesibilitas/Device Admin.",
            status = CheckStatus.SAFE
        )
    }
}

/**
 * Mengaudit konfigurasi keamanan dasar perangkat secara lokal tanpa izin tambahan.
 */
class DeviceSecurityAuditor(context: Context) {

    private val appContext = context.applicationContext

    fun audit(scannedApps: List<ScannedApp> = emptyList()): DeviceSecurityAudit {
        val checks = buildList {
            add(checkScreenLock())
            add(checkUsbDebugging())
            add(checkDeveloperOptions())
            add(checkStorageEncryption())
            add(checkSecurityPatch())
            add(checkActivePrivilegedServices(scannedApps))
        }

        val manufacturer = Build.MANUFACTURER.replaceFirstChar {
            if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString()
        }
        val model = if (Build.MODEL.startsWith(manufacturer, ignoreCase = true)) {
            Build.MODEL
        } else {
            "$manufacturer ${Build.MODEL}"
        }

        val result = DeviceSecurityAudit(
            checks = checks,
            deviceModel = model,
            androidVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            securityPatch = Build.VERSION.SECURITY_PATCH.ifBlank { "Tidak diketahui" }
        )

        Log.i(
            TAG,
            "Device audit completed: safe=${result.safeCount}, warning=${result.warningCount}, danger=${result.dangerCount}, overall=${result.overallStatus}"
        )
        return result
    }

    private fun checkScreenLock(): SecurityCheckItem {
        val km = appContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        return DeviceSecurityEvaluator.evaluateScreenLock(km?.isDeviceSecure ?: false)
    }

    private fun checkUsbDebugging(): SecurityCheckItem {
        val adbEnabled = runCatching {
            Settings.Global.getInt(appContext.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        return DeviceSecurityEvaluator.evaluateUsbDebugging(adbEnabled)
    }

    private fun checkDeveloperOptions(): SecurityCheckItem {
        val devEnabled = runCatching {
            Settings.Global.getInt(
                appContext.contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                0
            ) == 1
        }.getOrDefault(false)
        return DeviceSecurityEvaluator.evaluateDeveloperOptions(devEnabled)
    }

    @Suppress("DEPRECATION")
    private fun checkStorageEncryption(): SecurityCheckItem {
        val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val status = dpm?.storageEncryptionStatus ?: DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED
        val encrypted = status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER ||
            status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY
        return DeviceSecurityEvaluator.evaluateStorageEncryption(encrypted)
    }

    private fun checkSecurityPatch(): SecurityCheckItem =
        DeviceSecurityEvaluator.evaluateSecurityPatch(Build.VERSION.SECURITY_PATCH)

    private fun checkActivePrivilegedServices(scannedApps: List<ScannedApp>): SecurityCheckItem {
        val activeUserApps = scannedApps.filter {
            !it.isOemSigned && (it.hasActiveAccessibility || it.hasActiveDeviceAdmin)
        }
        val activeSideloadedNames = activeUserApps.filter { it.isSideloaded }.map { it.appName }
        val activeOfficialNames = activeUserApps.filterNot { it.isSideloaded }.map { it.appName }
        return DeviceSecurityEvaluator.evaluateActivePrivilegedServices(
            activeSideloadedNames = activeSideloadedNames,
            activeOfficialNames = activeOfficialNames
        )
    }

    companion object {
        private const val TAG = "AegisScan.Audit"
    }
}
