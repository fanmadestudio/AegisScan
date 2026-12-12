package com.security.aegisscan.data.scanner

import com.security.aegisscan.data.model.InstallSourceType
import com.security.aegisscan.data.model.PermissionStatus
import com.security.aegisscan.data.model.RiskLevel

/**
 * Kebijakan penilaian risiko murni (tanpa ketergantungan Android Context) agar dapat diuji di JVM.
 */
internal object RiskScoringPolicy {

    fun assessRisk(
        sourceType: InstallSourceType,
        sourceDisplayName: String,
        isOemSigned: Boolean,
        isHiddenApp: Boolean,
        hasActiveAccessibility: Boolean,
        hasActiveDeviceAdmin: Boolean,
        permissionStatuses: List<PermissionStatus>
    ): Pair<RiskLevel, List<String>> {
        val isSideloaded = sourceType == InstallSourceType.SIDELOADED
        val allCritical = permissionStatuses.filter { it.permission in PermissionCatalog.criticalPermissions }
        val activeCritical = allCritical.filter { it.isEffective }
        val allRegular = permissionStatuses.filter { it.permission in PermissionCatalog.regularPermissions }
        val activeRegular = allRegular.filter { it.isEffective }
        val reasons = mutableListOf<String>()

        // 1. Aplikasi terverifikasi tanda tangan digital pabrikan/OEM.
        if (isOemSigned || sourceType == InstallSourceType.OEM_VERIFIED) {
            reasons += "Aplikasi ini terverifikasi dengan tanda tangan digital resmi pabrikan perangkat ($sourceDisplayName)."
            if (hasActiveAccessibility || hasActiveDeviceAdmin) {
                val activeNames = buildList {
                    if (hasActiveAccessibility) add("Layanan Aksesibilitas")
                    if (hasActiveDeviceAdmin) add("Administrator Perangkat")
                }
                reasons += "Memiliki fitur sistem aktif: ${activeNames.joinToString(" & ")}."
            }
            return RiskLevel.LOW to reasons
        }

        // 2. Aplikasi sideloaded (di luar Play Store & toko resmi pabrikan).
        if (isSideloaded) {
            val hasCritical = allCritical.isNotEmpty()
            val suspiciousHidden = isHiddenApp && permissionStatuses.isNotEmpty()

            if (hasActiveAccessibility || hasActiveDeviceAdmin || hasCritical || suspiciousHidden) {
                reasons += "Aplikasi dipasang dari luar toko resmi (sumber: $sourceDisplayName), sehingga tidak melewati pemeriksaan Play Protect atau toko pabrikan."
                if (hasActiveAccessibility) {
                    reasons += "PERINGATAN AKTIF: Layanan Aksesibilitas aplikasi ini sedang menyala di sistem. Malware perbankan sering memanfaatkan ini untuk membaca layar dan mencuri OTP."
                }
                if (hasActiveDeviceAdmin) {
                    reasons += "PERINGATAN AKTIF: Aplikasi ini sedang terdaftar sebagai Administrator Perangkat sehingga sulit dihapus dan dapat mengunci perangkat."
                }
                if (activeCritical.isNotEmpty()) {
                    reasons += "Memiliki ${activeCritical.size} izin kritis yang sedang aktif/diizinkan: " +
                        activeCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + "."
                } else if (hasCritical) {
                    reasons += "Meminta ${allCritical.size} izin kritis: " +
                        allCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + ". " +
                        "Kombinasi sumber tidak resmi dan izin kritis adalah pola umum malware."
                }
                if (suspiciousHidden) {
                    reasons += "Aplikasi tidak menampilkan ikon di daftar aplikasi (tersembunyi) namun meminta izin sensitif — teknik umum spyware/adware."
                }
                return RiskLevel.HIGH to reasons
            }

            reasons += "Aplikasi dipasang dari luar toko resmi (sumber: $sourceDisplayName), namun tidak ditemukan izin kritis."
            if (isHiddenApp) {
                reasons += "Aplikasi ini tidak memiliki ikon launcher (bisa berupa plugin/komponen tambahan atau aplikasi tersembunyi)."
            }
            if (activeRegular.isNotEmpty()) {
                reasons += "Izin sensitif yang sedang aktif: " +
                    activeRegular.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + "."
            }
            return RiskLevel.MEDIUM to reasons
        }

        // 3. Aplikasi dari toko resmi (Google Play Store, Samsung Galaxy Store, dll.).
        val hasActiveSuperControl = hasActiveAccessibility || hasActiveDeviceAdmin
        val hasGrantedSms = permissionStatuses.any {
            (it.permission == PermissionCatalog.READ_SMS || it.permission == PermissionCatalog.RECEIVE_SMS) &&
                it.isGranted
        }

        val level = when {
            (hasActiveSuperControl && hasGrantedSms) || activeCritical.size >= 3 -> {
                reasons += "Meskipun berasal dari $sourceDisplayName, aplikasi ini memiliki kombinasi izin kritis yang sedang AKTIF secara bersamaan."
                if (hasActiveAccessibility) {
                    reasons += "Layanan Aksesibilitas sedang aktif pada aplikasi ini."
                }
                if (hasActiveDeviceAdmin) {
                    reasons += "Hak Administrator Perangkat sedang aktif pada aplikasi ini."
                }
                if (activeCritical.isNotEmpty()) {
                    reasons += "Izin kritis aktif: " +
                        activeCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + "."
                }
                RiskLevel.HIGH
            }

            hasActiveSuperControl -> {
                val activeNames = buildList {
                    if (hasActiveAccessibility) add("Layanan Aksesibilitas")
                    if (hasActiveDeviceAdmin) add("Administrator Perangkat")
                }
                reasons += "Aplikasi dari $sourceDisplayName ini memiliki ${activeNames.joinToString(" & ")} yang sedang AKTIF. " +
                    "Pastikan Anda memang sengaja mengaktifkannya (misalnya untuk password manager atau otomatisasi)."
                RiskLevel.MEDIUM
            }

            activeCritical.isNotEmpty() -> {
                reasons += "Aplikasi dari $sourceDisplayName ini memiliki ${activeCritical.size} izin kritis yang sedang diizinkan: " +
                    activeCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + ". " +
                    "Pastikan izin tersebut memang diperlukan oleh fungsi aplikasi."
                RiskLevel.MEDIUM
            }

            activeRegular.size >= 4 -> {
                reasons += "Aplikasi dari $sourceDisplayName ini memiliki ${activeRegular.size} izin sensitif yang sedang aktif sekaligus: " +
                    activeRegular.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + ". " +
                    "Pertimbangkan mencabut izin yang tidak dipakai."
                RiskLevel.MEDIUM
            }

            allCritical.size >= 3 -> {
                reasons += "Aplikasi dari $sourceDisplayName ini mencantumkan ${allCritical.size} izin kritis di manifest " +
                    "(${allCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) }}), namun belum ada yang aktif. Tetap waspada jika aplikasi memintanya nanti."
                RiskLevel.MEDIUM
            }

            else -> {
                reasons += if (allCritical.isEmpty() && activeRegular.isEmpty()) {
                    "Aplikasi berasal dari toko resmi ($sourceDisplayName) dan tidak memiliki izin berbahaya yang aktif."
                } else {
                    "Aplikasi berasal dari toko resmi ($sourceDisplayName) dengan tingkat izin yang masih wajar."
                }
                RiskLevel.LOW
            }
        }
        return level to reasons
    }
}
