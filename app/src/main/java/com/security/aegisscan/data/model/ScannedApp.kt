package com.security.aegisscan.data.model

import android.graphics.drawable.Drawable

/** Tingkat risiko aplikasi. Urutan enum dipakai untuk pengurutan (HIGH paling atas). */
enum class RiskLevel(val label: String) {
    HIGH("Tinggi"),
    MEDIUM("Sedang"),
    LOW("Aman")
}

/** Kategori sumber instalasi aplikasi. */
enum class InstallSourceType {
    PLAY_STORE,
    TRUSTED_STORE,
    OEM_VERIFIED,
    SIDELOADED
}

/** Status satu izin sensitif pada sebuah aplikasi. */
data class PermissionStatus(
    val permission: String,
    val isGranted: Boolean,
    val isActiveService: Boolean = false
) {
    /** True jika izin benar-benar sedang aktif/diberikan oleh sistem atau pengguna. */
    val isEffective: Boolean get() = isGranted || isActiveService
}

/** Hasil analisis satu aplikasi terpasang. */
data class ScannedApp(
    val appName: String,
    val packageName: String,
    val versionName: String,
    val icon: Drawable?,
    val installerPackage: String?,
    val installerName: String,
    val installerBadgeLabel: String,
    val installSourceType: InstallSourceType,
    val isSideloaded: Boolean,
    val isOemSigned: Boolean,
    val isHiddenApp: Boolean,
    val hasActiveAccessibility: Boolean,
    val hasActiveDeviceAdmin: Boolean,
    val permissionStatuses: List<PermissionStatus>,
    val dangerousPermissions: List<String>,
    val riskLevel: RiskLevel,
    val riskReasons: List<String>,
    val apkPath: String,
    val sha256Hash: String? = null
) {
    val activePermissionCount: Int get() = permissionStatuses.count { it.isEffective }
}
