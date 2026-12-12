package com.security.aegisscan.data.scanner

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.security.aegisscan.data.model.InstallSourceType
import com.security.aegisscan.data.model.PermissionStatus
import com.security.aegisscan.data.model.RiskLevel
import com.security.aegisscan.data.model.ScannedApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import kotlin.coroutines.coroutineContext

/**
 * Mesin pemindai aplikasi terpasang. Semua pekerjaan berat dijalankan di [Dispatchers.IO].
 *
 * Fitur deteksi:
 * - Mengenali Google Play Store dan toko resmi pabrikan (Samsung Galaxy Store, Xiaomi GetApps, dll.).
 * - Verifikasi tanda tangan digital OEM/sistem untuk menekan false positive aplikasi asli pabrikan.
 * - Membedakan izin yang benar-benar diberikan/aktif (granted & active Accessibility/Device Admin)
 *   dibanding yang sekadar dideklarasikan di manifest.
 * - Mendeteksi aplikasi tersembunyi tanpa ikon launcher.
 */
class AppScannerEngine(context: Context) {

    private val appContext = context.applicationContext
    private val pm: PackageManager = appContext.packageManager

    /**
     * Memindai seluruh aplikasi user (non-sistem).
     * @param onProgress dipanggil setiap satu aplikasi selesai dianalisis: (selesai, total, namaAplikasi).
     */
    suspend fun scan(onProgress: (scanned: Int, total: Int, currentApp: String) -> Unit): List<ScannedApp> =
        withContext(Dispatchers.IO) {
            val installed = getInstalledPackagesCompat()
            val oemReferencePackages = findSystemOemReferencePackages(installed)
            val activeAccessibilityPkgs = getActiveAccessibilityPackages()
            val activeDeviceAdminPkgs = getActiveDeviceAdminPackages()

            val userPackages = installed.filter { pkg ->
                val appInfo = pkg.applicationInfo ?: return@filter false
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                !isSystem && pkg.packageName != OWN_PACKAGE
            }

            val total = userPackages.size
            val results = ArrayList<ScannedApp>(total)
            userPackages.forEachIndexed { index, pkg ->
                coroutineContext.ensureActive()
                val analyzed = analyze(
                    pkg = pkg,
                    oemReferencePackages = oemReferencePackages,
                    activeAccessibilityPkgs = activeAccessibilityPkgs,
                    activeDeviceAdminPkgs = activeDeviceAdminPkgs
                )
                if (analyzed != null) results += analyzed
                onProgress(index + 1, total, analyzed?.appName ?: pkg.packageName)
            }

            results.sortedWith(
                compareBy<ScannedApp> { it.riskLevel.ordinal }
                    .thenByDescending { it.activePermissionCount }
                    .thenBy { it.appName.lowercase() }
            )
        }

    private fun analyze(
        pkg: PackageInfo,
        oemReferencePackages: List<String>,
        activeAccessibilityPkgs: Set<String>,
        activeDeviceAdminPkgs: Set<String>
    ): ScannedApp? {
        val appInfo = pkg.applicationInfo ?: return null
        val packageName = pkg.packageName

        val appName = runCatching { pm.getApplicationLabel(appInfo).toString() }
            .getOrDefault(packageName)
        val icon = runCatching { pm.getApplicationIcon(appInfo) }.getOrNull()

        val isOemSigned = checkOemSignature(packageName, oemReferencePackages)
        val installer = resolveInstallerPackage(packageName)
        val sourceInfo = classifyInstallSource(installer, isOemSigned)

        val hasActiveAccessibility = packageName in activeAccessibilityPkgs
        val hasActiveDeviceAdmin = packageName in activeDeviceAdminPkgs

        val permissionStatuses = detectPermissions(
            pkg = pkg,
            hasActiveAccessibility = hasActiveAccessibility,
            hasActiveDeviceAdmin = hasActiveDeviceAdmin
        )
        val dangerousPermissions = permissionStatuses.map { it.permission }
        val isHiddenApp = isAppHiddenFromLauncher(packageName)

        val (riskLevel, reasons) = assessRisk(
            source = sourceInfo,
            isOemSigned = isOemSigned,
            isHiddenApp = isHiddenApp,
            hasActiveAccessibility = hasActiveAccessibility,
            hasActiveDeviceAdmin = hasActiveDeviceAdmin,
            permissionStatuses = permissionStatuses
        )

        return ScannedApp(
            appName = appName,
            packageName = packageName,
            versionName = pkg.versionName ?: "-",
            icon = icon,
            installerPackage = installer,
            installerName = sourceInfo.displayName,
            installerBadgeLabel = sourceInfo.badgeLabel,
            installSourceType = sourceInfo.type,
            isSideloaded = sourceInfo.type == InstallSourceType.SIDELOADED,
            isOemSigned = isOemSigned,
            isHiddenApp = isHiddenApp,
            hasActiveAccessibility = hasActiveAccessibility,
            hasActiveDeviceAdmin = hasActiveDeviceAdmin,
            permissionStatuses = permissionStatuses,
            dangerousPermissions = dangerousPermissions,
            riskLevel = riskLevel,
            riskReasons = reasons,
            apkPath = appInfo.sourceDir ?: "-",
            sha256Hash = null
        )
    }

    // region Package & system queries

    @Suppress("DEPRECATION")
    private fun getInstalledPackagesCompat(): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }

    /** Mengambil service & receiver sebuah paket (untuk mendeteksi aksesibilitas & device admin). */
    @Suppress("DEPRECATION")
    private fun getComponentsInfo(packageName: String): PackageInfo? = try {
        val flags = PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageInfo(packageName, flags)
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Mencari paket referensi resmi pabrikan yang berstatus aplikasi sistem (`FLAG_SYSTEM`).
     * Hanya paket sistem yang dijadikan acuan sertifikat sehingga tidak dapat dipalsukan malware.
     */
    private fun findSystemOemReferencePackages(installed: List<PackageInfo>): List<String> {
        val refs = LinkedHashSet<String>()
        refs += "android"
        val systemPkgNames = installed.mapNotNull { pkg ->
            val info = pkg.applicationInfo ?: return@mapNotNull null
            if ((info.flags and ApplicationInfo.FLAG_SYSTEM) != 0) pkg.packageName else null
        }.toSet()

        OEM_SIGNATURE_REFERENCE_CANDIDATES.forEach { candidate ->
            if (candidate in systemPkgNames) refs += candidate
        }
        return refs.toList()
    }

    private fun checkOemSignature(packageName: String, oemRefs: List<String>): Boolean {
        return oemRefs.any { ref ->
            runCatching { pm.checkSignatures(ref, packageName) == PackageManager.SIGNATURE_MATCH }
                .getOrDefault(false)
        }
    }

    fun getActiveAccessibilityPackages(): Set<String> {
        val packages = LinkedHashSet<String>()
        runCatching {
            val am = appContext.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?.forEach { serviceInfo ->
                    serviceInfo.resolveInfo?.serviceInfo?.packageName?.let { packages += it }
                }
        }
        runCatching {
            val enabled = Settings.Secure.getString(
                appContext.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            )
            enabled?.split(':')?.forEach { component ->
                val pkg = component.substringBefore('/').trim()
                if (pkg.isNotEmpty()) packages += pkg
            }
        }
        return packages
    }

    fun getActiveDeviceAdminPackages(): Set<String> {
        return runCatching {
            val dpm = appContext.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.activeAdmins?.mapTo(LinkedHashSet()) { it.packageName }.orEmpty()
        }.getOrDefault(emptySet())
    }

    private fun isAppHiddenFromLauncher(packageName: String): Boolean {
        val mainIntent = pm.getLaunchIntentForPackage(packageName)
        if (mainIntent != null) return false
        val leanbackIntent = runCatching { pm.getLeanbackLaunchIntentForPackage(packageName) }.getOrNull()
        return leanbackIntent == null
    }

    @Suppress("DEPRECATION")
    private fun resolveInstallerPackage(packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val source = pm.getInstallSourceInfo(packageName)
            source.installingPackageName ?: source.initiatingPackageName
        } else {
            pm.getInstallerPackageName(packageName)
        }
    } catch (_: Exception) {
        null
    }

    private data class InstallSourceInfo(
        val type: InstallSourceType,
        val displayName: String,
        val badgeLabel: String
    )

    private fun classifyInstallSource(installer: String?, isOemSigned: Boolean): InstallSourceInfo {
        if (installer == PLAY_STORE_PACKAGE) {
            return InstallSourceInfo(
                type = InstallSourceType.PLAY_STORE,
                displayName = "Google Play Store",
                badgeLabel = "Play Store"
            )
        }

        TRUSTED_STORES[installer]?.let { (displayName, badgeLabel) ->
            return InstallSourceInfo(
                type = InstallSourceType.TRUSTED_STORE,
                displayName = displayName,
                badgeLabel = badgeLabel
            )
        }

        OEM_INSTALLERS[installer]?.let { (displayName, badgeLabel) ->
            return InstallSourceInfo(
                type = InstallSourceType.OEM_VERIFIED,
                displayName = displayName,
                badgeLabel = badgeLabel
            )
        }

        // Jika tanda tangan digital cocok dengan sertifikat resmi pabrikan/OS, bukan sideload asing.
        if (isOemSigned) {
            val display = if (installer == null) {
                "Aplikasi resmi pabrikan (terverifikasi sertifikat OEM)"
            } else {
                "Resmi pabrikan (${resolveGenericLabel(installer)})"
            }
            return InstallSourceInfo(
                type = InstallSourceType.OEM_VERIFIED,
                displayName = display,
                badgeLabel = "Resmi Pabrikan"
            )
        }

        val sideloadDisplay = when (installer) {
            null -> "Tidak diketahui (instalasi manual / ADB / pemulihan)"
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.samsung.android.packageinstaller" -> "Package Installer (APK manual)"
            else -> resolveGenericLabel(installer)
        }
        return InstallSourceInfo(
            type = InstallSourceType.SIDELOADED,
            displayName = sideloadDisplay,
            badgeLabel = "Sideloaded"
        )
    }

    private fun resolveGenericLabel(packageName: String): String =
        runCatching {
            pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString()
        }.getOrDefault(packageName)

    // endregion

    // region Permission & risk analysis

    private fun detectPermissions(
        pkg: PackageInfo,
        hasActiveAccessibility: Boolean,
        hasActiveDeviceAdmin: Boolean
    ): List<PermissionStatus> {
        val statusMap = LinkedHashMap<String, PermissionStatus>()

        val requested = pkg.requestedPermissions
        val flags = pkg.requestedPermissionsFlags
        if (requested != null) {
            for (i in requested.indices) {
                val permission = requested[i]
                if (permission !in PermissionCatalog.byName) continue
                val flag = if (flags != null && i < flags.size) flags[i] else 0
                val granted = (flag and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                statusMap[permission] = PermissionStatus(
                    permission = permission,
                    isGranted = granted,
                    isActiveService = false
                )
            }
        }

        // BIND_ACCESSIBILITY_SERVICE & BIND_DEVICE_ADMIN dideklarasikan pada service/receiver.
        getComponentsInfo(pkg.packageName)?.let { info ->
            val componentPerms = LinkedHashSet<String>()
            info.services?.forEach { service -> service.permission?.let { componentPerms += it } }
            info.receivers?.forEach { receiver -> receiver.permission?.let { componentPerms += it } }
            componentPerms
                .filter { it in PermissionCatalog.componentPermissions }
                .forEach { perm ->
                    val isActive = when (perm) {
                        PermissionCatalog.BIND_ACCESSIBILITY_SERVICE -> hasActiveAccessibility
                        PermissionCatalog.BIND_DEVICE_ADMIN -> hasActiveDeviceAdmin
                        else -> false
                    }
                    statusMap[perm] = PermissionStatus(
                        permission = perm,
                        isGranted = false,
                        isActiveService = isActive
                    )
                }
        }

        // Pastikan tetap tercatat jika layanan aktif meski deklarasi komponen tidak terbaca.
        if (hasActiveAccessibility && PermissionCatalog.BIND_ACCESSIBILITY_SERVICE !in statusMap) {
            statusMap[PermissionCatalog.BIND_ACCESSIBILITY_SERVICE] = PermissionStatus(
                permission = PermissionCatalog.BIND_ACCESSIBILITY_SERVICE,
                isGranted = false,
                isActiveService = true
            )
        }
        if (hasActiveDeviceAdmin && PermissionCatalog.BIND_DEVICE_ADMIN !in statusMap) {
            statusMap[PermissionCatalog.BIND_DEVICE_ADMIN] = PermissionStatus(
                permission = PermissionCatalog.BIND_DEVICE_ADMIN,
                isGranted = false,
                isActiveService = true
            )
        }

        val order = PermissionCatalog.all.map { it.permission }
        return statusMap.values.sortedWith(
            compareByDescending<PermissionStatus> { it.isEffective }
                .thenBy { order.indexOf(it.permission) }
        )
    }

    private fun assessRisk(
        source: InstallSourceInfo,
        isOemSigned: Boolean,
        isHiddenApp: Boolean,
        hasActiveAccessibility: Boolean,
        hasActiveDeviceAdmin: Boolean,
        permissionStatuses: List<PermissionStatus>
    ): Pair<RiskLevel, List<String>> {
        val isSideloaded = source.type == InstallSourceType.SIDELOADED
        val allCritical = permissionStatuses.filter { it.permission in PermissionCatalog.criticalPermissions }
        val activeCritical = allCritical.filter { it.isEffective }
        val allRegular = permissionStatuses.filter { it.permission in PermissionCatalog.regularPermissions }
        val activeRegular = allRegular.filter { it.isEffective }
        val reasons = mutableListOf<String>()

        // 1. Aplikasi terverifikasi tanda tangan digital pabrikan/OEM.
        if (isOemSigned) {
            reasons += "Aplikasi ini terverifikasi dengan tanda tangan digital resmi pabrikan perangkat (${source.displayName})."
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
                reasons += "Aplikasi dipasang dari luar toko resmi (sumber: ${source.displayName}), sehingga tidak melewati pemeriksaan Play Protect atau toko pabrikan."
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

            reasons += "Aplikasi dipasang dari luar toko resmi (sumber: ${source.displayName}), namun tidak ditemukan izin kritis."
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
                reasons += "Meskipun berasal dari ${source.displayName}, aplikasi ini memiliki kombinasi izin kritis yang sedang AKTIF secara bersamaan."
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
                reasons += "Aplikasi dari ${source.displayName} ini memiliki ${activeNames.joinToString(" & ")} yang sedang AKTIF. " +
                    "Pastikan Anda memang sengaja mengaktifkannya (misalnya untuk password manager atau otomatisasi)."
                RiskLevel.MEDIUM
            }

            activeCritical.isNotEmpty() -> {
                reasons += "Aplikasi dari ${source.displayName} ini memiliki ${activeCritical.size} izin kritis yang sedang diizinkan: " +
                    activeCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + ". " +
                    "Pastikan izin tersebut memang diperlukan oleh fungsi aplikasi."
                RiskLevel.MEDIUM
            }

            activeRegular.size >= 4 -> {
                reasons += "Aplikasi dari ${source.displayName} ini memiliki ${activeRegular.size} izin sensitif yang sedang aktif sekaligus: " +
                    activeRegular.joinToString(", ") { PermissionCatalog.labelOf(it.permission) } + ". " +
                    "Pertimbangkan mencabut izin yang tidak dipakai."
                RiskLevel.MEDIUM
            }

            allCritical.size >= 3 -> {
                reasons += "Aplikasi dari ${source.displayName} ini mencantumkan ${allCritical.size} izin kritis di manifest " +
                    "(${allCritical.joinToString(", ") { PermissionCatalog.labelOf(it.permission) }}), namun belum ada yang aktif. Tetap waspada jika aplikasi memintanya nanti."
                RiskLevel.MEDIUM
            }

            else -> {
                reasons += if (allCritical.isEmpty() && activeRegular.isEmpty()) {
                    "Aplikasi berasal dari toko resmi (${source.displayName}) dan tidak memiliki izin berbahaya yang aktif."
                } else {
                    "Aplikasi berasal dari toko resmi (${source.displayName}) dengan tingkat izin yang masih wajar."
                }
                RiskLevel.LOW
            }
        }
        return level to reasons
    }

    // endregion

    /**
     * Menghitung SHA-256 file APK secara streaming (buffer 8 KB) agar hemat RAM.
     * @throws IOException jika file tidak dapat dibaca.
     */
    @Throws(IOException::class)
    fun calculateSha256(apkFilePath: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        File(apkFilePath).inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { byte -> "%02x".format(byte) }
    }

    companion object {
        const val OWN_PACKAGE = "com.security.aegisscan"
        const val PLAY_STORE_PACKAGE = "com.android.vending"

        /** Toko aplikasi resmi pabrikan dan toko tepercaya yang dikenal. */
        private val TRUSTED_STORES: Map<String, Pair<String, String>> = mapOf(
            "com.sec.android.app.samsungapps" to ("Samsung Galaxy Store" to "Galaxy Store"),
            "com.xiaomi.mipicks" to ("Xiaomi GetApps" to "GetApps"),
            "com.xiaomi.discover" to ("Xiaomi System App Updater" to "Xiaomi Resmi"),
            "com.huawei.appmarket" to ("Huawei AppGallery" to "AppGallery"),
            "com.heytap.market" to ("OPPO / OnePlus App Market" to "App Market"),
            "com.oppo.market" to ("OPPO App Market" to "App Market"),
            "com.bbk.appstore" to ("vivo V-Appstore" to "V-Appstore"),
            "com.vivo.appstore" to ("vivo V-Appstore" to "V-Appstore"),
            "com.amazon.venezia" to ("Amazon Appstore" to "Amazon Store"),
            "org.fdroid.fdroid" to ("F-Droid" to "F-Droid"),
            "org.fdroid.fdroid.privileged" to ("F-Droid" to "F-Droid")
        )

        /** Installer bawaan pabrikan / pemulihan sistem resmi. */
        private val OEM_INSTALLERS: Map<String, Pair<String, String>> = mapOf(
            "com.samsung.android.preloadinstaller" to ("Samsung Preload Installer" to "Bawaan Samsung"),
            "com.sec.android.preloadinstaller" to ("Samsung Preload Installer" to "Bawaan Samsung"),
            "com.samsung.android.scloud" to ("Samsung Cloud / Smart Switch" to "Samsung Resmi"),
            "com.sec.android.easyMover" to ("Samsung Smart Switch" to "Smart Switch"),
            "com.samsung.android.app.omcagent" to ("Samsung OMC Installer" to "Bawaan Samsung"),
            "com.sec.android.soagent" to ("Samsung System Update" to "Bawaan Samsung"),
            "com.samsung.android.app.updatecenter" to ("Samsung Update Center" to "Bawaan Samsung"),
            "com.wssyncmldm" to ("Samsung Software Update" to "Bawaan Samsung"),
            "com.google.android.apps.restore" to ("Google Restore" to "Restore Resmi"),
            "com.android.managedprovisioning" to ("Android Provisioning" to "Sistem")
        )

        /** Paket sistem resmi pabrikan yang sertifikatnya dipakai memverifikasi keaslian aplikasi OEM. */
        private val OEM_SIGNATURE_REFERENCE_CANDIDATES = listOf(
            "com.sec.android.app.samsungapps",
            "com.sec.android.app.launcher",
            "com.samsung.android.messaging",
            "com.samsung.android.incallui",
            "com.xiaomi.mipicks",
            "com.miui.home",
            "com.huawei.appmarket",
            "com.heytap.market",
            "com.oppo.market",
            "com.bbk.appstore"
        )
    }
}
