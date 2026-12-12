package com.security.aegisscan.data.local

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.pm.PackageInfoCompat
import com.google.gson.Gson
import com.security.aegisscan.data.model.AppHashEntry
import com.security.aegisscan.data.model.AppHashInventory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import kotlin.coroutines.coroutineContext

/**
 * Repositori backend internal untuk mengumpulkan dan menyimpan hash SHA-256
 * dari SELURUH aplikasi yang terpasang di perangkat (aplikasi user maupun sistem).
 *
 * - Disimpan secara privat di internal storage aplikasi (`files/backend/app_hash_inventory.json`).
 * - Tidak ditampilkan ke UI/UX.
 * - Menggunakan caching inkremental agar APK yang tidak berubah tidak di-hash ulang.
 * - Penulisan bersifat atomik (temp file -> rename) untuk mencegah korup data.
 */
class AppHashInventoryRepository(context: Context) {

    private val appContext = context.applicationContext
    private val pm: PackageManager = appContext.packageManager
    private val gson = Gson()
    private val syncMutex = Mutex()

    private val backendDir: File
        get() = File(appContext.filesDir, BACKEND_DIR_NAME).apply { if (!exists()) mkdirs() }

    /** Lokasi file JSON privat backend lokal. */
    val inventoryFile: File
        get() = File(backendDir, INVENTORY_FILE_NAME)

    private val _inventory = MutableStateFlow<AppHashInventory?>(null)
    val inventory: StateFlow<AppHashInventory?> = _inventory.asStateFlow()

    /** Memuat inventaris tersimpan dari disk (jika sudah pernah diindeks). */
    suspend fun loadSavedInventory(): AppHashInventory? = withContext(Dispatchers.IO) {
        _inventory.value?.let { return@withContext it }
        val loaded = readFromDisk()
        if (loaded != null) _inventory.value = loaded
        loaded
    }

    /** Mengambil seluruh daftar entri hash yang tersimpan di backend. */
    suspend fun getAllEntries(): List<AppHashEntry> =
        loadSavedInventory()?.apps.orEmpty()

    /** Mengambil entri hash satu paket dari backend lokal. */
    suspend fun getEntry(packageName: String): AppHashEntry? =
        loadSavedInventory()?.apps?.firstOrNull { it.packageName == packageName }

    /** Mengambil hash SHA-256 APK yang sudah terindeks (jika tersedia). */
    suspend fun getCachedApkSha256(packageName: String): String? =
        getEntry(packageName)?.apkSha256

    /**
     * Memindai dan menghitung SHA-256 seluruh aplikasi terpasang (user + sistem) di background,
     * lalu menyimpannya ke storage backend lokal secara atomik.
     */
    suspend fun syncAllInstalledAppHashes(): AppHashInventory = syncMutex.withLock {
        withContext(Dispatchers.IO) {
            val previousByPackage = (_inventory.value ?: readFromDisk())
                ?.apps
                ?.associateBy { it.packageName }
                .orEmpty()

            val packages = getAllInstalledPackagesCompat()
            val now = System.currentTimeMillis()
            val entries = ArrayList<AppHashEntry>(packages.size)

            for (pkg in packages) {
                coroutineContext.ensureActive()
                val entry = buildHashEntry(pkg, previousByPackage[pkg.packageName], now)
                if (entry != null) entries += entry
            }

            entries.sortBy { it.packageName }

            val snapshot = AppHashInventory(
                schemaVersion = SCHEMA_VERSION,
                updatedAtMs = now,
                totalApps = entries.size,
                userApps = entries.count { !it.isSystemApp },
                systemApps = entries.count { it.isSystemApp },
                hashedSuccessfully = entries.count { !it.apkSha256.isNullOrEmpty() },
                apps = entries
            )

            writeAtomically(snapshot)
            _inventory.value = snapshot
            snapshot
        }
    }

    private fun buildHashEntry(
        pkg: PackageInfo,
        cached: AppHashEntry?,
        indexedAtMs: Long
    ): AppHashEntry? {
        val appInfo = pkg.applicationInfo ?: return null
        val packageName = pkg.packageName
        val apkPath = appInfo.sourceDir.orEmpty()
        val apkFile = if (apkPath.isNotEmpty()) File(apkPath) else null
        val apkSizeBytes = if (apkFile != null && apkFile.exists()) apkFile.length() else -1L
        val versionCode = PackageInfoCompat.getLongVersionCode(pkg)
        val lastUpdateTime = pkg.lastUpdateTime
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

        // Gunakan cache jika APK belum berubah sama sekali sejak pengindeksan terakhir.
        val cacheValid = cached != null &&
            cached.versionCode == versionCode &&
            cached.lastUpdateTimeMs == lastUpdateTime &&
            cached.apkPath == apkPath &&
            cached.apkSizeBytes == apkSizeBytes &&
            !cached.apkSha256.isNullOrEmpty()

        val appName = runCatching { pm.getApplicationLabel(appInfo).toString() }
            .getOrDefault(packageName)
        val installer = resolveInstallerPackage(packageName)

        if (cacheValid && cached != null) {
            return cached.copy(
                appName = appName,
                versionName = pkg.versionName ?: "-",
                isSystemApp = isSystem,
                installerPackage = installer
            )
        }

        val certHashes = extractSigningCertSha256(pkg)

        var apkSha256: String? = null
        var readError: String? = null
        if (apkFile == null || !apkFile.exists()) {
            readError = "APK path not found"
        } else {
            try {
                apkSha256 = calculateFileSha256(apkFile)
            } catch (e: Exception) {
                readError = e.message ?: e.javaClass.simpleName
            }
        }

        return AppHashEntry(
            packageName = packageName,
            appName = appName,
            versionName = pkg.versionName ?: "-",
            versionCode = versionCode,
            isSystemApp = isSystem,
            installerPackage = installer,
            apkPath = apkPath,
            apkSizeBytes = apkSizeBytes,
            lastUpdateTimeMs = lastUpdateTime,
            apkSha256 = apkSha256,
            signingCertSha256 = certHashes,
            indexedAtMs = indexedAtMs,
            readError = readError
        )
    }

    @Suppress("DEPRECATION")
    private fun getAllInstalledPackagesCompat(): List<PackageInfo> {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getInstalledPackages(flags)
        }
    }

    @Suppress("DEPRECATION")
    private fun extractSigningCertSha256(pkg: PackageInfo): List<String> {
        val rawSignatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pkg.signingInfo ?: return emptyList()
            if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        } else {
            pkg.signatures
        } ?: return emptyList()

        return rawSignatures.mapNotNull { sig ->
            runCatching { sha256Bytes(sig.toByteArray()) }.getOrNull()
        }.distinct()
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

    private fun calculateFileSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        file.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun sha256Bytes(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun readFromDisk(): AppHashInventory? {
        val file = inventoryFile
        if (!file.exists()) return null
        return runCatching {
            file.bufferedReader(Charsets.UTF_8).use { reader ->
                gson.fromJson(reader, AppHashInventory::class.java)
            }
        }.getOrNull()
    }

    private fun writeAtomically(snapshot: AppHashInventory) {
        val target = inventoryFile
        val tmp = File(backendDir, "$INVENTORY_FILE_NAME.tmp")
        tmp.bufferedWriter(Charsets.UTF_8).use { writer ->
            gson.toJson(snapshot, writer)
        }
        if (target.exists() && !tmp.renameTo(target)) {
            target.delete()
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
        } else if (!target.exists()) {
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
        }
    }

    companion object {
        private const val SCHEMA_VERSION = 1
        private const val BACKEND_DIR_NAME = "backend"
        private const val INVENTORY_FILE_NAME = "app_hash_inventory.json"
    }
}
