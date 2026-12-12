package com.security.aegisscan.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.security.aegisscan.data.local.AppHashInventoryRepository
import com.security.aegisscan.data.local.SettingsDataStore
import com.security.aegisscan.data.model.AppHashInventory
import com.security.aegisscan.data.model.DeviceSecurityAudit
import com.security.aegisscan.data.model.LastAnalysisStats
import com.security.aegisscan.data.model.RiskLevel
import com.security.aegisscan.data.model.ScannedApp
import com.security.aegisscan.data.remote.VirusTotalApi
import com.security.aegisscan.data.scanner.AppScannerEngine
import com.security.aegisscan.data.scanner.DeviceSecurityAuditor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException

sealed interface ScanState {
    data object Idle : ScanState
    data class Scanning(
        val progress: Float,
        val scanned: Int,
        val total: Int,
        val currentApp: String
    ) : ScanState

    data object Completed : ScanState
}

enum class AppFilter(val label: String) {
    ALL("Semua"),
    HIGH("Tinggi"),
    MEDIUM("Sedang"),
    LOW("Aman"),
    SIDELOADED("Sideloaded"),
    HIDDEN("Tersembunyi"),
    WHITELISTED("Whitelist")
}

data class ScanSummary(
    val total: Int = 0,
    val high: Int = 0,
    val medium: Int = 0,
    val low: Int = 0,
    val sideloaded: Int = 0,
    val hidden: Int = 0,
    val whitelisted: Int = 0
)

sealed interface VirusTotalState {
    data object Idle : VirusTotalState
    data object Loading : VirusTotalState
    data class Result(val stats: LastAnalysisStats) : VirusTotalState
    data object NotFound : VirusTotalState
    data class Error(val message: String) : VirusTotalState
}

class ScannerViewModel(application: Application) : AndroidViewModel(application) {

    private val engine = AppScannerEngine(application)
    private val deviceAuditor = DeviceSecurityAuditor(application)
    private val settings = SettingsDataStore(application)
    private val hashInventoryRepo = AppHashInventoryRepository(application)
    private val virusTotalApi: VirusTotalApi get() = VirusTotalApi.instance

    private var scanJob: Job? = null
    private var hashIndexJob: Job? = null

    /** State inventaris hash internal backend (seluruh aplikasi user + sistem). Tidak ditampilkan di UI. */
    val backendHashInventory: StateFlow<AppHashInventory?> = hashInventoryRepo.inventory

    init {
        syncBackendHashInventory()
    }

    private val _scanState = MutableStateFlow<ScanState>(ScanState.Idle)
    val scanState: StateFlow<ScanState> = _scanState.asStateFlow()

    private val _apps = MutableStateFlow<List<ScannedApp>>(emptyList())
    val apps: StateFlow<List<ScannedApp>> = _apps.asStateFlow()

    private val _filter = MutableStateFlow(AppFilter.ALL)
    val filter: StateFlow<AppFilter> = _filter.asStateFlow()

    private val _query = MutableStateFlow("")
    val query: StateFlow<String> = _query.asStateFlow()

    val whitelistedPackages: StateFlow<Set<String>> = settings.whitelistedPackages
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptySet())

    private val _deviceAudit = MutableStateFlow(deviceAuditor.audit())
    val deviceAudit: StateFlow<DeviceSecurityAudit> = _deviceAudit.asStateFlow()

    val summary: StateFlow<ScanSummary> =
        combine(_apps, whitelistedPackages) { list, whitelist ->
            val active = list.filter { it.packageName !in whitelist }
            ScanSummary(
                total = list.size,
                high = active.count { it.riskLevel == RiskLevel.HIGH },
                medium = active.count { it.riskLevel == RiskLevel.MEDIUM },
                low = active.count { it.riskLevel == RiskLevel.LOW } + list.count { it.packageName in whitelist },
                sideloaded = active.count { it.isSideloaded },
                hidden = active.count { it.isHiddenApp && !it.isOemSigned },
                whitelisted = list.count { it.packageName in whitelist }
            )
        }.stateIn(viewModelScope, SharingStarted.Eagerly, ScanSummary())

    val filteredApps: StateFlow<List<ScannedApp>> =
        combine(_apps, _filter, _query, whitelistedPackages) { list, filter, query, whitelist ->
            val byFilter = when (filter) {
                AppFilter.ALL -> list.sortedWith(
                    compareBy<ScannedApp> { it.packageName in whitelist }
                        .thenBy { it.riskLevel.ordinal }
                        .thenByDescending { it.activePermissionCount }
                        .thenBy { it.appName.lowercase() }
                )

                AppFilter.HIGH -> list.filter { it.riskLevel == RiskLevel.HIGH && it.packageName !in whitelist }
                AppFilter.MEDIUM -> list.filter { it.riskLevel == RiskLevel.MEDIUM && it.packageName !in whitelist }
                AppFilter.LOW -> list.filter { it.riskLevel == RiskLevel.LOW || it.packageName in whitelist }
                AppFilter.SIDELOADED -> list.filter { it.isSideloaded && it.packageName !in whitelist }
                AppFilter.HIDDEN -> list.filter { it.isHiddenApp && !it.isOemSigned }
                AppFilter.WHITELISTED -> list.filter { it.packageName in whitelist }
            }
            val q = query.trim()
            if (q.isEmpty()) byFilter
            else byFilter.filter {
                it.appName.contains(q, ignoreCase = true) || it.packageName.contains(q, ignoreCase = true)
            }
        }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    // API key
    val apiKey: StateFlow<String> = settings.apiKey
        .stateIn(viewModelScope, SharingStarted.Eagerly, "")

    // Hash & VirusTotal (per package name)
    private val _hashFailures = MutableStateFlow<Set<String>>(emptySet())
    val hashFailures: StateFlow<Set<String>> = _hashFailures.asStateFlow()

    private val _virusTotalStates = MutableStateFlow<Map<String, VirusTotalState>>(emptyMap())
    val virusTotalStates: StateFlow<Map<String, VirusTotalState>> = _virusTotalStates.asStateFlow()

    // region Scanning & Device Audit

    fun startScan() {
        if (scanJob?.isActive == true) return
        scanJob = viewModelScope.launch {
            _scanState.value = ScanState.Scanning(0f, 0, 0, "")
            try {
                val result = engine.scan { scanned, total, current ->
                    _scanState.value = ScanState.Scanning(
                        progress = if (total == 0) 1f else scanned.toFloat() / total,
                        scanned = scanned,
                        total = total,
                        currentApp = current
                    )
                }
                _apps.value = result
                _virusTotalStates.value = emptyMap()
                _hashFailures.value = emptySet()
                _deviceAudit.value = withContext(Dispatchers.IO) { deviceAuditor.audit(result) }
                _scanState.value = ScanState.Completed
                syncBackendHashInventory()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                _scanState.value = ScanState.Idle
            }
        }
    }

    fun refreshDeviceAudit() {
        viewModelScope.launch {
            val currentApps = _apps.value
            _deviceAudit.value = withContext(Dispatchers.IO) { deviceAuditor.audit(currentApps) }
        }
    }

    /**
     * Mengumpulkan dan menyimpan hash SHA-256 seluruh aplikasi di perangkat (user + sistem)
     * ke penyimpanan lokal backend secara diam-diam tanpa memengaruhi UI.
     */
    fun syncBackendHashInventory() {
        if (hashIndexJob?.isActive == true) return
        hashIndexJob = viewModelScope.launch {
            try {
                hashInventoryRepo.syncAllInstalledAppHashes()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Diam-diam gagal tanpa mengganggu alur UI.
            }
        }
    }

    // endregion

    // region Filter, search & whitelist

    fun setFilter(filter: AppFilter) {
        _filter.value = filter
    }

    fun setQuery(query: String) {
        _query.value = query
    }

    fun setWhitelisted(packageName: String, whitelisted: Boolean) {
        viewModelScope.launch {
            settings.setWhitelisted(packageName, whitelisted)
        }
    }

    fun clearWhitelist() {
        viewModelScope.launch {
            settings.clearWhitelist()
        }
    }

    // endregion

    // region Settings

    suspend fun saveApiKey(key: String) {
        settings.saveApiKey(key)
    }

    // endregion

    // region Hash & VirusTotal

    /** Menghitung SHA-256 APK (jika belum ada) di background thread. */
    fun ensureHash(packageName: String) {
        val app = _apps.value.firstOrNull { it.packageName == packageName } ?: return
        if (app.sha256Hash != null) return
        viewModelScope.launch {
            computeHash(app)
        }
    }

    private suspend fun computeHash(app: ScannedApp): String? {
        app.sha256Hash?.let { return it }
        return try {
            val hash = hashInventoryRepo.getCachedApkSha256(app.packageName)
                ?: withContext(Dispatchers.IO) { engine.calculateSha256(app.apkPath) }
            _apps.update { list ->
                list.map { if (it.packageName == app.packageName) it.copy(sha256Hash = hash) else it }
            }
            _hashFailures.update { it - app.packageName }
            hash
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            _hashFailures.update { it + app.packageName }
            null
        }
    }

    fun checkVirusTotal(packageName: String) {
        val app = _apps.value.firstOrNull { it.packageName == packageName } ?: return
        if (_virusTotalStates.value[packageName] == VirusTotalState.Loading) return

        viewModelScope.launch {
            setVtState(packageName, VirusTotalState.Loading)

            val key = settings.apiKey.first().trim()
            if (key.isEmpty()) {
                setVtState(packageName, VirusTotalState.Error("API Key belum diisi. Buka Pengaturan untuk mengisinya."))
                return@launch
            }

            val hash = computeHash(app)
            if (hash == null) {
                setVtState(packageName, VirusTotalState.Error("Gagal membaca file APK untuk menghitung hash."))
                return@launch
            }

            val state = try {
                val response = withContext(Dispatchers.IO) { virusTotalApi.getFileReport(hash, key) }
                when {
                    response.isSuccessful -> {
                        val stats = response.body()?.data?.attributes?.lastAnalysisStats
                        if (stats != null) VirusTotalState.Result(stats)
                        else VirusTotalState.Error("Respons VirusTotal tidak memuat hasil analisis.")
                    }

                    response.code() == 404 -> VirusTotalState.NotFound
                    response.code() == 401 -> VirusTotalState.Error("API Key tidak valid. Periksa kembali di Pengaturan.")
                    response.code() == 403 -> VirusTotalState.Error("Akses ditolak oleh VirusTotal (HTTP 403).")
                    response.code() == 429 -> VirusTotalState.Error(
                        "Kuota VirusTotal gratis habis (maks. 4 permintaan/menit & 500/hari). Coba lagi nanti."
                    )

                    else -> VirusTotalState.Error("VirusTotal mengembalikan kesalahan (HTTP ${response.code()}).")
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: IOException) {
                VirusTotalState.Error("Tidak dapat terhubung ke VirusTotal. Periksa koneksi internet Anda.")
            } catch (e: Exception) {
                VirusTotalState.Error("Terjadi kesalahan: ${e.localizedMessage ?: "tidak diketahui"}")
            }
            setVtState(packageName, state)
        }
    }

    private fun setVtState(packageName: String, state: VirusTotalState) {
        _virusTotalStates.update { it + (packageName to state) }
    }

    // endregion
}
