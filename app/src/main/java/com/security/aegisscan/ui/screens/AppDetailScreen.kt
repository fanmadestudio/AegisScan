package com.security.aegisscan.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.util.Log
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.AccessibilityNew
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.security.aegisscan.data.model.PermissionStatus
import com.security.aegisscan.data.model.RiskLevel
import com.security.aegisscan.data.model.ScannedApp
import com.security.aegisscan.data.scanner.PermissionCatalog
import com.security.aegisscan.ui.components.AppIcon
import com.security.aegisscan.ui.components.Badge
import com.security.aegisscan.ui.components.HiddenAppBadge
import com.security.aegisscan.ui.components.InstallerBadge
import com.security.aegisscan.ui.components.RiskBadge
import com.security.aegisscan.ui.components.WhitelistedBadge
import com.security.aegisscan.ui.theme.AegisTheme
import com.security.aegisscan.ui.theme.color
import com.security.aegisscan.ui.theme.containerColor
import com.security.aegisscan.ui.viewmodel.ScannerViewModel
import com.security.aegisscan.ui.viewmodel.VirusTotalState
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppDetailScreen(
    viewModel: ScannerViewModel,
    packageName: String,
    onBack: () -> Unit,
    onOpenSettings: () -> Unit
) {
    val apps by viewModel.apps.collectAsStateWithLifecycle()
    val apiKey by viewModel.apiKey.collectAsStateWithLifecycle()
    val vtStates by viewModel.virusTotalStates.collectAsStateWithLifecycle()
    val hashFailures by viewModel.hashFailures.collectAsStateWithLifecycle()
    val whitelist by viewModel.whitelistedPackages.collectAsStateWithLifecycle()

    val app = apps.firstOrNull { it.packageName == packageName }
    val isWhitelisted = packageName in whitelist
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    LaunchedEffect(packageName, app == null) {
        if (app != null) viewModel.ensureHash(packageName)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Detail Aplikasi", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Kembali")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        containerColor = MaterialTheme.colorScheme.background
    ) { innerPadding ->
        if (app == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    "Data aplikasi tidak ditemukan. Kembali ke dashboard dan jalankan pemindaian ulang.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(16.dp))
                Button(onClick = onBack) { Text("Kembali") }
            }
            return@Scaffold
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            HeaderCard(app = app, isWhitelisted = isWhitelisted)
            RiskReasonCard(app = app, isWhitelisted = isWhitelisted)
            WhitelistCard(
                isWhitelisted = isWhitelisted,
                onToggle = { newState ->
                    viewModel.setWhitelisted(app.packageName, newState)
                    scope.launch {
                        snackbarHostState.showSnackbar(
                            if (newState) "Ditambahkan ke daftar Whitelist"
                            else "Dihapus dari daftar Whitelist"
                        )
                    }
                }
            )
            PermissionsCard(app)
            HashAndVirusTotalCard(
                app = app,
                hashFailed = packageName in hashFailures,
                hasApiKey = apiKey.isNotBlank(),
                state = vtStates[packageName] ?: VirusTotalState.Idle,
                onCheck = { viewModel.checkVirusTotal(packageName) },
                onOpenSettings = onOpenSettings,
                snackbarHostState = snackbarHostState
            )
            ActionsCard(app)
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surface,
    content: @Composable () -> Unit
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            content()
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HeaderCard(app: ScannedApp, isWhitelisted: Boolean) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIcon(app = app, size = 64.dp)
                Spacer(Modifier.width(16.dp))
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(app.appName, style = MaterialTheme.typography.titleLarge)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        InstallerBadge(
                            sourceType = app.installSourceType,
                            label = app.installerBadgeLabel
                        )
                        if (isWhitelisted) {
                            WhitelistedBadge()
                        } else {
                            RiskBadge(level = app.riskLevel)
                        }
                        if (app.isHiddenApp && !app.isOemSigned) {
                            HiddenAppBadge()
                        }
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            InfoRow("Package", app.packageName)
            InfoRow("Versi", app.versionName)
            InfoRow("Sumber instalasi", app.installerName)
            if (app.isOemSigned) {
                InfoRow("Tanda tangan digital", "Terverifikasi resmi pabrikan perangkat (OEM)")
            }
            if (app.isHiddenApp) {
                InfoRow(
                    "Ikon launcher",
                    "Tidak memiliki ikon di daftar aplikasi (komponen latar / plugin / tersembunyi)"
                )
            }
            InfoRow("Path APK", app.apkPath)
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Column {
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        SelectionContainer {
            Text(value, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun RiskReasonCard(app: ScannedApp, isWhitelisted: Boolean) {
    val effectiveLevel = if (isWhitelisted) RiskLevel.LOW else app.riskLevel
    val icon: ImageVector = when (effectiveLevel) {
        RiskLevel.HIGH -> Icons.Filled.GppBad
        RiskLevel.MEDIUM -> Icons.Filled.GppMaybe
        RiskLevel.LOW -> Icons.Filled.VerifiedUser
    }
    val title = when {
        isWhitelisted -> "Ditandai Terpercaya (Whitelist)"
        app.riskLevel == RiskLevel.HIGH -> "Mengapa aplikasi ini berisiko TINGGI?"
        app.riskLevel == RiskLevel.MEDIUM -> "Mengapa aplikasi ini berisiko SEDANG?"
        else -> "Penilaian: Aman"
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = effectiveLevel.containerColor())
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = effectiveLevel.color(), modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(10.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, color = effectiveLevel.color())
            }
            if (isWhitelisted) {
                Text(
                    "Anda menandai aplikasi ini sebagai terpercaya, sehingga tidak lagi dihitung sebagai peringatan di Dashboard. Catatan analisis asli tetap ditampilkan di bawah:",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            app.riskReasons.forEach { reason ->
                Row {
                    Text("•  ", color = effectiveLevel.color(), fontWeight = FontWeight.Bold)
                    Text(reason, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }
    }
}

@Composable
private fun WhitelistCard(isWhitelisted: Boolean, onToggle: (Boolean) -> Unit) {
    SectionCard(title = "Status Kepercayaan (Whitelist)") {
        Text(
            if (isWhitelisted) {
                "Aplikasi ini sedang masuk daftar Whitelist. Anda bisa menghapusnya kapan saja jika ingin dinilai ulang."
            } else {
                "Yakin aplikasi ini aman (misalnya aplikasi kantor, bawaan, atau tools pribadi)? Tandai sebagai terpercaya agar tidak memicu peringatan."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        OutlinedButton(
            onClick = { onToggle(!isWhitelisted) },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp)
        ) {
            Icon(Icons.Filled.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(if (isWhitelisted) "Hapus dari Whitelist" else "Tandai Terpercaya (Whitelist)")
        }
    }
}

@Composable
private fun PermissionsCard(app: ScannedApp) {
    val activeCount = app.activePermissionCount
    val totalCount = app.permissionStatuses.size
    val heading = if (totalCount == 0) {
        "Izin Sensitif (0)"
    } else {
        "Izin Sensitif ($activeCount aktif / $totalCount terdeteksi)"
    }
    SectionCard(title = heading) {
        if (app.permissionStatuses.isEmpty()) {
            Text(
                "Aplikasi ini tidak meminta izin sensitif yang dipantau.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            app.permissionStatuses.forEachIndexed { index, status ->
                if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                PermissionRow(status)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PermissionRow(status: PermissionStatus) {
    val info = PermissionCatalog.infoOf(status.permission)
    val risk = AegisTheme.risk

    val (statusLabel, statusFg, statusBg) = when {
        status.isActiveService -> Triple("LAYANAN AKTIF", risk.high, risk.highContainer)
        status.isGranted && info.critical -> Triple("DIIZINKAN", risk.high, risk.highContainer)
        status.isGranted -> Triple("DIIZINKAN", risk.medium, risk.mediumContainer)
        status.permission in PermissionCatalog.specialPermissions -> Triple(
            "DIMINTA (KHUSUS)",
            MaterialTheme.colorScheme.onSurfaceVariant,
            MaterialTheme.colorScheme.surfaceVariant
        )
        else -> Triple(
            "BELUM AKTIF",
            MaterialTheme.colorScheme.onSurfaceVariant,
            MaterialTheme.colorScheme.surfaceVariant
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(
                info.label,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
            Badge(
                text = statusLabel,
                contentColor = statusFg,
                containerColor = statusBg,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
            if (info.critical) {
                Text(
                    "KRITIS",
                    style = MaterialTheme.typography.labelSmall,
                    color = risk.high,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.align(Alignment.CenterVertically)
                )
            }
        }
        Text(
            status.permission.substringAfterLast('.'),
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(info.description, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun HashAndVirusTotalCard(
    app: ScannedApp,
    hashFailed: Boolean,
    hasApiKey: Boolean,
    state: VirusTotalState,
    onCheck: () -> Unit,
    onOpenSettings: () -> Unit,
    snackbarHostState: SnackbarHostState
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()
    val hash = app.sha256Hash

    SectionCard(title = "Analisis Hash & VirusTotal") {
        Text(
            "SHA-256 file APK",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        when {
            hash != null -> Row(verticalAlignment = Alignment.CenterVertically) {
                SelectionContainer(Modifier.weight(1f)) {
                    Text(
                        hash,
                        style = MaterialTheme.typography.bodyMedium,
                        fontFamily = FontFamily.Monospace
                    )
                }
                IconButton(onClick = {
                    clipboard.setText(AnnotatedString(hash))
                    scope.launch { snackbarHostState.showSnackbar("Hash SHA-256 disalin ke clipboard") }
                }) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = "Salin hash")
                }
            }

            hashFailed -> Text(
                "Gagal membaca file APK untuk menghitung hash.",
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium
            )

            else -> Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                Spacer(Modifier.width(10.dp))
                Text("Menghitung hash…", style = MaterialTheme.typography.bodyMedium)
            }
        }

        if (!hasApiKey) {
            Card(
                colors = CardDefaults.cardColors(containerColor = AegisTheme.risk.mediumContainer),
                shape = RoundedCornerShape(14.dp)
            ) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "API Key VirusTotal belum diisi. Isi terlebih dahulu di Pengaturan untuk memeriksa hash.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    OutlinedButton(onClick = onOpenSettings) {
                        Icon(Icons.Filled.Settings, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Buka Pengaturan")
                    }
                }
            }
        } else {
            Button(
                onClick = onCheck,
                enabled = hash != null && state != VirusTotalState.Loading,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp)
            ) {
                if (state == VirusTotalState.Loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.width(10.dp))
                    Text("Memeriksa…")
                } else {
                    Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Cek Hash di VirusTotal")
                }
            }
        }

        VirusTotalResult(state = state, hash = hash, context = context)
    }
}

@Composable
private fun VirusTotalResult(state: VirusTotalState, hash: String?, context: Context) {
    when (state) {
        VirusTotalState.Idle, VirusTotalState.Loading -> Unit

        is VirusTotalState.Result -> {
            val stats = state.stats
            val malicious = stats.malicious
            val suspicious = stats.suspicious
            val total = stats.totalVendors
            val (container, accent, headline) = when {
                malicious > 0 -> Triple(
                    AegisTheme.risk.highContainer, AegisTheme.risk.high,
                    "⚠ $malicious/$total Vendor mendeteksi BERBAHAYA"
                )

                suspicious > 0 -> Triple(
                    AegisTheme.risk.mediumContainer, AegisTheme.risk.medium,
                    "$suspicious/$total Vendor menandai MENCURIGAKAN"
                )

                else -> Triple(
                    AegisTheme.risk.lowContainer, AegisTheme.risk.low,
                    "0/$total Vendor mendeteksi berbahaya"
                )
            }
            Card(colors = CardDefaults.cardColors(containerColor = container), shape = RoundedCornerShape(14.dp)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(headline, style = MaterialTheme.typography.titleMedium, color = accent)
                    Text(
                        "Berbahaya: $malicious • Mencurigakan: $suspicious • Tidak terdeteksi: ${stats.undetected} • Aman: ${stats.harmless}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    if (malicious > 0) {
                        Text(
                            "Sangat disarankan untuk segera menghapus (uninstall) aplikasi ini.",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = accent
                        )
                    }
                    if (hash != null) {
                        TextButton(onClick = { openUrl(context, "https://www.virustotal.com/gui/file/$hash") }) {
                            Text("Lihat laporan lengkap")
                            Spacer(Modifier.width(6.dp))
                            Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }
        }

        VirusTotalState.NotFound -> InfoBox(
            "Hash ini belum pernah dianalisis di VirusTotal. Hal ini umum terjadi pada aplikasi pribadi/kecil dan " +
                "bukan berarti aplikasi tersebut aman atau berbahaya.",
            AegisTheme.risk.mediumContainer
        )

        is VirusTotalState.Error -> InfoBox(state.message, AegisTheme.risk.highContainer)
    }
}

@Composable
private fun InfoBox(message: String, container: Color) {
    Card(colors = CardDefaults.cardColors(containerColor = container), shape = RoundedCornerShape(14.dp)) {
        Text(
            message,
            modifier = Modifier.padding(14.dp),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
private fun ActionsCard(app: ScannedApp) {
    val context = LocalContext.current
    SectionCard(title = "Tindakan Cepat") {
        Text(
            "Buka halaman info aplikasi Android untuk menghentikan, mencabut izin, atau menghapus (uninstall) aplikasi.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (app.hasActiveAccessibility) {
            OutlinedButton(
                onClick = { openIntentAction(context, Settings.ACTION_ACCESSIBILITY_SETTINGS) },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Filled.AccessibilityNew, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Buka Pengaturan Aksesibilitas")
            }
        }
        Button(
            onClick = { openAppSettings(context, app.packageName) },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.error,
                contentColor = MaterialTheme.colorScheme.onError
            )
        ) {
            Icon(Icons.Filled.Settings, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Buka Pengaturan Aplikasi / Uninstall")
        }
    }
}

private fun openAppSettings(context: Context, packageName: String) {
    Log.i("AegisScan.Intent", "Launching Implicit Intent -> ACTION_APPLICATION_DETAILS_SETTINGS (package=$packageName)")
    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
        data = Uri.fromParts("package", packageName, null)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Log.w("AegisScan.Intent", "No activity found for ACTION_APPLICATION_DETAILS_SETTINGS")
    }
}

private fun openIntentAction(context: Context, action: String) {
    Log.i("AegisScan.Intent", "Launching Implicit Intent -> $action")
    val intent = Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Log.w("AegisScan.Intent", "No activity found for action=$action")
    }
}

internal fun openUrl(context: Context, url: String) {
    val uri = Uri.parse(url)
    Log.i("AegisScan.Intent", "Launching Implicit Intent -> ACTION_VIEW (host=${uri.host})")
    val intent = Intent(Intent.ACTION_VIEW, uri).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Log.w("AegisScan.Intent", "No browser found for ACTION_VIEW")
    }
}
