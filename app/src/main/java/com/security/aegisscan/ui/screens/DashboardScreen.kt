package com.security.aegisscan.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.security.aegisscan.SecurityReportActivity
import com.security.aegisscan.data.model.CheckStatus
import com.security.aegisscan.data.model.DeviceSecurityAudit
import com.security.aegisscan.data.model.RiskLevel
import com.security.aegisscan.data.model.ScannedApp
import com.security.aegisscan.data.model.SecurityCheckItem
import com.security.aegisscan.ui.components.AppIcon
import com.security.aegisscan.ui.components.Badge
import com.security.aegisscan.ui.components.HiddenAppBadge
import com.security.aegisscan.ui.components.InstallerBadge
import com.security.aegisscan.ui.components.RiskBadge
import com.security.aegisscan.ui.components.WhitelistedBadge
import com.security.aegisscan.ui.theme.AegisTheme
import com.security.aegisscan.ui.theme.Emerald
import com.security.aegisscan.ui.theme.SlateDark
import com.security.aegisscan.ui.theme.SlateSurface
import com.security.aegisscan.ui.viewmodel.AppFilter
import com.security.aegisscan.ui.viewmodel.ScanState
import com.security.aegisscan.ui.viewmodel.ScanSummary
import com.security.aegisscan.ui.viewmodel.ScannerViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    viewModel: ScannerViewModel,
    onOpenDetail: (String) -> Unit,
    onOpenSettings: () -> Unit
) {
    val scanState by viewModel.scanState.collectAsStateWithLifecycle()
    val summary by viewModel.summary.collectAsStateWithLifecycle()
    val allApps by viewModel.apps.collectAsStateWithLifecycle()
    val apps by viewModel.filteredApps.collectAsStateWithLifecycle()
    val filter by viewModel.filter.collectAsStateWithLifecycle()
    val query by viewModel.query.collectAsStateWithLifecycle()
    val whitelist by viewModel.whitelistedPackages.collectAsStateWithLifecycle()
    val deviceAudit by viewModel.deviceAudit.collectAsStateWithLifecycle()
    val context = LocalContext.current

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Filled.Security,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("AegisScan", fontWeight = FontWeight.Bold)
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            val highRiskNames = ArrayList(
                                allApps
                                    .filter { it.riskLevel == RiskLevel.HIGH && it.packageName !in whitelist }
                                    .map { it.appName }
                            )
                            val auditSummaryText = buildString {
                                append("${deviceAudit.deviceModel} (${deviceAudit.androidVersion}, Patch ${deviceAudit.securityPatch}) — ")
                                append("${deviceAudit.safeCount} aman, ${deviceAudit.warningCount} perhatian, ${deviceAudit.dangerCount} berisiko.")
                            }
                            Log.i(
                                "AegisScan.Intent",
                                "Launching Explicit Intent -> SecurityReportActivity (total=${summary.total}, high=${summary.high}, medium=${summary.medium}, low=${summary.low})"
                            )
                            val reportIntent = Intent(context, SecurityReportActivity::class.java).apply {
                                putExtra(SecurityReportActivity.EXTRA_TOTAL_APPS, summary.total)
                                putExtra(SecurityReportActivity.EXTRA_HIGH_RISK_COUNT, summary.high)
                                putExtra(SecurityReportActivity.EXTRA_MEDIUM_RISK_COUNT, summary.medium)
                                putExtra(SecurityReportActivity.EXTRA_LOW_RISK_COUNT, summary.low)
                                putExtra(SecurityReportActivity.EXTRA_SIDELOADED_COUNT, summary.sideloaded)
                                putExtra(SecurityReportActivity.EXTRA_HIDDEN_APPS_COUNT, summary.hidden)
                                putExtra(SecurityReportActivity.EXTRA_DEVICE_AUDIT_SUMMARY, auditSummaryText)
                                putStringArrayListExtra(SecurityReportActivity.EXTRA_HIGH_RISK_APP_NAMES, highRiskNames)
                            }
                            context.startActivity(reportIntent)
                        },
                        modifier = Modifier.testTag("btn_open_report")
                    ) {
                        Icon(Icons.Filled.Assessment, contentDescription = "Laporan Audit")
                    }
                    IconButton(
                        onClick = onOpenSettings,
                        modifier = Modifier.testTag("btn_open_settings")
                    ) {
                        Icon(Icons.Filled.Settings, contentDescription = "Pengaturan")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .testTag("list_scanned_apps"),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item(key = "summary") { SummaryCard(summary) }

            item(key = "device_audit") {
                DeviceSecurityCard(
                    audit = deviceAudit,
                    onRefresh = viewModel::refreshDeviceAudit
                )
            }

            item(key = "scan") {
                ScanSection(scanState = scanState, onStart = viewModel::startScan)
            }

            item(key = "search") {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = viewModel::setQuery,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("input_search"),
                        placeholder = { Text("Cari aplikasi…") },
                        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                        trailingIcon = {
                            if (query.isNotEmpty()) {
                                IconButton(onClick = { viewModel.setQuery("") }) {
                                    Icon(Icons.Filled.Clear, contentDescription = "Hapus pencarian")
                                }
                            }
                        },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp)
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        AppFilter.entries.forEach { option ->
                            val count = when (option) {
                                AppFilter.ALL -> summary.total
                                AppFilter.HIGH -> summary.high
                                AppFilter.MEDIUM -> summary.medium
                                AppFilter.LOW -> summary.low
                                AppFilter.SIDELOADED -> summary.sideloaded
                                AppFilter.HIDDEN -> summary.hidden
                                AppFilter.WHITELISTED -> summary.whitelisted
                            }
                            val chipTag = when (option) {
                                AppFilter.ALL -> "chip_filter_all"
                                AppFilter.HIGH -> "chip_filter_high"
                                AppFilter.MEDIUM -> "chip_filter_medium"
                                AppFilter.LOW -> "chip_filter_low"
                                AppFilter.SIDELOADED -> "chip_filter_sideloaded"
                                AppFilter.HIDDEN -> "chip_filter_hidden"
                                AppFilter.WHITELISTED -> "chip_filter_whitelisted"
                            }
                            val label = if (summary.total > 0 && count > 0) "${option.label} ($count)" else option.label
                            FilterChip(
                                selected = filter == option,
                                onClick = { viewModel.setFilter(option) },
                                label = { Text(label) },
                                modifier = Modifier.testTag(chipTag)
                            )
                        }
                    }
                }
            }

            if (apps.isEmpty()) {
                item(key = "empty") {
                    EmptyState(
                        scanState = scanState,
                        hasQuery = query.isNotBlank() || filter != AppFilter.ALL
                    )
                }
            } else {
                items(apps, key = { it.packageName }) { app ->
                    AppCard(
                        app = app,
                        isWhitelisted = app.packageName in whitelist,
                        onClick = { onOpenDetail(app.packageName) }
                    )
                }
            }
        }
    }
}

@Composable
private fun SummaryCard(summary: ScanSummary) {
    val risk = AegisTheme.risk
    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = Color.Transparent),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .background(Brush.linearGradient(listOf(SlateDark, SlateSurface, Color(0xFF064E3B))))
                .padding(20.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "Ringkasan Keamanan",
                    style = MaterialTheme.typography.titleMedium,
                    color = Emerald
                )
                if (summary.whitelisted > 0) {
                    Text(
                        "${summary.whitelisted} whitelist",
                        style = MaterialTheme.typography.labelSmall,
                        color = Color(0xFF94A3B8)
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatTile("Total Aplikasi", summary.total, Color.White, Modifier.weight(1f))
                StatTile("Risiko Tinggi", summary.high, risk.high, Modifier.weight(1f))
            }
            Spacer(Modifier.height(12.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatTile("Risiko Sedang", summary.medium, risk.medium, Modifier.weight(1f))
                StatTile("Sideloaded", summary.sideloaded, Color(0xFF38BDF8), Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun StatTile(label: String, value: Int, accent: Color, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .background(Color.White.copy(alpha = 0.08f), RoundedCornerShape(16.dp))
            .padding(horizontal = 14.dp, vertical = 12.dp)
    ) {
        Text(
            text = value.toString(),
            style = MaterialTheme.typography.headlineMedium,
            color = accent
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = Color(0xFFCBD5E1)
        )
    }
}

@Composable
private fun DeviceSecurityCard(
    audit: DeviceSecurityAudit,
    onRefresh: () -> Unit
) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    val risk = AegisTheme.risk

    val issues = audit.dangerCount + audit.warningCount
    val (statusText, statusFg, statusBg) = when (audit.overallStatus) {
        CheckStatus.DANGER -> Triple("$issues temuan penting", risk.high, risk.highContainer)
        CheckStatus.WARNING -> Triple("$issues perlu perhatian", risk.medium, risk.mediumContainer)
        CheckStatus.SAFE -> Triple("Perangkat aman", risk.low, risk.lowContainer)
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp)
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Filled.PhoneAndroid,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text("Audit Keamanan Perangkat", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "${audit.deviceModel} • ${audit.androidVersion}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Badge(text = statusText, contentColor = statusFg, containerColor = statusBg)
                Spacer(Modifier.width(4.dp))
                Icon(
                    imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = if (expanded) "Tutup" else "Buka",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.padding(top = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    audit.checks.forEach { item ->
                        DeviceCheckRow(item = item, context = context)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End
                    ) {
                        TextButton(onClick = onRefresh) {
                            Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Periksa Ulang")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DeviceCheckRow(item: SecurityCheckItem, context: Context) {
    val risk = AegisTheme.risk
    val (icon, tint) = when (item.status) {
        CheckStatus.SAFE -> Icons.Filled.CheckCircle to risk.low
        CheckStatus.WARNING -> Icons.Filled.Warning to risk.medium
        CheckStatus.DANGER -> Icons.Filled.Error to risk.high
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top
    ) {
        Icon(icon, contentDescription = item.status.label, tint = tint, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(item.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            Text(
                item.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (item.recommendation != null) {
                Text(
                    item.recommendation,
                    style = MaterialTheme.typography.labelSmall,
                    color = tint
                )
            }
            if (item.settingsAction != null && item.status != CheckStatus.SAFE) {
                TextButton(
                    onClick = { openSystemAction(context, item.settingsAction) },
                    contentPadding = PaddingValues(0.dp)
                ) {
                    Text("Buka Pengaturan")
                }
            }
        }
    }
}

private fun openSystemAction(context: Context, action: String) {
    Log.i("AegisScan.Intent", "Launching Implicit Intent -> $action")
    val intent = Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        // Fallback ke pengaturan utama jika menu spesifik tidak tersedia di ROM perangkat.
        runCatching {
            context.startActivity(
                Intent(android.provider.Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }
    }
}

@Composable
private fun ScanSection(scanState: ScanState, onStart: () -> Unit) {
    val scanning = scanState as? ScanState.Scanning
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
            onClick = onStart,
            enabled = scanning == null,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp)
                .testTag("btn_scan"),
            shape = RoundedCornerShape(16.dp)
        ) {
            if (scanning != null) {
                CircularProgressIndicator(
                    modifier = Modifier.size(20.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.width(12.dp))
                Text("Memindai… ${(scanning.progress * 100).toInt()}%")
            } else {
                Icon(Icons.Filled.Security, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (scanState is ScanState.Completed) "Pindai Ulang" else "Mulai Pemindaian",
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        if (scanning != null) {
            val animatedProgress by animateFloatAsState(targetValue = scanning.progress, label = "scanProgress")
            LinearProgressIndicator(
                progress = { animatedProgress },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(8.dp),
                strokeCap = StrokeCap.Round
            )
            Text(
                text = if (scanning.total == 0) "Menyiapkan pemindaian…"
                else "${scanning.scanned}/${scanning.total} • ${scanning.currentApp}",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun EmptyState(scanState: ScanState, hasQuery: Boolean) {
    val message = when {
        scanState is ScanState.Scanning -> "Sedang memindai aplikasi Anda…"
        scanState is ScanState.Idle -> "Belum ada hasil. Tekan \"Mulai Pemindaian\" untuk menganalisis aplikasi yang terpasang."
        hasQuery -> "Tidak ada aplikasi yang cocok dengan filter atau pencarian."
        else -> "Tidak ditemukan aplikasi pengguna (non-sistem)."
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 32.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppCard(
    app: ScannedApp,
    isWhitelisted: Boolean,
    onClick: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            AppIcon(app = app, size = 52.dp)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = app.appName,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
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
                val permSummary = when {
                    app.dangerousPermissions.isEmpty() -> "Tidak ada izin sensitif"
                    app.activePermissionCount > 0 ->
                        "${app.activePermissionCount} izin aktif • ${app.dangerousPermissions.size} total sensitif"
                    else -> "${app.dangerousPermissions.size} izin diminta (belum aktif)"
                }
                Text(
                    text = permSummary,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
