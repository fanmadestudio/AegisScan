package com.security.aegisscan

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.security.aegisscan.ui.theme.AegisScanTheme
import com.security.aegisscan.ui.theme.AegisTheme
import com.security.aegisscan.ui.theme.Emerald
import com.security.aegisscan.ui.theme.SlateDark
import com.security.aegisscan.ui.theme.SlateSurface

/**
 * Activity kedua untuk menampilkan ringkasan eksekutif Laporan Audit Keamanan.
 * Dibuka dari MainActivity menggunakan Explicit Intent dengan data ekstra,
 * dan menyediakan Implicit Intent (ACTION_SEND) untuk membagikan laporan.
 */
class SecurityReportActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val totalApps = intent.getIntExtra(EXTRA_TOTAL_APPS, 0)
        val highRiskCount = intent.getIntExtra(EXTRA_HIGH_RISK_COUNT, 0)
        val mediumRiskCount = intent.getIntExtra(EXTRA_MEDIUM_RISK_COUNT, 0)
        val lowRiskCount = intent.getIntExtra(EXTRA_LOW_RISK_COUNT, 0)
        val sideloadedCount = intent.getIntExtra(EXTRA_SIDELOADED_COUNT, 0)
        val hiddenAppsCount = intent.getIntExtra(EXTRA_HIDDEN_APPS_COUNT, 0)
        val deviceAuditSummary = intent.getStringExtra(EXTRA_DEVICE_AUDIT_SUMMARY)
            ?: "Belum ada ringkasan audit perangkat."
        val highRiskAppNames = intent.getStringArrayListExtra(EXTRA_HIGH_RISK_APP_NAMES)
            ?: arrayListOf()

        Log.d(
            TAG_INTENT,
            "SecurityReportActivity opened via Explicit Intent: total=$totalApps, high=$highRiskCount, medium=$mediumRiskCount, low=$lowRiskCount, sideloaded=$sideloadedCount, hidden=$hiddenAppsCount"
        )

        setContent {
            AegisScanTheme {
                SecurityReportScreen(
                    totalApps = totalApps,
                    highRiskCount = highRiskCount,
                    mediumRiskCount = mediumRiskCount,
                    lowRiskCount = lowRiskCount,
                    sideloadedCount = sideloadedCount,
                    hiddenAppsCount = hiddenAppsCount,
                    deviceAuditSummary = deviceAuditSummary,
                    highRiskAppNames = highRiskAppNames,
                    onBack = { finish() }
                )
            }
        }
    }

    companion object {
        private const val TAG_INTENT = "AegisScan.Intent"

        const val EXTRA_TOTAL_APPS = "com.security.aegisscan.extra.TOTAL_APPS"
        const val EXTRA_HIGH_RISK_COUNT = "com.security.aegisscan.extra.HIGH_RISK_COUNT"
        const val EXTRA_MEDIUM_RISK_COUNT = "com.security.aegisscan.extra.MEDIUM_RISK_COUNT"
        const val EXTRA_LOW_RISK_COUNT = "com.security.aegisscan.extra.LOW_RISK_COUNT"
        const val EXTRA_SIDELOADED_COUNT = "com.security.aegisscan.extra.SIDELOADED_COUNT"
        const val EXTRA_HIDDEN_APPS_COUNT = "com.security.aegisscan.extra.HIDDEN_APPS_COUNT"
        const val EXTRA_DEVICE_AUDIT_SUMMARY = "com.security.aegisscan.extra.DEVICE_AUDIT_SUMMARY"
        const val EXTRA_HIGH_RISK_APP_NAMES = "com.security.aegisscan.extra.HIGH_RISK_APP_NAMES"

        internal fun buildShareableReportText(
            totalApps: Int,
            highRiskCount: Int,
            mediumRiskCount: Int,
            lowRiskCount: Int,
            sideloadedCount: Int,
            hiddenAppsCount: Int,
            deviceAuditSummary: String,
            highRiskAppNames: List<String>
        ): String = buildString {
            appendLine("=== Laporan Audit Keamanan AegisScan ===")
            appendLine("Total Aplikasi Dipindai : $totalApps")
            appendLine("Risiko Tinggi           : $highRiskCount")
            appendLine("Risiko Sedang           : $mediumRiskCount")
            appendLine("Aman (Risiko Rendah)    : $lowRiskCount")
            appendLine("Aplikasi Sideloaded     : $sideloadedCount")
            appendLine("Aplikasi Tersembunyi    : $hiddenAppsCount")
            appendLine()
            appendLine("Status Audit Perangkat:")
            appendLine(deviceAuditSummary)
            appendLine()
            if (highRiskAppNames.isNotEmpty()) {
                appendLine("Daftar Aplikasi Berisiko Tinggi:")
                highRiskAppNames.forEachIndexed { idx, name ->
                    appendLine("${idx + 1}. $name")
                }
            } else {
                appendLine("Tidak ditemukan aplikasi berisiko tinggi.")
            }
            appendLine()
            append("Dibuat secara lokal oleh AegisScan (Offline Security Audit).")
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SecurityReportScreen(
    totalApps: Int,
    highRiskCount: Int,
    mediumRiskCount: Int,
    lowRiskCount: Int,
    sideloadedCount: Int,
    hiddenAppsCount: Int,
    deviceAuditSummary: String,
    highRiskAppNames: List<String>,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val risk = AegisTheme.risk

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "Laporan Audit Keamanan",
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.testTag("report_title")
                    )
                },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("btn_back_report")
                    ) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Kembali")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Executive summary stats card
            Card(
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = Color.Transparent),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .background(Brush.linearGradient(listOf(SlateDark, SlateSurface, Color(0xFF064E3B))))
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "Ringkasan Eksekutif",
                        style = MaterialTheme.typography.titleMedium,
                        color = Emerald
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        ReportStatTile("Total Aplikasi", totalApps, Color.White, Modifier.weight(1f))
                        ReportStatTile("Risiko Tinggi", highRiskCount, risk.high, Modifier.weight(1f))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        ReportStatTile("Risiko Sedang", mediumRiskCount, risk.medium, Modifier.weight(1f))
                        ReportStatTile("Aman (Rendah)", lowRiskCount, risk.low, Modifier.weight(1f))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        ReportStatTile("Sideloaded", sideloadedCount, Color(0xFF38BDF8), Modifier.weight(1f))
                        ReportStatTile("Tersembunyi", hiddenAppsCount, Color(0xFFF472B6), Modifier.weight(1f))
                    }
                }
            }

            // High risk apps card
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(
                    containerColor = if (highRiskAppNames.isNotEmpty()) risk.highContainer else risk.lowContainer
                )
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = if (highRiskAppNames.isNotEmpty()) Icons.Filled.GppBad else Icons.Filled.VerifiedUser,
                            contentDescription = null,
                            tint = if (highRiskAppNames.isNotEmpty()) risk.high else risk.low,
                            modifier = Modifier.size(24.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Aplikasi Berisiko Tinggi (${highRiskAppNames.size})",
                            style = MaterialTheme.typography.titleMedium,
                            color = if (highRiskAppNames.isNotEmpty()) risk.high else risk.low
                        )
                    }
                    if (highRiskAppNames.isEmpty()) {
                        Text(
                            text = "Tidak ditemukan aplikasi berisiko tinggi pada hasil pemindaian terakhir.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    } else {
                        highRiskAppNames.forEachIndexed { index, name ->
                            Text(
                                text = "${index + 1}. $name",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }

            // Device security audit summary card
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Filled.PhoneAndroid,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Status Audit Perangkat", style = MaterialTheme.typography.titleMedium)
                    }
                    Text(
                        text = deviceAuditSummary,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Share action (Implicit Intent: ACTION_SEND)
            Button(
                onClick = {
                    val reportText = SecurityReportActivity.buildShareableReportText(
                        totalApps = totalApps,
                        highRiskCount = highRiskCount,
                        mediumRiskCount = mediumRiskCount,
                        lowRiskCount = lowRiskCount,
                        sideloadedCount = sideloadedCount,
                        hiddenAppsCount = hiddenAppsCount,
                        deviceAuditSummary = deviceAuditSummary,
                        highRiskAppNames = highRiskAppNames
                    )
                    shareAuditReport(context, reportText)
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp)
                    .testTag("btn_share_report"),
                shape = RoundedCornerShape(16.dp)
            ) {
                Icon(Icons.Filled.Share, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Bagikan Laporan Audit", fontWeight = FontWeight.SemiBold)
            }

            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun ReportStatTile(label: String, value: Int, accent: Color, modifier: Modifier = Modifier) {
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

private fun shareAuditReport(context: Context, reportText: String) {
    Log.i("AegisScan.Intent", "Launching Implicit Intent -> ACTION_SEND (share audit report)")
    val sendIntent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "Laporan Audit Keamanan AegisScan")
        putExtra(Intent.EXTRA_TEXT, reportText)
    }
    val chooser = Intent.createChooser(sendIntent, "Bagikan Laporan AegisScan")
    try {
        context.startActivity(chooser)
    } catch (_: ActivityNotFoundException) {
        Log.w("AegisScan.Intent", "No activity found to handle ACTION_SEND")
    }
}
