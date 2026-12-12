package com.security.aegisscan.ui.screens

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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.security.aegisscan.ui.theme.AegisTheme
import com.security.aegisscan.ui.viewmodel.ScannerViewModel
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    viewModel: ScannerViewModel,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val savedKey by viewModel.apiKey.collectAsStateWithLifecycle()
    val whitelist by viewModel.whitelistedPackages.collectAsStateWithLifecycle()
    val scannedApps by viewModel.apps.collectAsStateWithLifecycle()
    val appNameByPackage = remember(scannedApps) { scannedApps.associate { it.packageName to it.appName } }

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    var input by rememberSaveable { mutableStateOf("") }
    var initialized by rememberSaveable { mutableStateOf(false) }
    var visible by rememberSaveable { mutableStateOf(false) }

    // Isi form dengan API key yang tersimpan (sekali saja).
    LaunchedEffect(savedKey) {
        if (!initialized && savedKey.isNotEmpty()) {
            input = savedKey
            initialized = true
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Pengaturan", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("btn_back_settings")
                    ) {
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
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Whitelist manager
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Daftar Whitelist (${whitelist.size})",
                            style = MaterialTheme.typography.titleMedium
                        )
                        if (whitelist.isNotEmpty()) {
                            TextButton(
                                onClick = {
                                    viewModel.clearWhitelist()
                                    scope.launch { snackbarHostState.showSnackbar("Semua whitelist dihapus") }
                                }
                            ) {
                                Text("Hapus Semua")
                            }
                        }
                    }
                    if (whitelist.isEmpty()) {
                        Text(
                            "Belum ada aplikasi di whitelist. Anda dapat menandai aplikasi tepercaya dari halaman detail aplikasi.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        whitelist.sorted().forEachIndexed { idx, pkg ->
                            if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        text = appNameByPackage[pkg] ?: pkg,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (appNameByPackage[pkg] != null) {
                                        Text(
                                            text = pkg,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        viewModel.setWhitelisted(pkg, false)
                                        scope.launch { snackbarHostState.showSnackbar("Dihapus dari whitelist") }
                                    }
                                ) {
                                    Icon(
                                        Icons.Filled.Delete,
                                        contentDescription = "Hapus dari whitelist",
                                        tint = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // API key form
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("API Key VirusTotal", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Opsional. Tanpa API Key, pemindaian lokal tetap berjalan penuh. " +
                            "Key disimpan hanya di perangkat ini.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("input_vt_api_key"),
                        label = { Text("API Key") },
                        singleLine = true,
                        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        trailingIcon = {
                            IconButton(
                                onClick = { visible = !visible },
                                modifier = Modifier.testTag("btn_toggle_api_key")
                            ) {
                                Icon(
                                    imageVector = if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                    contentDescription = if (visible) "Sembunyikan API Key" else "Tampilkan API Key"
                                )
                            }
                        },
                        shape = RoundedCornerShape(14.dp)
                    )
                    Button(
                        onClick = {
                            scope.launch {
                                viewModel.saveApiKey(input)
                                initialized = true
                                snackbarHostState.showSnackbar(
                                    if (input.isBlank()) "API Key dihapus" else "API Key disimpan"
                                )
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("btn_save_api_key"),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("Simpan")
                    }
                }
            }

            // Guide
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Cara Mendapatkan API Key Gratis", style = MaterialTheme.typography.titleMedium)
                    listOf(
                        "Buka virustotal.com lalu daftar akun gratis (atau masuk jika sudah punya).",
                        "Klik foto profil di pojok kanan atas, lalu pilih \"API Key\".",
                        "Salin API Key yang tampil (deretan 64 karakter).",
                        "Tempel di kolom di atas, lalu tekan \"Simpan\"."
                    ).forEachIndexed { index, step ->
                        Row {
                            Text(
                                "${index + 1}.",
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.width(24.dp)
                            )
                            Text(step, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    Text(
                        "Paket gratis dibatasi 4 permintaan/menit dan 500 permintaan/hari.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(4.dp))
                    OutlinedButton(onClick = { openUrl(context, "https://www.virustotal.com/gui/join-us") }) {
                        Text("Buka virustotal.com")
                        Spacer(Modifier.width(8.dp))
                        Icon(
                            Icons.AutoMirrored.Filled.OpenInNew,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }

            // Disclaimer
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = AegisTheme.risk.mediumContainer)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Disclaimer Keamanan", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "AegisScan adalah alat edukasi dan audit privasi sederhana, bukan antivirus. " +
                            "Penilaian risiko didasarkan pada sumber instalasi, tanda tangan OEM, status izin aktif, dan deteksi layanan sensitif. " +
                            "Gunakan pengecekan VirusTotal untuk verifikasi tambahan jika ragu pada suatu aplikasi.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        "Seluruh pemindaian berjalan lokal di perangkat. Satu-satunya data yang dikirim ke internet " +
                            "adalah hash SHA-256 file APK saat Anda menekan tombol \"Cek Hash di VirusTotal\" " +
                            "(isi aplikasi tidak pernah diunggah).",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}
