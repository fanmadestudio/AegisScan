package com.security.aegisscan.data.model

import com.google.gson.annotations.SerializedName

/**
 * Satu entri hash kriptografis aplikasi yang terpasang di perangkat (baik user maupun sistem).
 * Disimpan secara internal di backend lokal aplikasi.
 */
data class AppHashEntry(
    @SerializedName("package_name") val packageName: String,
    @SerializedName("app_name") val appName: String,
    @SerializedName("version_name") val versionName: String,
    @SerializedName("version_code") val versionCode: Long,
    @SerializedName("is_system_app") val isSystemApp: Boolean,
    @SerializedName("installer_package") val installerPackage: String?,
    @SerializedName("apk_path") val apkPath: String,
    @SerializedName("apk_size_bytes") val apkSizeBytes: Long,
    @SerializedName("last_update_time_ms") val lastUpdateTimeMs: Long,
    @SerializedName("apk_sha256") val apkSha256: String?,
    @SerializedName("signing_cert_sha256") val signingCertSha256: List<String>,
    @SerializedName("indexed_at_ms") val indexedAtMs: Long,
    @SerializedName("read_error") val readError: String? = null
)

/**
 * Snapshot inventaris hash seluruh aplikasi terpasang pada perangkat.
 */
data class AppHashInventory(
    @SerializedName("schema_version") val schemaVersion: Int = 1,
    @SerializedName("updated_at_ms") val updatedAtMs: Long = 0L,
    @SerializedName("total_apps") val totalApps: Int = 0,
    @SerializedName("user_apps") val userApps: Int = 0,
    @SerializedName("system_apps") val systemApps: Int = 0,
    @SerializedName("hashed_successfully") val hashedSuccessfully: Int = 0,
    @SerializedName("apps") val apps: List<AppHashEntry> = emptyList()
)
