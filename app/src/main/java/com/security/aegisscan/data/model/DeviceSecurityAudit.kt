package com.security.aegisscan.data.model

/** Status hasil pemeriksaan satu poin keamanan perangkat. */
enum class CheckStatus(val label: String) {
    DANGER("Berisiko"),
    WARNING("Perhatian"),
    SAFE("Aman")
}

/** Satu item hasil audit keamanan sistem perangkat. */
data class SecurityCheckItem(
    val id: String,
    val title: String,
    val summary: String,
    val recommendation: String? = null,
    val status: CheckStatus,
    val settingsAction: String? = null
)

/** Ringkasan audit keamanan perangkat secara keseluruhan. */
data class DeviceSecurityAudit(
    val checks: List<SecurityCheckItem>,
    val deviceModel: String,
    val androidVersion: String,
    val securityPatch: String
) {
    val dangerCount: Int get() = checks.count { it.status == CheckStatus.DANGER }
    val warningCount: Int get() = checks.count { it.status == CheckStatus.WARNING }
    val safeCount: Int get() = checks.count { it.status == CheckStatus.SAFE }

    val overallStatus: CheckStatus
        get() = when {
            dangerCount > 0 -> CheckStatus.DANGER
            warningCount > 0 -> CheckStatus.WARNING
            else -> CheckStatus.SAFE
        }
}
