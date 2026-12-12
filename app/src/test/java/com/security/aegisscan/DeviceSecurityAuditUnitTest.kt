package com.security.aegisscan

import com.security.aegisscan.data.model.CheckStatus
import com.security.aegisscan.data.scanner.DeviceSecurityEvaluator
import com.security.aegisscan.data.scanner.PermissionCatalog
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Unit test JUnit 4 untuk DeviceSecurityEvaluator, PermissionCatalog, dan generator laporan teks.
 */
class DeviceSecurityAuditUnitTest {

    private fun dateMillis(isoDate: String): Long {
        val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }
        return requireNotNull(sdf.parse(isoDate)).time
    }

    // region Security Patch Age

    @Test
    fun securityPatch_within120Days_returnsSafe() {
        val patchMillis = dateMillis("2026-08-01")
        val after30Days = patchMillis + TimeUnit.DAYS.toMillis(30)
        val after120Days = patchMillis + TimeUnit.DAYS.toMillis(120)

        assertEquals(
            CheckStatus.SAFE,
            DeviceSecurityEvaluator.evaluateSecurityPatch("2026-08-01", after30Days).status
        )
        assertEquals(
            CheckStatus.SAFE,
            DeviceSecurityEvaluator.evaluateSecurityPatch("2026-08-01", after120Days).status
        )
    }

    @Test
    fun securityPatch_between121And365Days_returnsWarning() {
        val patchMillis = dateMillis("2026-01-01")
        val after121Days = patchMillis + TimeUnit.DAYS.toMillis(121)
        val after365Days = patchMillis + TimeUnit.DAYS.toMillis(365)

        assertEquals(
            CheckStatus.WARNING,
            DeviceSecurityEvaluator.evaluateSecurityPatch("2026-01-01", after121Days).status
        )
        assertEquals(
            CheckStatus.WARNING,
            DeviceSecurityEvaluator.evaluateSecurityPatch("2026-01-01", after365Days).status
        )
    }

    @Test
    fun securityPatch_olderThan365Days_returnsDanger() {
        val patchMillis = dateMillis("2025-01-01")
        val after366Days = patchMillis + TimeUnit.DAYS.toMillis(366)

        assertEquals(
            CheckStatus.DANGER,
            DeviceSecurityEvaluator.evaluateSecurityPatch("2025-01-01", after366Days).status
        )
    }

    @Test
    fun securityPatch_invalidOrBlankFormat_returnsWarning() {
        val now = dateMillis("2026-12-12")
        assertEquals(CheckStatus.WARNING, DeviceSecurityEvaluator.evaluateSecurityPatch("", now).status)
        assertEquals(CheckStatus.WARNING, DeviceSecurityEvaluator.evaluateSecurityPatch("not-a-date", now).status)
        assertEquals(CheckStatus.WARNING, DeviceSecurityEvaluator.evaluateSecurityPatch("2026-99-99", now).status)
    }

    // endregion

    // region Screen Lock, USB Debugging & Active Privileged Services

    @Test
    fun screenLock_evaluatesSecureAndUnsecureProperly() {
        assertEquals(CheckStatus.SAFE, DeviceSecurityEvaluator.evaluateScreenLock(isSecure = true).status)
        val unsecure = DeviceSecurityEvaluator.evaluateScreenLock(isSecure = false)
        assertEquals(CheckStatus.DANGER, unsecure.status)
        assertNotNull(unsecure.settingsAction)
    }

    @Test
    fun usbDebugging_evaluatesDisabledAndEnabledProperly() {
        assertEquals(CheckStatus.SAFE, DeviceSecurityEvaluator.evaluateUsbDebugging(adbEnabled = false).status)
        val enabled = DeviceSecurityEvaluator.evaluateUsbDebugging(adbEnabled = true)
        assertEquals(CheckStatus.WARNING, enabled.status)
        assertNotNull(enabled.settingsAction)
    }

    @Test
    fun activePrivilegedServices_evaluatesSideloadedOfficialAndNoneProperly() {
        val danger = DeviceSecurityEvaluator.evaluateActivePrivilegedServices(
            activeSideloadedNames = listOf("Undangan.apk"),
            activeOfficialNames = listOf("Password Manager")
        )
        assertEquals(CheckStatus.DANGER, danger.status)
        assertTrue(danger.summary.contains("Undangan.apk"))

        val warning = DeviceSecurityEvaluator.evaluateActivePrivilegedServices(
            activeSideloadedNames = emptyList(),
            activeOfficialNames = listOf("Password Manager")
        )
        assertEquals(CheckStatus.WARNING, warning.status)
        assertTrue(warning.summary.contains("Password Manager"))

        val safe = DeviceSecurityEvaluator.evaluateActivePrivilegedServices(
            activeSideloadedNames = emptyList(),
            activeOfficialNames = emptyList()
        )
        assertEquals(CheckStatus.SAFE, safe.status)
    }

    // endregion

    // region PermissionCatalog & Shareable Report

    @Test
    fun permissionCatalog_containsTwelvePermissionsWithSixCriticalAndSixRegular() {
        assertEquals(12, PermissionCatalog.all.size)
        assertEquals(6, PermissionCatalog.criticalPermissions.size)
        assertEquals(6, PermissionCatalog.regularPermissions.size)
        assertEquals(12, PermissionCatalog.byName.size)

        PermissionCatalog.all.forEach { info ->
            assertTrue("Label kosong untuk ${info.permission}", info.label.isNotBlank())
            assertTrue("Deskripsi kosong untuk ${info.permission}", info.description.isNotBlank())
        }
    }

    @Test
    fun shareableReportText_containsSummaryAndHighRiskApps() {
        val text = SecurityReportActivity.buildShareableReportText(
            totalApps = 42,
            highRiskCount = 2,
            mediumRiskCount = 5,
            lowRiskCount = 35,
            sideloadedCount = 3,
            hiddenAppsCount = 1,
            deviceAuditSummary = "Samsung Galaxy S24 — 5 aman, 1 perhatian, 0 berisiko.",
            highRiskAppNames = listOf("Undangan Pernikahan", "Kurir Paket")
        )

        assertTrue(text.contains("42"))
        assertTrue(text.contains("Undangan Pernikahan"))
        assertTrue(text.contains("Kurir Paket"))
        assertTrue(text.contains("Samsung Galaxy S24"))
    }

    // endregion
}
