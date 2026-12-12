package com.security.aegisscan

import com.security.aegisscan.data.model.InstallSourceType
import com.security.aegisscan.data.model.PermissionStatus
import com.security.aegisscan.data.model.RiskLevel
import com.security.aegisscan.data.scanner.PermissionCatalog
import com.security.aegisscan.data.scanner.RiskScoringPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit test JUnit 4 untuk menguji seluruh aturan penilaian risiko (RiskScoringPolicy) di JVM.
 */
class RiskScoringUnitTest {

    @Test
    fun oemVerified_withSensitivePermissionsAndActiveServices_returnsLow() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.READ_SMS, isGranted = true),
            PermissionStatus(PermissionCatalog.BIND_ACCESSIBILITY_SERVICE, isGranted = false, isActiveService = true),
            PermissionStatus(PermissionCatalog.CAMERA, isGranted = true)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.OEM_VERIFIED,
            sourceDisplayName = "Samsung Preload Installer",
            isOemSigned = true,
            isHiddenApp = false,
            hasActiveAccessibility = true,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.LOW, level)
        assertTrue(reasons.isNotEmpty())
    }

    @Test
    fun sideloaded_withAtLeastOneCriticalPermission_returnsHigh() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.READ_SMS, isGranted = false)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.SIDELOADED,
            sourceDisplayName = "Package Installer (APK manual)",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.HIGH, level)
        assertTrue(reasons.isNotEmpty())
    }

    @Test
    fun sideloaded_withActiveAccessibilityOrDeviceAdmin_returnsHigh() {
        val (levelAccessibility, reasonsAcc) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.SIDELOADED,
            sourceDisplayName = "Package Installer (APK manual)",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = true,
            hasActiveDeviceAdmin = false,
            permissionStatuses = listOf(
                PermissionStatus(PermissionCatalog.BIND_ACCESSIBILITY_SERVICE, isGranted = false, isActiveService = true)
            )
        )
        assertEquals(RiskLevel.HIGH, levelAccessibility)
        assertTrue(reasonsAcc.any { it.contains("Aksesibilitas", ignoreCase = true) })

        val (levelAdmin, reasonsAdmin) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.SIDELOADED,
            sourceDisplayName = "Package Installer (APK manual)",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = true,
            permissionStatuses = listOf(
                PermissionStatus(PermissionCatalog.BIND_DEVICE_ADMIN, isGranted = false, isActiveService = true)
            )
        )
        assertEquals(RiskLevel.HIGH, levelAdmin)
        assertTrue(reasonsAdmin.any { it.contains("Administrator Perangkat", ignoreCase = true) })
    }

    @Test
    fun sideloaded_hiddenAppWithSensitivePermission_returnsHigh() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.ACCESS_FINE_LOCATION, isGranted = true)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.SIDELOADED,
            sourceDisplayName = "Tidak diketahui (instalasi manual / ADB / pemulihan)",
            isOemSigned = false,
            isHiddenApp = true,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.HIGH, level)
        assertTrue(reasons.any { it.contains("tersembunyi", ignoreCase = true) })
    }

    @Test
    fun sideloaded_withoutCriticalPermissions_returnsMedium() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.CAMERA, isGranted = true),
            PermissionStatus(PermissionCatalog.READ_CONTACTS, isGranted = false)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.SIDELOADED,
            sourceDisplayName = "Package Installer (APK manual)",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.MEDIUM, level)
        assertTrue(reasons.isNotEmpty())
    }

    @Test
    fun officialStore_withActiveAccessibilityAndGrantedSms_returnsHigh() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.BIND_ACCESSIBILITY_SERVICE, isGranted = false, isActiveService = true),
            PermissionStatus(PermissionCatalog.READ_SMS, isGranted = true)
        )

        val (levelPlayStore, _) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.PLAY_STORE,
            sourceDisplayName = "Google Play Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = true,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )
        assertEquals(RiskLevel.HIGH, levelPlayStore)

        val (levelTrustedStore, _) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.TRUSTED_STORE,
            sourceDisplayName = "Samsung Galaxy Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = true,
            permissionStatuses = listOf(
                PermissionStatus(PermissionCatalog.BIND_DEVICE_ADMIN, isGranted = false, isActiveService = true),
                PermissionStatus(PermissionCatalog.RECEIVE_SMS, isGranted = true)
            )
        )
        assertEquals(RiskLevel.HIGH, levelTrustedStore)
    }

    @Test
    fun officialStore_withThreeOrMoreActiveCriticalPermissions_returnsHigh() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.READ_SMS, isGranted = true),
            PermissionStatus(PermissionCatalog.RECEIVE_SMS, isGranted = true),
            PermissionStatus(PermissionCatalog.SYSTEM_ALERT_WINDOW, isGranted = true)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.PLAY_STORE,
            sourceDisplayName = "Google Play Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.HIGH, level)
        assertTrue(reasons.isNotEmpty())
    }

    @Test
    fun officialStore_withOneToTwoActiveCriticalPermissions_returnsMedium() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.READ_SMS, isGranted = true),
            PermissionStatus(PermissionCatalog.RECEIVE_SMS, isGranted = true)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.PLAY_STORE,
            sourceDisplayName = "Google Play Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.MEDIUM, level)
        assertTrue(reasons.isNotEmpty())
    }

    @Test
    fun officialStore_withFourOrMoreActiveRegularPermissions_returnsMedium() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.CAMERA, isGranted = true),
            PermissionStatus(PermissionCatalog.RECORD_AUDIO, isGranted = true),
            PermissionStatus(PermissionCatalog.ACCESS_FINE_LOCATION, isGranted = true),
            PermissionStatus(PermissionCatalog.READ_CONTACTS, isGranted = true)
        )

        val (level, reasons) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.PLAY_STORE,
            sourceDisplayName = "Google Play Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )

        assertEquals(RiskLevel.MEDIUM, level)
        assertTrue(reasons.isNotEmpty())
    }

    @Test
    fun officialStore_withNormalPermissions_returnsLow() {
        val perms = listOf(
            PermissionStatus(PermissionCatalog.CAMERA, isGranted = true),
            PermissionStatus(PermissionCatalog.ACCESS_FINE_LOCATION, isGranted = true),
            PermissionStatus(PermissionCatalog.READ_SMS, isGranted = false)
        )

        val (levelPlayStore, reasonsPlay) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.PLAY_STORE,
            sourceDisplayName = "Google Play Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = perms
        )
        assertEquals(RiskLevel.LOW, levelPlayStore)
        assertTrue(reasonsPlay.isNotEmpty())

        val (levelGalaxyStore, _) = RiskScoringPolicy.assessRisk(
            sourceType = InstallSourceType.TRUSTED_STORE,
            sourceDisplayName = "Samsung Galaxy Store",
            isOemSigned = false,
            isHiddenApp = false,
            hasActiveAccessibility = false,
            hasActiveDeviceAdmin = false,
            permissionStatuses = emptyList()
        )
        assertEquals(RiskLevel.LOW, levelGalaxyStore)
    }
}
