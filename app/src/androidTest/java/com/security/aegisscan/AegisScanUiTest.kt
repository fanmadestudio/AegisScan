package com.security.aegisscan

import android.content.Intent
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Compose UI Tests untuk memverifikasi alur utama Dashboard, Settings,
 * filter/search, dan Explicit Intent ke SecurityReportActivity.
 */
@RunWith(AndroidJUnit4::class)
class AegisScanUiTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun dashboard_displaysCoreComponentsAndSummary() {
        composeRule.onNodeWithTag("list_scanned_apps").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_scan").assertIsDisplayed()
        composeRule.onNodeWithTag("input_search").assertIsDisplayed()
        composeRule.onNodeWithTag("chip_filter_all").assertIsDisplayed()
        composeRule.onNodeWithTag("chip_filter_high").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_open_settings").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_open_report").assertIsDisplayed()
    }

    @Test
    fun dashboard_filterChipSelection_updatesState() {
        composeRule.onNodeWithTag("chip_filter_high").performScrollTo().performClick()
        composeRule.onNodeWithTag("chip_filter_high").assertIsSelected()

        composeRule.onNodeWithTag("chip_filter_medium").performScrollTo().performClick()
        composeRule.onNodeWithTag("chip_filter_medium").assertIsSelected()

        composeRule.onNodeWithTag("chip_filter_low").performScrollTo().performClick()
        composeRule.onNodeWithTag("chip_filter_low").assertIsSelected()

        composeRule.onNodeWithTag("chip_filter_sideloaded").performScrollTo().performClick()
        composeRule.onNodeWithTag("chip_filter_sideloaded").assertIsSelected()

        composeRule.onNodeWithTag("chip_filter_all").performScrollTo().performClick()
        composeRule.onNodeWithTag("chip_filter_all").assertIsSelected()
    }

    @Test
    fun dashboard_searchInput_acceptsText() {
        composeRule.onNodeWithTag("input_search").performTextInput("Samsung")
        composeRule.onNodeWithTag("input_search").assertTextContains("Samsung")
    }

    @Test
    fun navigation_toSettingsScreen_displaysApiKeySection() {
        composeRule.onNodeWithTag("btn_open_settings").performClick()

        composeRule.onNodeWithTag("input_vt_api_key").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_toggle_api_key").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_save_api_key").assertIsDisplayed()

        composeRule.onNodeWithTag("btn_back_settings").performClick()
        composeRule.onNodeWithTag("btn_scan").assertIsDisplayed()
    }

    @Test
    fun explicitIntent_opensSecurityReportActivity() {
        composeRule.onNodeWithTag("btn_open_report").performClick()

        composeRule.onNodeWithTag("report_title").assertIsDisplayed()
        composeRule.onNodeWithTag("btn_share_report").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("btn_back_report").assertIsDisplayed()
    }

    @Test
    fun securityReportActivity_withExtraData_rendersExecutiveSummary() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val intent = Intent(context, SecurityReportActivity::class.java).apply {
            putExtra(SecurityReportActivity.EXTRA_TOTAL_APPS, 25)
            putExtra(SecurityReportActivity.EXTRA_HIGH_RISK_COUNT, 1)
            putExtra(SecurityReportActivity.EXTRA_MEDIUM_RISK_COUNT, 4)
            putExtra(SecurityReportActivity.EXTRA_LOW_RISK_COUNT, 20)
            putExtra(SecurityReportActivity.EXTRA_SIDELOADED_COUNT, 2)
            putExtra(SecurityReportActivity.EXTRA_HIDDEN_APPS_COUNT, 1)
            putExtra(SecurityReportActivity.EXTRA_DEVICE_AUDIT_SUMMARY, "Perangkat uji aman.")
            putStringArrayListExtra(
                SecurityReportActivity.EXTRA_HIGH_RISK_APP_NAMES,
                arrayListOf("Demo Suspicious APK")
            )
        }

        ActivityScenario.launch<SecurityReportActivity>(intent).use {
            composeRule.onNodeWithTag("report_title").assertIsDisplayed()
            composeRule.onNodeWithText("1. Demo Suspicious APK").assertIsDisplayed()
            composeRule.onNodeWithTag("btn_share_report").performScrollTo().assertIsDisplayed()
        }
    }
}
