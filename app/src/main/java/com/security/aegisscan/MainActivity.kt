package com.security.aegisscan

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.security.aegisscan.ui.screens.AppDetailScreen
import com.security.aegisscan.ui.screens.DashboardScreen
import com.security.aegisscan.ui.screens.SettingsScreen
import com.security.aegisscan.ui.theme.AegisScanTheme
import com.security.aegisscan.ui.viewmodel.ScannerViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Log.d(TAG_INTENT, "MainActivity launched (action=${intent?.action})")
        enableEdgeToEdge()
        setContent {
            AegisScanTheme {
                AegisScanApp()
            }
        }
    }

    companion object {
        private const val TAG_INTENT = "AegisScan.Intent"
    }
}

private object Routes {
    const val DASHBOARD = "dashboard"
    const val SETTINGS = "settings"
    const val DETAIL_ARG = "packageName"
    const val DETAIL = "detail/{$DETAIL_ARG}"
    fun detail(packageName: String) = "detail/$packageName"
}

@Composable
private fun AegisScanApp() {
    val navController = rememberNavController()
    // ViewModel dibagi antar layar (scope Activity) agar hasil scan tidak hilang saat navigasi.
    val viewModel: ScannerViewModel = viewModel()

    NavHost(navController = navController, startDestination = Routes.DASHBOARD) {
        composable(Routes.DASHBOARD) {
            DashboardScreen(
                viewModel = viewModel,
                onOpenDetail = { navController.navigate(Routes.detail(it)) },
                onOpenSettings = { navController.navigate(Routes.SETTINGS) }
            )
        }
        composable(
            route = Routes.DETAIL,
            arguments = listOf(navArgument(Routes.DETAIL_ARG) { type = NavType.StringType })
        ) { entry ->
            AppDetailScreen(
                viewModel = viewModel,
                packageName = entry.arguments?.getString(Routes.DETAIL_ARG).orEmpty(),
                onBack = { navController.popBackStack() },
                onOpenSettings = { navController.navigate(Routes.SETTINGS) }
            )
        }
        composable(Routes.SETTINGS) {
            SettingsScreen(
                viewModel = viewModel,
                onBack = { navController.popBackStack() }
            )
        }
    }
}
