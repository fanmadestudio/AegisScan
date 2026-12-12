package com.security.aegisscan.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.graphics.Color
import com.security.aegisscan.data.model.RiskLevel

private val DarkColors = darkColorScheme(
    primary = Emerald,
    onPrimary = SlateDark,
    primaryContainer = EmeraldContainerDark,
    onPrimaryContainer = Color(0xFFA7F3D0),
    secondary = Color(0xFF38BDF8),
    onSecondary = SlateDark,
    tertiary = Amber,
    onTertiary = SlateDark,
    tertiaryContainer = AmberContainerDark,
    onTertiaryContainer = Color(0xFFFDE68A),
    error = CrimsonLight,
    onError = SlateDark,
    errorContainer = CrimsonContainerDark,
    onErrorContainer = Color(0xFFFECACA),
    background = SlateDark,
    onBackground = SlateText,
    surface = SlateSurface,
    onSurface = SlateText,
    surfaceVariant = SlateSurfaceHigh,
    onSurfaceVariant = SlateTextMuted,
    outline = SlateOutline,
    outlineVariant = Color(0xFF334155)
)

private val LightColors = lightColorScheme(
    primary = EmeraldDark,
    onPrimary = Color.White,
    primaryContainer = EmeraldContainerLight,
    onPrimaryContainer = Color(0xFF064E3B),
    secondary = Color(0xFF0369A1),
    onSecondary = Color.White,
    tertiary = AmberDark,
    onTertiary = Color.White,
    tertiaryContainer = AmberContainerLight,
    onTertiaryContainer = Color(0xFF5B3A06),
    error = Crimson,
    onError = Color.White,
    errorContainer = CrimsonContainerLight,
    onErrorContainer = Color(0xFF7F1D1D),
    background = LightBackground,
    onBackground = LightText,
    surface = LightSurface,
    onSurface = LightText,
    surfaceVariant = Color(0xFFE2E8F0),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFF94A3B8),
    outlineVariant = Color(0xFFCBD5E1)
)

/** Warna semantik tingkat risiko. */
@Immutable
data class RiskPalette(
    val high: Color,
    val highContainer: Color,
    val medium: Color,
    val mediumContainer: Color,
    val low: Color,
    val lowContainer: Color
)

private val DarkRiskPalette = RiskPalette(
    high = CrimsonLight, highContainer = CrimsonContainerDark,
    medium = Amber, mediumContainer = AmberContainerDark,
    low = Emerald, lowContainer = EmeraldContainerDark
)

private val LightRiskPalette = RiskPalette(
    high = Crimson, highContainer = CrimsonContainerLight,
    medium = AmberDark, mediumContainer = AmberContainerLight,
    low = EmeraldDark, lowContainer = EmeraldContainerLight
)

object AegisTheme {
    val risk: RiskPalette
        @Composable
        @ReadOnlyComposable
        get() = if (isSystemInDarkTheme()) DarkRiskPalette else LightRiskPalette
}

@Composable
@ReadOnlyComposable
fun RiskLevel.color(): Color = when (this) {
    RiskLevel.HIGH -> AegisTheme.risk.high
    RiskLevel.MEDIUM -> AegisTheme.risk.medium
    RiskLevel.LOW -> AegisTheme.risk.low
}

@Composable
@ReadOnlyComposable
fun RiskLevel.containerColor(): Color = when (this) {
    RiskLevel.HIGH -> AegisTheme.risk.highContainer
    RiskLevel.MEDIUM -> AegisTheme.risk.mediumContainer
    RiskLevel.LOW -> AegisTheme.risk.lowContainer
}

@Composable
fun AegisScanTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = AegisTypography,
        content = content
    )
}
