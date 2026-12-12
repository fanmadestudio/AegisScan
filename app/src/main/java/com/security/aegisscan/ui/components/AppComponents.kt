package com.security.aegisscan.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import coil.compose.AsyncImage
import com.security.aegisscan.data.model.InstallSourceType
import com.security.aegisscan.data.model.RiskLevel
import com.security.aegisscan.data.model.ScannedApp
import com.security.aegisscan.ui.theme.AegisTheme
import com.security.aegisscan.ui.theme.color
import com.security.aegisscan.ui.theme.containerColor

/** Ikon asli aplikasi (Drawable) yang dirender oleh Coil. */
@Composable
fun AppIcon(app: ScannedApp, size: Dp, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(size / 4)
    if (app.icon != null) {
        AsyncImage(
            model = app.icon,
            contentDescription = app.appName,
            contentScale = ContentScale.Fit,
            modifier = modifier
                .size(size)
                .clip(shape)
        )
    } else {
        Box(
            modifier = modifier
                .size(size)
                .clip(shape)
                .background(MaterialTheme.colorScheme.surfaceVariant),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Filled.Android,
                contentDescription = app.appName,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(size / 2)
            )
        }
    }
}

@Composable
fun Badge(
    text: String,
    contentColor: Color,
    containerColor: Color,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(containerColor)
            .padding(horizontal = 9.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(contentColor)
        )
        Spacer(Modifier.width(5.dp))
        Text(
            text = text,
            color = contentColor,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1
        )
    }
}

@Composable
fun RiskBadge(level: RiskLevel, modifier: Modifier = Modifier) {
    Badge(
        text = "Risiko ${level.label}",
        contentColor = level.color(),
        containerColor = level.containerColor(),
        modifier = modifier
    )
}

@Composable
fun WhitelistedBadge(modifier: Modifier = Modifier) {
    Badge(
        text = "Whitelist",
        contentColor = AegisTheme.risk.low,
        containerColor = AegisTheme.risk.lowContainer,
        modifier = modifier
    )
}

@Composable
fun HiddenAppBadge(modifier: Modifier = Modifier) {
    Badge(
        text = "Tersembunyi",
        contentColor = AegisTheme.risk.high,
        containerColor = AegisTheme.risk.highContainer,
        modifier = modifier
    )
}

@Composable
fun InstallerBadge(
    sourceType: InstallSourceType,
    label: String,
    modifier: Modifier = Modifier
) {
    val (fg, bg) = when (sourceType) {
        InstallSourceType.PLAY_STORE -> AegisTheme.risk.low to AegisTheme.risk.lowContainer
        InstallSourceType.TRUSTED_STORE,
        InstallSourceType.OEM_VERIFIED -> MaterialTheme.colorScheme.secondary to MaterialTheme.colorScheme.surfaceVariant
        InstallSourceType.SIDELOADED -> AegisTheme.risk.medium to AegisTheme.risk.mediumContainer
    }
    Badge(
        text = label,
        contentColor = fg,
        containerColor = bg,
        modifier = modifier
    )
}
