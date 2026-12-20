package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp

private val CyberLabDarkColorScheme = darkColorScheme(
    primary = CyanPulse,
    onPrimary = OnCyanDark,
    primaryContainer = CyanContainer,
    onPrimaryContainer = CyanPulse,
    secondary = TealSecondary,
    onSecondary = OnCyanDark,
    secondaryContainer = TealContainer,
    onSecondaryContainer = TealSecondary,
    tertiary = AmberInsufficient,
    onTertiary = VoidBlack,
    tertiaryContainer = AmberContainer,
    onTertiaryContainer = AmberSoft,
    background = VoidBlack,
    onBackground = TextPrimary,
    surface = AbyssSurface,
    onSurface = TextPrimary,
    surfaceVariant = CardSurface,
    onSurfaceVariant = TextSecondary,
    surfaceContainerLowest = VoidBlack,
    surfaceContainerLow = AbyssSurface,
    surfaceContainer = DeckSurface,
    surfaceContainerHigh = CardSurface,
    surfaceContainerHighest = ElevatedSurface,
    outline = HairlineBorder,
    outlineVariant = SubtleBorder,
    error = CrimsonCritical,
    onError = VoidBlack,
    errorContainer = CrimsonContainer,
    onErrorContainer = CrimsonSoft
)

val CyberLabShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun CyberLabTheme(
    rtl: Boolean = true,
    content: @Composable () -> Unit
) {
    val direction = if (rtl) LayoutDirection.Rtl else LayoutDirection.Ltr
    CompositionLocalProvider(LocalLayoutDirection provides direction) {
        MaterialTheme(
            colorScheme = CyberLabDarkColorScheme,
            typography = CyberLabTypography,
            shapes = CyberLabShapes,
            content = content
        )
    }
}
