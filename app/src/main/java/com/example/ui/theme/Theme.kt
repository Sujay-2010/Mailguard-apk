package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

private val LightColorScheme = lightColorScheme(
    primary = PrimaryIndigo,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFECE8FF),
    onPrimaryContainer = Color(0xFF23107A),
    secondary = SecondaryViolet,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFF3EEFF),
    onSecondaryContainer = Color(0xFF361487),
    tertiary = SecurityInfo,
    onTertiary = Color.White,
    background = LightBackground,
    onBackground = DeepNavyText,
    surface = LightSurface,
    onSurface = DeepNavyText,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = MutedSlateText,
    outline = LightBorder,
    outlineVariant = Color(0xFFE9ECF5),
    error = SecurityDanger,
    onError = Color.White,
    errorContainer = SecurityDangerContainer,
    onErrorContainer = Color(0xFF7F1D1D)
)

private val DarkColorScheme = darkColorScheme(
    primary = PrimaryIndigoDark,
    onPrimary = Color.White,
    primaryContainer = Color(0xFF2D2266),
    onPrimaryContainer = Color(0xFFE9E4FF),
    secondary = SecondaryVioletDark,
    onSecondary = Color(0xFF1B0D44),
    secondaryContainer = Color(0xFF332366),
    onSecondaryContainer = Color(0xFFEDE9FE),
    tertiary = Color(0xFF60A5FA),
    onTertiary = Color(0xFF0A1E3D),
    background = DarkBackground,
    onBackground = DarkTextPrimary,
    surface = DarkSurface,
    onSurface = DarkTextPrimary,
    surfaceVariant = DarkSurfaceVariant,
    onSurfaceVariant = DarkTextSecondary,
    outline = DarkBorder,
    outlineVariant = Color(0xFF1F2B47),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A),
    errorContainer = Color(0xFF7F1D1D),
    onErrorContainer = Color(0xFFFEE2E2)
)

val MailGuardShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun MailGuardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    MaterialTheme(
        colorScheme = colorScheme,
        typography = MailGuardTypography,
        shapes = MailGuardShapes,
        content = content
    )
}
