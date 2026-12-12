// Shared Compose components.

package by.sheerboy.femboydetector.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import by.sheerboy.femboydetector.R
import by.sheerboy.femboydetector.util.coerceIn

@Composable
fun ThemedDetectionIcon(
    iconId: String,
    isDarkTheme: Boolean,
    useDynamicColor: Boolean,
    modifier: Modifier = Modifier
) {
    val resourceId = when (iconId) {
        "clean" -> if (isDarkTheme) R.drawable.reverse_colors_icon else R.drawable.nobackground_foreground
        "warning" -> if (isDarkTheme) R.drawable.warn_detect_white else R.drawable.warn_detect_black
        "rooted" -> if (isDarkTheme) R.drawable.rooted_detect_white else R.drawable.rooted_detect_black
        "loading" -> if (isDarkTheme) R.drawable.loading_incircle_white else R.drawable.lading_incircle_black
        else -> if (isDarkTheme) R.drawable.reverse_colors_icon else R.drawable.nobackground_foreground
    }

    val primaryColor = MaterialTheme.colorScheme.primary
    val painter = painterResource(id = resourceId)
    val isMultiColor = iconId == "invert_color"

    if (useDynamicColor && isMultiColor) {
        Image(
            painter = painter,
            contentDescription = null,
            colorFilter = null,
            modifier = modifier.drawWithContent {
                drawContent()
                drawRect(
                    color = primaryColor.copy(alpha = 0.20f),
                    blendMode = BlendMode.Multiply,
                    size = size
                )
            }
        )
    } else if (useDynamicColor) {
        Image(
            painter = painter,
            contentDescription = null,
            colorFilter = ColorFilter.tint(primaryColor),
            modifier = modifier
        )
    } else {
        Image(
            painter = painter,
            contentDescription = null,
            colorFilter = null,
            modifier = modifier
        )
    }
}

@Composable
fun BetaBadge(useDynamicColor: Boolean) {
    val t = MaterialTheme.colorScheme
    val isLightTheme = t.background == Color.White
    val contentColor = if (useDynamicColor) t.primary else (if (isLightTheme) Color.Black else Color.White)
    val bgColor = if (useDynamicColor) t.primary.copy(alpha = 0.1f) else (if (isLightTheme) Color(0xFFE0E0E0) else Color(0xFF333333))
    Surface(
        shape = RoundedCornerShape(4.dp),
        border = BorderStroke(1.dp, contentColor.coerceIn(Color.Black, Color.White).copy(alpha = 0.3f)),
        color = bgColor,
        modifier = Modifier.padding(start = 6.dp)
    ) {
        Text(
            text = stringResource(R.string.beta_badge),
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            color = contentColor
        )
    }
}

@Composable
fun SettingsToggle(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    showBeta: Boolean = false,
    useDynamicColor: Boolean = true
) {
    val t = MaterialTheme.colorScheme
    Row(Modifier.fillMaxWidth().clickable { onCheckedChange(!checked) }.padding(16.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = t.onSurface)
                if (showBeta) BetaBadge(useDynamicColor)
            }
            Spacer(Modifier.height(2.dp))
            Text(description, fontSize = 12.sp, color = t.onSurfaceVariant, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = if (useDynamicColor) SwitchDefaults.colors() else SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = Color.Black,
                checkedBorderColor = Color.Black,
                uncheckedThumbColor = Color.White,
                uncheckedTrackColor = Color.LightGray,
                uncheckedBorderColor = Color.Gray
            )
        )
    }
}
