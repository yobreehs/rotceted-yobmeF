// Compose animation helpers.

package by.sheerboy.femboydetector.ui.components

import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import by.sheerboy.femboydetector.R
import kotlinx.coroutines.delay

@Composable
fun PulsingCardBorder(
    isExpanded: Boolean,
    pulseColor: Color,
    modifier: Modifier = Modifier,
    shape: RoundedCornerShape = RoundedCornerShape(14.dp),
    content: @Composable () -> Unit,
) {
    val infiniteTransition = rememberInfiniteTransition(label = "card_border_pulse")
    val animatedAlpha by infiniteTransition.animateFloat(
        initialValue = 0.01f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_alpha"
    )
    val animatedWidth by infiniteTransition.animateFloat(
        initialValue = 1f,
        targetValue = 3f,
        animationSpec = infiniteRepeatable(
            animation = tween(2200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_width"
    )

    Box(
        modifier = if (isExpanded) {
            modifier.border(animatedWidth.dp, pulseColor.copy(alpha = animatedAlpha), shape)
        } else {
            modifier
        }
    ) {
        content()
    }
}

@Composable
fun ScanningTips(ruLang: Boolean) {
    val context = LocalContext.current
    val tips = remember(ruLang) {
        val id = if (ruLang) R.array.loading_tips_ru else R.array.loading_tips
        context.resources.getStringArray(id).toList()
    }
    var currentTip by remember(tips) { mutableStateOf(tips.random()) }
    LaunchedEffect(tips) {
        while (true) {
            delay(3333)
            var next: String
            do {
                next = tips.random()
            } while (next == currentTip && tips.size > 1)
            currentTip = next
        }
    }
    Crossfade(targetState = currentTip, animationSpec = tween(600)) { tip ->
        Text(
            text = tip,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp)
        )
    }
}
