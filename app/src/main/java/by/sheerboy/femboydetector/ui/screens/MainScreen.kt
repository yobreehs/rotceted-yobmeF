// Main scan screen.

package by.sheerboy.femboydetector.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AccountTree
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.MoreHoriz
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringArrayResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.input.pointer.pointerInput
import by.sheerboy.femboydetector.R
import by.sheerboy.femboydetector.model.ALL_CHECKS
import by.sheerboy.femboydetector.model.AppTheme
import by.sheerboy.femboydetector.model.CheckCategory
import by.sheerboy.femboydetector.model.CheckState
import by.sheerboy.femboydetector.model.ScanResultState
import by.sheerboy.femboydetector.model.ThemeType
import androidx.compose.material3.LoadingIndicator
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.LinearWavyProgressIndicator
import by.sheerboy.femboydetector.ui.components.PulsingCardBorder
import by.sheerboy.femboydetector.ui.components.ScanningTips
import by.sheerboy.femboydetector.ui.components.ThemedDetectionIcon
import by.sheerboy.femboydetector.ui.theme.resolveSuccessColor
import by.sheerboy.femboydetector.viewmodel.DetectorViewModel
import androidx.compose.material3.ripple
import kotlinx.coroutines.delay
import kotlin.random.Random

private fun Color.dimBrightness(factor: Float): Color {
    return Color(red = red * factor, green = green * factor, blue = blue * factor, alpha = alpha)
}

@OptIn(ExperimentalFoundationApi::class, ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
fun MainScreen(
    vm: DetectorViewModel,
    ruLang: Boolean,
    expandedIds: List<String>,
    customRomDetection: Boolean,
    crlEnabled: Boolean,
    ignoreWarn: Boolean,
    hidePassed: Boolean,
    dynamicColor: Boolean,
    currentTheme: AppTheme,
    onToggleExpand: (String) -> Unit,
    onSaveReport: () -> Unit,
    onSettings: () -> Unit
) {
    val t = MaterialTheme.colorScheme
    val context = LocalContext.current
    val state by vm.uiState.collectAsState()

    val fails = state.fails
    val warns  = state.warns
    val passes = state.passes
    val overallLabel = state.getOverallLabel()
    val isLightTheme = currentTheme == AppTheme.LIGHT
    val isAmoled = currentTheme == AppTheme.AMOLED
    val activeTheme = when (currentTheme) {
        AppTheme.LIGHT -> ThemeType.LIGHT
        AppTheme.DARK -> ThemeType.DARK
        AppTheme.AMOLED -> ThemeType.AMOLED
        AppTheme.SYSTEM -> ThemeType.DARK
    }
    val isDarkTheme = activeTheme == ThemeType.DARK || activeTheme == ThemeType.AMOLED

    var selectedMode by remember { mutableStateOf("standard") }

    BackHandler(enabled = selectedMode == "plugins") {
        selectedMode = "standard"
    }

    val passColor = if (dynamicColor) t.primary else (if (isLightTheme) Color(0xFF2E7D32) else resolveSuccessColor(activeTheme))
    val warnColor = if (dynamicColor) t.tertiary else (if (isLightTheme) Color(0xFFE65100) else Color(0xFFFFB95E))
    val failColor = if (dynamicColor) t.error else (if (isLightTheme) Color(0xFFB71C1C) else t.error)

    val passBg = if (dynamicColor) t.primaryContainer else when {
        isAmoled -> Color(0xFF1B5E20)
        isLightTheme -> Color(0xFFE8F5E9)
        else -> Color(0xFF1E4A15)
    }
    val warnBg = if (dynamicColor) t.tertiaryContainer.dimBrightness(0.6f) else (if (isLightTheme) Color(0xFFFFF3E0) else Color(0xFF5C4200))
    val failBg = if (dynamicColor) t.secondaryContainer else (if (isLightTheme) Color(0xFFFFEBEE) else t.errorContainer)

    val overallColor = if (overallLabel == "ROOTED") failColor else if (overallLabel == "WARNING") warnColor else passColor
    val overallBg    = if (overallLabel == "ROOTED") (if (dynamicColor) t.secondaryContainer else failBg) else if (overallLabel == "WARNING") warnBg else passBg

    fun sColor(s: String?) = when(s) {
        "FAIL" -> failColor
        "WARN" -> warnColor
        else -> passColor
    }
    fun sBg(s: String?)    = when(s) { "FAIL"->failBg; "WARN"->warnBg; else->passBg }

    Scaffold(
        containerColor = t.background
    ) { padding ->
        Box(Modifier.fillMaxWidth().padding(padding).padding(horizontal = 14.dp)) {
            LazyColumn(
                Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(stringResource(R.string.app_name),
                        fontWeight = FontWeight.Bold, fontSize = 20.sp, color = t.onSurface)
                    IconButton(onClick = onSettings) { Icon(Icons.Outlined.Settings, null) }
                }
                Spacer(Modifier.height(8.dp))
            }
            item {
                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(t.surfaceVariant.copy(alpha = 0.4f))
                        .padding(4.dp)
                        .height(40.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    listOf("standard" to R.string.standard_mode, "plugins" to R.string.plugins_mode).forEach { (mode, labelRes) ->
                        val isSelected = selectedMode == mode
                        val switcherActiveBg = if (dynamicColor) t.primaryContainer else (if (isLightTheme) t.secondaryContainer else t.surface)
                        val switcherActiveContent = if (dynamicColor) t.onPrimaryContainer else (if (isLightTheme) t.onSecondaryContainer else t.onSurface)

                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    if (isSelected) switcherActiveBg else Color.Transparent
                                )
                                .clickable { selectedMode = mode },
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = stringResource(labelRes),
                                fontSize = 13.sp,
                                fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                color = if (isSelected) switcherActiveContent else t.onSurfaceVariant
                            )
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
            }

            if (selectedMode == "standard") {
                if (!state.isDone && !state.isScanning) {
                    item {
                        Spacer(Modifier.height(48.dp))
                        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                            Surface(
                                modifier = Modifier.size(120.dp),
                                shape = RoundedCornerShape(32.dp),
                                color = t.surfaceVariant.copy(alpha = 0.5f)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    ThemedDetectionIcon(
                                        iconId = "clean",
                                        isDarkTheme = isDarkTheme,
                                        useDynamicColor = dynamicColor,
                                        modifier = Modifier.size(105.dp)
                                    )
                                }
                            }
                            Spacer(Modifier.height(20.dp))
                            Text(stringResource(R.string.ready_to_scan),
                                fontSize = 24.sp, fontWeight = FontWeight.Bold, color = t.onSurface)
                            Spacer(Modifier.height(8.dp))
                            Text(stringResource(R.string.checks_count, ALL_CHECKS.size),
                                fontSize = 15.sp, color = t.onSurfaceVariant)
                            Spacer(Modifier.height(40.dp))
                            Button(
                                onClick = { vm.runAll(customRomDetection, crlEnabled, ignoreWarn) },
                                shape = RoundedCornerShape(50),
                                modifier = Modifier.height(52.dp).widthIn(min = 200.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = t.primary)
                            ) {
                                Text(stringResource(R.string.run_scan),
                                    fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = t.onPrimary)
                            }
                        }
                    }
                }

                if (state.isScanning) {
                    item(key = "loader") {
                        Box(Modifier.fillMaxWidth().padding(top = 32.dp), contentAlignment = Alignment.Center) {
                            LoadingIndicator(modifier = Modifier.size(180.dp))
                        }
                    }
                    item(key = "progress") {
                        var targetProgress by remember { mutableFloatStateOf(0f) }
                        LaunchedEffect(Unit) {
                            targetProgress = 0f
                            while (targetProgress < 0.99f) {
                                delay(Random.nextLong(70L, 185L))
                                val step = when {
                                    targetProgress < 0.45f -> Random.nextFloat() * 0.055f + 0.02f
                                    targetProgress < 0.78f -> Random.nextFloat() * 0.032f + 0.01f
                                    targetProgress < 0.92f -> Random.nextFloat() * 0.016f + 0.004f
                                    else -> Random.nextFloat() * 0.007f + 0.002f
                                }
                                targetProgress = (targetProgress + step).coerceAtMost(0.99f)
                            }
                        }
                        val animatedProgress by animateFloatAsState(
                            targetValue = targetProgress,
                            animationSpec = tween(durationMillis = 160),
                            label = "scan_progress",
                        )
                        Column(
                            Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Spacer(Modifier.height(28.dp))
                            val pct = (animatedProgress * 100).toInt().coerceIn(0, 99)
                            Text(
                                text = "$pct%",
                                style = MaterialTheme.typography.displaySmall,
                                fontWeight = FontWeight.Bold,
                                color = t.onSurface
                            )
                            Spacer(Modifier.height(16.dp))
                            LinearWavyProgressIndicator(
                                progress = { animatedProgress },
                                modifier = Modifier.fillMaxWidth(0.8f).height(40.dp),
                                amplitude = { progress -> (1f - progress * 0.4f) },
                                wavelength = 80.dp,
                            )
                            Spacer(Modifier.height(36.dp))
                            ScanningTips(ruLang = ruLang)
                            Spacer(Modifier.height(24.dp))
                        }
                    }
                }

                state.error?.let { err ->
                    item {
                        val copyStr = stringResource(R.string.copy)
                        val copiedStr = stringResource(R.string.copied_to_clipboard)
                        Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                            colors = CardDefaults.cardColors(containerColor = t.errorContainer)) {
                            Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text(err, Modifier.weight(1f), fontSize = 13.sp, color = t.error,
                                    fontFamily = FontFamily.Monospace)
                                Spacer(Modifier.width(8.dp))
                                TextButton(onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    val clip = ClipData.newPlainText("error", err)
                                    cm.setPrimaryClip(clip)
                                    Toast.makeText(context, copiedStr, Toast.LENGTH_SHORT).show()
                                }) { Text(copyStr, color = t.error) }
                            }
                        }
                    }
                }

                if (state.isDone) {
                    item {
                        val iconId = when (overallLabel) {
                            "ROOTED" -> "rooted"
                            "WARNING", "CLEAN (NO WARN MODE)" -> "warning"
                            else -> "clean"
                        }
                        Spacer(Modifier.height(8.dp))
                        var tapCount by remember { mutableStateOf(0) }
                        var lastTap by remember { mutableStateOf(0L) }
                        Box(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(overallBg)
                                .padding(18.dp)
                                .pointerInput(Unit) {
                                    detectTapGestures {
                                        val now = System.currentTimeMillis()
                                        if (now - lastTap < 500) tapCount++ else tapCount = 1
                                        lastTap = now
                                        if (tapCount >= 3) {
                                            tapCount = 0
                                            onSaveReport()
                                        }
                                    }
                                }
                        ) {
                            Column {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    ThemedDetectionIcon(
                                        iconId = iconId,
                                        isDarkTheme = isDarkTheme,
                                        useDynamicColor = dynamicColor,
                                        modifier = Modifier.size(80.dp)
                                    )
                                    Spacer(Modifier.width(12.dp))
                                    Column {
                                        val displayLabel = when(overallLabel) {
                                            "ROOTED" -> stringResource(R.string.status_rooted)
                                            "WARNING" -> stringResource(R.string.status_warning)
                                            "CLEAN (NO WARN MODE)" -> stringResource(R.string.status_clean_no_warn_mode)
                                            else -> stringResource(R.string.status_clean)
                                        }
                                        Text(displayLabel, fontSize = 22.sp, fontWeight = FontWeight.Bold, color = overallColor)
                                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                                            Text(buildString {
                                                append(stringResource(R.string.fail_count, fails))
                                                append(" · ")
                                                append(stringResource(R.string.warn_count, warns))
                                                append(" · ")
                                                append(stringResource(R.string.pass_count, passes))
                                            }, fontSize = 13.sp, color = overallColor.copy(alpha = 0.7f))
                                            Spacer(Modifier.weight(1f))
                                            Text(
                                                text = stringResource(R.string.scan_duration_format, state.durationMillis / 1000f),
                                                fontSize = 13.sp,
                                                color = overallColor.copy(alpha = 0.5f),
                                                fontWeight = FontWeight.Medium
                                            )
                                        }
                                    }
                                }
                                Spacer(Modifier.height(14.dp))
                                val barColor = when {
                                    overallLabel == "ROOTED" -> if (dynamicColor) passColor else failColor
                                    overallLabel == "WARNING" -> warnColor
                                    else -> passColor
                                }
                                val resultProgress = if (overallLabel == "CLEAN" || overallLabel == "CLEAN (NO WARN MODE)") {
                                    1f
                                } else {
                                    if (state.checks.isNotEmpty()) state.passes.toFloat() / state.checks.size else 0f
                                }
                                val trackWaveColor = if (dynamicColor) t.surfaceVariant else Color.White.copy(alpha = 0.5f)
                                LinearWavyProgressIndicator(
                                    progress = { resultProgress },
                                    modifier = Modifier.fillMaxWidth().height(10.dp),
                                    trackColor = trackWaveColor,
                                    amplitude = { progress ->
                                        if (progress >= 1f) 0f else 1f
                                    },
                                    wavelength = 53.dp,
                                )
                            }
                        }
                        Spacer(Modifier.height(16.dp))
                    }

                    item {
                        OutlinedButton(onClick = { vm.runAll(customRomDetection, crlEnabled, ignoreWarn) },
                            Modifier.fillMaxWidth().height(50.dp),
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(1.5.dp, t.outline.copy(alpha = 0.3f))
                        ) {
                            Text(stringResource(R.string.rescan),
                                fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = t.onSurfaceVariant)
                        }
                        Spacer(Modifier.height(4.dp))
                    }

                    CheckCategory.entries.forEach { category ->
                        val catChecks = state.checks
                            .filter { it.meta.category == category && it.result?.status != "SKIP" }
                            .sortedBy {
                                when (it.result?.status) {
                                    "FAIL" -> 0
                                    "WARN" -> 1
                                    "PASS" -> 2
                                    else -> 3
                                }
                            }
                        if (catChecks.isEmpty()) return@forEach
                        val hideFiltered = hidePassed && (state.fails > 0 || state.warns > 0)
                        val visibleChecks = if (hideFiltered) {
                            catChecks.filter { it.result?.status != "PASS" }
                        } else catChecks
                        if (visibleChecks.isEmpty()) return@forEach
                        val catFails = catChecks.count { it.result?.status == "FAIL" }
                        val catWarns = catChecks.count { it.result?.status == "WARN" }

                        item(key = "hdr_${category.name}") {
                            val catLabel = if (ruLang) category.labelRu else category.labelEn
                            val catDesc  = if (ruLang) category.descRu else category.descEn
                            val accent = when {
                                catFails > 0 -> failColor
                                catWarns > 0 -> warnColor
                                else -> t.onSurfaceVariant
                            }
                            Row(
                                Modifier.fillMaxWidth().padding(top = 18.dp, bottom = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    Modifier.size(45.dp)
                                        .clip(RoundedCornerShape(14.dp))
                                        .background(t.surfaceVariant),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        categoryIcon(category),
                                        contentDescription = null,
                                        tint = accent,
                                        modifier = Modifier.size(25.dp)
                                    )
                                }
                                Spacer(Modifier.width(12.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        catLabel,
                                        fontSize = 15.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = t.onSurface
                                    )
                                    Text(
                                        catDesc,
                                        fontSize = 11.sp,
                                        color = t.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                if (catFails > 0) {
                                    Spacer(Modifier.width(8.dp))
                                    StatusCountPill(catFails, failColor, failBg)
                                }
                                if (catWarns > 0) {
                                    Spacer(Modifier.width(6.dp))
                                    StatusCountPill(catWarns, warnColor, warnBg)
                                }
                            }
                        }

                        items(visibleChecks, key = { it.meta.id }) { cs ->
                            val isOpen = expandedIds.contains(cs.meta.id)
                            val status = cs.result?.status
                            val dotColor = sColor(status)
                            val chevron by animateFloatAsState(if (isOpen) 180f else 0f, tween(200), label = "")
                            val copiedNotif = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) stringResource(R.string.copied_to_clipboard) else ""

                            val displayDetail = run {
                                val raw = cs.result?.detail.orEmpty()
                                if (raw.isBlank()) {
                                    if (cs.result?.status == "PASS") stringResource(R.string.no_artifacts)
                                    else stringResource(R.string.no_data)
                                } else {
                                    val d = raw.replace(Regex("""\s*\(\+\d+ more[^)]*\)"""), "")
                                    val items = cs.result?.foundItems.orEmpty()
                                        .filter { it.isNotBlank() && !d.contains(it) }
                                    if (items.isNotEmpty()) {
                                        val shown = items.take(8)
                                        val tail = if (items.size > 8) " …(+${items.size - 8} more)" else ""
                                        if (d.endsWith(":")) "$d\n${shown.joinToString(" ")}$tail"
                                        else "$d — ${shown.joinToString(" ")}$tail"
                                    } else d
                                }
                            }

                            PulsingCardBorder(
                                isExpanded = isOpen,
                                pulseColor = dotColor,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                            Card(Modifier.fillMaxWidth().combinedClickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = ripple(color = dotColor.copy(alpha = 0.25f)),
                                onClick = { onToggleExpand(cs.meta.id) },
                                onLongClick = {
                                    if (displayDetail.isNotEmpty()) {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        val clip = ClipData.newPlainText("detail", displayDetail)
                                        cm.setPrimaryClip(clip)
                                        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                                            Toast.makeText(context, copiedNotif, Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                }
                            ),
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = t.surface),
                                border = BorderStroke(1.5.dp, dotColor.copy(alpha = if (dynamicColor) 0.3f else 0.6f))) {
                                Column {
                                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Box(Modifier.size(10.dp).clip(CircleShape).background(dotColor))
                                        Spacer(Modifier.width(12.dp))
                                        val baseTitle = if (ruLang) cs.meta.titleRu else cs.meta.titleEn
                                        val displayTitle = baseTitle

                                        Text(displayTitle, Modifier.weight(1f),
                                            fontWeight = FontWeight.SemiBold, fontSize = 15.sp, color = t.onSurface)
                                        Spacer(Modifier.width(8.dp))
                                        if (status != null) {
                                            Box(Modifier.clip(RoundedCornerShape(50)).background(sBg(status)).padding(horizontal = 9.dp, vertical = 2.dp)) {
                                                Text(status, fontSize = 11.sp, fontWeight = FontWeight.Bold,
                                                    color = dotColor, fontFamily = FontFamily.Monospace)
                                            }
                                        }
                                        Spacer(Modifier.width(8.dp))
                                        Text("▾", color = t.onSurfaceVariant, fontSize = 14.sp, modifier = Modifier.rotate(chevron))
                                    }
                                    AnimatedVisibility(isOpen, enter = expandVertically(), exit = shrinkVertically()) {
                                        Column(Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp)) {
                                            HorizontalDivider(color = t.outline.copy(alpha = 0.2f))
                                            Spacer(Modifier.height(10.dp))
                                            Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp))
                                                .background(t.surfaceVariant.copy(alpha = 0.4f)).padding(10.dp)) {
                                                Column {
                                                    Text(stringResource(R.string.detection_header), fontSize = 11.sp, fontWeight = FontWeight.Bold,
                                                        color = t.onSurfaceVariant, letterSpacing = 0.06.sp)
                                                    Spacer(Modifier.height(3.dp))
                                                    Text(displayDetail,
                                                        fontSize = 12.sp, fontFamily = FontFamily.Monospace,
                                                        color = if (status == "PASS") t.primary else dotColor, lineHeight = 18.sp)
                                                }
                                            }
                                            val longDetail = if (ruLang) cs.meta.detailRu else cs.meta.detailEn
                                            if (longDetail.isNotBlank()) {
                                                Spacer(Modifier.height(10.dp))
                                                Text(longDetail,
                                                    fontSize = 13.sp, color = t.onSurfaceVariant, lineHeight = 20.sp,
                                                    textAlign = TextAlign.Justify)
                                            }
                                        }
                                    }
                                }
                            }
                            }
                        }
                    }
                }
            } else {
                item {
                    val excuses = stringArrayResource(R.array.plugins_excuses)
                    var pluginTaps by remember { mutableIntStateOf(0) }
                    val unlocked = pluginTaps >= 6
                    Spacer(Modifier.height(48.dp))
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                        Surface(
                            modifier = Modifier
                                .size(120.dp)
                                .clip(RoundedCornerShape(32.dp))
                                .clickable { pluginTaps++ },
                            shape = RoundedCornerShape(32.dp),
                            color = t.surfaceVariant.copy(alpha = 0.5f),
                            border = BorderStroke(1.dp, t.primary.copy(alpha = 0.3f))
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                val virtualImg = if (isDarkTheme) R.drawable.confused_white else R.drawable.confused_black
                                val filter = androidx.compose.ui.graphics.ColorFilter.tint(t.primary)
                                androidx.compose.foundation.Image(
                                    painter = androidx.compose.ui.res.painterResource(virtualImg),
                                    contentDescription = null,
                                    colorFilter = filter,
                                    modifier = Modifier.size(85.dp)
                                )
                            }
                        }
                        Spacer(Modifier.height(20.dp))
                        Text(
                            if (unlocked) stringResource(R.string.plugins_secret_title)
                            else stringResource(R.string.plugins_coming_soon),
                            fontSize = 24.sp, fontWeight = FontWeight.Bold, color = t.onSurface
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            if (unlocked) stringResource(R.string.plugins_secret)
                            else excuses[pluginTaps.coerceAtMost(excuses.size - 1)],
                            fontSize = 15.sp, color = t.onSurfaceVariant, textAlign = TextAlign.Center
                        )
                        Spacer(Modifier.height(14.dp))
                        Text(
                            stringResource(
                                R.string.plugins_tap_count,
                                pluginTaps.coerceAtMost(6)
                            ),
                            fontSize = 12.sp, fontWeight = FontWeight.Medium,
                            color = t.onSurfaceVariant.copy(alpha = 0.6f)
                        )
                        Spacer(Modifier.height(40.dp))
                    }
                }
            }
            }
        }
    }
}

private fun categoryIcon(category: CheckCategory): ImageVector = when (category) {
    CheckCategory.SYSTEM -> Icons.Outlined.Settings
    CheckCategory.MOUNT -> Icons.Outlined.Storage
    CheckCategory.KERNEL -> Icons.Outlined.Memory
    CheckCategory.TEE -> Icons.Outlined.Security
    CheckCategory.ZYGISK -> Icons.Outlined.Extension
    CheckCategory.ROOT -> Icons.Outlined.AdminPanelSettings
    CheckCategory.PROCESS -> Icons.Outlined.AccountTree
    CheckCategory.ENVIRONMENT -> Icons.Outlined.Public
    CheckCategory.APPS -> Icons.Outlined.Apps
    CheckCategory.OTHER -> Icons.Outlined.MoreHoriz
}

@Composable
private fun StatusCountPill(count: Int, textColor: Color, background: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(50))
            .background(background)
            .padding(horizontal = 9.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(count.toString(), fontSize = 11.5.sp, fontWeight = FontWeight.Bold, color = textColor)
    }
}
