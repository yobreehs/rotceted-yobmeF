// Settings screen.

package by.sheerboy.femboydetector.ui.screens

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import by.sheerboy.femboydetector.R
import androidx.compose.ui.graphics.Color
import by.sheerboy.femboydetector.model.AppTheme
import by.sheerboy.femboydetector.ui.components.DeviceInfoDialog
import by.sheerboy.femboydetector.ui.components.SettingsToggle

private fun getApkFileSha256(context: android.content.Context): String {
    return try {
        val sourceDir = context.applicationInfo.sourceDir
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        java.io.File(sourceDir).inputStream().use { input ->
            val buffer = ByteArray(8192)
            var read: Int
            while (input.read(buffer).also { read = it } != -1) {
                digest.update(buffer, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    } catch (e: Exception) {
        "unavailable"
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun SettingsScreen(
    currentTheme: AppTheme, onThemeChange: (AppTheme) -> Unit,
    ruLang: Boolean, onRuLangChange: (Boolean) -> Unit,
    customRom: Boolean, onCustomRomChange: (Boolean) -> Unit,
    crlChecks: Boolean, onCrlChecksChange: (Boolean) -> Unit,
    ignoreWarn: Boolean, onIgnoreWarnChange: (Boolean) -> Unit,
    hidePassed: Boolean, onHidePassedChange: (Boolean) -> Unit,
    dynamicColor: Boolean, onDynamicColorChange: (Boolean) -> Unit,
    onBack: () -> Unit
) {
    val t = MaterialTheme.colorScheme
    var showDeviceInfo by remember { mutableStateOf(false) }
    BackHandler { onBack() }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_title), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = null, tint = t.primary)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = t.background, titleContentColor = t.onSurface)
            )
        },
        containerColor = t.background
    ) { padding ->
        Box(Modifier.fillMaxWidth().padding(padding).padding(horizontal = 16.dp)) {
            LazyColumn(
                Modifier.fillMaxWidth()
            ) {
            item {
                Spacer(Modifier.height(16.dp))
                Text(stringResource(R.string.language_section), fontSize = 12.sp, fontWeight = FontWeight.Bold,
                    color = t.onSurfaceVariant, letterSpacing = 0.08.sp)
                Spacer(Modifier.height(8.dp))
                Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = t.surface)) {
                    Row(Modifier.fillMaxWidth().clickable { onRuLangChange(false) }.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.lang_en), fontSize = 15.sp, fontWeight = FontWeight.Medium,
                            color = t.onSurface, modifier = Modifier.weight(1f))
                        AnimatedVisibility(visible = !ruLang,
                            enter = scaleIn(animationSpec = tween(300)),
                            exit = scaleOut(animationSpec = tween(200))) {
                            Icon(Icons.Outlined.Check, null, tint = t.primary, modifier = Modifier.size(20.dp))
                        }
                        if (ruLang) Spacer(Modifier.width(20.dp))
                    }
                    HorizontalDivider(color = t.outline.copy(alpha = 0.2f), modifier = Modifier.padding(horizontal = 16.dp))
                    Row(Modifier.fillMaxWidth().clickable { onRuLangChange(true) }.padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.lang_ru), fontSize = 15.sp, fontWeight = FontWeight.Medium,
                            color = t.onSurface, modifier = Modifier.weight(1f))
                        AnimatedVisibility(visible = ruLang,
                            enter = scaleIn(animationSpec = tween(300)),
                            exit = scaleOut(animationSpec = tween(200))) {
                            Icon(Icons.Outlined.Check, null, tint = t.primary, modifier = Modifier.size(20.dp))
                        }
                        if (!ruLang) Spacer(Modifier.width(20.dp))
                    }
                }
            }

            item {
                Spacer(Modifier.height(24.dp))
                Text(stringResource(R.string.appearance_section), fontSize = 12.sp, fontWeight = FontWeight.Bold,
                    color = t.onSurfaceVariant, letterSpacing = 0.08.sp)
                Spacer(Modifier.height(8.dp))
                Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = t.surface)) {
                    Column(Modifier.clip(RoundedCornerShape(16.dp))) {
                    val themes = listOf(
                        AppTheme.SYSTEM to stringResource(R.string.theme_system),
                        AppTheme.LIGHT to stringResource(R.string.theme_light),
                        AppTheme.DARK to stringResource(R.string.theme_dark),
                        AppTheme.AMOLED to stringResource(R.string.theme_amoled)
                    )
                    themes.forEachIndexed { i, (theme, label) ->
                        val interactionSource = remember { MutableInteractionSource() }
                        Row(Modifier.fillMaxWidth()
                            .clickable(
                                interactionSource = interactionSource,
                                indication = ripple(bounded = true),
                            ) { onThemeChange(theme) }
                            .padding(16.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Text(label, fontSize = 15.sp, fontWeight = FontWeight.Medium,
                                color = t.onSurface, modifier = Modifier.weight(1f))
                            AnimatedVisibility(visible = currentTheme == theme,
                                enter = scaleIn(animationSpec = tween(300)),
                                exit = scaleOut(animationSpec = tween(200))) {
                                Icon(Icons.Outlined.Check, null, tint = t.primary, modifier = Modifier.size(20.dp))
                            }
                            if (currentTheme != theme) Spacer(Modifier.width(20.dp))
                        }
                        if (i < themes.size - 1) HorizontalDivider(color = t.outline.copy(alpha = 0.2f), modifier = Modifier.padding(horizontal = 16.dp))
                    }
                    }
                }
            }

            item {
                Spacer(Modifier.height(24.dp))
                Text(stringResource(R.string.detection_section), fontSize = 12.sp, fontWeight = FontWeight.Bold,
                    color = t.onSurfaceVariant, letterSpacing = 0.08.sp)
                Spacer(Modifier.height(8.dp))
                Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = t.surface)) {
                    SettingsToggle(
                        title = stringResource(R.string.custom_rom_title),
                        description = stringResource(R.string.custom_rom_desc),
                        checked = customRom,
                        onCheckedChange = onCustomRomChange,
                        showBeta = true,
                        useDynamicColor = dynamicColor
                    )
                    HorizontalDivider(color = t.outline.copy(alpha = 0.2f), modifier = Modifier.padding(horizontal = 16.dp))
                    SettingsToggle(
                        title = stringResource(R.string.crl_checks_title),
                        description = stringResource(R.string.crl_checks_desc),
                        checked = crlChecks,
                        onCheckedChange = onCrlChecksChange,
                        showBeta = true,
                        useDynamicColor = dynamicColor
                    )
                    HorizontalDivider(color = t.outline.copy(alpha = 0.2f), modifier = Modifier.padding(horizontal = 16.dp))
                    SettingsToggle(
                        title = stringResource(R.string.ignore_warn_title),
                        description = stringResource(R.string.ignore_warn_desc),
                        checked = ignoreWarn,
                        onCheckedChange = onIgnoreWarnChange,
                        useDynamicColor = dynamicColor
                    )
                    HorizontalDivider(color = t.outline.copy(alpha = 0.2f), modifier = Modifier.padding(horizontal = 16.dp))
                    SettingsToggle(
                        title = stringResource(R.string.hide_passed_title),
                        description = stringResource(R.string.hide_passed_desc),
                        checked = hidePassed,
                        onCheckedChange = onHidePassedChange,
                        useDynamicColor = dynamicColor
                    )
                    HorizontalDivider(color = t.outline.copy(alpha = 0.2f), modifier = Modifier.padding(horizontal = 16.dp))
                    SettingsToggle(
                        title = stringResource(R.string.dynamic_color_title),
                        description = stringResource(R.string.dynamic_color_desc),
                        checked = dynamicColor,
                        onCheckedChange = onDynamicColorChange,
                        useDynamicColor = dynamicColor
                    )
                }
            }

            item {
                Spacer(Modifier.height(24.dp))
                Text(stringResource(R.string.device_info), fontSize = 12.sp, fontWeight = FontWeight.Bold,
                    color = t.onSurfaceVariant, letterSpacing = 0.08.sp)
                Spacer(Modifier.height(8.dp))
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = t.surface),
                    modifier = Modifier.clickable { showDeviceInfo = true }
                ) {
                    Row(Modifier.fillMaxWidth().padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.device_info),
                            fontSize = 15.sp, fontWeight = FontWeight.Medium, color = t.onSurface,
                            modifier = Modifier.weight(1f))
                        Spacer(Modifier.width(4.dp))
                        Text("›", fontSize = 20.sp, color = t.onSurfaceVariant)
                    }
                }
            }

            item {
                val context = LocalContext.current
                Spacer(Modifier.height(24.dp))
                Text(stringResource(R.string.developer_section), fontSize = 12.sp, fontWeight = FontWeight.Bold,
                    color = t.onSurfaceVariant, letterSpacing = 0.08.sp)
                Spacer(Modifier.height(8.dp))
                Card(shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = t.surface)) {
                    Column(Modifier.padding(16.dp)) {
                        val pkgInfo = try {
                            context.packageManager.getPackageInfo(context.packageName, 0)
                        } catch (_: Exception) { null }
                        val versionName = pkgInfo?.versionName ?: "1.0"
                        @Suppress("DEPRECATION")
                        val clipboard = LocalClipboardManager.current
                        val shaSum = remember { getApkFileSha256(context) }
                        Row(
                            Modifier.fillMaxWidth().combinedClickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = ripple(color = t.primary.copy(alpha = 0.25f)),
                                onClick = {},
                                onLongClick = {
                                    clipboard.setText(AnnotatedString(shaSum))
                                    Toast.makeText(context, R.string.sha_copied, Toast.LENGTH_SHORT).show()
                                }
                            )
                        ) {
                            Text(stringResource(R.string.app_version_label),
                                fontSize = 14.sp, fontWeight = FontWeight.Medium,
                                color = t.onSurface, modifier = Modifier.weight(1f))
                            Text(versionName, fontSize = 14.sp, color = t.onSurfaceVariant)
                        }
                        Spacer(Modifier.height(16.dp))
                        HorizontalDivider(color = t.outline.copy(alpha = 0.2f))
                        Spacer(Modifier.height(12.dp))
                        val githubLink = "https://github.com/yobreehs/rotceted-yobmeF"
                        Row(Modifier.fillMaxWidth().combinedClickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            onClick = {
                                try {
                                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(githubLink))
                                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    context.startActivity(intent)
                                } catch (_: Exception) { }
                            },
                            onLongClick = {
                                clipboard.setText(AnnotatedString(githubLink))
                                Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show()
                            }
                        ), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(stringResource(R.string.github_source),
                                    fontSize = 15.sp, fontWeight = FontWeight.Medium, color = t.onBackground)
                                Text(stringResource(R.string.github_source_desc),
                                    fontSize = 12.sp, color = t.onSurfaceVariant)
                            }
                            Spacer(Modifier.width(4.dp))
                            Text("›", fontSize = 20.sp, color = t.onSurfaceVariant)
                        }
                        Spacer(Modifier.height(16.dp))
                        HorizontalDivider(color = t.outline.copy(alpha = 0.2f))
                        Spacer(Modifier.height(12.dp))
                        val telegramInvite = "2JPYcamt8ow0MTEy"
                        val telegramLink = "https://t.me/+$telegramInvite"
                        Row(Modifier.fillMaxWidth().combinedClickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            onClick = {
                                val openTelegram = { uri: String ->
                                    try {
                                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri))
                                        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        context.startActivity(intent)
                                        true
                                    } catch (_: Exception) { false }
                                }
                                if (!openTelegram("tg://join?invite=$telegramInvite")) {
                                    openTelegram(telegramLink)
                                }
                            },
                            onLongClick = {
                                clipboard.setText(AnnotatedString(telegramLink))
                                Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show()
                            }
                        ), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(stringResource(R.string.telegram_channel),
                                    fontSize = 15.sp, fontWeight = FontWeight.Medium, color = t.onBackground)
                                Text(stringResource(R.string.telegram_channel_desc),
                                    fontSize = 12.sp, color = t.onSurfaceVariant)
                            }
                            Spacer(Modifier.width(4.dp))
                            Text("›", fontSize = 20.sp, color = t.onSurfaceVariant)
                        }
                    }
                }
                Spacer(Modifier.height(32.dp))
            }
            }
        }
    }

    if (showDeviceInfo) {
        DeviceInfoDialog(currentTheme, dynamicColor, onDismiss = { showDeviceInfo = false })
    }
}
