// Device info dialog.

package by.sheerboy.femboydetector.ui.components

import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Tag
import androidx.compose.material.icons.outlined.Timer
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import by.sheerboy.femboydetector.R
import by.sheerboy.femboydetector.DetectorEngine
import by.sheerboy.femboydetector.model.AppTheme
import kotlinx.coroutines.delay

private data class DeviceInfoItem(
    val labelRes: Int,
    val value: String,
    val icon: ImageVector,
)

private data class DeviceInfoGroup(
    val title: String,
    val items: List<DeviceInfoItem>,
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun DeviceInfoDialog(
    currentTheme: AppTheme,
    useDynamicColor: Boolean,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val t = MaterialTheme.colorScheme
    val isAmoled = currentTheme == AppTheme.AMOLED
    val containerColor = if (isAmoled) Color.Black else t.surface
    val surfaceVariantBg = if (isAmoled) Color(0xFF1A1A1A) else t.surfaceVariant.copy(alpha = 0.3f)

    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1000L)
            tick++
        }
    }

    val deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}"
    val brand = Build.BRAND
    val manufacturer = Build.MANUFACTURER
    val product = Build.PRODUCT
    val device = Build.DEVICE
    val board = Build.BOARD
    val hardware = Build.HARDWARE
    val fingerprint = Build.FINGERPRINT
    val bootloader = Build.BOOTLOADER
    val kernelVersion = try {
        System.getProperty("os.version") ?: "N/A"
    } catch (_: Exception) { "N/A" }
    val androidVersion = "${Build.VERSION.RELEASE}"
    val apiLevel = "${Build.VERSION.SDK_INT}"
    val buildType = Build.TYPE
    val buildTags = Build.TAGS ?: "N/A"
    val buildTime = try {
        java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.getDefault())
            .format(java.util.Date(Build.TIME))
    } catch (_: Exception) { "N/A" }
    val abis = Build.SUPPORTED_ABIS.joinToString(", ")
    val securityPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
        Build.VERSION.SECURITY_PATCH
    } else "N/A"
    val buildId = Build.DISPLAY
    val radio = try {
        Build.getRadioVersion()?.ifBlank { "N/A" } ?: "N/A"
    } catch (_: Exception) { "N/A" }
    val soc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        listOf(Build.SOC_MANUFACTURER, Build.SOC_MODEL)
            .filter { it.isNotBlank() }
            .joinToString(" ")
            .ifBlank { "N/A" }
    } else "N/A"
    val verifiedBoot = DetectorEngine.getProp("ro.boot.verifiedbootstate").ifBlank { "N/A" }
    val firstApi = DetectorEngine.getProp("ro.product.first_api_level").ifBlank { "N/A" }
    val locale = java.util.Locale.getDefault().toString()

    val groups = remember(tick) {
        val uptimeSeconds = SystemClock.uptimeMillis() / 1000
        val uptimeFormatted = "%d:%02d:%02d".format(
            uptimeSeconds / 3600, (uptimeSeconds % 3600) / 60, uptimeSeconds % 60
        )
        val ramFormatted = try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val mi = ActivityManager.MemoryInfo()
            am.getMemoryInfo(mi)
            val usedGb = (mi.totalMem - mi.availMem) / 1073741824.0
            val totalGb = mi.totalMem / 1073741824.0
            "%.1f / %.1f GB".format(usedGb, totalGb)
        } catch (_: Exception) { "N/A" }

        listOf(
            DeviceInfoGroup(
                title = "Device",
                items = listOf(
                    DeviceInfoItem(R.string.device_model, deviceModel, Icons.Outlined.PhoneAndroid),
                    DeviceInfoItem(R.string.device_brand, brand, Icons.Outlined.Info),
                    DeviceInfoItem(R.string.device_manufacturer, manufacturer, Icons.Outlined.Build),
                    DeviceInfoItem(R.string.device_product, product, Icons.Outlined.Tag),
                    DeviceInfoItem(R.string.device_device, device, Icons.Outlined.PhoneAndroid),
                    DeviceInfoItem(R.string.device_board, board, Icons.Outlined.Settings),
                    DeviceInfoItem(R.string.device_hardware, hardware, Icons.Outlined.Settings),
                )
            ),
            DeviceInfoGroup(
                title = "System",
                items = listOf(
                    DeviceInfoItem(R.string.device_android, androidVersion, Icons.Outlined.PhoneAndroid),
                    DeviceInfoItem(R.string.device_api_level, apiLevel, Icons.Outlined.Tag),
                    DeviceInfoItem(R.string.device_security_patch, securityPatch, Icons.Outlined.Security),
                    DeviceInfoItem(R.string.device_build_id, buildId, Icons.Outlined.Info),
                    DeviceInfoItem(R.string.device_build_type, buildType, Icons.Outlined.Build),
                    DeviceInfoItem(R.string.device_build_tags, buildTags, Icons.Outlined.Tag),
                    DeviceInfoItem(R.string.device_build_time, buildTime, Icons.Outlined.Timer),
                )
            ),
            DeviceInfoGroup(
                title = "Firmware",
                items = listOf(
                    DeviceInfoItem(R.string.device_bootloader, bootloader, Icons.Outlined.Lock),
                    DeviceInfoItem(R.string.device_radio, radio, Icons.Outlined.Memory),
                    DeviceInfoItem(R.string.device_soc, soc, Icons.Outlined.Memory),
                    DeviceInfoItem(R.string.device_kernel, kernelVersion, Icons.Outlined.Code),
                    DeviceInfoItem(R.string.device_fingerprint, fingerprint, Icons.Outlined.Info),
                    DeviceInfoItem(R.string.device_abis, abis, Icons.Outlined.Memory),
                )
            ),
            DeviceInfoGroup(
                title = "Runtime",
                items = listOf(
                    DeviceInfoItem(R.string.device_ram, ramFormatted, Icons.Outlined.Memory),
                    DeviceInfoItem(R.string.device_uptime, uptimeFormatted, Icons.Outlined.Timer),
                    DeviceInfoItem(R.string.device_verified_boot, verifiedBoot, Icons.Outlined.Security),
                    DeviceInfoItem(R.string.device_first_api, firstApi, Icons.Outlined.Tag),
                    DeviceInfoItem(R.string.device_locale, locale, Icons.Outlined.Info),
                )
            ),
        )
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = containerColor,
            tonalElevation = if (isAmoled) 0.dp else 2.dp,
        ) {
            Column(Modifier.fillMaxSize().navigationBarsPadding()) {
                TopAppBar(
                    title = {
                        Text(
                            stringResource(R.string.device_info),
                            fontWeight = FontWeight.Bold,
                            fontSize = 20.sp,
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onDismiss) {
                            Icon(
                                Icons.Outlined.Info,
                                contentDescription = "Close",
                                tint = t.onSurfaceVariant,
                            )
                        }
                    },
                    actions = {},
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = Color.Transparent,
                        titleContentColor = t.onSurface,
                    )
                )

                Box(
                    Modifier
                        .weight(1f)
                        .padding(horizontal = 16.dp)
                ) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                        contentPadding = PaddingValues(bottom = 16.dp),
                    ) {
                    itemsIndexed(groups) { groupIndex, group ->
                        Column {
                            Spacer(Modifier.height(if (groupIndex == 0) 0.dp else 8.dp))
                            Text(
                                text = group.title,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                color = t.primary,
                                letterSpacing = 0.08.sp,
                                modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                            )
                            Card(
                                shape = RoundedCornerShape(20.dp),
                                colors = CardDefaults.cardColors(
                                    containerColor = if (isAmoled) Color(0xFF1A1A1A) else t.surfaceVariant.copy(alpha = 0.4f)
                                ),
                            ) {
                                Column {
                                    group.items.forEachIndexed { itemIndex, item ->
                                        DeviceInfoRow(
                                            item = item,
                                            useDynamicColor = useDynamicColor,
                                            context = context,
                                        )
                                        if (itemIndex < group.items.size - 1) {
                                            HorizontalDivider(
                                                color = t.outline.copy(alpha = 0.1f),
                                                modifier = Modifier.padding(horizontal = 16.dp),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun DeviceInfoRow(
    item: DeviceInfoItem,
    useDynamicColor: Boolean,
    context: Context,
) {
    val t = MaterialTheme.colorScheme
    var showCopied by remember { mutableStateOf(false) }

    val copiedAlpha by animateFloatAsState(
        targetValue = if (showCopied) 1f else 0f,
        animationSpec = tween(300),
        label = "copied_alpha",
    )

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = {},
                onLongClick = {
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = ClipData.newPlainText(
                        context.getString(item.labelRes),
                        item.value,
                    )
                    cm.setPrimaryClip(clip)
                    Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show()
                },
            )
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(CircleShape)
                .background(
                    if (useDynamicColor) t.primaryContainer
                    else t.surface
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = item.icon,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = if (useDynamicColor) t.onPrimaryContainer else t.onSurfaceVariant,
            )
        }

        Spacer(Modifier.width(12.dp))

        Column(Modifier.weight(1f)) {
            Text(
                text = context.getString(item.labelRes),
                fontSize = 11.sp,
                fontWeight = FontWeight.Medium,
                color = t.onSurfaceVariant.copy(alpha = 0.7f),
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = item.value,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = t.onSurface,
            )
        }

        Box(
            modifier = Modifier
                .size(32.dp)
                .clip(CircleShape)
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                ) {
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = ClipData.newPlainText(
                        context.getString(item.labelRes),
                        item.value,
                    )
                    cm.setPrimaryClip(clip)
                    Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show()
                },
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = Icons.Outlined.ContentCopy,
                contentDescription = "Copy",
                modifier = Modifier.size(16.dp),
                tint = t.onSurfaceVariant.copy(alpha = 0.5f),
            )
        }
    }
}
