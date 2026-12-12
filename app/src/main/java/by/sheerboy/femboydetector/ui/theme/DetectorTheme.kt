// App theme and dynamic color.

package by.sheerboy.femboydetector.ui.theme

import android.content.res.Configuration
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.runtime.toMutableStateList
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.viewmodel.compose.viewModel
import by.sheerboy.femboydetector.R
import by.sheerboy.femboydetector.model.AppTheme
import by.sheerboy.femboydetector.model.ThemeType
import by.sheerboy.femboydetector.ui.onboarding.OnboardingScreen
import by.sheerboy.femboydetector.ui.screens.MainScreen
import by.sheerboy.femboydetector.ui.screens.SettingsScreen
import by.sheerboy.femboydetector.util.SettingsManager
import by.sheerboy.femboydetector.viewmodel.DetectorViewModel

@Composable
fun resolveSuccessColor(activeTheme: ThemeType): Color {
    return when (activeTheme) {
        ThemeType.LIGHT -> Color(0xFF81C784)
        ThemeType.DARK -> Color(0xFFA8D5A2)
        ThemeType.AMOLED -> Color(0xFF69F0AE)
    }
}

@Composable
fun DetectorApp() {
    val context = LocalContext.current
    val settings = remember { SettingsManager(context) }

    var currentTheme by remember { mutableStateOf(settings.currentTheme) }
    var dynamicColor by remember { mutableStateOf(settings.useDynamicColor) }

    val effectiveTheme = when (currentTheme) {
        AppTheme.SYSTEM -> if (isSystemInDarkTheme()) AppTheme.DARK else AppTheme.LIGHT
        else -> currentTheme
    }
    val effectiveDynamicColor = dynamicColor

    var ruLang by remember { mutableStateOf(settings.ruLang) }
    val localizedContext = remember(ruLang, effectiveTheme) {
        val config = Configuration(context.resources.configuration)
        config.setLocale(
            if (ruLang) java.util.Locale.Builder().setLanguage("ru").build()
            else java.util.Locale.Builder().setLanguage("en").build()
        )
        context.createConfigurationContext(config)
    }
    var customRomDetection by remember { mutableStateOf(settings.customRomDetection) }
    var crlChecks by remember { mutableStateOf(settings.crlChecks) }
    var ignoreWarn by remember { mutableStateOf(settings.ignoreWarn) }
    var hidePassed by remember { mutableStateOf(settings.hidePassed) }
    var showOnboarding by remember { mutableStateOf(settings.firstLaunch) }

    val baseColorScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && effectiveDynamicColor) {
        if (effectiveTheme == AppTheme.LIGHT) dynamicLightColorScheme(context)
        else dynamicDarkColorScheme(context)
    } else {
        if (effectiveTheme == AppTheme.LIGHT) {
            lightColorScheme(
                primary = Color.Black,
                onPrimary = Color.White,
                primaryContainer = Color(0xFFF0F0F0),
                onPrimaryContainer = Color.Black,
                secondaryContainer = Color(0xFFE5E5E5),
                onSecondaryContainer = Color.Black,
                error = Color(0xFFD32F2F),
                errorContainer = Color(0xFFFFEBEE),
                onError = Color.White,
                onErrorContainer = Color(0xFFB71C1C),
                surface = Color(0xFFF8F8F8),
                onSurface = Color.Black,
                surfaceVariant = Color(0xFFEEEEEE),
                onSurfaceVariant = Color.DarkGray,
                outline = Color.LightGray
            )
        } else {
            darkColorScheme(
                primary = Color.White,
                onPrimary = Color.Black,
                primaryContainer = Color(0xFF222222),
                onPrimaryContainer = Color.White,
                error = Color(0xFFF2B8B5),
                errorContainer = Color(0xFF8C1D18),
                onError = Color(0xFF601410),
                onErrorContainer = Color(0xFFF9DEDC),
                surface = Color.Black,
                onSurface = Color.White,
                surfaceVariant = Color(0xFF121212),
                onSurfaceVariant = Color.LightGray,
                outline = Color.Gray
            )
        }
    }

    val colorScheme = when (effectiveTheme) {
        AppTheme.LIGHT -> {
            if (effectiveDynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                baseColorScheme
            } else {
                baseColorScheme.copy(
                    background = Color.White, surface = Color(0xFFF3F3F3),
                    onBackground = Color.Black, onSurface = Color.Black, onSurfaceVariant = Color.DarkGray
                )
            }
        }
        AppTheme.DARK -> {
            if (effectiveDynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                baseColorScheme.copy(background = Color(0xFF1C1B1F), surface = Color(0xFF2B2930))
            } else {
                baseColorScheme.copy(background = Color(0xFF1C1B1F), surface = Color(0xFF2B2930), onBackground = Color.White, onSurface = Color.White)
            }
        }
        AppTheme.AMOLED -> baseColorScheme.copy(background = Color.Black, surface = Color(0xFF121212), onBackground = Color.White, onSurface = Color.White)
        AppTheme.SYSTEM -> baseColorScheme
    }

    MaterialTheme(colorScheme = colorScheme) {
        val activityResultRegistryOwner = androidx.activity.compose.LocalActivityResultRegistryOwner.current
            ?: error("No ActivityResultRegistryOwner available")
        CompositionLocalProvider(
            LocalContentColor provides colorScheme.onSurface,
            LocalContext provides localizedContext,
            androidx.activity.compose.LocalActivityResultRegistryOwner provides activityResultRegistryOwner,
        ) {
            val vm: DetectorViewModel = viewModel()
            var screen by remember { mutableStateOf("main") }
            val expandedIdsSaver = listSaver<SnapshotStateList<String>, String>(
                save = { it.toList() },
                restore = { it.toMutableStateList() }
            )
            val expandedIds = rememberSaveable(saver = expandedIdsSaver) { mutableStateListOf<String>() }
            var pendingReportUri by remember { mutableStateOf<android.net.Uri?>(null) }

            val saveLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.CreateDocument("text/plain")
            ) { uri -> pendingReportUri = uri }

            LaunchedEffect(pendingReportUri) {
                val uri = pendingReportUri ?: return@LaunchedEffect
                pendingReportUri = null
                try {
                    val ctx = localizedContext
                    val pkgInfo = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
                    val report = vm.uiState.value.buildReportText(
                        appVersion = pkgInfo.versionName ?: "?",
                        deviceModel = "${Build.MANUFACTURER} ${Build.MODEL} (${Build.FINGERPRINT})"
                    )
                    ctx.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(report.toByteArray(Charsets.UTF_8))
                    }
                    val toastText = ctx.getString(R.string.report_saved, uri.lastPathSegment ?: "")
                    android.widget.Toast.makeText(ctx, toastText, android.widget.Toast.LENGTH_LONG).show()
                } catch (_: Exception) {
                    android.widget.Toast.makeText(
                        localizedContext, R.string.save_failed, android.widget.Toast.LENGTH_SHORT
                    ).show()
                }
            }

            Box(Modifier.fillMaxSize()) {
                if (showOnboarding) {
                    OnboardingScreen(
                        initialRuLang = ruLang,
                        initialTheme = currentTheme,
                        initialDynamicColor = dynamicColor,
                        onThemeChange = { theme ->
                            currentTheme = theme
                            settings.currentTheme = theme
                        },
                        onDynamicColorChange = { dc ->
                            dynamicColor = dc
                            settings.useDynamicColor = dc
                        },
                        onLanguageSelected = { ru ->
                            ruLang = ru
                            settings.ruLang = ru
                        },
                        onComplete = { chosenRuLang, chosenTheme, chosenDynamicColor ->
                            showOnboarding = false
                            settings.firstLaunch = false
                            ruLang = chosenRuLang
                            settings.ruLang = chosenRuLang
                            currentTheme = chosenTheme
                            settings.currentTheme = chosenTheme
                            dynamicColor = chosenDynamicColor
                            settings.useDynamicColor = chosenDynamicColor
                        },
                    )
                } else if (screen == "settings") {
                    SettingsScreen(
                        currentTheme, { theme ->
                            currentTheme = theme
                            settings.currentTheme = theme
                        },
                        ruLang, { ruLang = it; settings.ruLang = it },
                        customRomDetection, { customRomDetection = it; settings.customRomDetection = it },
                        crlChecks, { crlChecks = it; settings.crlChecks = it },
                        ignoreWarn, { ignoreWarn = it; settings.ignoreWarn = it },
                        hidePassed, { hidePassed = it; settings.hidePassed = it },
                        dynamicColor, { dc ->
                            dynamicColor = dc
                            settings.useDynamicColor = dc
                        },
                        onBack = { screen = "main" }
                    )
                } else {
                    MainScreen(
                        vm = vm, ruLang = ruLang, expandedIds = expandedIds,
                        customRomDetection = customRomDetection, crlEnabled = crlChecks,
                        ignoreWarn = ignoreWarn, hidePassed = hidePassed, dynamicColor = dynamicColor, currentTheme = effectiveTheme,
                        onToggleExpand = { id -> if (expandedIds.contains(id)) expandedIds.remove(id) else expandedIds.add(id) },
                        onSaveReport = { saveLauncher.launch("femboy_detector.txt") },
                        onSettings = { screen = "settings" }
                    )
                }

            }
        }
    }
}
