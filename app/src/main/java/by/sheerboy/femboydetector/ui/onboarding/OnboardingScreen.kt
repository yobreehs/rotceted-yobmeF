// Onboarding flow.

package by.sheerboy.femboydetector.ui.onboarding

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ripple
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import by.sheerboy.femboydetector.model.AppTheme
import by.sheerboy.femboydetector.model.ThemeType
import androidx.compose.material3.LinearWavyProgressIndicator

@Composable
fun OnboardingScreen(
    initialRuLang: Boolean,
    initialTheme: AppTheme = AppTheme.AMOLED,
    initialDynamicColor: Boolean = false,
    onThemeChange: (AppTheme) -> Unit = {},
    onDynamicColorChange: (Boolean) -> Unit = {},
    onLanguageSelected: (Boolean) -> Unit = {},
    onComplete: (chosenRuLang: Boolean, chosenTheme: AppTheme, chosenDynamicColor: Boolean) -> Unit,
) {
    var step by remember { mutableIntStateOf(0) }
    var selectedLang by remember { mutableStateOf(if (initialRuLang) "ru" else "en") }
    var selectedTheme by remember { mutableStateOf(initialTheme) }
    var useDynamicColor by remember { mutableStateOf(initialDynamicColor) }

    BackHandler(enabled = step > 0) { step-- }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentAlignment = Alignment.Center,
    ) {
        AnimatedContent(
            targetState = step,
            transitionSpec = {
                val forward = targetState > initialState
                val enterSlide = if (forward) androidx.compose.animation.slideInHorizontally { it } else androidx.compose.animation.slideInHorizontally { -it / 3 }
                val exitSlide = if (forward) androidx.compose.animation.slideOutHorizontally { -it / 3 } else androidx.compose.animation.slideOutHorizontally { it }
                (enterSlide + fadeIn()) togetherWith (exitSlide + fadeOut())
            },
            label = "onboarding_step",
        ) { currentStep ->
            when (currentStep) {
                0 -> LanguageSelectionStep(
                    selectedLang = selectedLang,
                    onSelect = { lang ->
                        selectedLang = lang
                        onLanguageSelected(lang == "ru")
                    },
                    onContinue = {
                        step = 1
                    },
                )
                1 -> ThemeSelectionStep(
                    ruLang = selectedLang == "ru",
                    selectedTheme = selectedTheme,
                    useDynamicColor = useDynamicColor,
                    onThemeChange = { selectedTheme = it; onThemeChange(it) },
                    onDynamicColorChange = { useDynamicColor = it; onDynamicColorChange(it) },
                    onBack = { step = 0 },
                    onContinue = { step = 2 },
                )
                2 -> AgreementStep(
                    ruLang = selectedLang == "ru",
                    onBack = { step = 1 },
                    onAgree = { onComplete(selectedLang == "ru", selectedTheme, useDynamicColor) },
                )
            }
        }
    }
}

@Composable
private fun LanguageSelectionStep(
    selectedLang: String,
    onSelect: (String) -> Unit,
    onContinue: () -> Unit,
) {
    val t = MaterialTheme.colorScheme
    val isRu = selectedLang == "ru"

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = "Welcome / Добро пожаловать",
            fontSize = 26.sp,
            fontWeight = FontWeight.Bold,
            color = t.onBackground,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = "Choose your language\nВыберите язык",
            fontSize = 16.sp,
            color = t.onSurfaceVariant,
            textAlign = TextAlign.Center,
            lineHeight = 22.sp,
        )

        Spacer(Modifier.height(40.dp))

        LangCard(
            label = "English",
            subtitle = if (isRu) "Tap to select" else "✓ Selected",
            isSelected = !isRu,
            onClick = { onSelect("en") },
        )
        Spacer(Modifier.height(16.dp))

        LangCard(
            label = "Русский",
            subtitle = if (!isRu) "Нажмите, чтобы выбрать" else "✓ Выбран",
            isSelected = isRu,
            onClick = { onSelect("ru") },
        )

        Spacer(Modifier.height(48.dp))

        Button(
            onClick = onContinue,
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = t.primary,
            ),
        ) {
            Text(
                text = "Continue / Продолжить",
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                color = t.onPrimary,
            )
        }

        Spacer(Modifier.height(12.dp))
        Text(
            text = "Tap a language to select it\nНажмите на язык, чтобы выбрать",
            fontSize = 12.sp,
            color = t.onSurfaceVariant.copy(alpha = 0.6f),
            textAlign = TextAlign.Center,
            lineHeight = 18.sp,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LangCard(
    label: String,
    subtitle: String,
    isSelected: Boolean,
    onClick: () -> Unit,
) {
    val t = MaterialTheme.colorScheme
    val bgColor = if (isSelected) t.surfaceVariant else t.surface
    val borderColor = if (isSelected) t.outline else t.outline.copy(alpha = 0.2f)
    val strokeWidth = if (isSelected) 1.5.dp else 1.dp

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
            ) { onClick() }
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = bgColor,
            tonalElevation = if (isSelected) 2.dp else 0.dp,
            border = androidx.compose.foundation.BorderStroke(strokeWidth, borderColor),
        ) {
            Row(
                modifier = Modifier.padding(20.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(CircleShape)
                        .background(
                            if (isSelected) t.primary
                            else t.surfaceVariant.copy(alpha = 0.5f)
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (label == "English") "EN" else "RU",
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        color = if (isSelected) t.onPrimary else t.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = label,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = if (isSelected) t.onPrimaryContainer else t.onSurface,
                    )
                    Text(
                        text = subtitle,
                        fontSize = 12.sp,
                        color = if (isSelected) t.onPrimaryContainer.copy(alpha = 0.7f) else t.onSurfaceVariant,
                    )
                }
                if (isSelected) {
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "✓",
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                        color = t.primary,
                    )
                }
            }
        }

        androidx.compose.material3.Surface(
            modifier = Modifier
                .matchParentSize()
                .clip(RoundedCornerShape(20.dp)),
            shape = RoundedCornerShape(20.dp),
            color = Color.Transparent,
            border = null,
        ) {
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = ripple(bounded = true, color = t.onSurface.copy(alpha = 0.12f)),
                    ) { onClick() }
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ThemeSelectionStep(
    ruLang: Boolean,
    selectedTheme: AppTheme,
    useDynamicColor: Boolean,
    onThemeChange: (AppTheme) -> Unit,
    onDynamicColorChange: (Boolean) -> Unit,
    onBack: () -> Unit,
    onContinue: () -> Unit,
) {
    val t = MaterialTheme.colorScheme

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = if (ruLang) "Внешний вид" else "Appearance",
            fontSize = 26.sp,
            fontWeight = FontWeight.Bold,
            color = t.onBackground,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = if (ruLang) "Выберите тему оформления" else "Choose your theme",
            fontSize = 16.sp,
            color = t.onSurfaceVariant,
            textAlign = TextAlign.Center,
            lineHeight = 22.sp,
        )

        Spacer(Modifier.height(32.dp))

        val themes = listOf(
            AppTheme.SYSTEM to if (ruLang) "Системная" else "System",
            AppTheme.LIGHT to if (ruLang) "Светлая" else "Light",
            AppTheme.DARK to if (ruLang) "Тёмная" else "Dark",
            AppTheme.AMOLED to "AMOLED",
        )
        themes.forEach { (theme, label) ->
            val isThemeSelected = selectedTheme == theme
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                    ) { onThemeChange(theme) }
            ) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = if (isThemeSelected) t.primaryContainer else t.surface,
                    tonalElevation = if (isThemeSelected) 2.dp else 0.dp,
                    border = if (isThemeSelected)
                        androidx.compose.foundation.BorderStroke(1.5.dp, t.primary)
                    else
                        androidx.compose.foundation.BorderStroke(1.dp, t.outline.copy(alpha = 0.15f)),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = label,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium,
                            color = if (isThemeSelected) t.onPrimaryContainer else t.onSurface,
                            modifier = Modifier.weight(1f),
                        )
                        AnimatedVisibility(visible = isThemeSelected,
                            enter = scaleIn(animationSpec = tween(300)),
                            exit = scaleOut(animationSpec = tween(200))) {
                            Text(
                                text = "✓",
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold,
                                color = t.primary,
                            )
                        }
                    }
                }

                Surface(
                    modifier = Modifier
                        .matchParentSize()
                        .clip(RoundedCornerShape(16.dp)),
                    shape = RoundedCornerShape(16.dp),
                    color = Color.Transparent,
                ) {
                    Box(
                        modifier = Modifier
                            .matchParentSize()
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = ripple(bounded = true, color = t.onSurface.copy(alpha = 0.25f)),
                            ) { onThemeChange(theme) }
                    )
                }
            }
        }

        Spacer(Modifier.height(24.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = ripple(bounded = true),
                ) { onDynamicColorChange(!useDynamicColor) }
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = t.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, t.outline.copy(alpha = 0.15f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = if (ruLang) "Динамический цвет" else "Dynamic Color",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Medium,
                            color = t.onSurface,
                        )
                        Text(
                            text = if (ruLang)
                                "Material You — системный акцент"
                            else
                                "Material You — system accent",
                            fontSize = 12.sp,
                            color = t.onSurfaceVariant,
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    androidx.compose.material3.Switch(
                        checked = useDynamicColor,
                        onCheckedChange = onDynamicColorChange,
                        colors = androidx.compose.material3.SwitchDefaults.colors(
                            checkedThumbColor = if (useDynamicColor) t.primary else t.onSurface,
                            checkedTrackColor = t.primary.copy(alpha = 0.3f),
                        ),
                    )
                }
            }
        }

        Spacer(Modifier.height(40.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            TextButton(
                onClick = onBack,
                modifier = Modifier
                    .weight(1f)
                    .height(52.dp),
            ) {
                Text(
                    text = if (ruLang) "Назад" else "Back",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Button(
                onClick = onContinue,
                modifier = Modifier
                    .weight(2f)
                    .height(52.dp),
                shape = RoundedCornerShape(16.dp),
            ) {
                Text(
                    text = if (ruLang) "Продолжить" else "Continue",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@Composable
private fun AgreementStep(
    ruLang: Boolean,
    onBack: () -> Unit,
    onAgree: () -> Unit,
) {
    val t = MaterialTheme.colorScheme
    val scrollState = rememberScrollState()
    val isAtBottom = scrollState.value >= scrollState.maxValue - 1

    val title = if (ruLang) "Пользовательское соглашение" else "User Agreement"
    val instruction = if (ruLang)
        "Пожалуйста, прочитайте соглашение до конца, чтобы продолжить"
    else
        "Please read the entire agreement to continue"

    val body = if (ruLang) ruEulaText else enEulaText

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(horizontal = 20.dp),
    ) {
        Spacer(Modifier.height(8.dp))

        Text(
            text = title,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold,
            color = t.onBackground,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = instruction,
            fontSize = 13.sp,
            color = t.onSurfaceVariant,
        )

        Spacer(Modifier.height(12.dp))

        Column(
            modifier = Modifier
                .weight(1f)
                .clip(RoundedCornerShape(20.dp))
                .background(t.surfaceVariant.copy(alpha = 0.3f))
                .verticalScroll(scrollState)
                .padding(20.dp),
        ) {
            body.forEach { paragraph ->
                Text(
                    text = paragraph,
                    fontSize = 14.sp,
                    color = t.onSurfaceVariant,
                    lineHeight = 22.sp,
                    textAlign = TextAlign.Justify,
                )
                Spacer(Modifier.height(16.dp))
            }
            Spacer(Modifier.height(2.dp))
        }

        Spacer(Modifier.height(12.dp))

        val progress = if (scrollState.maxValue > 0) {
            (scrollState.value.toFloat() / scrollState.maxValue).coerceIn(0f, 1f)
        } else 1f

        LinearWavyProgressIndicator(
            progress = { progress },
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp),
        )

        Spacer(Modifier.height(8.dp))

        Text(
            text = if (ruLang) "Прочитано: ${(progress * 100).toInt()}%" else "Read: ${(progress * 100).toInt()}%",
            fontSize = 12.sp,
            color = t.onSurfaceVariant.copy(alpha = 0.6f),
        )

        Spacer(Modifier.height(8.dp))

        Button(
            onClick = onAgree,
            enabled = isAtBottom,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = t.primary,
                disabledContainerColor = t.surfaceVariant,
            ),
        ) {
            Text(
                text = if (ruLang) "Я прочитал и согласен" else "I have read and agree",
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                color = if (isAtBottom) t.onPrimary else t.onSurfaceVariant.copy(alpha = 0.5f),
            )
        }

        Spacer(Modifier.height(6.dp))

        if (!isAtBottom) {
            Text(
                text = if (ruLang)
                    "Прокрутите до конца, чтобы активировать кнопку"
                else
                    "Scroll to the bottom to enable the button",
                fontSize = 12.sp,
                color = t.onSurfaceVariant.copy(alpha = 0.5f),
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        Spacer(Modifier.height(12.dp))
    }
}

private val enEulaText = listOf(
    "IMPORTANT — PLEASE READ THIS ENTIRE DOCUMENT. YES, THE WHOLE THING. WE'LL WAIT.",

    "1. WHAT THIS APP ACTUALLY DOES",
    "Femboy Root Detector is a security tool designed to check whether your Android device has been rooted, tampered with, or is running modified firmware. " +
            "That's it. It does NOT hack other apps. It does NOT crack passwords. It does NOT unlock premium features in your favourite game. " +
            "It does NOT make your coffee. If you're looking for any of those, you're lost. The nearest exit is behind you.",

    "2. WHAT THIS APP DOES NOT DO",
    "This app WILL NOT: (a) steal your credit card details, (b) send your nudes to your grandma, (c) mine cryptocurrency on your device while you sleep, " +
            "(d) order 47 pizzas to your address, (e) anything actually illegal. If your phone suddenly bursts into flames, that's Samsung's fault, not ours.",

    "3. INTENDED USE",
    "This app is intended for security researchers, curious enthusiasts, and paranoid individuals who want to know what's going on under the hood of their device. " +
            "It is NOT intended to help you hide root access from banking apps so you can cheat at Standoff 2 or bypass your company's MDM policy. " +
            "If you use this app to circumvent security measures for malicious purposes, you're not just missing the point — you're also being a jerk. " +
            "Don't be a jerk.",

    "3.6. ABOUT THOSE 90 CHECKS (AND THE PLUGINS THAT NEVER SHIPPED)",
    "This app runs about 90 checks, because 12 felt too honest and 500 would require a team. " +
            "One of the tabs is called 'Plugins' and has been 'coming soon' since the first commit. " +
            "It is not coming. It was abandoned at the idea stage, right after the developer said 'wouldn't it be cool if…' " +
            "and then remembered how much work a plugin API is. Tap the icon in the app anyway — it enjoys the attention.",

    "4. NO WARRANTY (THE 'YOU'RE ON YOUR OWN' CLAUSE)",
    "This software is provided 'as is', without any warranty of any kind, express or implied, including but not limited to the warranties of merchantability, " +
            "fitness for a particular purpose, and non-infringement. In plain English: if this app somehow bricks your device, deletes your photos, " +
            "or causes your cat to look at you with disappointment — that's on you, not us. We tried our best. Cats are hard to please.",

    "5. PRIVACY (OR LACK THEREOF)",
    "This app does not collect, store, transmit, or sell any of your personal data. Not your location, not your contacts, not your selfies, not your search history. " +
            "The only thing it sends over the network is an anonymous CRL check (if you enable it) to see if your device's keybox has been revoked. " +
            "We don't even know who you are. Frankly, we don't care. We're too busy writing sarcastic EULAs.",

    "6. LIABILITY",
    "Under no circumstances shall the author(s) be held liable for any claim, damages, or other liability arising from the use of this software. " +
            "If you manage to find a way to sue us over a free root detection app, we honestly have to respect the hustle. But please don't. We have better things to do.",

    "7. MODIFICATIONS AND DISTRIBUTION",
    "Feel free to fork, modify, and redistribute this app, provided you: (a) keep this EULA intact so the next person also has a laugh, " +
            "(b) don't use it for evil, (c) give credit where it's due. Or don't. We're not the open-source police. But karma is real.",

    "8. SEVERABILITY",
    "If any provision of this agreement is found to be unenforceable, the remaining provisions shall remain in full force and effect. " +
            "Especially this one. And this one. Actually, all of them. We spent way too long on this.",

    "9. ENTIRE AGREEMENT",
    "This agreement constitutes the entire agreement between you and the author(s) regarding the use of this software. " +
            "It supersedes all prior agreements, whether verbal, written, or telepathic. Yes, telepathic. You'd be surprised.",

    "10. GOVERNING LAW",
    "This agreement shall be governed by the laws of common sense and mutual respect. Any disputes shall be settled by a friendly game of rock-paper-scissors. " +
            "Best of three. No rematches.",

    "11. YOUR SOUL",
    "By tapping 'I have read and agree' without actually reading this agreement, you irrevocably transfer your soul into eternal slavery to the creator of this app. " +
            "If you actually read this clause — well done, your soul remains yours. This is the only part of the EULA we truly enforce.",

    "",
    "By tapping 'I have read and agree' below, you acknowledge that you have read this agreement, understood approximately 70% of it, " +
            "and decided that clicking a button is easier than reading 500 more words. We don't blame you. Welcome aboard.",
)

private val ruEulaText = listOf(
    "ВАЖНО — ПОЖАЛУЙСТА, ПРОЧТИТЕ ЭТОТ ДОКУМЕНТ ПОЛНОСТЬЮ. ДА, ВЕСЬ. МЫ ПОДОЖДЁМ.",

    "1. ЧТО НА САМОМ ДЕЛЕ ДЕЛАЕТ ЭТО ПРИЛОЖЕНИЕ",
    "Femboy Root Detector — это инструмент безопасности, предназначенный для проверки того, был ли ваше Android-устройство рутировано, " +
            "изменено или использует модифицированную прошивку. Вот и всё. Оно НЕ взламывает другие приложения. ОНО НЕ подбирает пароли. " +
            "ОНО НЕ разблокирует премиум-функции в вашей любимой игре. ОНО НЕ варит кофе. Если вы ищете что-то из этого — вы заблудились. " +
            "Ближайший выход позади вас.",

    "2. ЧЕГО ЭТО ПРИЛОЖЕНИЕ НЕ ДЕЛАЕТ",
    "Это приложение НЕ БУДЕТ: (a) красть данные вашей кредитки, (b) отправлять ваши интимные фото бабушке, (c) майнить криптовалюту на вашем устройстве пока вы спите, " +
            "(d) заказывать 47 пицц на ваш адрес, (e) делать что-либо действительно нелегальное. Если ваш телефон внезапно вспыхнет — это вина Samsung, а не наша.",

    "3. ЦЕЛЕВОЕ ИСПОЛЬЗОВАНИЕ",
    "Это приложение предназначено для исследователей безопасности, любопытных энтузиастов и параноиков, которые хотят знать, " +
            "что творится под капотом их устройства. Оно НЕ предназначено для того, чтобы помочь вам скрыть root от банковских приложений, " +
            "чтобы вы могли читерить в Standoff 2 или обходить политики безопасности вашей компании. " +
            "Если вы используете это приложение для обхода защитных мер в злонамеренных целях — вы не просто упускаете суть, вы ещё и мудак. " +
            "Не будьте мудаком.",

    "3.6. ПРО 90 ПРОВЕРОК (И ПЛАГИНЫ, КОТОРЫЕ ТАК И НЕ ВЫШЛИ)",
    "Это приложение выполняет около 90 проверок, потому что 12 казалось слишком честным, а 500 потребовали бы целую команду. " +
            "Одна из вкладок называется «Плагины» и висит в статусе «скоро» с самого первого коммита. " +
            "Она не наступит. Тема умерла на этапе идеи — сразу после того, как разработчик сказал «а что если…» " +
            "и вспомнил, сколько работы требует API плагинов. Всё равно нажми на иконку в приложении — ей приятно внимание.",

    "4. ОТСУТСТВИЕ ГАРАНТИЙ (ПУНКТ «ТЫ САМ ДУРАК»)",
    "Это программное обеспечение предоставляется «как есть», без каких-либо гарантий, явных или подразумеваемых, " +
            "включая, но не ограничиваясь, гарантиями товарной пригодности, соответствия конкретным целям и ненарушения прав. " +
            "Простыми словами: если это приложение каким-то образом «окирпичит» ваше устройство, удалит ваши фото или заставит вашего кота " +
            "смотреть на вас с разочарованием — это ваши проблемы, а не наши. Мы старались. Котам угодить сложно.",

    "5. КОНФИДЕНЦИАЛЬНОСТЬ (ИЛИ ЕЁ ОТСУТСТВИЕ)",
    "Это приложение не собирает, не хранит, не передаёт и не продаёт ваши личные данные. Ни вашу геолокацию, ни контакты, ни селфи, ни историю поиска. " +
            "Единственное, что оно отправляет по сети — это анонимный CRL-запрос (если вы его включите), чтобы проверить, не отозван ли keybox вашего устройства. " +
            "Мы даже не знаем, кто вы. Честно говоря, нам всё равно. Мы слишком заняты написанием саркастических лицензионных соглашений.",

    "6. ОТВЕТСТВЕННОСТЬ",
    "Ни при каких обстоятельствах автор(ы) не несут ответственности за любые претензии, убытки или иные обязательства, " +
            "возникающие в связи с использованием этого программного обеспечения. Если вы умудритесь найти способ подать на нас в суд " +
            "из-за бесплатного приложения для обнаружения root — мы с уважением оценим вашу настойчивость. Но, пожалуйста, не надо. У нас есть дела поважнее.",

    "7. МОДИФИКАЦИЯ И РАСПРОСТРАНЕНИЕ",
    "Не стесняйтесь форкать, модифицировать и распространять это приложение при условии, что вы: (a) оставите этот EULA нетронутым, " +
            "чтобы следующий человек тоже посмеялся, (b) не будете использовать его во зло, (c) укажете авторство. Или не указывайте. " +
            "Мы не полиция открытого кода. Но карма существует.",

    "8. РАЗДЕЛИМОСТЬ",
    "Если какое-либо положение этого соглашения будет признано недействительным, остальные положения сохраняют полную силу. " +
            "Особенно это. И это. Вообще все. Мы слишком долго это писали.",

    "9. ПОЛНОТА СОГЛАШЕНИЯ",
    "Настоящее соглашение представляет собой полное соглашение между вами и автором(ами) относительно использования этого программного обеспечения " +
            "и заменяет все предыдущие соглашения, будь то устные, письменные или телепатические. Да, телепатические. Вы бы удивились.",

    "10. ПРИМЕНИМОЕ ПРАВО",
    "Настоящее соглашение регулируется законами здравого смысла и взаимного уважения. Любые споры разрешаются дружеской игрой в камень-ножницы-бумага. " +
            "Лучший из трёх. Без переигровок.",

    "11. ТВОЯ ДУША",
    "Нажимая «Я прочитал и согласен», не прочитав это соглашение, вы безвозвратно передаёте свою душу в вечное рабство создателю приложения. " +
            "Если вы действительно дочитали до этого пункта — молодцы, ваша душа осталась при вас. Это единственная часть EULA, которую мы реально исполняем.",

    "",
    "Нажимая «Я прочитал и согласен» ниже, вы подтверждаете, что прочитали это соглашение, поняли примерно 70% его содержания " +
            "и решили, что нажать кнопку проще, чем читать ещё 500 слов. Мы вас не виним. Добро пожаловать на борт.",
)
