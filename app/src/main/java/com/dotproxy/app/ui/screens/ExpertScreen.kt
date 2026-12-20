package com.dotproxy.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dotproxy.app.BuildConfig
import com.dotproxy.app.data.AppSettings
import com.dotproxy.app.data.DpiStrategy
import com.dotproxy.app.data.ParticleShape
import com.dotproxy.app.ui.theme.DotifyColors

@Composable
fun ExpertScreen(
    settings: AppSettings,
    strategies: List<DpiStrategy>,
    logs: List<String>,
    updateCheckStatus: String?,
    onCheckUpdateNow: () -> Unit,
    onSaveSettings: (AppSettings) -> Unit,
    onClearCache: () -> Unit,
    onClearLogs: () -> Unit,
    onBack: () -> Unit
) {
    var autoStart by remember(settings) { mutableStateOf(settings.autoStartOnBoot) }
    var shape by remember(settings) { mutableStateOf(settings.particleShape) }
    var tgWorker by remember(settings) { mutableStateOf(settings.tgCfWorkerUrl) }
    var fallbackUri by remember(settings) { mutableStateOf(settings.fallbackProxyUri) }
    var strategiesUrl by remember(settings) { mutableStateOf(settings.remoteStrategiesUrl) }
    var githubRepo by remember(settings) { mutableStateOf(settings.githubReleasesRepo) }
    var manualStrategy by remember(settings) { mutableStateOf(settings.manualStrategyId) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(DotifyColors.Background)
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Header
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescription = "Назад",
                    tint = DotifyColors.TextPrimary
                )
            }
            Text(
                text = "Режим эксперта",
                style = MaterialTheme.typography.headlineMedium
            )
        }

        // Auto-start & Visual shape
        ExpertCard(title = "Основные") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Автозапуск при старте", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Включать автоматически после перезагрузки телефона/ТВ",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
                Switch(checked = autoStart, onCheckedChange = { autoStart = it })
            }

            Spacer(modifier = Modifier.height(12.dp))
            Text("Форма плавающих фигур (Dotify)", style = MaterialTheme.typography.labelMedium)
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ParticleShape.entries.forEach { option ->
                    val selected = shape == option
                    val label = when (option) {
                        ParticleShape.SQUARES -> "Квадраты"
                        ParticleShape.CIRCLES -> "Круги"
                        ParticleShape.MIXED -> "Микс"
                    }
                    Surface(
                        shape = RoundedCornerShape(100.dp),
                        color = if (selected) DotifyColors.TextPrimary else DotifyColors.Background,
                        border = BorderStroke(1.dp, DotifyColors.BorderHairline),
                        modifier = Modifier.clickable { shape = option }
                    ) {
                        Text(
                            text = label,
                            color = if (selected) DotifyColors.Background else DotifyColors.TextPrimary,
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                        )
                    }
                }
            }
        }

        // Fallback channels
        ExpertCard(title = "Резервные каналы (Фолбэк)") {
            ExpertTextField(
                value = tgWorker,
                onValueChange = { tgWorker = it },
                label = "Cloudflare Worker для Telegram (wss://...)",
                placeholder = "wss://my-tg-worker.workers.dev"
            )
            Spacer(modifier = Modifier.height(10.dp))
            ExpertTextField(
                value = fallbackUri,
                onValueChange = { fallbackUri = it },
                label = "Резервный прокси (Instagram при IP-бане / фолбэк YouTube)",
                placeholder = "socks5://... или https://... или vless://..."
            )
        }

        // Manual strategy override
        ExpertCard(title = "DPI-профиль YouTube") {
            Text(
                text = "Оставьте «Автоматически», чтобы приложение само подбирало рабочий профиль под каждую сеть.",
                style = MaterialTheme.typography.bodyMedium
            )
            Spacer(modifier = Modifier.height(8.dp))
            StrategyOptionRow(
                label = "Автоматически (рекомендуется)",
                selected = manualStrategy == null,
                onClick = { manualStrategy = null }
            )
            strategies.forEach { st ->
                StrategyOptionRow(
                    label = st.name,
                    selected = manualStrategy == st.id,
                    onClick = { manualStrategy = st.id }
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
                onClick = onClearCache,
                border = BorderStroke(1.dp, DotifyColors.BorderHairline)
            ) {
                Text("Сбросить кэш сетей", color = DotifyColors.TextPrimary)
            }
        }

        // Updates & Remote config
        ExpertCard(title = "Удалённые обновления") {
            ExpertTextField(
                value = strategiesUrl,
                onValueChange = { strategiesUrl = it },
                label = "URL базы стратегий (strategies.json)",
                placeholder = AppSettings.DEFAULT_STRATEGIES_URL
            )
            Spacer(modifier = Modifier.height(10.dp))
            ExpertTextField(
                value = githubRepo,
                onValueChange = { githubRepo = it },
                label = "GitHub репозиторий для автообновления APK",
                placeholder = "owner/repo"
            )
            Spacer(modifier = Modifier.height(12.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedButton(
                    onClick = onCheckUpdateNow,
                    border = BorderStroke(1.dp, DotifyColors.BorderHairline)
                ) {
                    Text("Проверить обновления", color = DotifyColors.TextPrimary)
                }
                Text(
                    text = updateCheckStatus ?: "Текущая: v${BuildConfig.VERSION_NAME}",
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }

        // Save button
        Button(
            onClick = {
                onSaveSettings(
                    settings.copy(
                        autoStartOnBoot = autoStart,
                        particleShape = shape,
                        tgCfWorkerUrl = tgWorker,
                        fallbackProxyUri = fallbackUri,
                        remoteStrategiesUrl = strategiesUrl,
                        githubReleasesRepo = githubRepo,
                        manualStrategyId = manualStrategy
                    )
                )
                onBack()
            },
            shape = RoundedCornerShape(100.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = DotifyColors.TextPrimary,
                contentColor = DotifyColors.Background
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp)
        ) {
            Text("Сохранить настройки", fontWeight = FontWeight.Bold)
        }

        // Diagnostics logs
        val clipboard = LocalClipboardManager.current
        ExpertCard(title = "Журнал работы (${logs.size})") {
            if (logs.isEmpty()) {
                Text("Пока пусто", style = MaterialTheme.typography.bodyMedium)
            } else {
                Text(
                    text = logs.takeLast(40).joinToString("\n"),
                    style = MaterialTheme.typography.bodyMedium.copy(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        color = Color(0xCCFFFFFF)
                    )
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(logs.joinToString("\n")))
                    },
                    border = BorderStroke(1.dp, DotifyColors.BorderHairline)
                ) {
                    Text("Скопировать", color = DotifyColors.TextPrimary)
                }
                OutlinedButton(
                    onClick = onClearLogs,
                    border = BorderStroke(1.dp, DotifyColors.BorderHairline)
                ) {
                    Text("Очистить", color = DotifyColors.TextPrimary)
                }
            }
        }
    }
}

@Composable
private fun ExpertCard(title: String, content: @Composable () -> Unit) {
    Surface(
        shape = RoundedCornerShape(22.dp),
        color = DotifyColors.SurfacePill,
        border = BorderStroke(1.dp, DotifyColors.BorderHairline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold)
            )
            Spacer(modifier = Modifier.height(10.dp))
            content()
        }
    }
}

@Composable
private fun ExpertTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, fontSize = 12.sp) },
        placeholder = { Text(placeholder, color = DotifyColors.TextFaint) },
        singleLine = true,
        shape = RoundedCornerShape(14.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = DotifyColors.TextPrimary,
            unfocusedBorderColor = DotifyColors.BorderHairline,
            focusedTextColor = DotifyColors.TextPrimary,
            unfocusedTextColor = DotifyColors.TextPrimary
        ),
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun StrategyOptionRow(label: String, selected: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium.copy(
                color = if (selected) DotifyColors.StatusConnected else DotifyColors.TextPrimary,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
            )
        )
        if (selected) {
            Text("✓", color = DotifyColors.StatusConnected, fontWeight = FontWeight.Bold)
        }
    }
}
