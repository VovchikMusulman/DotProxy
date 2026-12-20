package com.dotproxy.app.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dotproxy.app.BuildConfig
import com.dotproxy.app.data.ConnectionState
import com.dotproxy.app.data.ParticleShape
import com.dotproxy.app.data.RuntimeSnapshot
import com.dotproxy.app.data.ServiceStatus
import com.dotproxy.app.ui.components.DotifyPulseCanvas
import com.dotproxy.app.ui.theme.DotifyColors

@Composable
fun MainScreen(
    runtime: RuntimeSnapshot,
    particleShape: ParticleShape,
    availableUpdateVersion: String?,
    updateDownloadPercent: Int?,
    onToggleClick: () -> Unit,
    onRepairClick: () -> Unit,
    onUpdateClick: () -> Unit,
    onOpenExpertMode: () -> Unit
) {
    var togglePulseCount by remember { mutableIntStateOf(0) }
    var secretTapCount by remember { mutableIntStateOf(0) }
    val primaryFocusRequester = remember { FocusRequester() }

    LaunchedEffect(Unit) {
        runCatching { primaryFocusRequester.requestFocus() }
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(DotifyColors.Background)
    ) {
        val isTvLayout = maxWidth > maxHeight && maxWidth >= 600.dp
        val isWidePill = maxWidth >= 520.dp

        // Dotify animated background
        DotifyPulseCanvas(
            state = runtime.state,
            shape = particleShape,
            togglePulseCount = togglePulseCount
        )

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = if (isTvLayout) 48.dp else 24.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            // Top floating glass pill (Dotify header style)
            TopStatusPill(
                youtubeStatus = runtime.youtubeStatus,
                telegramStatus = runtime.telegramStatus,
                whatsappStatus = runtime.whatsappStatus,
                instagramStatus = runtime.instagramStatus,
                wideLabels = isWidePill,
                onBrandTap = {
                    secretTapCount++
                    if (secretTapCount >= 5) {
                        secretTapCount = 0
                        onOpenExpertMode()
                    }
                }
            )

            // Center hero power button & status text
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                PowerOrbButton(
                    state = runtime.state,
                    isTvLayout = isTvLayout,
                    focusRequester = primaryFocusRequester,
                    onClick = {
                        togglePulseCount++
                        onToggleClick()
                    }
                )

                Spacer(modifier = Modifier.height(if (isTvLayout) 24.dp else 32.dp))

                Text(
                    text = runtime.statusText,
                    style = MaterialTheme.typography.headlineMedium.copy(
                        fontSize = if (isTvLayout) 28.sp else 24.sp
                    ),
                    textAlign = TextAlign.Center
                )

                val subtitle = when {
                    runtime.state == ConnectionState.CONNECTED && runtime.activeStrategyName.isNotBlank() ->
                        "Автопрофиль: ${runtime.activeStrategyName}"
                    runtime.state == ConnectionState.DISCONNECTED ->
                        "Нажмите, чтобы включить YouTube и Telegram"
                    runtime.state == ConnectionState.PROBING || runtime.state == ConnectionState.CONNECTING ->
                        "Ничего делать не нужно — подбираем лучший канал"
                    else -> runtime.lastError ?: "Попробуйте нажать «Починить»"
                }

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center
                )
            }

            // Bottom action pills ("Починить" + optional update pill + version)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (runtime.state != ConnectionState.DISCONNECTED) {
                        ActionPillButton(
                            label = "Починить",
                            icon = Icons.Rounded.Build,
                            accent = false,
                            onClick = {
                                togglePulseCount++
                                onRepairClick()
                            }
                        )
                    }
                    if (updateDownloadPercent != null) {
                        val progressLabel = if (updateDownloadPercent >= 100) {
                            "Установка…"
                        } else {
                            "Скачивание ${updateDownloadPercent}%…"
                        }
                        ActionPillButton(
                            label = progressLabel,
                            icon = Icons.Rounded.Download,
                            accent = true,
                            onClick = {}
                        )
                    } else if (!availableUpdateVersion.isNullOrBlank()) {
                        ActionPillButton(
                            label = "Обновить до v$availableUpdateVersion",
                            icon = Icons.Rounded.Download,
                            accent = true,
                            onClick = onUpdateClick
                        )
                    }
                }

                Spacer(modifier = Modifier.height(14.dp))

                Text(
                    text = "DotProxy v${BuildConfig.VERSION_NAME}",
                    style = MaterialTheme.typography.labelMedium.copy(
                        color = DotifyColors.TextFaint,
                        fontSize = 12.sp
                    ),
                    modifier = Modifier
                        .clip(RoundedCornerShape(100.dp))
                        .clickable {
                            secretTapCount++
                            if (secretTapCount >= 5) {
                                secretTapCount = 0
                                onOpenExpertMode()
                            }
                        }
                        .padding(horizontal = 12.dp, vertical = 4.dp)
                )
            }
        }
    }
}

@Composable
private fun TopStatusPill(
    youtubeStatus: ServiceStatus,
    telegramStatus: ServiceStatus,
    whatsappStatus: ServiceStatus,
    instagramStatus: ServiceStatus,
    wideLabels: Boolean,
    onBrandTap: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(100.dp),
        color = DotifyColors.SurfaceGlass,
        border = BorderStroke(1.dp, DotifyColors.BorderHairline)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = if (wideLabels) 18.dp else 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(if (wideLabels) 14.dp else 10.dp)
        ) {
            Text(
                text = "DotProxy",
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                modifier = Modifier.clickable(onClick = onBrandTap)
            )

            Box(
                modifier = Modifier
                    .width(1.dp)
                    .height(14.dp)
                    .background(DotifyColors.BorderHairline)
            )

            ServiceDotIndicator(label = if (wideLabels) "YouTube" else "YT", status = youtubeStatus)
            ServiceDotIndicator(label = if (wideLabels) "Telegram" else "TG", status = telegramStatus)
            ServiceDotIndicator(label = if (wideLabels) "WhatsApp" else "WA", status = whatsappStatus)
            ServiceDotIndicator(label = if (wideLabels) "Instagram" else "IG", status = instagramStatus)
        }
    }
}

@Composable
private fun ServiceDotIndicator(label: String, status: ServiceStatus) {
    val dotColor by animateColorAsState(
        targetValue = when (status) {
            ServiceStatus.OK, ServiceStatus.FALLBACK -> DotifyColors.StatusConnected
            ServiceStatus.CHECKING -> DotifyColors.StatusProbing
            ServiceStatus.FAILED -> DotifyColors.StatusError
            ServiceStatus.UNKNOWN -> DotifyColors.TextFaint
        },
        animationSpec = tween(400),
        label = "serviceDot"
    )

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(RoundedCornerShape(3.dp))
                .background(dotColor)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium.copy(
                color = if (status == ServiceStatus.UNKNOWN) DotifyColors.TextMuted else DotifyColors.TextPrimary
            )
        )
    }
}

@Composable
private fun PowerOrbButton(
    state: ConnectionState,
    isTvLayout: Boolean,
    focusRequester: FocusRequester,
    onClick: () -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    val isFocused by interactionSource.collectIsFocusedAsState()
    val scale by animateFloatAsState(
        targetValue = if (isFocused) 1.08f else 1f,
        animationSpec = tween(200),
        label = "orbScale"
    )

    val isActive = state == ConnectionState.CONNECTED ||
        state == ConnectionState.CONNECTING ||
        state == ConnectionState.PROBING

    val ringColor by animateColorAsState(
        targetValue = when {
            isFocused -> DotifyColors.BorderFocused
            state == ConnectionState.CONNECTED -> DotifyColors.StatusConnected
            state == ConnectionState.PROBING || state == ConnectionState.CONNECTING -> DotifyColors.StatusProbing
            state == ConnectionState.ERROR -> DotifyColors.StatusError
            else -> DotifyColors.BorderHairline
        },
        animationSpec = tween(400),
        label = "orbRing"
    )

    val containerColor by animateColorAsState(
        targetValue = when (state) {
            ConnectionState.CONNECTED -> Color(0xFF0B2415)
            ConnectionState.PROBING, ConnectionState.CONNECTING -> Color(0xFF261A07)
            ConnectionState.ERROR -> Color(0xFF260B0B)
            ConnectionState.DISCONNECTED -> DotifyColors.SurfacePill
        },
        animationSpec = tween(400),
        label = "orbBg"
    )

    val orbSize = if (isTvLayout) 172.dp else 188.dp

    Surface(
        shape = CircleShape,
        color = containerColor,
        border = BorderStroke(if (isFocused) 3.dp else 2.dp, ringColor),
        modifier = Modifier
            .size(orbSize)
            .scale(scale)
            .focusRequester(focusRequester)
            .focusable(interactionSource = interactionSource)
            .clip(CircleShape)
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                onClick = onClick
            )
    ) {
        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.Rounded.PowerSettingsNew,
                contentDescription = if (isActive) "Выключить" else "Включить",
                tint = when (state) {
                    ConnectionState.CONNECTED -> DotifyColors.StatusConnected
                    ConnectionState.PROBING, ConnectionState.CONNECTING -> DotifyColors.StatusProbing
                    ConnectionState.ERROR -> DotifyColors.StatusError
                    ConnectionState.DISCONNECTED -> DotifyColors.TextPrimary
                },
                modifier = Modifier.size(56.dp)
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = if (isActive) "ВЫКЛЮЧИТЬ" else "ВКЛЮЧИТЬ",
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.2.sp,
                    color = DotifyColors.TextPrimary
                )
            )
        }
    }
}

@Composable
private fun ActionPillButton(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    accent: Boolean,
    onClick: () -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    val isFocused by interactionSource.collectIsFocusedAsState()
    val scale by animateFloatAsState(if (isFocused) 1.06f else 1f, label = "pillScale")

    Surface(
        shape = RoundedCornerShape(100.dp),
        color = if (accent) DotifyColors.TextPrimary else DotifyColors.SurfaceGlass,
        border = BorderStroke(
            width = if (isFocused) 2.dp else 1.dp,
            color = if (isFocused) DotifyColors.BorderFocused else DotifyColors.BorderHairline
        ),
        modifier = Modifier
            .scale(scale)
            .focusable(interactionSource = interactionSource)
            .clip(RoundedCornerShape(100.dp))
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                onClick = onClick
            )
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (accent) DotifyColors.Background else DotifyColors.TextPrimary,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.SemiBold,
                    color = if (accent) DotifyColors.Background else DotifyColors.TextPrimary
                )
            )
        }
    }
}
