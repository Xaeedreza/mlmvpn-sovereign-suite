package com.mlmvpn.scanner.ui.home

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.RocketLaunch
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Upload
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.engines.sanction.DefaultSanctionShield

private val ParsehTurquoise = Color(0xFF00E5D8)
private val ParsehTealDeep = Color(0xFF009E95)
private val ParsehGold = Color(0xFFF5AF4B)
private val ParsehRose = Color(0xFFF25477)
private val ParsehSurface = Color(0xFF101827)

private enum class CockpitTab(val id: String, val labelFa: String) {
    FEATURED("featured", "برگزیده پرسه"),
    NEXTGEN("nextgen", "نسل جدید و هوشمند"),
    BYPASS("bypass", "ضدفیلتر و تحریم"),
    NETWORKS("networks", "شبکه‌های آزاد"),
    CLOUD("cloud", "ابری و پنل"),
    TOOLS("tools", "ابزار و پیام‌رسان"),
    ALL("all", "همه بخش‌ها"),
}

private fun protocolTagFor(id: String): String = when (id) {
    "parseh_matrix" -> "REALITY • HY2 • XHTTP"
    "direct_dpi" -> "DIRECT • BYEDPI • DNSTT"
    "mami" -> "MAMI • 6-MODE SEALED"
    "argo" -> "ARGO • RSA-OAEP v3"
    "cf_bypass" -> "CF EDGE • ZERO-VPN"
    "scout" -> "MULTI-ENGINE RADAR"
    "quick" -> "FAST-POOL • 20K+"
    "warp" -> "CLOUDFLARE WARP"
    "masque" -> "HTTP/3 • QUIC MASQUE"
    "wireguard" -> "WIREGUARD • AWG"
    "warp_on_warp" -> "DOUBLE-HOP WARP"
    "psiphon" -> "PSIPHON TUNNEL"
    "tor" -> "TOR • LYREBIRD PT"
    "geph" -> "GEPH 5 • BLINDED"
    "lantern" -> "LANTERN 10 CORE"
    "urnetwork" -> "DECENTRALIZED P2P"
    "mae" -> "ADAPTIVE MULTI-EXIT"
    "flux" -> "SMART GEO-FLUX"
    "fenix" -> "MOZILLA • WIREGUARD"
    "amnezia" -> "AMNEZIAWG • JUNK"
    "proton" -> "PROTON • FREE WG"
    "windscribe" -> "WSNET • STEALTH"
    "outline" -> "SHADOWSOCKS • AEAD"
    "npv" -> "NPV TUNNEL • V2"
    "vpngate" -> "SOFTETHER • RESIDENTIAL"
    "openvpn" -> "OPENVPN 3 • MBEDTLS"
    "github" -> "GITHUB ACTIONS RELAY"
    "cloud" -> "WORKERS & PAGES"
    "nodes" -> "XRAY-CORE v26.11"
    "scanner" -> "CLEAN-IP CDN SCAN"
    "freeconfig" -> "AUTO AGGREGATOR"
    "configstudio" -> "PANEL & SUB BUILDER"
    "tgproxy" -> "MTPROTO • WEB PROXY"
    "antisanction" -> "SANCTION SPLIT-DNS"
    "iran" -> "SERVERLESS v59"
    "fronting" -> "DOMAIN FRONTING"
    "emergency_2" -> "GOOGLE APPS SCRIPT"
    "emergency_3" -> "SNI SPOOF FRONT"
    "mlmchat" -> "P2P ENCRYPTED CHAT"
    "game" -> "LOW-JITTER BOOST"
    "sovereign_sync" -> "AES-256 DEVICE SYNC"
    "store" -> "CORE & DATA HUB"
    "lan" -> "HOTSPOT & LAN SHARE"
    "fixed_ip" -> "DEDICATED EXIT IP"
    "sublink" -> "SUBSCRIPTION LINK"
    "widgetstudio" -> "ANDROID WIDGETS"
    "settings" -> "SYSTEM & DISPLAY"
    else -> "PARSEH CORE"
}

private fun idsForTab(tab: CockpitTab): List<String> = when (tab) {
    CockpitTab.FEATURED -> listOf(
        "parseh_matrix", "direct_dpi", "cf_bypass", "mami",
        "argo", "quick", "scout", "warp",
        "masque", "psiphon", "tor", "geph",
        "amnezia", "iran", "github", "mlmchat",
    )
    CockpitTab.NEXTGEN -> listOf(
        "parseh_matrix", "mami", "argo", "quick", "scout", "mae", "flux", "freeconfig",
    )
    CockpitTab.BYPASS -> listOf(
        "direct_dpi", "cf_bypass", "antisanction", "iran", "fronting", "emergency_3", "emergency_2",
    )
    CockpitTab.NETWORKS -> listOf(
        "warp", "masque", "wireguard", "warp_on_warp",
        "psiphon", "tor", "geph", "lantern",
        "urnetwork", "amnezia", "proton", "windscribe",
        "outline", "npv", "vpngate", "openvpn", "fenix",
    )
    CockpitTab.CLOUD -> listOf(
        "nodes", "cloud", "scanner", "github", "configstudio", "tgproxy", "sublink", "fixed_ip",
    )
    CockpitTab.TOOLS -> listOf(
        "mlmchat", "game", "sovereign_sync", "lan", "store", "widgetstudio", "usage", "tutorial", "settings",
    )
    CockpitTab.ALL -> emptyList()
}

@Composable
fun ParsehCockpitView(
    isRunning: Boolean,
    showTraffic: Boolean,
    trafficDown: Float,
    trafficUp: Float,
    liveEngines: Set<String>,
    onOpen: (HomeApp) -> Unit,
    onOpenSearch: () -> Unit,
    onSwitchToClassicGrid: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    var selectedTab by remember { mutableStateOf(CockpitTab.FEATURED) }

    val allAppsMap = remember {
        (HomeDestinations.DOCK + HomeDestinations.GRID_DEFAULT).associateBy { it.id }
    }

    val activeEngineTitle = remember(liveEngines, allAppsMap) {
        val firstId = liveEngines.firstOrNull()
        firstId?.let { allAppsMap[it] }
    }

    val displayedApps = remember(selectedTab, allAppsMap) {
        if (selectedTab == CockpitTab.ALL) {
            (HomeDestinations.GRID_DEFAULT + HomeDestinations.DOCK).distinctBy { it.id }
        } else {
            idsForTab(selectedTab).mapNotNull { allAppsMap[it] }
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        // ── 1. Top Parseh Brand Header ──────────────────────────────────────────────
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                ParsehEmblemBadge(active = isRunning, modifier = Modifier.size(38.dp))
                Spacer(Modifier.width(10.dp))
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = "پـرسـه",
                            color = Color.White,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.ExtraBold,
                        )
                        Spacer(Modifier.width(6.dp))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .background(ParsehGold.copy(alpha = 0.20f))
                                .padding(horizontal = 6.dp, vertical = 1.dp),
                        ) {
                            Text(
                                text = "PARSEH 3.0",
                                color = ParsehGold,
                                fontSize = 9.sp,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                    Text(
                        text = "کابین یکپارچه شبکه آزاد و ضدتحریم",
                        color = Color.White.copy(alpha = 0.62f),
                        fontSize = 11.sp,
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color.White.copy(alpha = 0.10f))
                        .border(0.8.dp, Color.White.copy(alpha = 0.16f), RoundedCornerShape(12.dp))
                        .clickable { onOpenSearch() },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Default.Search, contentDescription = "جستجو", tint = Color.White, modifier = Modifier.size(19.dp))
                }
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color.White.copy(alpha = 0.10f))
                        .border(0.8.dp, Color.White.copy(alpha = 0.16f), RoundedCornerShape(12.dp))
                        .clickable { onSwitchToClassicGrid() },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Default.GridView, contentDescription = "نمای کاشی", tint = ParsehGold, modifier = Modifier.size(19.dp))
                }
            }
        }

        // ── 2. Scrollable Cockpit Body ──────────────────────────────────────────────
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            contentPadding = PaddingValues(bottom = 14.dp),
        ) {
            // Hero Command Deck
            item(key = "hero_deck") {
                ParsehHeroCommandDeck(
                    isRunning = isRunning,
                    activeApp = activeEngineTitle,
                    showTraffic = showTraffic,
                    trafficDown = trafficDown,
                    trafficUp = trafficUp,
                    sanctionShieldOn = DefaultSanctionShield.enabled,
                    onToggleSanctionShield = { DefaultSanctionShield.setEnabled(context, it) },
                    onQuickAction = { id -> allAppsMap[id]?.let(onOpen) },
                )
            }

            // Category Filter Rail
            item(key = "category_rail") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    CockpitTab.entries.forEach { tab ->
                        val sel = selectedTab == tab
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(14.dp))
                                .background(
                                    if (sel) Brush.horizontalGradient(listOf(ParsehTurquoise, ParsehTealDeep))
                                    else Brush.horizontalGradient(
                                        listOf(Color.White.copy(alpha = 0.09f), Color.White.copy(alpha = 0.06f))
                                    )
                                )
                                .border(
                                    width = 0.8.dp,
                                    color = if (sel) ParsehTurquoise else Color.White.copy(alpha = 0.14f),
                                    shape = RoundedCornerShape(14.dp),
                                )
                                .clickable { selectedTab = tab }
                                .padding(horizontal = 14.dp, vertical = 8.dp),
                        ) {
                            Text(
                                text = tab.labelFa,
                                color = if (sel) Color(0xFF041016) else Color.White,
                                fontSize = 12.sp,
                                fontWeight = if (sel) FontWeight.ExtraBold else FontWeight.Medium,
                            )
                        }
                    }
                }
            }

            // 2-Column Bento Cards Grid
            val rows = displayedApps.chunked(2)
            items(rows.size, key = { idx -> "row_${selectedTab.id}_$idx" }) { rowIdx ->
                val pair = rows[rowIdx]
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 5.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    pair.forEach { app ->
                        ParsehBentoEngineCard(
                            app = app,
                            connected = app.id in liveEngines,
                            onClick = { onOpen(app) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                    if (pair.size == 1) {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }
        }

        // ── 3. Sculpted Parseh Bottom Capsule Bar ──────────────────────────────────
        ParsehFloatingBottomCapsule(
            allAppsMap = allAppsMap,
            liveEngines = liveEngines,
            onOpen = onOpen,
        )
    }
}

@Composable
private fun ParsehEmblemBadge(active: Boolean, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val c = Offset(size.width / 2f, size.height / 2f)
        val r = size.minDimension / 2f
        drawCircle(
            brush = Brush.linearGradient(
                listOf(Color(0xFF142238), Color(0xFF090E1A))
            ),
            radius = r,
            center = c,
        )
        drawCircle(
            color = if (active) ParsehTurquoise else ParsehGold,
            radius = r * 0.88f,
            center = c,
            style = Stroke(width = 1.6.dp.toPx()),
        )
        val star = Path().apply {
            moveTo(c.x, c.y - r * 0.62f)
            lineTo(c.x + r * 0.18f, c.y - r * 0.18f)
            lineTo(c.x + r * 0.62f, c.y)
            lineTo(c.x + r * 0.18f, c.y + r * 0.18f)
            lineTo(c.x, c.y + r * 0.62f)
            lineTo(c.x - r * 0.18f, c.y + r * 0.18f)
            lineTo(c.x - r * 0.62f, c.y)
            lineTo(c.x - r * 0.18f, c.y - r * 0.18f)
            close()
        }
        drawPath(
            path = star,
            brush = Brush.linearGradient(listOf(ParsehTurquoise, ParsehGold)),
        )
    }
}

@Composable
private fun ParsehHeroCommandDeck(
    isRunning: Boolean,
    activeApp: HomeApp?,
    showTraffic: Boolean,
    trafficDown: Float,
    trafficUp: Float,
    sanctionShieldOn: Boolean,
    onToggleSanctionShield: (Boolean) -> Unit,
    onQuickAction: (String) -> Unit,
) {
    val inf = rememberInfiniteTransition(label = "parseh_pulse")
    val pulse by inf.animateFloat(
        initialValue = 0.86f,
        targetValue = 1.12f,
        animationSpec = infiniteRepeatable(tween(1800, easing = LinearEasing), RepeatMode.Reverse),
        label = "pulse_scale",
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(
                Brush.linearGradient(
                    if (isRunning) {
                        listOf(Color(0xFF0A3D3F), Color(0xFF0C1D2E), Color(0xFF09111D))
                    } else {
                        listOf(Color(0xFF152036), Color(0xFF101726), Color(0xFF0A0E18))
                    }
                )
            )
            .border(
                width = 1.dp,
                brush = Brush.horizontalGradient(
                    if (isRunning) listOf(ParsehTurquoise.copy(alpha = 0.85f), ParsehGold.copy(alpha = 0.45f))
                    else listOf(ParsehGold.copy(alpha = 0.45f), ParsehTurquoise.copy(alpha = 0.35f))
                ),
                shape = RoundedCornerShape(24.dp),
            )
            .padding(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            // Animated Radar Status Orb
            Box(
                modifier = Modifier
                    .size(58.dp)
                    .clickable {
                        if (activeApp != null) onQuickAction(activeApp.id)
                        else onQuickAction("parseh_matrix")
                    },
                contentAlignment = Alignment.Center,
            ) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val center = Offset(size.width / 2f, size.height / 2f)
                    val baseR = size.minDimension / 2f
                    drawCircle(
                        color = (if (isRunning) ParsehTurquoise else ParsehGold).copy(alpha = 0.16f),
                        radius = baseR * (if (isRunning) pulse.coerceAtMost(1.0f) else 0.92f),
                        center = center,
                    )
                    drawCircle(
                        color = if (isRunning) ParsehTurquoise else ParsehGold.copy(alpha = 0.7f),
                        radius = baseR * 0.74f,
                        center = center,
                        style = Stroke(width = 2.dp.toPx()),
                    )
                }
                Icon(
                    imageVector = if (isRunning) Icons.Default.Shield else Icons.Default.RocketLaunch,
                    contentDescription = null,
                    tint = if (isRunning) ParsehTurquoise else ParsehGold,
                    modifier = Modifier.size(24.dp),
                )
            }

            Spacer(Modifier.width(14.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    text = if (isRunning) {
                        val title = activeApp?.let { stringResource(it.labelRes) } ?: "تونل امن"
                        "متصل • $title"
                    } else {
                        "آمادهٔ اتصال هوشمند پرسه"
                    },
                    color = Color.White,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.ExtraBold,
                )
                Spacer(Modifier.height(3.dp))
                if (showTraffic || isRunning) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Download, contentDescription = null, tint = ParsehTurquoise, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(3.dp))
                        Text(
                            text = String.format("%.1f MB", trafficDown),
                            color = ParsehTurquoise,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                        Spacer(Modifier.width(12.dp))
                        Icon(Icons.Default.Upload, contentDescription = null, tint = ParsehGold, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(3.dp))
                        Text(
                            text = String.format("%.1f MB", trafficUp),
                            color = ParsehGold,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                } else {
                    Text(
                        text = "۱۰۰٪ هسته‌های بومی آزاد + ضدتحریم پیش‌فرض",
                        color = Color.White.copy(alpha = 0.70f),
                        fontSize = 11.sp,
                    )
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        // Global Default Anti-Sanction Bar (ON by default on EVERY VPN connection!)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(Color.White.copy(alpha = 0.07f))
                .clickable { onToggleSanctionShield(!sanctionShieldOn) }
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                Icons.Default.Security,
                contentDescription = null,
                tint = if (sanctionShieldOn) ParsehTurquoise else Color.White.copy(alpha = 0.45f),
                modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(8.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = "عبور خودکار از تحریم با هر اتصال VPN",
                    color = Color.White,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = if (sanctionShieldOn) "فعال پیش‌فرض (DoH رمزنگاری‌شده داخل تونل + شکن/۴۰۳ در حالت مستقیم)"
                    else "غیرفعال (استفاده از DNS عادی سیستم)",
                    color = Color.White.copy(alpha = 0.62f),
                    fontSize = 10.sp,
                )
            }
            Switch(
                checked = sanctionShieldOn,
                onCheckedChange = onToggleSanctionShield,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = Color(0xFF041016),
                    checkedTrackColor = ParsehTurquoise,
                ),
            )
        }

        Spacer(Modifier.height(10.dp))

        // 3 Engineered Quick-Launch Pills
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            QuickActionChip(
                label = "ماتریس آزاد",
                accent = ParsehTurquoise,
                onClick = { onQuickAction("parseh_matrix") },
                modifier = Modifier.weight(1f),
            )
            QuickActionChip(
                label = "سپر کلودفلر",
                accent = ParsehGold,
                onClick = { onQuickAction("cf_bypass") },
                modifier = Modifier.weight(1f),
            )
            QuickActionChip(
                label = "مستقیم DPI",
                accent = ParsehRose,
                onClick = { onQuickAction("direct_dpi") },
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun QuickActionChip(
    label: String,
    accent: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(accent.copy(alpha = 0.16f))
            .border(0.8.dp, accent.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
            .clickable { onClick() }
            .padding(horizontal = 8.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        Icon(Icons.Default.Bolt, contentDescription = null, tint = accent, modifier = Modifier.size(14.dp))
        Spacer(Modifier.width(4.dp))
        Text(
            text = label,
            color = Color.White,
            fontSize = 11.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ParsehBentoEngineCard(
    app: HomeApp,
    connected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val borderColor = when {
        connected -> ParsehTurquoise
        app.id in setOf("parseh_matrix", "direct_dpi", "cf_bypass", "mami", "argo") -> ParsehGold.copy(alpha = 0.42f)
        else -> Color.White.copy(alpha = 0.13f)
    }

    Row(
        modifier = modifier
            .height(74.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(
                if (connected) {
                    Brush.linearGradient(listOf(Color(0xFF0C3E40), ParsehSurface.copy(alpha = 0.90f)))
                } else {
                    Brush.linearGradient(
                        listOf(
                            ParsehSurface.copy(alpha = 0.84f),
                            Color(0xFF0B101B).copy(alpha = 0.88f),
                        )
                    )
                }
            )
            .border(width = if (connected) 1.4.dp else 0.8.dp, color = borderColor, shape = RoundedCornerShape(18.dp))
            .clickable { onClick() }
            .padding(horizontal = 11.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIconTile(
            app = app,
            size = 42.dp,
            connected = connected,
        )
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = stringResource(app.labelRes),
                    color = Color.White,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (connected) {
                    Spacer(Modifier.width(4.dp))
                    Icon(
                        Icons.Default.CheckCircle,
                        contentDescription = null,
                        tint = ParsehTurquoise,
                        modifier = Modifier.size(13.dp),
                    )
                }
            }
            Spacer(Modifier.height(3.dp))
            Text(
                text = protocolTagFor(app.id),
                color = if (connected) ParsehTurquoise else ParsehGold.copy(alpha = 0.82f),
                fontSize = 9.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun ParsehFloatingBottomCapsule(
    allAppsMap: Map<String, HomeApp>,
    liveEngines: Set<String>,
    onOpen: (HomeApp) -> Unit,
) {
    val barIds = listOf("scanner", "nodes", "parseh_matrix", "cloud", "settings")
    val items = barIds.mapNotNull { allAppsMap[it] }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(Color(0xFF0B111E).copy(alpha = 0.94f))
                .border(
                    width = 1.dp,
                    brush = Brush.horizontalGradient(
                        listOf(ParsehTurquoise.copy(alpha = 0.45f), ParsehGold.copy(alpha = 0.35f))
                    ),
                    shape = RoundedCornerShape(24.dp),
                )
                .padding(horizontal = 10.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            items.forEach { app ->
                val isCenter = app.id == "parseh_matrix"
                val isLive = app.id in liveEngines
                Column(
                    modifier = Modifier
                        .clip(RoundedCornerShape(14.dp))
                        .clickable { onOpen(app) }
                        .padding(horizontal = 8.dp, vertical = 3.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    if (isCenter) {
                        Box(
                            modifier = Modifier
                                .size(40.dp)
                                .clip(CircleShape)
                                .background(Brush.linearGradient(listOf(ParsehTurquoise, ParsehGold))),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                app.icon,
                                contentDescription = stringResource(app.labelRes),
                                tint = Color(0xFF061018),
                                modifier = Modifier.size(21.dp),
                            )
                        }
                    } else {
                        Icon(
                            app.icon,
                            contentDescription = stringResource(app.labelRes),
                            tint = if (isLive) ParsehTurquoise else Color.White.copy(alpha = 0.80f),
                            modifier = Modifier.size(22.dp),
                        )
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = stringResource(app.labelRes),
                        color = if (isCenter || isLive) ParsehTurquoise else Color.White.copy(alpha = 0.72f),
                        fontSize = 10.sp,
                        fontWeight = if (isCenter) FontWeight.Bold else FontWeight.Medium,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}
