package com.mlmvpn.scanner.ui.parsehmatrix

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.data.ScanGuard
import com.mlmvpn.scanner.engines.parsehmatrix.ParsehMatrixEngine
import com.mlmvpn.scanner.ui.settings.Ios
import com.mlmvpn.scanner.ui.settings.IosScreen
import com.mlmvpn.scanner.ui.settings.SettingsActionRow
import com.mlmvpn.scanner.ui.settings.SettingsFooter
import com.mlmvpn.scanner.ui.settings.SettingsGroup
import com.mlmvpn.scanner.ui.settings.SettingsSectionHeader
import com.mlmvpn.scanner.utils.LocalPort
import com.mlmvpn.scanner.utils.NetworkSettings
import com.mlmvpn.scanner.utils.SafeStart
import kotlinx.coroutines.launch

@Composable
fun ParsehMatrixScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val st by ParsehMatrixEngine.state.collectAsState()

    LaunchedEffect(Unit) {
        if (st.nodes.isEmpty()) ParsehMatrixEngine.refreshFeeds(context)
    }

    val vpnPhase by MyVpnService.connectionPhaseFlow.collectAsState()
    val vpnNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = vpnNode == ParsehMatrixEngine.NODE_ID
    val isActive = isOurs && vpnPhase == MyVpnService.Phase.CONNECTED
    val isBusy = st.loading || st.racing || (isOurs && vpnPhase == MyVpnService.Phase.CONNECTING)

    var pendingPayload by remember { mutableStateOf<String?>(null) }
    val ParsehTurquoise = Color(0xFF00D2C6)
    val ParsehGold = Color(0xFFF5AF4B)

    fun startVpn(payload: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", payload)
            putExtra("NODE_ID", ParsehMatrixEngine.NODE_ID)
            putExtra("MTU_PROFILE", NetworkSettings.Method.V2RAY.id)
            putExtra("PROXY_MODE", NetworkSettings.proxyMode(context))
            putExtra("LOCAL_PORT", LocalPort.getString(context))
        }
        SafeStart.service(context, intent)
    }

    val vpnPrepare = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            pendingPayload?.let { startVpn(it) }
        }
        pendingPayload = null
    }

    fun connectNode(node: ParsehMatrixEngine.MatrixNode) {
        ScanGuard.run(ScanGuard.Reason.CONNECT_VPN) {
            val payload = ParsehMatrixEngine.buildNodePayloadForVpnService(node, LocalPort.get(context))
            val prep = try { VpnService.prepare(context) } catch (_: Exception) { null }
            if (prep != null) {
                pendingPayload = payload
                vpnPrepare.launch(prep)
            } else {
                startVpn(payload)
            }
        }
    }

    fun toggleSmartRace() {
        if (isActive) {
            SafeStart.service(context, Intent(context, MyVpnService::class.java).apply { action = "STOP" })
            return
        }
        scope.launch {
            val best = ParsehMatrixEngine.raceAndPickBest(context)
            if (best == null) {
                Toast.makeText(context, "سرور پاسخگویی در این فیلتر یافت نشد", Toast.LENGTH_LONG).show()
            } else {
                connectNode(best)
            }
        }
    }

    IosScreen(
        title = "ماتریس آزاد پرسه (نسل جدید)",
        onBack = onBack,
    ) {
        // Hero Smart Racer Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.linearGradient(
                        if (isActive) listOf(Color(0xFF0A4E4A), Color(0xFF06252B))
                        else listOf(Color(0xFF10243A), Color(0xFF09111E)),
                    ),
                )
                .border(
                    width = 1.dp,
                    color = if (isActive) ParsehTurquoise.copy(alpha = 0.72f) else ParsehGold.copy(alpha = 0.40f),
                    shape = RoundedCornerShape(22.dp),
                )
                .clickable(enabled = !st.racing && !st.loading) { toggleSmartRace() }
                .padding(20.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(if (isActive) ParsehTurquoise.copy(alpha = 0.22f) else ParsehGold.copy(alpha = 0.18f)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(modifier = Modifier.size(26.dp), color = ParsehTurquoise, strokeWidth = 2.5.dp)
                    } else {
                        Icon(
                            Icons.Default.PowerSettingsNew,
                            contentDescription = null,
                            tint = if (isActive) ParsehTurquoise else ParsehGold,
                            modifier = Modifier.size(28.dp),
                        )
                    }
                }
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = when {
                            isActive -> "ماتریس آزاد متصل است"
                            isBusy -> "در حال مسابقه و اسکن پروتکل‌های آزاد..."
                            else -> "مسابقه هوشمند و اتصال فوری"
                        },
                        color = Color.White,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = st.statusText,
                        color = Color.White.copy(alpha = 0.80f),
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                    )
                }
            }
        }

        // Protocol Filter Pills
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ParsehMatrixEngine.ProtoFilter.entries.forEach { pf ->
                val sel = st.filter == pf
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (sel) ParsehTurquoise else Color.White.copy(alpha = 0.10f))
                        .clickable { ParsehMatrixEngine.setFilter(pf) }
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                ) {
                    Text(
                        text = pf.labelFa,
                        color = if (sel) Color(0xFF061118) else Color.White,
                        fontSize = 12.sp,
                        fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                    )
                }
            }
        }

        // Actions
        SettingsSectionHeader("مدیریت مخازن اپن‌سورس")
        SettingsGroup {
            SettingsActionRow(
                label = "بروزرسانی زنده از ۱۴+ مخزن اپن‌سورس گیت‌هاب و CDN",
                icon = Icons.Default.CloudSync,
                tint = ParsehTurquoise,
                busy = st.loading,
                onClick = { scope.launch { ParsehMatrixEngine.refreshFeeds(context) } },
            )
            Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
            SettingsActionRow(
                label = "تست تأخیر و مرتب‌سازی سرورهای این پروتکل",
                icon = Icons.Default.Radar,
                tint = ParsehGold,
                busy = st.racing,
                onClick = { scope.launch { ParsehMatrixEngine.raceAndPickBest(context) } },
            )
        }

        val visibleNodes = st.nodes.filter { st.filter == ParsehMatrixEngine.ProtoFilter.ALL || it.filterKind == st.filter }.take(45)
        SettingsSectionHeader("سرورهای آماده اتصال (${visibleNodes.size})")
        SettingsGroup {
            if (visibleNodes.isEmpty()) {
                Box(Modifier.fillMaxWidth().padding(20.dp), contentAlignment = Alignment.Center) {
                    Text(
                        text = if (st.loading) "در حال دریافت سرورها..." else "سروری در این فیلتر نیست؛ بروزرسانی را بزنید",
                        color = Ios.SecondaryLabel,
                        fontSize = 13.sp,
                    )
                }
            } else {
                visibleNodes.forEachIndexed { idx, node ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { connectNode(node) }
                            .padding(horizontal = 16.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Default.Bolt,
                            contentDescription = null,
                            tint = if (node.latencyMs > 0) Ios.Green else ParsehGold,
                            modifier = Modifier.size(19.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(node.protocolBadge, color = ParsehTurquoise, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.width(8.dp))
                                Text(node.sourceRepo, color = Ios.SecondaryLabel, fontSize = 11.sp)
                            }
                            Text(node.title, color = Ios.Label, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        }
                        Text(
                            text = if (node.latencyMs > 0) "${node.latencyMs} ms" else "اتصال",
                            color = if (node.latencyMs > 0) Ios.Green else ParsehTurquoise,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    if (idx < visibleNodes.lastIndex) {
                        Box(Modifier.fillMaxWidth().padding(start = 45.dp).height(0.5.dp).background(Ios.Separator))
                    }
                }
            }
        }

        SettingsFooter("ماتریس آزاد پرسه پروتکل‌های نسل جدید ضدسانسور (VLESS-Reality، Hysteria2 بومی روی هسته Xray 26، XHTTP، Trojan و Shadowsocks) را با سپر پیش‌فرض ضدتحریم ترکیب می‌کند.")
        Spacer(Modifier.height(24.dp))
    }
}
