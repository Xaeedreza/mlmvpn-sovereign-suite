package com.mlmvpn.scanner.ui.direct

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.data.ScanGuard
import com.mlmvpn.scanner.engines.direct.DirectDpiEngine
import com.mlmvpn.scanner.ui.settings.Ios
import com.mlmvpn.scanner.ui.settings.IosScreen
import com.mlmvpn.scanner.ui.settings.SettingsActionRow
import com.mlmvpn.scanner.ui.settings.SettingsFooter
import com.mlmvpn.scanner.ui.settings.SettingsGroup
import com.mlmvpn.scanner.ui.settings.SettingsRow
import com.mlmvpn.scanner.ui.settings.SettingsSectionHeader
import com.mlmvpn.scanner.utils.LocalPort
import com.mlmvpn.scanner.utils.NetworkSettings
import com.mlmvpn.scanner.utils.SafeStart
import kotlinx.coroutines.launch

@Composable
fun DirectDpiScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { DirectDpiEngine.initPrefs(context) }

    val st by DirectDpiEngine.state.collectAsState()
    val vpnPhase by MyVpnService.connectionPhaseFlow.collectAsState()
    val vpnNode by MyVpnService.connectedNodeIdFlow.collectAsState()

    val isVpnActive = vpnNode == DirectDpiEngine.NODE_ID && vpnPhase == MyVpnService.Phase.CONNECTED
    val isActive = st.running && (st.proxyOnly || isVpnActive)
    var busy by remember { mutableStateOf(false) }
    var pendingXrayCfg by remember { mutableStateOf<String?>(null) }

    val initDnstt = remember { DirectDpiEngine.getDnsttConfig(context) }
    var dnsttDomain by remember { mutableStateOf(initDnstt.first) }
    var dnsttPubkey by remember { mutableStateOf(initDnstt.second) }
    var dnsttDoh by remember { mutableStateOf(initDnstt.third) }

    val ParsehTurquoise = Color(0xFF00D2C6)
    val ParsehGold = Color(0xFFF5AF4B)

    fun launchVpn(cfg: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", cfg)
            putExtra("NODE_ID", DirectDpiEngine.NODE_ID)
            putExtra("MTU_PROFILE", NetworkSettings.Method.V2RAY.id)
            putExtra("PROXY_MODE", false)
            putExtra("LOCAL_PORT", LocalPort.getString(context))
        }
        SafeStart.service(context, intent)
    }

    val vpnPrepare = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            pendingXrayCfg?.let { launchVpn(it) }
        } else {
            DirectDpiEngine.stopProcessOnly()
        }
        pendingXrayCfg = null
        busy = false
    }

    fun toggleConnection() {
        if (st.running || vpnNode == DirectDpiEngine.NODE_ID) {
            DirectDpiEngine.stopProcessOnly()
            if (vpnNode == DirectDpiEngine.NODE_ID) {
                SafeStart.service(context, Intent(context, MyVpnService::class.java).apply { action = "STOP" })
            }
            busy = false
            return
        }
        ScanGuard.run(ScanGuard.Reason.CONNECT_VPN) {
            busy = true
            scope.launch {
                try {
                    if (st.activeCore == DirectDpiEngine.CoreKind.DNSTT) {
                        DirectDpiEngine.setDnsttConfig(context, dnsttDomain, dnsttPubkey, dnsttDoh)
                    }
                    val cfg = DirectDpiEngine.startEngineProcess(context, LocalPort.get(context))
                    if (cfg == null) {
                        // Proxy-Only mode
                        busy = false
                        Toast.makeText(context, "پروکسی محلی روشن شد: 127.0.0.1:${st.activeCore.socksPort}", Toast.LENGTH_LONG).show()
                    } else {
                        val prep = try { VpnService.prepare(context) } catch (_: Exception) { null }
                        if (prep != null) {
                            pendingXrayCfg = cfg
                            vpnPrepare.launch(prep)
                        } else {
                            launchVpn(cfg)
                            busy = false
                        }
                    }
                } catch (e: Exception) {
                    busy = false
                    Toast.makeText(context, e.message ?: "خطا در راه‌اندازی هسته مستقیم", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    IosScreen(
        title = "اتصال مستقیم بی‌سرور و ByeDPI",
        onBack = onBack,
    ) {
        // Hero Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.linearGradient(
                        if (isActive) listOf(Color(0xFF0A4D4A), Color(0xFF07232A))
                        else listOf(Color(0xFF162033), Color(0xFF0B101B)),
                    ),
                )
                .border(
                    width = 1.dp,
                    color = if (isActive) ParsehTurquoise.copy(alpha = 0.7f) else ParsehGold.copy(alpha = 0.35f),
                    shape = RoundedCornerShape(22.dp),
                )
                .clickable(enabled = !busy) { toggleConnection() }
                .padding(20.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(if (isActive) ParsehTurquoise.copy(alpha = 0.22f) else ParsehGold.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (busy) {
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
                            isActive -> "ضد فیلتر مستقیم فعال است"
                            busy -> "در حال آماده‌سازی هسته بومی..."
                            else -> "اتصال مستقیم بدون سرور"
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

        // Telemetry row
        SettingsSectionHeader("وضعیت زنده و آمار عبور")
        SettingsGroup {
            SettingsRow(
                title = "پورت محلی SOCKS5",
                value = "127.0.0.1:${st.activeCore.socksPort}",
                showChevron = false,
            )
            Box(Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(Ios.Separator))
            SettingsRow(
                title = "سایت‌های بازشده / حافظهٔ یادگیری",
                value = "${st.openedSites} بازشده • ${st.learnedCount} در حافظه",
                showChevron = false,
            )
            Box(Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(Ios.Separator))
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text("حالت فقط پروکسی محلی (بدون آیکون VPN)", color = Ios.Label, fontSize = 14.sp)
                    Text("برای استفاده فقط در تلگرام، مرورگر یا اشتراک شبکه", color = Ios.SecondaryLabel, fontSize = 11.sp)
                }
                Switch(
                    checked = st.proxyOnly,
                    onCheckedChange = { DirectDpiEngine.setProxyOnly(context, it) },
                    colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = ParsehTurquoise),
                )
            }
            Box(Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(Ios.Separator))
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text("مسدودسازی QUIC (اجبار به TCP/TLS)", color = Ios.Label, fontSize = 14.sp)
                    Text("ضروری برای باز شدن یوتیوب و اینستاگرام با برش هدر TLS", color = Ios.SecondaryLabel, fontSize = 11.sp)
                }
                Switch(
                    checked = st.quicDrop,
                    onCheckedChange = { DirectDpiEngine.setQuicDrop(context, it) },
                    colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = ParsehTurquoise),
                )
            }
        }

        // Native Core Picker (Shroudly / ByeDPI / DNSTT)
        SettingsSectionHeader("انتخاب موتور بومی ضد DPI")
        SettingsGroup {
            DirectDpiEngine.CoreKind.entries.forEachIndexed { idx, core ->
                val selected = st.activeCore == core
                val available = DirectDpiEngine.isBinaryAvailable(context, core)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { DirectDpiEngine.setCore(context, core) }
                        .padding(horizontal = 16.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        when (core) {
                            DirectDpiEngine.CoreKind.SHROUDLY -> Icons.Default.Bolt
                            DirectDpiEngine.CoreKind.BYEDPI -> Icons.Default.Security
                            DirectDpiEngine.CoreKind.DNSTT -> Icons.Default.Dns
                        },
                        contentDescription = null,
                        tint = if (selected) ParsehTurquoise else Ios.SecondaryLabel,
                        modifier = Modifier.size(21.dp),
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = core.titleFa + if (!available) " (نیاز به بیلد کامل)" else "",
                            color = Ios.Label,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(core.subtitleFa, color = Ios.SecondaryLabel, fontSize = 11.sp, lineHeight = 16.sp)
                    }
                    RadioButton(
                        selected = selected,
                        onClick = { DirectDpiEngine.setCore(context, core) },
                        colors = RadioButtonDefaults.colors(selectedColor = ParsehTurquoise),
                    )
                }
                if (idx < DirectDpiEngine.CoreKind.entries.lastIndex) {
                    Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                }
            }
        }

        // Core-Specific Strategy Configuration
        when (st.activeCore) {
            DirectDpiEngine.CoreKind.SHROUDLY -> {
                SettingsSectionHeader("تکنیک برش بسته (Shroudly)")
                SettingsGroup {
                    DirectDpiEngine.SHROUDLY_TECHNIQUES.forEachIndexed { idx, t ->
                        val sel = st.techniqueId == t.id
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { DirectDpiEngine.setTechnique(context, t.id) }
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(t.titleFa, color = Ios.Label, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                                Text(t.hintFa, color = Ios.SecondaryLabel, fontSize = 11.sp)
                            }
                            RadioButton(
                                selected = sel,
                                onClick = { DirectDpiEngine.setTechnique(context, t.id) },
                                colors = RadioButtonDefaults.colors(selectedColor = ParsehGold),
                            )
                        }
                        if (idx < DirectDpiEngine.SHROUDLY_TECHNIQUES.lastIndex) {
                            Box(Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(Ios.Separator))
                        }
                    }
                    Box(Modifier.fillMaxWidth().padding(start = 16.dp).height(0.5.dp).background(Ios.Separator))
                    SettingsActionRow(
                        label = "پاک‌سازی حافظهٔ روش‌های یادگرفته‌شده",
                        icon = Icons.Default.DeleteOutline,
                        tint = Ios.Destructive,
                        onClick = { DirectDpiEngine.clearLearned(context) },
                    )
                }
            }
            DirectDpiEngine.CoreKind.BYEDPI -> {
                SettingsSectionHeader("پروفایل ByeDPI آزاد")
                SettingsGroup {
                    DirectDpiEngine.BYEDPI_PRESETS.forEachIndexed { idx, p ->
                        val sel = st.byePresetId == p.id
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { DirectDpiEngine.setByePreset(context, p.id) }
                                .padding(horizontal = 16.dp, vertical = 11.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(Icons.Default.Memory, contentDescription = null, tint = ParsehGold, modifier = Modifier.size(19.dp))
                            Spacer(Modifier.width(10.dp))
                            Column(Modifier.weight(1f)) {
                                Text(p.titleFa, color = Ios.Label, fontSize = 14.sp)
                                Text(p.args.joinToString(" "), color = Ios.SecondaryLabel, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                            RadioButton(
                                selected = sel,
                                onClick = { DirectDpiEngine.setByePreset(context, p.id) },
                                colors = RadioButtonDefaults.colors(selectedColor = ParsehGold),
                            )
                        }
                        if (idx < DirectDpiEngine.BYEDPI_PRESETS.lastIndex) {
                            Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                        }
                    }
                }
            }
            DirectDpiEngine.CoreKind.DNSTT -> {
                SettingsSectionHeader("تنظیمات تانل اضطراری DNSTT")
                SettingsGroup {
                    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        BasicTextField(
                            value = dnsttDomain,
                            onValueChange = {
                                dnsttDomain = it
                                DirectDpiEngine.setDnsttConfig(context, it, dnsttPubkey, dnsttDoh)
                            },
                            textStyle = TextStyle(color = Ios.Label, fontSize = 14.sp),
                            cursorBrush = SolidColor(ParsehTurquoise),
                            singleLine = true,
                            decorationBox = { inner ->
                                if (dnsttDomain.isEmpty()) Text("دامنه تانل NS (مثلاً t.example.com)", color = Ios.SecondaryLabel, fontSize = 13.sp)
                                inner()
                            },
                        )
                        Box(Modifier.fillMaxWidth().height(0.5.dp).background(Ios.Separator))
                        BasicTextField(
                            value = dnsttPubkey,
                            onValueChange = {
                                dnsttPubkey = it
                                DirectDpiEngine.setDnsttConfig(context, dnsttDomain, it, dnsttDoh)
                            },
                            textStyle = TextStyle(color = Ios.Label, fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                            cursorBrush = SolidColor(ParsehTurquoise),
                            singleLine = true,
                            decorationBox = { inner ->
                                if (dnsttPubkey.isEmpty()) Text("کلید عمومی ۶۴ کاراکتری سرور (Hex Pubkey)", color = Ios.SecondaryLabel, fontSize = 13.sp)
                                inner()
                            },
                        )
                        Box(Modifier.fillMaxWidth().height(0.5.dp).background(Ios.Separator))
                        BasicTextField(
                            value = dnsttDoh,
                            onValueChange = {
                                dnsttDoh = it
                                DirectDpiEngine.setDnsttConfig(context, dnsttDomain, dnsttPubkey, it)
                            },
                            textStyle = TextStyle(color = Ios.Label, fontSize = 13.sp),
                            cursorBrush = SolidColor(ParsehTurquoise),
                            singleLine = true,
                            decorationBox = { inner ->
                                if (dnsttDoh.isEmpty()) Text("آدرس DoH (مثلاً https://1.1.1.1/dns-query)", color = Ios.SecondaryLabel, fontSize = 13.sp)
                                inner()
                            },
                        )
                    }
                }
            }
        }

        // Live logs
        if (st.logs.isNotEmpty()) {
            SettingsSectionHeader("گزارش زنده موتور")
            SettingsGroup {
                Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    st.logs.take(12).forEach { line ->
                        Text(line, color = Ios.SecondaryLabel, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }

        SettingsFooter("اتصال مستقیم بدون هیچ سرور واسطه‌ای کار می‌کند: آی‌پی شما همان آی‌پی واقعی می‌ماند (سرعت کامل خط و پینگ بدون افزایش)، بنابراین سایت‌هایی را که با فیلتر SNI/DNS بسته شده‌اند باز می‌کند.")
        Spacer(Modifier.height(24.dp))
    }
}
