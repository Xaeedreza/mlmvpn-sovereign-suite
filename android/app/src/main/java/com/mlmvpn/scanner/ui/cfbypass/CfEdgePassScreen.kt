package com.mlmvpn.scanner.ui.cfbypass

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
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mlmvpn.scanner.MyVpnService
import com.mlmvpn.scanner.R
import com.mlmvpn.scanner.data.CloudManager
import com.mlmvpn.scanner.data.ScanGuard
import com.mlmvpn.scanner.engines.cfbypass.CfEdgePassManager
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
fun CfEdgePassScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val cloud = remember { CloudManager(context) }
    val accounts by cloud.accountsFlow.collectAsState()

    val phase by MyVpnService.connectionPhaseFlow.collectAsState()
    val connectedNode by MyVpnService.connectedNodeIdFlow.collectAsState()
    val isOurs = connectedNode == CfEdgePassManager.NODE_ID
    val isActive = isOurs && phase == MyVpnService.Phase.CONNECTED
    val isConnecting = isOurs && phase == MyVpnService.Phase.CONNECTING

    var mode by remember { mutableStateOf(CfEdgePassManager.getMode(context)) }
    var enabledPacks by remember { mutableStateOf(CfEdgePassManager.getEnabledPacks(context)) }
    var selectedApps by remember { mutableStateOf(CfEdgePassManager.getSelectedApps(context)) }
    var customDomains by remember { mutableStateOf(CfEdgePassManager.getCustomDomains(context)) }
    var newDomainInput by remember { mutableStateOf("") }
    var workerUrl by remember { mutableStateOf(CfEdgePassManager.getWorkerUrl(context)) }
    var cleanIp by remember { mutableStateOf(CfEdgePassManager.getCleanIp(context)) }

    var deploying by remember { mutableStateOf(false) }
    var scanningIp by remember { mutableStateOf(false) }
    var buildingCfg by remember { mutableStateOf(false) }
    var pendingConfig by remember { mutableStateOf<String?>(null) }
    var probeInput by remember { mutableStateOf("chatgpt.com") }
    var probing by remember { mutableStateOf(false) }
    var probeResult by remember { mutableStateOf<CfEdgePassManager.ProbeResult?>(null) }

    val ParsehTurquoise = Color(0xFF00D2C6)
    val ParsehGold = Color(0xFFF5AF4B)

    fun startService(cfg: String) {
        val intent = Intent(context, MyVpnService::class.java).apply {
            putExtra("NODE_URI", cfg)
            putExtra("MTU_PROFILE", NetworkSettings.Method.ANTI_SANCTION.id)
            putExtra("NODE_ID", CfEdgePassManager.NODE_ID)
            putExtra("PROXY_MODE", NetworkSettings.proxyMode(context))
            putExtra("LOCAL_PORT", LocalPort.getString(context))
        }
        SafeStart.service(context, intent)
    }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            pendingConfig?.let { startService(it) }
        }
        pendingConfig = null
    }

    LaunchedEffect(phase) {
        if (phase == MyVpnService.Phase.CONNECTED || phase == MyVpnService.Phase.FAILED) {
            pendingConfig = null
            buildingCfg = false
        }
    }

    fun toggleShield() {
        if (isActive || isConnecting) {
            val stop = Intent(context, MyVpnService::class.java).apply { action = "STOP" }
            SafeStart.service(context, stop)
            return
        }
        ScanGuard.run(ScanGuard.Reason.CONNECT_VPN) {
            buildingCfg = true
            scope.launch {
                val cfg = CfEdgePassManager.buildSplitTunnelConfig(context, LocalPort.get(context))
                cleanIp = CfEdgePassManager.getCleanIp(context)
                if (cfg == null) {
                    buildingCfg = false
                    Toast.makeText(
                        context,
                        if (mode == CfEdgePassManager.BypassMode.WORKER_STRICT)
                            "در حالت «فقط ورکر شخصی»، ابتدا ورکر را نصب یا آدرسش را وارد کنید"
                        else
                            "حداقل یک بستهٔ دامنه یا برنامه را فعال کنید",
                        Toast.LENGTH_LONG,
                    ).show()
                    return@launch
                }
                pendingConfig = cfg
                val prep = try { VpnService.prepare(context) } catch (_: Exception) { null }
                if (prep != null) vpnPrepareLauncher.launch(prep)
                else {
                    startService(cfg)
                    pendingConfig = null
                }
                buildingCfg = false
            }
        }
    }

    IosScreen(
        title = stringResource(R.string.cf_bypass_title),
        onBack = onBack,
    ) {
        // Parseh Turquoise-Gold Hero Shield Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.linearGradient(
                        if (isActive) {
                            listOf(Color(0xFF0A4D4A), Color(0xFF072B2E))
                        } else {
                            listOf(Color(0xFF132238), Color(0xFF0B1320))
                        },
                    ),
                )
                .border(
                    width = 1.dp,
                    color = if (isActive) ParsehTurquoise.copy(alpha = 0.65f) else ParsehGold.copy(alpha = 0.35f),
                    shape = RoundedCornerShape(22.dp),
                )
                .clickable { toggleShield() }
                .padding(20.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(
                            if (isActive) ParsehTurquoise.copy(alpha = 0.22f)
                            else ParsehGold.copy(alpha = 0.18f)
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    if (isConnecting || buildingCfg) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(26.dp),
                            color = ParsehTurquoise,
                            strokeWidth = 2.5.dp,
                        )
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
                            isActive -> "سپر هوشمند پرسه فعال است"
                            isConnecting || buildingCfg -> "در حال یافتن سریع‌ترین مسیر تمیز..."
                            else -> "روشن کردن سپر بدون فیلترشکن"
                        },
                        color = Color.White,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(Modifier.height(4.dp))
                    val totalDomains = CfEdgePassManager.getAllEffectiveDomains(context).size
                    val totalApps = selectedApps.size
                    Text(
                        text = "$totalDomains دامنه و $totalApps برنامه تحت پوشش (${mode.titleFa}) • بانک‌ها و ترافیک داخلی کاملاً مستقیم.",
                        color = Color.White.copy(alpha = 0.78f),
                        fontSize = 12.sp,
                        lineHeight = 18.sp,
                    )
                }
            }
        }

        // Operating Mode Selector
        SettingsSectionHeader("حالت عملکرد سپر پرسه")
        SettingsGroup {
            CfEdgePassManager.BypassMode.entries.forEachIndexed { idx, m ->
                val selected = mode == m
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            mode = m
                            CfEdgePassManager.setMode(context, m)
                        }
                        .padding(horizontal = 16.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Default.AutoAwesome,
                        contentDescription = null,
                        tint = if (selected) ParsehTurquoise else Ios.SecondaryLabel,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(m.titleFa, color = Ios.Label, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text(m.descFa, color = Ios.SecondaryLabel, fontSize = 11.sp, lineHeight = 16.sp)
                    }
                    RadioButton(
                        selected = selected,
                        onClick = {
                            mode = m
                            CfEdgePassManager.setMode(context, m)
                        },
                        colors = RadioButtonDefaults.colors(selectedColor = ParsehTurquoise),
                    )
                }
                if (idx < CfEdgePassManager.BypassMode.entries.lastIndex) {
                    Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                }
            }
        }

        // Preset domain packs
        SettingsSectionHeader(stringResource(R.string.cf_bypass_packs_title))
        SettingsGroup {
            CfEdgePassManager.PRESET_PACKS.forEachIndexed { idx, pack ->
                val checked = pack.id in enabledPacks
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            CfEdgePassManager.togglePack(context, pack.id, !checked)
                            enabledPacks = CfEdgePassManager.getEnabledPacks(context)
                        }
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        Icons.Default.FlashOn,
                        contentDescription = null,
                        tint = ParsehGold,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(pack.titleFa, color = Ios.Label, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                        Text("${pack.domains.size} دامنه کلیدی", color = Ios.SecondaryLabel, fontSize = 12.sp)
                    }
                    Switch(
                        checked = checked,
                        onCheckedChange = {
                            CfEdgePassManager.togglePack(context, pack.id, it)
                            enabledPacks = CfEdgePassManager.getEnabledPacks(context)
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = ParsehTurquoise,
                        ),
                    )
                }
                if (idx < CfEdgePassManager.PRESET_PACKS.lastIndex) {
                    Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                }
            }
        }

        // Per-App Split Tunneling Selector
        SettingsSectionHeader("برنامه‌های انتخابی (عبور هوشمند اپلیکیشن)")
        SettingsGroup {
            CfEdgePassManager.QUICK_APPS.forEachIndexed { idx, (pkg, title) ->
                val checked = pkg in selectedApps
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            CfEdgePassManager.toggleApp(context, pkg, !checked)
                            selectedApps = CfEdgePassManager.getSelectedApps(context)
                        }
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Default.Apps, contentDescription = null, tint = ParsehTurquoise, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(title, color = Ios.Label, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        Text(pkg, color = Ios.SecondaryLabel, fontSize = 11.sp)
                    }
                    Switch(
                        checked = checked,
                        onCheckedChange = {
                            CfEdgePassManager.toggleApp(context, pkg, it)
                            selectedApps = CfEdgePassManager.getSelectedApps(context)
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = ParsehTurquoise,
                        ),
                    )
                }
                if (idx < CfEdgePassManager.QUICK_APPS.lastIndex) {
                    Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                }
            }
        }

        // Custom domains
        SettingsSectionHeader("دامنه‌های اختصاصی شما")
        SettingsGroup {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Default.Language, contentDescription = null, tint = ParsehTurquoise, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                BasicTextField(
                    value = newDomainInput,
                    onValueChange = { newDomainInput = it },
                    textStyle = TextStyle(color = Ios.Label, fontSize = 15.sp),
                    cursorBrush = SolidColor(ParsehTurquoise),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    decorationBox = { inner ->
                        if (newDomainInput.isEmpty()) {
                            Text(stringResource(R.string.cf_bypass_domains_hint), color = Ios.SecondaryLabel, fontSize = 14.sp)
                        }
                        inner()
                    },
                )
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(ParsehTurquoise)
                        .clickable {
                            if (CfEdgePassManager.addCustomDomain(context, newDomainInput)) {
                                newDomainInput = ""
                                customDomains = CfEdgePassManager.getCustomDomains(context)
                            } else {
                                Toast.makeText(context, "دامنه معتبر وارد کنید", Toast.LENGTH_SHORT).show()
                            }
                        }
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Icon(Icons.Default.Add, contentDescription = null, tint = Color(0xFF061018), modifier = Modifier.size(18.dp))
                }
            }
            for (dom in customDomains) {
                Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Default.Check, contentDescription = null, tint = Ios.Green, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(dom, color = Ios.Label, fontSize = 15.sp, modifier = Modifier.weight(1f))
                    Icon(
                        Icons.Default.DeleteOutline,
                        contentDescription = null,
                        tint = Ios.Destructive,
                        modifier = Modifier
                            .size(20.dp)
                            .clickable {
                                CfEdgePassManager.removeCustomDomain(context, dom)
                                customDomains = CfEdgePassManager.getCustomDomains(context)
                            },
                    )
                }
            }
        }

        // Cloudflare Worker config & auto Clean-IP scanner
        SettingsSectionHeader("ورکر سپر کلودفلر و اسکنر خودکار آی‌پی تمیز")
        SettingsGroup {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Default.Cloud, contentDescription = null, tint = ParsehGold, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                BasicTextField(
                    value = workerUrl,
                    onValueChange = {
                        workerUrl = it
                        CfEdgePassManager.setWorkerUrl(context, it)
                    },
                    textStyle = TextStyle(color = Ios.Label, fontSize = 14.sp),
                    cursorBrush = SolidColor(ParsehGold),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    decorationBox = { inner ->
                        if (workerUrl.isEmpty()) Text("https://parseh-edge-pass.xxx.workers.dev (اختیاری)", color = Ios.SecondaryLabel, fontSize = 13.sp)
                        inner()
                    },
                )
            }
            Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Default.Public, contentDescription = null, tint = ParsehTurquoise, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                BasicTextField(
                    value = cleanIp,
                    onValueChange = {
                        cleanIp = it
                        CfEdgePassManager.setCleanIp(context, it)
                    },
                    textStyle = TextStyle(color = Ios.Label, fontSize = 14.sp),
                    cursorBrush = SolidColor(ParsehTurquoise),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    decorationBox = { inner ->
                        if (cleanIp.isEmpty()) Text("آی‌پی تمیز کلودفلر (اسکن خودکار در زمان اتصال)", color = Ios.SecondaryLabel, fontSize = 13.sp)
                        inner()
                    },
                )
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(ParsehTurquoise.copy(alpha = 0.22f))
                        .clickable(enabled = !scanningIp) {
                            scanningIp = true
                            scope.launch {
                                val (best, ms) = CfEdgePassManager.scanBestCleanIp()
                                cleanIp = best
                                CfEdgePassManager.setCleanIp(context, best)
                                scanningIp = false
                                Toast.makeText(context, "بهترین IP تمیز: $best (${ms}ms)", Toast.LENGTH_SHORT).show()
                            }
                        }
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Radar, contentDescription = null, tint = ParsehTurquoise, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(if (scanningIp) "..." else "اسکن IP", color = Color.White, fontSize = 12.sp)
                    }
                }
            }
            Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
            SettingsActionRow(
                label = stringResource(R.string.cf_bypass_deploy_worker),
                icon = Icons.Default.Shield,
                tint = ParsehGold,
                busy = deploying,
                onClick = {
                    val acct = accounts.firstOrNull()
                    if (acct == null) {
                        Toast.makeText(context, "برای نصب ورکر اختصاصی، در بخش کلود یک حساب کلودفلر اضافه کنید (در حالت هوشمند، بدون ورکر هم کار می‌کند)", Toast.LENGTH_LONG).show()
                        return@SettingsActionRow
                    }
                    deploying = true
                    scope.launch {
                        val (ok, res) = CfEdgePassManager.deployEdgePassWorker(context, acct)
                        deploying = false
                        if (ok) {
                            workerUrl = res
                            cleanIp = CfEdgePassManager.getCleanIp(context)
                            Toast.makeText(context, "ورکر سپر پرسه نصب شد: $res", Toast.LENGTH_LONG).show()
                        } else {
                            Toast.makeText(context, "خطا در نصب ورکر: $res", Toast.LENGTH_LONG).show()
                        }
                    }
                },
            )
        }

        // Live probe
        SettingsSectionHeader(stringResource(R.string.cf_bypass_probe))
        SettingsGroup {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Default.Speed, contentDescription = null, tint = Ios.Green, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                BasicTextField(
                    value = probeInput,
                    onValueChange = { probeInput = it },
                    textStyle = TextStyle(color = Ios.Label, fontSize = 14.sp),
                    cursorBrush = SolidColor(Ios.Green),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(Ios.Green.copy(alpha = 0.25f))
                        .clickable(enabled = !probing) {
                            probing = true
                            scope.launch {
                                probeResult = CfEdgePassManager.probeDomain(context, probeInput)
                                probing = false
                            }
                        }
                        .padding(horizontal = 14.dp, vertical = 6.dp),
                ) {
                    Text(if (probing) "..." else "تست", color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
            }
            probeResult?.let { r ->
                Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                SettingsRow(title = "مسیر مستقیم", value = "${r.directStatus} (${r.directMs}ms)", showChevron = false)
                Box(Modifier.fillMaxWidth().padding(start = 48.dp).height(0.5.dp).background(Ios.Separator))
                SettingsRow(title = "مسیر سپر پرسه", value = "${r.edgeStatus} (${r.edgeMs}ms)", showChevron = false)
            }
        }

        SettingsFooter("سپر پرسه بدون نیاز به روشن کردن وی‌پی‌ان سراسری، فقط سایت‌ها یا برنامه‌های انتخابی شما را از فیلتر و تحریم رد می‌کند و ترافیک بانکی و داخلی را کاملاً دست‌نخورده نگه می‌دارد.")
        Spacer(Modifier.height(24.dp))
    }
}
