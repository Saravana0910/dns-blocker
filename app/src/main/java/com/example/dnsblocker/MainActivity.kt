package com.example.dnsblocker

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val MatteBg = Color(0xFF0A0C0F)
private val MatteSurface = Color(0xFF12161C)
private val MatteSurfaceRaised = Color(0xFF181E26)
private val SubtleGlossBorder = Color(0x26FFFFFF)
private val EmeraldActive = Color(0xFF22C55E)
private val CrimsonBlocked = Color(0xFFEF4444)
private val SkyCached = Color(0xFF38BDF8)
private val AmberWarn = Color(0xFFF59E0B)
private val TextPrimary = Color(0xFFF3F4F6)
private val TextSecondary = Color(0xFF9CA3AF)

private val NullDnsDarkScheme = darkColorScheme(
    primary = EmeraldActive,
    onPrimary = Color(0xFF04140A),
    secondary = SkyCached,
    background = MatteBg,
    onBackground = TextPrimary,
    surface = MatteSurface,
    onSurface = TextPrimary,
    surfaceVariant = MatteSurfaceRaised,
    onSurfaceVariant = TextSecondary,
    error = CrimsonBlocked,
    outline = SubtleGlossBorder
)

private data class InstalledAppItem(
    val packageName: String,
    val label: String
)

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        AppContainer.ensureInitialized(this)

        lifecycleScope.launch {
            AppContainer.ensureBlocklistLoaded(applicationContext)
        }

        setContent {
            MaterialTheme(colorScheme = NullDnsDarkScheme) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MatteBg
                ) {
                    DnsBlockerRoot()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DnsBlockerRoot() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val stats by AppContainer.statistics.state.collectAsStateWithLifecycle()
    val config by AppContainer.preferencesRepository.configFlow.collectAsStateWithLifecycle(
        initialValue = VpnConfig()
    )

    var selectedTab by remember { mutableIntStateOf(0) }
    var permissionMessage by remember { mutableStateOf<String?>(null) }

    val startVpnService: () -> Unit = remember(context) {
        {
            val intent = Intent(context, AdBlockVpnService::class.java).apply {
                action = AdBlockVpnService.ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }
    }

    val stopVpnService: () -> Unit = remember(context) {
        {
            val intent = Intent(context, AdBlockVpnService::class.java).apply {
                action = AdBlockVpnService.ACTION_STOP
            }
            context.startService(intent)
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            permissionMessage = null
            startVpnService()
        } else {
            permissionMessage = "VPN authorization was denied. Tap Start to try again."
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) {
        // Proceed with VPN authorization regardless of notification permission grant
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnService()
        }
    }

    val requestStartProtection: () -> Unit = {
        permissionMessage = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                startVpnService()
            }
        }
    }

    val statusLabel = when (stats.status) {
        VpnStatus.ACTIVE -> "ACTIVE"
        VpnStatus.STARTING -> "STARTING"
        VpnStatus.ERROR -> "ERROR"
        VpnStatus.STOPPED -> "STOPPED"
    }
    val statusColor = when (stats.status) {
        VpnStatus.ACTIVE -> EmeraldActive
        VpnStatus.STARTING -> SkyCached
        VpnStatus.ERROR -> CrimsonBlocked
        VpnStatus.STOPPED -> TextSecondary
    }

    Scaffold(
        containerColor = MatteBg,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MatteBg,
                    titleContentColor = TextPrimary
                ),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            painter = painterResource(R.drawable.ic_shield_stat),
                            contentDescription = null,
                            tint = statusColor,
                            modifier = Modifier.size(22.dp)
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = "NullDNS Guard",
                            fontSize = 18.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                },
                actions = {
                    Box(
                        modifier = Modifier
                            .padding(end = 16.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(statusColor.copy(alpha = 0.14f))
                            .padding(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = statusLabel,
                            color = statusColor,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.8.sp
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(
                containerColor = MatteSurface,
                tonalElevation = 0.dp
            ) {
                val navColors = NavigationBarItemDefaults.colors(
                    selectedIconColor = EmeraldActive,
                    selectedTextColor = TextPrimary,
                    indicatorColor = EmeraldActive.copy(alpha = 0.14f),
                    unselectedIconColor = TextSecondary,
                    unselectedTextColor = TextSecondary
                )
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = {
                        Icon(
                            painter = painterResource(R.drawable.ic_shield),
                            contentDescription = "Dashboard",
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    label = { Text("Shield", fontSize = 11.sp) },
                    colors = navColors
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = {
                        Icon(
                            painter = painterResource(R.drawable.ic_activity),
                            contentDescription = "Activity",
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    label = { Text("Activity", fontSize = 11.sp) },
                    colors = navColors
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = {
                        Icon(
                            painter = painterResource(R.drawable.ic_settings),
                            contentDescription = "Settings",
                            modifier = Modifier.size(20.dp)
                        )
                    },
                    label = { Text("Settings", fontSize = 11.sp) },
                    colors = navColors
                )
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (selectedTab) {
                0 -> DashboardScreen(
                    stats = stats,
                    config = config,
                    permissionMessage = permissionMessage,
                    onToggleVpn = {
                        if (stats.status == VpnStatus.ACTIVE || stats.status == VpnStatus.STARTING) {
                            stopVpnService()
                        } else {
                            requestStartProtection()
                        }
                    },
                    onSelectUpstream = { server ->
                        scope.launch {
                            AppContainer.preferencesRepository.setUpstreamServer(server)
                            AppContainer.statistics.setUpstreamServer(server)
                        }
                    },
                    onViewActivity = { selectedTab = 1 }
                )

                1 -> ActivityLogScreen(
                    entries = stats.recentEntries,
                    onClear = { AppContainer.statistics.clearLogs() }
                )

                2 -> SettingsScreen(
                    config = config,
                    blocklistStats = stats.blocklistStats,
                    onUpstreamChange = { server ->
                        scope.launch {
                            AppContainer.preferencesRepository.setUpstreamServer(server)
                            AppContainer.statistics.setUpstreamServer(server)
                        }
                    },
                    onPolicyChange = { policy ->
                        scope.launch {
                            AppContainer.preferencesRepository.setBlockingPolicy(policy)
                        }
                    },
                    onTtlChange = { ttl ->
                        scope.launch {
                            AppContainer.preferencesRepository.setSinkholeTtl(ttl)
                        }
                    },
                    onMtuChange = { mtu ->
                        scope.launch {
                            AppContainer.preferencesRepository.setMtu(mtu)
                        }
                    },
                    onIpv6Toggle = { enabled ->
                        scope.launch {
                            AppContainer.preferencesRepository.setEnableIpv6(enabled)
                        }
                    },
                    onCacheToggle = { enabled ->
                        scope.launch {
                            AppContainer.preferencesRepository.setEnableResponseCache(enabled)
                        }
                    },
                    onAddAllowRule = { raw ->
                        val ok = AppContainer.preferencesRepository.addUserAllowDomain(raw)
                        if (ok) {
                            val updated = AppContainer.preferencesRepository.getConfig()
                            val bStats = AppContainer.blocklistManager.updateUserRules(
                                updated.userAllowlist,
                                updated.userBlocklist
                            )
                            AppContainer.statistics.setBlocklistStats(bStats)
                        }
                        ok
                    },
                    onRemoveAllowRule = { domain ->
                        scope.launch {
                            AppContainer.preferencesRepository.removeUserAllowDomain(domain)
                            val updated = AppContainer.preferencesRepository.getConfig()
                            val bStats = AppContainer.blocklistManager.updateUserRules(
                                updated.userAllowlist,
                                updated.userBlocklist
                            )
                            AppContainer.statistics.setBlocklistStats(bStats)
                        }
                    },
                    onAddBlockRule = { raw ->
                        val ok = AppContainer.preferencesRepository.addUserBlockDomain(raw)
                        if (ok) {
                            val updated = AppContainer.preferencesRepository.getConfig()
                            val bStats = AppContainer.blocklistManager.updateUserRules(
                                updated.userAllowlist,
                                updated.userBlocklist
                            )
                            AppContainer.statistics.setBlocklistStats(bStats)
                        }
                        ok
                    },
                    onRemoveBlockRule = { domain ->
                        scope.launch {
                            AppContainer.preferencesRepository.removeUserBlockDomain(domain)
                            val updated = AppContainer.preferencesRepository.getConfig()
                            val bStats = AppContainer.blocklistManager.updateUserRules(
                                updated.userAllowlist,
                                updated.userBlocklist
                            )
                            AppContainer.statistics.setBlocklistStats(bStats)
                        }
                    },
                    onSaveExcludedApps = { pkgs ->
                        scope.launch {
                            AppContainer.preferencesRepository.setExcludedPackages(pkgs)
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun DashboardScreen(
    stats: DnsStatsSnapshot,
    config: VpnConfig,
    permissionMessage: String?,
    onToggleVpn: () -> Unit,
    onSelectUpstream: (UpstreamServer) -> Unit,
    onViewActivity: () -> Unit
) {
    val isActive = stats.status == VpnStatus.ACTIVE
    val isBusy = stats.status == VpnStatus.STARTING
    val scroll = rememberScrollState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        val bannerError = permissionMessage ?: stats.lastError
        if (bannerError != null) {
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 12.dp),
                colors = CardDefaults.cardColors(containerColor = CrimsonBlocked.copy(alpha = 0.14f)),
                border = BorderStroke(1.dp, CrimsonBlocked.copy(alpha = 0.5f)),
                shape = RoundedCornerShape(14.dp)
            ) {
                Text(
                    text = bannerError,
                    color = Color(0xFFFCA5A5),
                    fontSize = 12.sp,
                    modifier = Modifier.padding(12.dp)
                )
            }
        }

        // Large minimalist Start / Stop button card
        val ringBrush = Brush.verticalGradient(
            if (isActive) {
                listOf(Color(0xFF193625), Color(0xFF0E1D15))
            } else {
                listOf(Color(0xFF1C212A), Color(0xFF12161C))
            }
        )
        Box(
            modifier = Modifier
                .padding(top = 8.dp, bottom = 14.dp)
                .size(164.dp)
                .clip(CircleShape)
                .background(ringBrush)
                .clickable(enabled = !isBusy, onClick = onToggleVpn),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                modifier = Modifier.size(138.dp),
                shape = CircleShape,
                color = if (isActive) EmeraldActive.copy(alpha = 0.16f) else MatteSurfaceRaised,
                border = BorderStroke(
                    width = 1.5.dp,
                    color = if (isActive) EmeraldActive else SubtleGlossBorder
                )
            ) {
                Column(
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_power),
                        contentDescription = if (isActive) "Stop protection" else "Start protection",
                        tint = if (isActive) EmeraldActive else TextPrimary,
                        modifier = Modifier.size(34.dp)
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = when {
                            isBusy -> "STARTING…"
                            isActive -> "STOP"
                            else -> "START"
                        },
                        color = if (isActive) EmeraldActive else TextPrimary,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        letterSpacing = 1.2.sp
                    )
                }
            }
        }

        Text(
            text = when {
                isActive -> "DNS Tunnel Active • ${VpnConfiguration.DNS_SERVER_V4}"
                isBusy -> "Configuring narrow DNS route…"
                else -> "Tap to filter DNS traffic locally"
            },
            color = if (isActive) EmeraldActive else TextSecondary,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "Only DNS packets enter TUN • Non-DNS traffic bypasses userspace",
            color = TextSecondary,
            fontSize = 11.sp
        )

        Spacer(modifier = Modifier.height(16.dp))

        // Upstream resolver quick picker
        GlossCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = "Upstream DNS (UDP 53)",
                color = TextSecondary,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.6.sp
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                UpstreamServer.entries.forEach { server ->
                    val selected = config.upstreamServer == server
                    FilterChip(
                        selected = selected,
                        onClick = { onSelectUpstream(server) },
                        label = {
                            Text(
                                text = "${server.displayName}\n${server.ipv4Address}",
                                fontSize = 11.sp,
                                lineHeight = 14.sp
                            )
                        },
                        modifier = Modifier.weight(1f),
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = EmeraldActive.copy(alpha = 0.16f),
                            selectedLabelColor = EmeraldActive,
                            labelColor = TextSecondary
                        ),
                        border = FilterChipDefaults.filterChipBorder(
                            enabled = true,
                            selected = selected,
                            borderColor = SubtleGlossBorder,
                            selectedBorderColor = EmeraldActive.copy(alpha = 0.65f)
                        )
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        // 2x2 Metrics Grid
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            MetricTile(
                title = "CHECKED",
                value = stats.totalQueries.toString(),
                accent = TextPrimary,
                modifier = Modifier.weight(1f)
            )
            MetricTile(
                title = "BLOCKED",
                value = stats.blockedQueries.toString(),
                accent = CrimsonBlocked,
                modifier = Modifier.weight(1f)
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            MetricTile(
                title = "ALLOWED",
                value = stats.allowedQueries.toString(),
                accent = EmeraldActive,
                modifier = Modifier.weight(1f)
            )
            MetricTile(
                title = "BLOCK RATE",
                value = String.format(Locale.US, "%.1f%%", stats.blockingPercentage),
                accent = SkyCached,
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        // Compact secondary counters
        GlossCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                MiniCounter("Cache Hits", stats.cachedQueries.toString(), SkyCached)
                MiniCounter("Failures", stats.upstreamFailures.toString(), AmberWarn)
                MiniCounter("Timeouts", stats.timeouts.toString(), CrimsonBlocked)
                MiniCounter(
                    "Rules",
                    (stats.blocklistStats.bundledBlockCount + stats.blocklistStats.userBlockCount).toString(),
                    TextPrimary
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            val kb = stats.blocklistStats.estimatedMemoryBytes / 1024L
            Text(
                text = "Blocklist table RAM: ~${kb} KB • Load: ${stats.blocklistStats.loadTimeMs} ms • " +
                    if (config.enableIpv6) "IPv4+IPv6 mode" else "IPv4 mode (IPv6 DNS may bypass)",
                color = TextSecondary,
                fontSize = 11.sp
            )
        }

        Spacer(modifier = Modifier.height(12.dp))

        // Preview of latest 3 queries
        GlossCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Recent DNS Activity",
                    color = TextPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                TextButton(
                    onClick = onViewActivity,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text("View all (${stats.recentEntries.size}/50)", fontSize = 11.sp)
                }
            }
            if (stats.recentEntries.isEmpty()) {
                Text(
                    text = "No DNS queries captured yet.",
                    color = TextSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(vertical = 8.dp)
                )
            } else {
                val previewCount = minOf(3, stats.recentEntries.size)
                for (i in 0 until previewCount) {
                    if (i > 0) HorizontalDivider(color = SubtleGlossBorder, thickness = 0.5.dp)
                    DnsLogRow(stats.recentEntries[i])
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        // Transparent bypass disclaimer
        GlossCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = "Coverage Note",
                color = AmberWarn,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Strict Private DNS (DoT), browser DoH, and apps with built-in resolvers bypass local DNS filtering. " +
                    "TCP 853 probes sent to ${VpnConfiguration.DNS_SERVER_V4} receive RST|ACK to avoid Automatic-mode stalls.",
                color = TextSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
        }
        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun ActivityLogScreen(
    entries: List<DnsLogEntry>,
    onClear: () -> Unit
) {
    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text(
                    text = "Recent Queries (${entries.size}/${VpnConfiguration.MAX_LOG_ENTRIES})",
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "In-memory ring buffer only • Never stored to disk",
                    color = TextSecondary,
                    fontSize = 11.sp
                )
            }
            OutlinedButton(
                onClick = onClear,
                enabled = entries.isNotEmpty(),
                border = BorderStroke(1.dp, SubtleGlossBorder),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_trash),
                    contentDescription = "Clear",
                    modifier = Modifier.size(15.dp),
                    tint = if (entries.isNotEmpty()) TextPrimary else TextSecondary
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Clear", fontSize = 12.sp)
            }
        }
        HorizontalDivider(color = SubtleGlossBorder, thickness = 0.5.dp)

        if (entries.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "No recent DNS activity.",
                    color = TextSecondary,
                    fontSize = 13.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp)
            ) {
                items(items = entries, key = { it.id }) { entry ->
                    DnsLogRow(entry)
                    HorizontalDivider(color = SubtleGlossBorder, thickness = 0.5.dp)
                }
            }
        }
    }
}

@Composable
private fun DnsLogRow(entry: DnsLogEntry) {
    val badgeColor = when (entry.action) {
        DnsAction.BLOCKED -> CrimsonBlocked
        DnsAction.ALLOWED -> EmeraldActive
        DnsAction.CACHED -> SkyCached
        DnsAction.FAILED, DnsAction.TIMEOUT -> AmberWarn
    }
    val formatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }
    val timeText = remember(entry.timestampMs) { formatter.format(Date(entry.timestampMs)) }
    val latencyText = remember(entry.latencyMicros) {
        if (entry.latencyMicros < 1000L) "${entry.latencyMicros} µs"
        else String.format(Locale.US, "%.1f ms", entry.latencyMicros / 1000.0)
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(badgeColor)
        )
        Spacer(modifier = Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = entry.domain.ifEmpty { "<empty>" },
                color = TextPrimary,
                fontSize = 13.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "${entry.queryTypeName} • $timeText • $latencyText",
                color = TextSecondary,
                fontSize = 11.sp
            )
        }
        Spacer(modifier = Modifier.width(8.dp))
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(6.dp))
                .background(badgeColor.copy(alpha = 0.14f))
                .padding(horizontal = 7.dp, vertical = 2.dp)
        ) {
            Text(
                text = entry.action.name,
                color = badgeColor,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
private fun SettingsScreen(
    config: VpnConfig,
    blocklistStats: BlocklistStats,
    onUpstreamChange: (UpstreamServer) -> Unit,
    onPolicyChange: (BlockingPolicy) -> Unit,
    onTtlChange: (Int) -> Unit,
    onMtuChange: (Int) -> Unit,
    onIpv6Toggle: (Boolean) -> Unit,
    onCacheToggle: (Boolean) -> Unit,
    onAddAllowRule: suspend (String) -> Boolean,
    onRemoveAllowRule: (String) -> Unit,
    onAddBlockRule: suspend (String) -> Boolean,
    onRemoveBlockRule: (String) -> Unit,
    onSaveExcludedApps: (Set<String>) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val scroll = rememberScrollState()

    var showRulesDialog by remember { mutableStateOf(false) }
    var showExclusionsDialog by remember { mutableStateOf(false) }
    var rulesModeAllow by remember { mutableStateOf(true) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scroll)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        GlossCard(modifier = Modifier.fillMaxWidth()) {
            SectionTitle("Upstream DNS Resolver")
            Text(
                text = "Uses plaintext UDP port 53 over a protected socket bound to your active non-VPN network. Queries are never silently sent to an unconfigured fallback resolver.",
                color = TextSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                UpstreamServer.entries.forEach { server ->
                    val selected = config.upstreamServer == server
                    FilterChip(
                        selected = selected,
                        onClick = { onUpstreamChange(server) },
                        label = { Text(server.displayName, fontSize = 12.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = EmeraldActive.copy(alpha = 0.16f),
                            selectedLabelColor = EmeraldActive
                        )
                    )
                }
            }
        }

        GlossCard(modifier = Modifier.fillMaxWidth()) {
            SectionTitle("Blocking Policy & Sinkhole TTL")
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                BlockingPolicy.entries.forEach { policy ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onPolicyChange(policy) }
                            .padding(vertical = 6.dp, horizontal = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .clip(CircleShape)
                                .background(
                                    if (config.blockingPolicy == policy) EmeraldActive
                                    else MatteSurfaceRaised
                                )
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(policy.displayName, color = TextPrimary, fontSize = 13.sp)
                    }
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text("Sinkhole / Negative Cache TTL", color = TextSecondary, fontSize = 11.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(60, 120, 300).forEach { sec ->
                    FilterChip(
                        selected = config.sinkholeTtlSeconds == sec,
                        onClick = { onTtlChange(sec) },
                        label = { Text("${sec}s", fontSize = 12.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = EmeraldActive.copy(alpha = 0.16f),
                            selectedLabelColor = EmeraldActive
                        )
                    )
                }
            }
        }

        GlossCard(modifier = Modifier.fillMaxWidth()) {
            SectionTitle("Performance & Transport")
            SettingSwitchRow(
                title = "Local Response Cache (512 entries)",
                subtitle = "Serves repeated allowed queries locally in sub-millisecond time (~128 KB RAM cap). Cleared on network switch.",
                checked = config.enableResponseCache,
                onCheckedChange = onCacheToggle
            )
            HorizontalDivider(color = SubtleGlossBorder, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 6.dp))
            SettingSwitchRow(
                title = "IPv6 DNS Interception (Opt-in)",
                subtitle = "Adds ULA fd00:111:222::2/128 route. When OFF, dual-stack IPv6 networks may bypass filtering via IPv6 DNS servers.",
                checked = config.enableIpv6,
                onCheckedChange = onIpv6Toggle
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text("TUN MTU", color = TextSecondary, fontSize = 11.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(1280, 1400, 1500).forEach { mtuVal ->
                    FilterChip(
                        selected = config.mtu == mtuVal,
                        onClick = { onMtuChange(mtuVal) },
                        label = { Text("$mtuVal", fontSize = 12.sp) },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = EmeraldActive.copy(alpha = 0.16f),
                            selectedLabelColor = EmeraldActive
                        )
                    )
                }
            }
        }

        GlossCard(modifier = Modifier.fillMaxWidth()) {
            SectionTitle("Blocklist & Custom Rules")
            Text(
                text = "Bundled (read-only): ${blocklistStats.bundledBlockCount} blocked • ${blocklistStats.bundledAllowCount} allowed\n" +
                    "User overrides: ${config.userBlocklist.size} blocked • ${config.userAllowlist.size} allowed\n" +
                    "Precedence: User Allow > User Block > Bundled Allow > Bundled Block > Upstream",
                color = TextSecondary,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        rulesModeAllow = true
                        showRulesDialog = true
                    },
                    modifier = Modifier.weight(1f),
                    border = BorderStroke(1.dp, SubtleGlossBorder)
                ) {
                    Text("User Allowlist", fontSize = 12.sp)
                }
                OutlinedButton(
                    onClick = {
                        rulesModeAllow = false
                        showRulesDialog = true
                    },
                    modifier = Modifier.weight(1f),
                    border = BorderStroke(1.dp, SubtleGlossBorder)
                ) {
                    Text("User Blocklist", fontSize = 12.sp)
                }
            }
        }

        GlossCard(modifier = Modifier.fillMaxWidth()) {
            SectionTitle("Trusted App Exclusions (${config.excludedPackages.size})")
            Text(
                text = "Warning: addDisallowedApplication() excludes the ENTIRE application from the VPN, not just its DNS queries. Excluded apps bypass all filtering.",
                color = AmberWarn,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = { showExclusionsDialog = true },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MatteSurfaceRaised,
                    contentColor = TextPrimary
                ),
                border = BorderStroke(1.dp, SubtleGlossBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Select Excluded Apps", fontSize = 12.sp)
            }
        }

        GlossCard(modifier = Modifier.fillMaxWidth()) {
            SectionTitle("Known MVP Limitations")
            Text(
                text = "• Strict Private DNS (DoT port 853 to provider IP) bypasses the narrow DNS route.\n" +
                    "• DNS-over-HTTPS (DoH) and hardcoded app resolvers bypass UDP 53 filtering.\n" +
                    "• TCP DNS port 53 fallback is rejected with RST|ACK in MVP; EDNS0 replies are clamped to 1232 B to minimize truncation.\n" +
                    "• Uncached allowed queries require a live network round-trip; only blocked & cached queries complete locally near 0 ms.",
                color = TextSecondary,
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
        }
        Spacer(modifier = Modifier.height(16.dp))
    }

    if (showRulesDialog) {
        val currentRules = if (rulesModeAllow) config.userAllowlist.sorted() else config.userBlocklist.sorted()
        var inputText by remember(rulesModeAllow) { mutableStateOf("") }
        var inputError by remember(rulesModeAllow) { mutableStateOf<String?>(null) }

        AlertDialog(
            onDismissRequest = { showRulesDialog = false },
            containerColor = MatteSurface,
            title = {
                Text(
                    text = if (rulesModeAllow) "User Allowlist" else "User Blocklist",
                    color = TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold
                )
            },
            text = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    OutlinedTextField(
                        value = inputText,
                        onValueChange = {
                            inputText = it
                            inputError = null
                        },
                        placeholder = { Text("example.com", fontSize = 12.sp) },
                        singleLine = true,
                        isError = inputError != null,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (inputError != null) {
                        Text(inputError!!, color = CrimsonBlocked, fontSize = 11.sp)
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Button(
                        onClick = {
                            scope.launch {
                                val ok = if (rulesModeAllow) {
                                    onAddAllowRule(inputText)
                                } else {
                                    onAddBlockRule(inputText)
                                }
                                if (ok) {
                                    inputText = ""
                                } else {
                                    inputError = "Enter a valid domain name (e.g. ads.example.com)."
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Add Domain")
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    if (currentRules.isEmpty()) {
                        Text("No custom rules yet.", color = TextSecondary, fontSize = 12.sp)
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(180.dp)
                                .verticalScroll(rememberScrollState())
                        ) {
                            currentRules.forEach { domain ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = domain,
                                        color = TextPrimary,
                                        fontSize = 12.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    IconButton(
                                        onClick = {
                                            if (rulesModeAllow) onRemoveAllowRule(domain)
                                            else onRemoveBlockRule(domain)
                                        }
                                    ) {
                                        Icon(
                                            painter = painterResource(R.drawable.ic_trash),
                                            contentDescription = "Remove",
                                            tint = CrimsonBlocked,
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showRulesDialog = false }) {
                    Text("Done")
                }
            }
        )
    }

    if (showExclusionsDialog) {
        var apps by remember { mutableStateOf<List<InstalledAppItem>?>(null) }
        var draftSelected by remember(config.excludedPackages) {
            mutableStateOf(config.excludedPackages.toMutableSet())
        }

        androidx.compose.runtime.LaunchedEffect(Unit) {
            apps = withContext(Dispatchers.IO) {
                loadLauncherApps(context.packageManager, context.packageName)
            }
        }

        AlertDialog(
            onDismissRequest = { showExclusionsDialog = false },
            containerColor = MatteSurface,
            title = {
                Column {
                    Text("Excluded Apps", color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Bypasses the ENTIRE VPN for selected apps",
                        color = AmberWarn,
                        fontSize = 11.sp
                    )
                }
            },
            text = {
                val loaded = apps
                if (loaded == null) {
                    Text("Loading launcher apps…", color = TextSecondary, fontSize = 12.sp)
                } else if (loaded.isEmpty()) {
                    Text("No launchable apps found.", color = TextSecondary, fontSize = 12.sp)
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(280.dp)
                    ) {
                        items(items = loaded, key = { it.packageName }) { item ->
                            val isChecked = draftSelected.contains(item.packageName)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        val next = draftSelected.toMutableSet()
                                        if (isChecked) next.remove(item.packageName)
                                        else next.add(item.packageName)
                                        draftSelected = next
                                    }
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = isChecked,
                                    onCheckedChange = { checked ->
                                        val next = draftSelected.toMutableSet()
                                        if (checked) next.add(item.packageName)
                                        else next.remove(item.packageName)
                                        draftSelected = next
                                    },
                                    colors = CheckboxDefaults.colors(checkedColor = AmberWarn)
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = item.label,
                                        color = TextPrimary,
                                        fontSize = 13.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = item.packageName,
                                        color = TextSecondary,
                                        fontSize = 10.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { showExclusionsDialog = false }) {
                    Text("Cancel")
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onSaveExcludedApps(draftSelected.toSet())
                        showExclusionsDialog = false
                    }
                ) {
                    Text("Save")
                }
            }
        )
    }
}

@Composable
private fun GlossCard(
    modifier: Modifier = Modifier,
    content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit
) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = MatteSurface),
        border = BorderStroke(1.dp, SubtleGlossBorder),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp), content = content)
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    GlossCard(modifier = modifier) {
        Text(
            text = title,
            color = TextSecondary,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.8.sp
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = value,
            color = accent,
            fontSize = 24.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
    }
}

@Composable
private fun MiniCounter(label: String, value: String, accent: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value,
            color = accent,
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
        Text(label, color = TextSecondary, fontSize = 10.sp)
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        color = TextPrimary,
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(bottom = 6.dp)
    )
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = TextSecondary, fontSize = 11.sp, lineHeight = 14.sp)
        }
        Spacer(modifier = Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF04140A),
                checkedTrackColor = EmeraldActive
            )
        )
    }
}

private fun loadLauncherApps(
    pm: PackageManager,
    ownPackage: String
): List<InstalledAppItem> {
    val launcherIntent = Intent(Intent.ACTION_MAIN).apply {
        addCategory(Intent.CATEGORY_LAUNCHER)
    }
    val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
    } else {
        @Suppress("DEPRECATION")
        pm.queryIntentActivities(launcherIntent, 0)
    }
    val seen = HashSet<String>()
    val result = ArrayList<InstalledAppItem>()
    for (info in resolved) {
        val pkg = info.activityInfo?.packageName ?: continue
        if (pkg == ownPackage || !seen.add(pkg)) continue
        val label = try {
            info.loadLabel(pm).toString()
        } catch (_: Exception) {
            pkg
        }
        result.add(InstalledAppItem(pkg, label))
    }
    result.sortBy { it.label.lowercase(Locale.ROOT) }
    return result
}
