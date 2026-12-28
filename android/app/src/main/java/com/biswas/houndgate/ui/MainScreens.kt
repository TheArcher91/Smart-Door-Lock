package com.biswas.houndgate.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import com.biswas.houndgate.data.AccessLogItem
import com.biswas.houndgate.data.MjpegStreamReader
import kotlinx.coroutines.delay
import okhttp3.Call
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import androidx.compose.ui.text.font.FontFamily

private enum class SubScreen { NONE, ACCOUNT, ADMIN }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainAppShell(vm: HoundGateViewModel) {
    val state = vm.uiState
    val user = state.user ?: return
    var subScreen by remember { mutableStateOf(SubScreen.NONE) }

    when (subScreen) {
        SubScreen.ACCOUNT -> {
            AccountScreen(vm = vm, onBack = { subScreen = SubScreen.NONE })
            return
        }
        SubScreen.ADMIN -> {
            AdminScreen(vm = vm, onBack = { subScreen = SubScreen.NONE })
            return
        }
        SubScreen.NONE -> Unit
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("HoundGate", fontWeight = FontWeight.Bold)
                        Text(
                            "${user.username} • ${roleLabel(user.role, user.priority)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                actions = {
                    if (user.role == "admin") {
                        IconButton(onClick = {
                            vm.loadAdminData()
                            subScreen = SubScreen.ADMIN
                        }) {
                            Icon(Icons.Default.AdminPanelSettings, contentDescription = "Admin Panel")
                        }
                    }
                    IconButton(onClick = { subScreen = SubScreen.ACCOUNT }) {
                        Icon(Icons.Default.Person, contentDescription = "Account")
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = state.selectedTab == 0,
                    onClick = { vm.selectTab(0) },
                    icon = { Icon(Icons.Default.LockOpen, contentDescription = null) },
                    label = { Text("Unlock") }
                )
                NavigationBarItem(
                    selected = state.selectedTab == 1,
                    onClick = { vm.selectTab(1) },
                    icon = { Icon(Icons.Default.Videocam, contentDescription = null) },
                    label = { Text("Live Feed") }
                )
                NavigationBarItem(
                    selected = state.selectedTab == 2,
                    onClick = { vm.selectTab(2) },
                    icon = { Icon(Icons.Default.History, contentDescription = null) },
                    label = { Text("Logs") }
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            when (state.selectedTab) {
                0 -> UnlockTab(vm)
                1 -> LiveFeedTab(vm)
                2 -> LogsTab(vm)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tab 1: Unlock & Status
// ---------------------------------------------------------------------------

@Composable
private fun UnlockTab(vm: HoundGateViewModel) {
    val state = vm.uiState
    val user = state.user ?: return
    val status = state.status
    val context = LocalContext.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        if (status?.lockdown == true) {
            BannerCard(
                message = if (user.role == "admin") "Admin Lockdown is ACTIVE (only Admin can unlock)"
                else "Door is currently in Admin Lockdown",
                isError = true,
                onDismiss = {}
            )
            Spacer(Modifier.height(12.dp))
        }

        val update = state.updateInfo
        if (update != null && !state.updateDismissed) {
            UpdateAvailableCard(
                versionName = update.latestVersionName,
                notes = update.notes,
                hasDownloadLink = update.downloadUrl.startsWith("https://"),
                onDownload = {
                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(update.downloadUrl))
                    context.startActivity(intent)
                },
                onDismiss = { vm.dismissUpdateBanner() }
            )
            Spacer(Modifier.height(12.dp))
        }

        state.bannerMessage?.let { msg ->
            BannerCard(msg, state.bannerIsError, onDismiss = { vm.clearBanner() })
            Spacer(Modifier.height(12.dp))
        }

        // Hardware & Access Status Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        val dotColor = if (status?.online == true) Color(0xFF22C55E) else Color(0xFFEF4444)
                        Box(Modifier.size(10.dp).clip(CircleShape).background(dotColor))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            if (status?.online == true) "Door Lock Online" else "Door Lock Offline",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (status != null && status.online) {
                        Text(
                            "${status.rssi} dBm",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))
                HorizontalDivider()
                Spacer(Modifier.height(10.dp))

                val accessLabel = when (status?.accessMethod) {
                    "LAN" -> "Verified Home Wi-Fi (Zero-PIN)"
                    "REMOTE_TOKEN" -> "Trusted Remote 24h Access (Auto)"
                    "GUEST_PASS" -> "Temporary Guest Pass Active"
                    "DEMO" -> "Reviewer Demo Sandbox"
                    else -> "Connect to Home Wi-Fi to verify LAN access"
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        if (status?.accessMethod == "LAN") Icons.Default.Wifi else Icons.Default.Public,
                        contentDescription = null,
                        tint = if (status?.canAccess == true) Color(0xFF38BDF8) else Color(0xFFF59E0B),
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(accessLabel, style = MaterialTheme.typography.bodyMedium)
                }

                if (user.role == "guest") {
                    Spacer(Modifier.height(6.dp))
                    val minsLeft = (user.remainingS / 60).coerceAtLeast(0)
                    val unlockQuota = if (user.maxUnlocks > 0) "${user.unlocksUsed}/${user.maxUnlocks} unlocks used" else "Unlimited unlocks"
                    Text(
                        "Guest window: ~$minsLeft min left • $unlockQuota",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Spacer(Modifier.height(36.dp))

        // Main Unlock Button
        val canTapUnlock = !state.unlocking &&
                (user.role != "guest" || user.canUnlock) &&
                (status?.online != false)

        Button(
            onClick = { vm.unlockDoor(fromVoice = false) },
            enabled = canTapUnlock,
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary
            ),
            modifier = Modifier.size(188.dp)
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                if (state.unlocking) {
                    CircularProgressIndicator(
                        color = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(44.dp),
                        strokeWidth = 4.dp
                    )
                    Spacer(Modifier.height(10.dp))
                    Text("UNLOCKING...", fontWeight = FontWeight.Bold)
                } else {
                    Icon(
                        Icons.Default.LockOpen,
                        contentDescription = "Unlock Door",
                        modifier = Modifier.size(56.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        if (user.role == "guest" && !user.canUnlock) "VIEW ONLY" else "UNLOCK DOOR",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        Spacer(Modifier.height(28.dp))

        OutlinedButton(
            onClick = { vm.refreshStatus(recheckAccess = true) },
            enabled = !state.busy
        ) {
            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(if (state.busy) "Checking..." else "Refresh & Re-Verify Wi-Fi")
        }

        Spacer(Modifier.height(14.dp))
        Text(
            "Voice Tip: Say \"Hey Google, open HoundGate Unlock\"",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

// ---------------------------------------------------------------------------
// Tab 2: Live Feed (Auto-stops on tab exit or app background)
// ---------------------------------------------------------------------------

@Composable
private fun LiveFeedTab(vm: HoundGateViewModel) {
    val state = vm.uiState
    val user = state.user ?: return
    val context = LocalContext.current
    val lifecycleOwner = context as? LifecycleOwner

    var isForeground by remember { mutableStateOf(true) }
    var frame by remember { mutableStateOf<ImageBitmap?>(null) }
    var streamError by remember { mutableStateOf<String?>(null) }
    var retryNonce by remember { mutableIntStateOf(0) }
    var activeCall by remember { mutableStateOf<Call?>(null) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> isForeground = true
                Lifecycle.Event.ON_STOP -> {
                    isForeground = false
                    activeCall?.cancel()
                    activeCall = null
                }
                else -> Unit
            }
        }
        lifecycleOwner?.lifecycle?.addObserver(observer)
        onDispose {
            lifecycleOwner?.lifecycle?.removeObserver(observer)
            activeCall?.cancel()
            activeCall = null
        }
    }

    LaunchedEffect(isForeground, retryNonce) {
        if (!isForeground) return@LaunchedEffect
        if (user.role == "guest" && !user.canStream) {
            streamError = "Your Guest Pass does not include live camera viewing."
            return@LaunchedEffect
        }
        streamError = null
        vm.prepareStreamGate()
        MjpegStreamReader.streamFrames(
            api = vm.api,
            onCallCreated = { activeCall = it },
            onFrame = {
                frame = it
                streamError = null
            },
            onError = { err ->
                streamError = err
            }
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        state.bannerMessage?.let { msg ->
            BannerCard(msg, state.bannerIsError, onDismiss = { vm.clearBanner() })
            Spacer(Modifier.height(10.dp))
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .aspectRatio(4f / 3f)
                .clip(RoundedCornerShape(16.dp))
                .background(Color(0xFF0B1120)),
            contentAlignment = Alignment.Center
        ) {
            val bmp = frame
            if (bmp != null) {
                Image(
                    bitmap = bmp,
                    contentDescription = "Live door camera feed",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxSize()
                )
                Row(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(10.dp)
                        .clip(RoundedCornerShape(50))
                        .background(Color(0xB30F172A))
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(Modifier.size(8.dp).clip(CircleShape).background(Color(0xFF22C55E)))
                    Spacer(Modifier.width(6.dp))
                    Text("LIVE", color = Color.White, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                }
            } else if (streamError != null) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.padding(20.dp)
                ) {
                    Icon(Icons.Default.VideocamOff, contentDescription = null, tint = Color(0xFFF87171), modifier = Modifier.size(40.dp))
                    Spacer(Modifier.height(8.dp))
                    Text(streamError ?: "", color = Color.White, style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = { retryNonce++ }) { Text("Reconnect") }
                }
            } else {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator()
                    Spacer(Modifier.height(10.dp))
                    Text("Waking door camera...", color = Color(0xFFCBD5E1), style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedButton(
                onClick = {
                    activeCall?.cancel()
                    frame = null
                    retryNonce++
                },
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Reconnect")
            }

            if (user.role != "guest" || user.canUnlock) {
                Button(
                    onClick = { vm.unlockDoor(fromVoice = false) },
                    enabled = !state.unlocking,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.LockOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (state.unlocking) "Sending..." else "Unlock")
                }
            }
        }

        Spacer(Modifier.height(10.dp))
        Text(
            "Camera automatically returns to sleep ~12s after leaving this tab.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

// ---------------------------------------------------------------------------
// Tab 3: Unlock Logs
// ---------------------------------------------------------------------------

@Composable
private fun LogsTab(vm: HoundGateViewModel) {
    val state = vm.uiState
    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Door Unlock History", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            IconButton(onClick = { vm.refreshLogs() }) {
                Icon(Icons.Default.Refresh, contentDescription = "Refresh logs")
            }
        }
        Spacer(Modifier.height(8.dp))

        if (state.logs.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("No unlock records yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(state.logs, key = { it.id }) { item ->
                    LogRowCard(item)
                }
            }
        }
    }
}

@Composable
private fun LogRowCard(item: AccessLogItem) {
    val statusColor = when (item.result) {
        "UNLOCKED" -> Color(0xFF22C55E)
        "DENIED", "RATE_LIMITED" -> Color(0xFFEF4444)
        else -> Color(0xFFF59E0B)
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Row(
            modifier = Modifier.padding(14.dp).fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(item.username, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyLarge)
                Spacer(Modifier.height(2.dp))
                Text(
                    "${formatLocalTime(item.timestamp)} • ${item.method}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (item.detail.isNotBlank()) {
                    Text(
                        item.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Text(
                item.result,
                color = statusColor,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Account Screen (Voice Settings, Privacy Policy, Account Deletion)
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AccountScreen(vm: HoundGateViewModel, onBack: () -> Unit) {
    val state = vm.uiState
    val user = state.user ?: return
    val context = LocalContext.current
    var showDeleteDialog by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Account & Voice") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            state.bannerMessage?.let { msg ->
                BannerCard(msg, state.bannerIsError, onDismiss = { vm.clearBanner() })
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(user.username, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    if (user.email.isNotBlank()) {
                        Text(user.email, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(
                        "Tier: ${roleLabel(user.role, user.priority)} (Priority ${user.priority})",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }

            // Google Assistant / Gemini Voice Unlock Settings
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Google Assistant Auto-Unlock", fontWeight = FontWeight.SemiBold)
                            Text(
                                "Unlock immediately when launched via \"Hey Google, open HoundGate Unlock\".",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = state.voiceAutoUnlockEnabled,
                            onCheckedChange = { vm.setVoiceAutoUnlock(it) }
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Tip: Create a Google Assistant Routine with starter \"Unlock door\" and action \"Open HoundGate Unlock\" for hands-free unlocking.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            OutlinedButton(
                onClick = {
                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse("${state.serverUrl}/privacy"))
                    context.startActivity(intent)
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.Security, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("View Privacy Policy")
            }

            Button(
                onClick = { vm.logout() },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Sign Out")
            }

            if (user.role != "admin" && user.role != "guest") {
                OutlinedButton(
                    onClick = { showDeleteDialog = true },
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Delete, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Delete My Account")
                }
            }
        }
    }

    if (showDeleteDialog) {
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            title = { Text("Delete Account Permanently?") },
            text = {
                Column {
                    Text("This permanently removes your account, credentials, and active tokens. Past door-unlock logs are pseudonymized and retained for physical security.")
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = pw,
                        onValueChange = { pw = it },
                        label = { Text("Confirm Password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        vm.deleteAccount(pw) { showDeleteDialog = false }
                    },
                    enabled = pw.isNotBlank()
                ) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteDialog = false }) { Text("Cancel") }
            }
        )
    }
}

// ---------------------------------------------------------------------------
// Admin Panel (User Approvals, Priority/Remote Toggle, Guest Passes, Lockdown)
// ---------------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AdminScreen(vm: HoundGateViewModel, onBack: () -> Unit) {
    val state = vm.uiState
    val context = LocalContext.current
    var section by remember { mutableIntStateOf(0) } // 0=Users, 1=Guest Passes
    var showCreatePass by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Admin Control") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(onClick = { vm.loadAdminData() }) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                    }
                }
            )
        },
        floatingActionButton = {
            if (section == 1) {
                ExtendedFloatingActionButton(
                    onClick = { showCreatePass = true },
                    icon = { Icon(Icons.Default.Add, contentDescription = null) },
                    text = { Text("New Guest Pass") }
                )
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp)
        ) {
            state.bannerMessage?.let { msg ->
                BannerCard(msg, state.bannerIsError, onDismiss = { vm.clearBanner() })
                Spacer(Modifier.height(10.dp))
            }

            // Emergency Lockdown Switch
            val lockdown = state.status?.lockdown == true
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = if (lockdown) MaterialTheme.colorScheme.errorContainer
                    else MaterialTheme.colorScheme.surfaceVariant
                )
            ) {
                Row(
                    modifier = Modifier.padding(14.dp).fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Emergency Lockdown", fontWeight = FontWeight.Bold)
                        Text(
                            "Blocks all non-admin unlocks, guest passes, and active live viewers.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Switch(
                        checked = lockdown,
                        onCheckedChange = { vm.adminToggleLockdown(it) }
                    )
                }
            }

            Spacer(Modifier.height(12.dp))

            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                listOf("Users (${state.adminUsers.size})", "Guest Passes (${state.guestPasses.size})").forEachIndexed { idx, label ->
                    SegmentedButton(
                        selected = section == idx,
                        onClick = { section = idx },
                        shape = SegmentedButtonDefaults.itemShape(idx, 2)
                    ) { Text(label) }
                }
            }

            Spacer(Modifier.height(12.dp))

            // Newly Generated Guest Pass Banner with Copy Button
            state.lastCreatedPass?.let { created ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                ) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("Shareable Guest Pass (${created.label})", fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            created.passCode,
                            style = MaterialTheme.typography.titleMedium,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.ExtraBold
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Shown once — copy and share now. Valid ${created.durationMinutes} min • Max ${created.maxUnlocks} unlocks",
                            style = MaterialTheme.typography.labelSmall
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("HoundGate Pass", created.passCode))
                                vm.setBanner("Guest pass code copied to clipboard")
                            }) {
                                Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Copy Code")
                            }
                            TextButton(onClick = { vm.clearLastCreatedPass() }) { Text("Dismiss") }
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
            }


            if (section == 0) {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    contentPadding = PaddingValues(bottom = 24.dp)
                ) {
                    items(state.adminUsers, key = { it.id }) { u ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                        ) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            "${u.username} (${roleLabel(u.role, u.priority)})",
                                            fontWeight = FontWeight.Bold
                                        )
                                        Text(
                                            u.email,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    if (u.role != "admin") {
                                        IconButton(onClick = { vm.adminDeleteUser(u.id) }) {
                                            Icon(Icons.Default.Delete, contentDescription = "Delete user", tint = MaterialTheme.colorScheme.error)
                                        }
                                    }
                                }
                                if (u.role != "admin") {
                                    Spacer(Modifier.height(8.dp))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text("Approved", style = MaterialTheme.typography.bodyMedium)
                                        Switch(
                                            checked = u.approved,
                                            onCheckedChange = { vm.adminUpdateUser(u.id, it, u.remoteAllowed) }
                                        )
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text("Family / Remote Allowed (Priority 70)", style = MaterialTheme.typography.bodyMedium)
                                        Switch(
                                            checked = u.remoteAllowed,
                                            enabled = u.approved,
                                            onCheckedChange = { vm.adminUpdateUser(u.id, u.approved, it) }
                                        )
                                    }
                                    if (u.hasActiveToken) {
                                        TextButton(onClick = { vm.adminRevokeUserTokens(u.id) }) {
                                            Text("Revoke Active 24h Remote Token")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    contentPadding = PaddingValues(bottom = 84.dp)
                ) {
                    items(state.guestPasses, key = { it.id }) { gp ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
                        ) {
                            Row(
                                modifier = Modifier.padding(14.dp).fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("${gp.label} • #${gp.id}", fontWeight = FontWeight.Bold)
                                    Text(
                                        "Status: ${gp.status.uppercase()} • Unlocks: ${gp.unlocksUsed}/${gp.maxUnlocks}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Text(
                                        "Ends: ${gp.validUntilIso}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                if (gp.status == "active" || gp.status == "scheduled") {
                                    TextButton(onClick = { vm.adminRevokeGuestPass(gp.id) }) {
                                        Text("Revoke", color = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showCreatePass) {
        CreateGuestPassDialog(
            onDismiss = { showCreatePass = false },
            onCreate = { label, starts, dur, canUnlock, canStream, maxU ->
                vm.adminCreateGuestPass(label, starts, dur, canUnlock, canStream, maxU)
                showCreatePass = false
            }
        )
    }
}

@Composable
private fun CreateGuestPassDialog(
    onDismiss: () -> Unit,
    onCreate: (String, Int, Int, Boolean, Boolean, Int) -> Unit
) {
    var label by remember { mutableStateOf("") }
    var startsIn by remember { mutableStateOf("0") }
    var duration by remember { mutableStateOf("30") }
    var maxUnlocks by remember { mutableStateOf("2") }
    var canUnlock by remember { mutableStateOf(true) }
    var canStream by remember { mutableStateOf(true) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Create Remote Guest Pass") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Guest Name / Label (e.g. Rahul Demo)") },
                    singleLine = true
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = startsIn,
                        onValueChange = { startsIn = it.filter(Char::isDigit) },
                        label = { Text("Starts in (min)") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = duration,
                        onValueChange = { duration = it.filter(Char::isDigit) },
                        label = { Text("Duration (min)") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = maxUnlocks,
                    onValueChange = { maxUnlocks = it.filter(Char::isDigit) },
                    label = { Text("Max Unlocks (0 = unlimited)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number)
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Allow Door Unlock")
                    Switch(checked = canUnlock, onCheckedChange = { canUnlock = it })
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Allow Live Camera")
                    Switch(checked = canStream, onCheckedChange = { canStream = it })
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onCreate(
                        label,
                        startsIn.toIntOrNull() ?: 0,
                        (duration.toIntOrNull() ?: 30).coerceAtLeast(1),
                        canUnlock,
                        canStream,
                        maxUnlocks.toIntOrNull() ?: 2
                    )
                },
                enabled = label.trim().length >= 2
            ) { Text("Generate") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

private fun roleLabel(role: String, priority: Int): String = when {
    role == "admin" -> "Admin"
    role == "demo" -> "Reviewer Demo"
    role == "guest" -> "Guest Pass"
    priority >= 70 -> "Family"
    else -> "Member"
}

private fun formatLocalTime(epochSec: Double): String {
    if (epochSec <= 0) return ""
    return try {
        val formatter = DateTimeFormatter.ofPattern("dd MMM, hh:mm:ss a")
            .withZone(ZoneId.systemDefault())
        formatter.format(Instant.ofEpochMilli((epochSec * 1000.0).toLong()))
    } catch (_: Exception) {
        ""
    }
}

@Composable
private fun UpdateAvailableCard(
    versionName: String,
    notes: String,
    hasDownloadLink: Boolean,
    onDownload: () -> Unit,
    onDismiss: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "Update available (v$versionName)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSecondaryContainer
                )
                TextButton(onClick = onDismiss) { Text("Later") }
            }
            Text(
                notes.ifBlank { "A newer HoundGate APK is ready — check your email to install." },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer
            )
            if (hasDownloadLink) {
                Spacer(Modifier.height(8.dp))
                Button(onClick = onDownload) {
                    Text("Download v$versionName APK")
                }
            }
        }
    }
}

