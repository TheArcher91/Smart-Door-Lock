package com.biswas.houndgate.ui

import androidx.core.content.pm.PackageInfoCompat
import com.biswas.houndgate.data.AppVersionChecker
import com.biswas.houndgate.data.AppVersionInfo
import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.biswas.houndgate.data.AccessLogItem
import com.biswas.houndgate.data.AdminUserItem
import com.biswas.houndgate.data.ApiResult
import com.biswas.houndgate.data.CreatedGuestPass
import com.biswas.houndgate.data.GuestPassItem
import com.biswas.houndgate.data.LockStatus
import com.biswas.houndgate.data.SmartLockApi
import com.biswas.houndgate.data.TokenStore
import com.biswas.houndgate.data.UserProfile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

enum class PendingVoiceAction { NONE, UNLOCK, OPEN_LIVE }

data class HoundGateUiState(
    val updateInfo: AppVersionInfo? = null,
    val updateDismissed: Boolean = false,
    val initializing: Boolean = true,
    val busy: Boolean = false,
    val unlocking: Boolean = false,
    val serverUrl: String = TokenStore.DEFAULT_SERVER_URL,
    val user: UserProfile? = null,
    val status: LockStatus? = null,
    val logs: List<AccessLogItem> = emptyList(),
    val adminUsers: List<AdminUserItem> = emptyList(),
    val guestPasses: List<GuestPassItem> = emptyList(),
    val lastCreatedPass: CreatedGuestPass? = null,
    val selectedTab: Int = 0, // 0=Unlock, 1=Live Feed, 2=Logs
    val voiceAutoUnlockEnabled: Boolean = true,
    val bannerMessage: String? = null,
    val bannerIsError: Boolean = false
)

class HoundGateViewModel(appContext: Context) : ViewModel() {

    val store = TokenStore(appContext)
    val api = SmartLockApi(store)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var pendingVoiceAction: PendingVoiceAction = PendingVoiceAction.NONE

    private val installedVersionCode: Long = try {
        val pInfo = appContext.packageManager.getPackageInfo(appContext.packageName, 0)
        PackageInfoCompat.getLongVersionCode(pInfo)
    } catch (_: Exception) {
        1L
    }

    var uiState by mutableStateOf(
        HoundGateUiState(
            serverUrl = store.serverUrl,
            voiceAutoUnlockEnabled = store.voiceAutoUnlockEnabled
        )
    )
        private set

    init {
        bootstrapSession()
        checkForAppUpdate()
    }

    override fun onCleared() {
        super.onCleared()
        scope.cancel()
    }

    fun selectTab(index: Int) {
        uiState = uiState.copy(selectedTab = index)
        when (index) {
            0 -> refreshStatus(recheckAccess = false)
            2 -> refreshLogs()
        }
    }

    fun clearBanner() {
        uiState = uiState.copy(bannerMessage = null)
    }

    fun checkForAppUpdate() {
        scope.launch {
            val latest = AppVersionChecker.fetchLatest(store.serverUrl) ?: return@launch
            if (latest.latestVersionCode > installedVersionCode) {
                uiState = uiState.copy(updateInfo = latest, updateDismissed = false)
            } else {
                uiState = uiState.copy(updateInfo = null)
            }
        }
    }

    fun dismissUpdateBanner() {
        uiState = uiState.copy(updateDismissed = true)
    }

    fun setBanner(msg: String, isError: Boolean = false) {
        uiState = uiState.copy(bannerMessage = msg, bannerIsError = isError)
    }

    fun updateServerUrl(raw: String) {
        val clean = raw.trim().trimEnd('/')
        if (!clean.startsWith("https://")) {
            setBanner("Server URL must start with https://", isError = true)
            return
        }
        store.serverUrl = clean
        uiState = uiState.copy(serverUrl = store.serverUrl)
        setBanner("Server URL updated")
    }

    fun setVoiceAutoUnlock(enabled: Boolean) {
        store.voiceAutoUnlockEnabled = enabled
        uiState = uiState.copy(voiceAutoUnlockEnabled = enabled)
    }

    fun queueVoiceAction(action: PendingVoiceAction) {
        if (action == PendingVoiceAction.NONE) return
        if (uiState.initializing) {
            pendingVoiceAction = action
        } else {
            executeVoiceAction(action)
        }
    }

    private fun executeVoiceAction(action: PendingVoiceAction) {
        val u = uiState.user
        if (u == null) {
            setBanner("Sign in to HoundGate first to use voice commands", isError = true)
            return
        }
        if (!u.approved) {
            setBanner("Account is still pending admin approval", isError = true)
            return
        }
        when (action) {
            PendingVoiceAction.OPEN_LIVE -> {
                uiState = uiState.copy(selectedTab = 1)
                refreshStatus(recheckAccess = true)
            }
            PendingVoiceAction.UNLOCK -> {
                uiState = uiState.copy(selectedTab = 0)
                if (!store.voiceAutoUnlockEnabled) {
                    setBanner("Assistant Auto-Unlock is disabled in Account settings", isError = true)
                } else {
                    unlockDoor(fromVoice = true)
                }
            }
            PendingVoiceAction.NONE -> Unit
        }
    }

    fun bootstrapSession() {
        scope.launch {
            uiState = uiState.copy(initializing = true, bannerMessage = null)
            if (store.sessionToken.isNullOrBlank()) {
                uiState = uiState.copy(initializing = false, user = null)
                pendingVoiceAction = PendingVoiceAction.NONE
                return@launch
            }
            when (val res = api.fetchMe()) {
                is ApiResult.Success -> {
                    val profile = res.data
                    uiState = uiState.copy(initializing = false, user = profile)
                    if (profile.approved) {
                        api.ensureAccessGate(profile)
                        refreshStatus(recheckAccess = false)
                        refreshLogs()
                    }
                    val queued = pendingVoiceAction
                    pendingVoiceAction = PendingVoiceAction.NONE
                    if (queued != PendingVoiceAction.NONE) {
                        executeVoiceAction(queued)
                    }
                }
                is ApiResult.Error -> {
                    if (res.httpCode == 401) {
                        store.clearSession()
                        uiState = uiState.copy(initializing = false, user = null)
                    } else {
                        uiState = uiState.copy(initializing = false)
                        setBanner(res.message, isError = true)
                    }
                    pendingVoiceAction = PendingVoiceAction.NONE
                }
            }
        }
    }

    fun login(identifier: String, password: String) {
        scope.launch {
            uiState = uiState.copy(busy = true, bannerMessage = null)
            when (val res = api.login(identifier, password)) {
                is ApiResult.Success -> {
                    val profile = res.data
                    uiState = uiState.copy(busy = false, user = profile, selectedTab = 0)
                    if (profile.approved) {
                        api.ensureAccessGate(profile)
                        refreshStatus(recheckAccess = false)
                        refreshLogs()
                    }
                }
                is ApiResult.Error -> {
                    uiState = uiState.copy(busy = false)
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    fun register(username: String, email: String, password: String, onRegistered: () -> Unit) {
        scope.launch {
            uiState = uiState.copy(busy = true, bannerMessage = null)
            when (val res = api.register(username, email, password)) {
                is ApiResult.Success -> {
                    uiState = uiState.copy(busy = false)
                    setBanner(res.data, isError = false)
                    onRegistered()
                }
                is ApiResult.Error -> {
                    uiState = uiState.copy(busy = false)
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    fun redeemGuestPass(passCode: String) {
        scope.launch {
            uiState = uiState.copy(busy = true, bannerMessage = null)
            when (val res = api.redeemGuestPass(passCode)) {
                is ApiResult.Success -> {
                    uiState = uiState.copy(busy = false, user = res.data, selectedTab = 0)
                    refreshStatus(recheckAccess = false)
                    refreshLogs()
                }
                is ApiResult.Error -> {
                    uiState = uiState.copy(busy = false)
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    fun refreshStatus(recheckAccess: Boolean = false) {
        val profile = uiState.user ?: return
        if (!profile.approved) return
        scope.launch {
            if (recheckAccess) {
                uiState = uiState.copy(busy = true)
                api.ensureAccessGate(profile, forceRefresh = true)
            }
            when (val res = api.getStatus()) {
                is ApiResult.Success -> {
                    uiState = uiState.copy(busy = false, status = res.data)
                    if (!res.data.canAccess && !recheckAccess && !res.data.lockdown) {
                        // Silently try LAN proof or 24h token once if gate lapsed
                        val method = api.ensureAccessGate(profile, forceRefresh = true)
                        if (method != null) {
                            val retry = api.getStatus()
                            if (retry is ApiResult.Success) {
                                uiState = uiState.copy(status = retry.data)
                            }
                        }
                    }
                }
                is ApiResult.Error -> {
                    uiState = uiState.copy(busy = false)
                    if (res.httpCode == 401) {
                        store.clearSession()
                        uiState = uiState.copy(user = null, status = null)
                    }
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    fun unlockDoor(fromVoice: Boolean = false) {
        val profile = uiState.user ?: return
        if (uiState.unlocking) return
        scope.launch {
            uiState = uiState.copy(
                unlocking = true,
                bannerMessage = if (fromVoice) "Voice command received — verifying access..." else null,
                bannerIsError = false
            )
            // Zero-PIN silent gate check before hitting /api/unlock
            api.ensureAccessGate(profile)
            when (val res = api.unlock()) {
                is ApiResult.Success -> {
                    uiState = uiState.copy(unlocking = false)
                    setBanner(
                        if (fromVoice) "Voice unlock sent to door" else res.data,
                        isError = false
                    )
                    refreshStatus(recheckAccess = false)
                    refreshLogs()
                }
                is ApiResult.Error -> {
                    // If gate expired mid-flight, re-verify once and retry automatically
                    if (res.code == "ACCESS_GATE_REQUIRED") {
                        val method = api.ensureAccessGate(profile, forceRefresh = true)
                        if (method != null) {
                            val retry = api.unlock()
                            uiState = uiState.copy(unlocking = false)
                            when (retry) {
                                is ApiResult.Success -> {
                                    setBanner(
                                        if (fromVoice) "Voice unlock sent to door" else retry.data,
                                        isError = false
                                    )
                                    refreshStatus(recheckAccess = false)
                                    refreshLogs()
                                    return@launch
                                }
                                is ApiResult.Error -> {
                                    setBanner(retry.message, isError = true)
                                    return@launch
                                }
                            }
                        }
                    }
                    uiState = uiState.copy(unlocking = false)
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    suspend fun prepareStreamGate(): Boolean {
        val profile = uiState.user ?: return false
        return api.ensureAccessGate(profile) != null
    }

    fun refreshLogs() {
        val profile = uiState.user ?: return
        if (!profile.approved) return
        scope.launch {
            when (val res = api.getLogs(50)) {
                is ApiResult.Success -> uiState = uiState.copy(logs = res.data)
                is ApiResult.Error -> setBanner(res.message, isError = true)
            }
        }
    }

    fun logout() {
        scope.launch {
            api.logout()
            uiState = HoundGateUiState(
                initializing = false,
                serverUrl = store.serverUrl,
                voiceAutoUnlockEnabled = store.voiceAutoUnlockEnabled
            )
        }
    }

    fun deleteAccount(password: String, onDeleted: () -> Unit) {
        scope.launch {
            uiState = uiState.copy(busy = true)
            when (val res = api.deleteSelfAccount(password)) {
                is ApiResult.Success -> {
                    uiState = HoundGateUiState(
                        initializing = false,
                        serverUrl = store.serverUrl,
                        voiceAutoUnlockEnabled = store.voiceAutoUnlockEnabled,
                        bannerMessage = res.data
                    )
                    onDeleted()
                }
                is ApiResult.Error -> {
                    uiState = uiState.copy(busy = false)
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    // ---- Admin Operations ----

    fun loadAdminData() {
        scope.launch {
            uiState = uiState.copy(busy = true)
            val uRes = api.adminListUsers()
            val gRes = api.adminListGuestPasses()
            val stRes = api.getStatus()
            uiState = uiState.copy(
                busy = false,
                adminUsers = (uRes as? ApiResult.Success)?.data ?: uiState.adminUsers,
                guestPasses = (gRes as? ApiResult.Success)?.data ?: uiState.guestPasses,
                status = (stRes as? ApiResult.Success)?.data ?: uiState.status
            )
            if (uRes is ApiResult.Error) setBanner(uRes.message, isError = true)
        }
    }

    fun adminUpdateUser(uid: Int, approved: Boolean, remoteAllowed: Boolean) {
        scope.launch {
            when (val res = api.adminUpdateUser(uid, approved, remoteAllowed)) {
                is ApiResult.Success -> {
                    setBanner("User permissions updated")
                    loadAdminData()
                }
                is ApiResult.Error -> setBanner(res.message, isError = true)
            }
        }
    }

    fun adminRevokeUserTokens(uid: Int) {
        scope.launch {
            when (val res = api.adminRevokeUserTokens(uid)) {
                is ApiResult.Success -> {
                    setBanner("Active remote tokens revoked")
                    loadAdminData()
                }
                is ApiResult.Error -> setBanner(res.message, isError = true)
            }
        }
    }

    fun adminDeleteUser(uid: Int) {
        scope.launch {
            when (val res = api.adminDeleteUser(uid)) {
                is ApiResult.Success -> {
                    setBanner("User deleted")
                    loadAdminData()
                }
                is ApiResult.Error -> setBanner(res.message, isError = true)
            }
        }
    }

    fun adminCreateGuestPass(
        label: String,
        startsInMinutes: Int,
        durationMinutes: Int,
        canUnlock: Boolean,
        canStream: Boolean,
        maxUnlocks: Int
    ) {
        scope.launch {
            uiState = uiState.copy(busy = true)
            when (val res = api.adminCreateGuestPass(
                label, startsInMinutes, durationMinutes, canUnlock, canStream, maxUnlocks
            )) {
                is ApiResult.Success -> {
                    uiState = uiState.copy(busy = false, lastCreatedPass = res.data)
                    setBanner("Guest Pass created for ${res.data.label}")
                    loadAdminData()
                }
                is ApiResult.Error -> {
                    uiState = uiState.copy(busy = false)
                    setBanner(res.message, isError = true)
                }
            }
        }
    }

    fun clearLastCreatedPass() {
        uiState = uiState.copy(lastCreatedPass = null)
    }

    fun adminRevokeGuestPass(gid: Int) {
        scope.launch {
            when (val res = api.adminRevokeGuestPass(gid)) {
                is ApiResult.Success -> {
                    setBanner("Guest Pass revoked")
                    loadAdminData()
                }
                is ApiResult.Error -> setBanner(res.message, isError = true)
            }
        }
    }

    fun adminToggleLockdown(enabled: Boolean) {
        scope.launch {
            when (val res = api.adminSetLockdown(enabled)) {
                is ApiResult.Success -> {
                    setBanner(if (res.data) "Emergency Lockdown ENABLED" else "Lockdown disabled")
                    loadAdminData()
                }
                is ApiResult.Error -> setBanner(res.message, isError = true)
            }
        }
    }
}

class HoundGateViewModelFactory(private val context: Context) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        return HoundGateViewModel(context.applicationContext) as T
    }
}
