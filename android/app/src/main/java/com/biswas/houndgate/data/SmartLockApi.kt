package com.biswas.houndgate.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

data class UserProfile(
    val id: Int?,
    val username: String,
    val email: String = "",
    val role: String,
    val priority: Int,
    val approved: Boolean,
    val remoteAllowed: Boolean,
    val canUnlock: Boolean = true,
    val canStream: Boolean = true,
    val maxUnlocks: Int = 0,
    val unlocksUsed: Int = 0,
    val validUntil: Double = 0.0,
    val remainingS: Int = 0,
    val lanVerified: Boolean = false,
    val hasActiveRemoteToken: Boolean = false,
    val remoteTokenExpiresAt: Double = 0.0
)

data class LockStatus(
    val online: Boolean,
    val rssi: Int,
    val seenS: Double,
    val espLocalIp: String,
    val canAccess: Boolean,
    val accessMethod: String?,
    val accessExpiresAt: Double,
    val priority: Int,
    val lockdown: Boolean,
    val activeViewers: Int,
    val maxViewers: Int,
    val cooldownRemainingS: Double
)

data class AccessLogItem(
    val id: Int,
    val username: String,
    val action: String,
    val method: String,
    val result: String,
    val detail: String,
    val timestamp: Double,
    val createdIso: String
)

data class AdminUserItem(
    val id: Int,
    val username: String,
    val email: String,
    val role: String,
    val priority: Int,
    val approved: Boolean,
    val remoteAllowed: Boolean,
    val hasActiveToken: Boolean,
    val createdIso: String
)

data class GuestPassItem(
    val id: Int,
    val label: String,
    val codeHint: String,
    val status: String,
    val validFromIso: String,
    val validUntilIso: String,
    val canUnlock: Boolean,
    val canStream: Boolean,
    val maxUnlocks: Int,
    val unlocksUsed: Int
)

data class CreatedGuestPass(
    val id: Int,
    val label: String,
    val passCode: String,
    val validFromIso: String,
    val validUntilIso: String,
    val durationMinutes: Int,
    val maxUnlocks: Int
)

sealed class ApiResult<out T> {
    data class Success<T>(val data: T) : ApiResult<T>()
    data class Error(val message: String, val httpCode: Int = 0, val code: String? = null) : ApiResult<Nothing>()
}

class SmartLockApi(private val store: TokenStore) {

    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    private val cloudClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .build()

    // Fast timeout so away-from-home users fail over to 24h remote token in ~1.5s
    private val lanClient = OkHttpClient.Builder()
        .connectTimeout(1500, TimeUnit.MILLISECONDS)
        .readTimeout(2000, TimeUnit.MILLISECONDS)
        .build()

    private val streamClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    private fun baseUrl(): String {
        val url = store.serverUrl
        require(url.startsWith("https://")) { "Cloud server URL must use https://" }
        return url
    }

    private suspend fun requestJson(
        method: String,
        path: String,
        body: JSONObject? = null,
        auth: Boolean = true,
        includeRemoteToken: Boolean = false
    ): ApiResult<JSONObject> = withContext(Dispatchers.IO) {
        try {
            val builder = Request.Builder().url(baseUrl() + path)
            if (auth) {
                val tok = store.sessionToken
                    ?: return@withContext ApiResult.Error("Not signed in", 401, "NO_SESSION")
                builder.header("Authorization", "Bearer $tok")
            }
            if (includeRemoteToken) {
                store.remoteToken?.let { builder.header("X-Remote-Token", it) }
            }

            val reqBody = body?.toString()?.toRequestBody(jsonMedia)
            when (method) {
                "GET" -> builder.get()
                "POST" -> builder.post(reqBody ?: "{}".toRequestBody(jsonMedia))
                "DELETE" -> if (reqBody != null) builder.delete(reqBody) else builder.delete()
            }

            cloudClient.newCall(builder.build()).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                val obj = try {
                    if (raw.isNotBlank()) JSONObject(raw) else JSONObject()
                } catch (_: Exception) {
                    JSONObject().put("error", "Unexpected server response (${resp.code})")
                }
                if (resp.isSuccessful && obj.optBoolean("ok", true)) {
                    ApiResult.Success(obj)
                } else {
                    val errMsg = obj.optString("error", "Request failed (${resp.code})")
                    val errCode = obj.optString("code", "").ifBlank { null }
                    ApiResult.Error(errMsg, resp.code, errCode)
                }
            }
        } catch (e: IOException) {
            ApiResult.Error("Network error: ${e.message ?: "check internet connection"}")
        } catch (e: Exception) {
            ApiResult.Error(e.message ?: "Unexpected error")
        }
    }

    // ---- Auth & Accounts ----

    suspend fun register(username: String, email: String, password: String): ApiResult<String> {
        val payload = JSONObject()
            .put("username", username.trim())
            .put("email", email.trim())
            .put("password", password)
        return when (val r = requestJson("POST", "/api/auth/register", payload, auth = false)) {
            is ApiResult.Success -> ApiResult.Success(r.data.optString("message", "Account created."))
            is ApiResult.Error -> r
        }
    }

    suspend fun login(identifier: String, password: String): ApiResult<UserProfile> {
        val payload = JSONObject()
            .put("identifier", identifier.trim())
            .put("password", password)
        return when (val r = requestJson("POST", "/api/auth/login", payload, auth = false)) {
            is ApiResult.Success -> {
                val tok = r.data.getString("token")
                val u = parseUser(r.data.getJSONObject("user"))
                store.sessionToken = tok
                store.username = u.username
                store.role = u.role
                ApiResult.Success(u)
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun redeemGuestPass(passCode: String): ApiResult<UserProfile> {
        val payload = JSONObject().put("pass_code", passCode.trim())
        return when (val r = requestJson("POST", "/api/guest/redeem", payload, auth = false)) {
            is ApiResult.Success -> {
                val tok = r.data.getString("token")
                val g = parseUser(r.data.getJSONObject("guest"))
                store.sessionToken = tok
                store.username = g.username
                store.role = "guest"
                ApiResult.Success(g)
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun fetchMe(): ApiResult<UserProfile> {
        return when (val r = requestJson("GET", "/api/auth/me")) {
            is ApiResult.Success -> {
                val u = parseUser(r.data.getJSONObject("user"))
                store.username = u.username
                store.role = u.role
                ApiResult.Success(u)
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun logout() {
        requestJson("POST", "/api/auth/logout")
        store.clearSession()
    }

    suspend fun deleteSelfAccount(password: String): ApiResult<String> {
        val payload = JSONObject().put("password", password)
        return when (val r = requestJson("DELETE", "/api/auth/account", payload)) {
            is ApiResult.Success -> {
                store.clearSession()
                ApiResult.Success(r.data.optString("message", "Account deleted"))
            }
            is ApiResult.Error -> r
        }
    }

    // ---- Zero-PIN Automatic Access Gate (Silent LAN Proof -> Silent 24h Remote Token) ----

    suspend fun tryLanProof(): Boolean = withContext(Dispatchers.IO) {
        val chRes = requestJson("POST", "/api/lan/challenge")
        if (chRes !is ApiResult.Success) return@withContext false

        val nonce = chRes.data.optString("nonce", "")
        val espIp = chRes.data.optString("esp_local_ip", "")
        if (nonce.isBlank() || espIp.isBlank()) return@withContext false

        val sig = try {
            val req = Request.Builder()
                .url("http://$espIp/api/lan-proof?nonce=$nonce")
                .get()
                .build()
            lanClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@withContext false
                val obj = JSONObject(resp.body?.string().orEmpty())
                if (!obj.optBoolean("ok", false)) return@withContext false
                obj.optString("sig", "")
            }
        } catch (_: Exception) {
            return@withContext false
        }
        if (sig.length != 64) return@withContext false

        val verPayload = JSONObject().put("nonce", nonce).put("sig", sig)
        val verRes = requestJson("POST", "/api/lan/verify", verPayload)
        if (verRes is ApiResult.Success) {
            store.lanVerifiedUntil = verRes.data.optDouble("lan_verified_until", 0.0)
            true
        } else {
            false
        }
    }

    suspend fun ensureRemoteTokenSilently(): Boolean {
        if (store.remoteToken != null) return true
        val res = requestJson("POST", "/api/remote-token/ensure", JSONObject().put("rotate", true))
        return if (res is ApiResult.Success) {
            val tok = res.data.optString("token", "")
            val exp = res.data.optDouble("expires_at", 0.0)
            if (tok.isNotBlank()) {
                store.saveRemoteToken(tok, exp)
                true
            } else false
        } else false
    }

    /**
     * Automatically establishes access with zero user prompts:
     * 1. Guest / Demo sessions pass straight through.
     * 2. Reuses valid LAN lease if still active; otherwise tries fast LAN HMAC proof against ESP32.
     * 3. If away from home Wi-Fi and user is trusted (remoteAllowed), silently ensures a 24h token.
     */
    suspend fun ensureAccessGate(profile: UserProfile, forceRefresh: Boolean = false): String? {
        if (profile.role == "demo") return "DEMO"
        if (profile.role == "guest") return "GUEST_PASS"
        if (!profile.approved) return null

        val nowSec = System.currentTimeMillis() / 1000.0
        if (!forceRefresh && store.lanVerifiedUntil > nowSec + 20) {
            return "LAN"
        }
        if (tryLanProof()) {
            return "LAN"
        }
        if (profile.remoteAllowed && ensureRemoteTokenSilently()) {
            return "REMOTE_TOKEN"
        }
        return null
    }

    // ---- Tabs 1, 2, 3 ----

    suspend fun getStatus(): ApiResult<LockStatus> {
        return when (val r = requestJson("GET", "/api/status", includeRemoteToken = true)) {
            is ApiResult.Success -> {
                val d = r.data
                ApiResult.Success(
                    LockStatus(
                        online = d.optBoolean("online", false),
                        rssi = d.optInt("rssi", 0),
                        seenS = d.optDouble("seen_s", -1.0),
                        espLocalIp = d.optString("esp_local_ip", ""),
                        canAccess = d.optBoolean("can_access", false),
                        accessMethod = if (d.isNull("access_method")) null else d.optString("access_method"),
                        accessExpiresAt = d.optDouble("access_expires_at", 0.0),
                        priority = d.optInt("priority", 0),
                        lockdown = d.optBoolean("lockdown", false),
                        activeViewers = d.optInt("active_viewers", 0),
                        maxViewers = d.optInt("max_viewers", 3),
                        cooldownRemainingS = d.optDouble("cooldown_remaining_s", 0.0)
                    )
                )
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun unlock(): ApiResult<String> {
        return when (val r = requestJson("POST", "/api/unlock", includeRemoteToken = true)) {
            is ApiResult.Success -> ApiResult.Success(r.data.optString("message", "Unlocked"))
            is ApiResult.Error -> r
        }
    }

    fun newStreamCall(): Call? {
        val tok = store.sessionToken ?: return null
        val builder = Request.Builder()
            .url(baseUrl() + "/stream")
            .header("Authorization", "Bearer $tok")
        store.remoteToken?.let { builder.header("X-Remote-Token", it) }
        return streamClient.newCall(builder.build())
    }

    suspend fun getLogs(limit: Int = 50): ApiResult<List<AccessLogItem>> {
        return when (val r = requestJson("GET", "/api/logs?limit=$limit")) {
            is ApiResult.Success -> {
                val arr = r.data.optJSONArray("logs") ?: JSONArray()
                val out = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        add(
                            AccessLogItem(
                                id = o.optInt("id"),
                                username = o.optString("username"),
                                action = o.optString("action"),
                                method = o.optString("method"),
                                result = o.optString("result"),
                                detail = o.optString("detail"),
                                timestamp = o.optDouble("timestamp"),
                                createdIso = o.optString("created_iso")
                            )
                        )
                    }
                }
                ApiResult.Success(out)
            }
            is ApiResult.Error -> r
        }
    }

    // ---- Admin Endpoints ----

    suspend fun adminListUsers(): ApiResult<List<AdminUserItem>> {
        return when (val r = requestJson("GET", "/api/admin/users")) {
            is ApiResult.Success -> {
                val arr = r.data.optJSONArray("users") ?: JSONArray()
                val out = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        add(
                            AdminUserItem(
                                id = o.optInt("id"),
                                username = o.optString("username"),
                                email = o.optString("email"),
                                role = o.optString("role"),
                                priority = o.optInt("priority", 40),
                                approved = o.optBoolean("approved", false),
                                remoteAllowed = o.optBoolean("remote_allowed", false),
                                hasActiveToken = o.optBoolean("has_active_token", false),
                                createdIso = o.optString("created_iso")
                            )
                        )
                    }
                }
                ApiResult.Success(out)
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun adminUpdateUser(uid: Int, approved: Boolean, remoteAllowed: Boolean): ApiResult<Unit> {
        val payload = JSONObject()
            .put("approved", approved)
            .put("remote_allowed", remoteAllowed)
        return when (val r = requestJson("POST", "/api/admin/users/$uid", payload)) {
            is ApiResult.Success -> ApiResult.Success(Unit)
            is ApiResult.Error -> r
        }
    }

    suspend fun adminRevokeUserTokens(uid: Int): ApiResult<Unit> {
        return when (val r = requestJson("POST", "/api/admin/users/$uid/revoke-tokens")) {
            is ApiResult.Success -> ApiResult.Success(Unit)
            is ApiResult.Error -> r
        }
    }

    suspend fun adminDeleteUser(uid: Int): ApiResult<Unit> {
        return when (val r = requestJson("DELETE", "/api/admin/users/$uid")) {
            is ApiResult.Success -> ApiResult.Success(Unit)
            is ApiResult.Error -> r
        }
    }

    suspend fun adminListGuestPasses(): ApiResult<List<GuestPassItem>> {
        return when (val r = requestJson("GET", "/api/admin/guest-passes")) {
            is ApiResult.Success -> {
                val arr = r.data.optJSONArray("guest_passes") ?: JSONArray()
                val out = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        add(
                            GuestPassItem(
                                id = o.optInt("id"),
                                label = o.optString("label"),
                                codeHint = o.optString("code_hint"),
                                status = o.optString("status"),
                                validFromIso = o.optString("valid_from_iso"),
                                validUntilIso = o.optString("valid_until_iso"),
                                canUnlock = o.optBoolean("can_unlock", true),
                                canStream = o.optBoolean("can_stream", true),
                                maxUnlocks = o.optInt("max_unlocks", 2),
                                unlocksUsed = o.optInt("unlocks_used", 0)
                            )
                        )
                    }
                }
                ApiResult.Success(out)
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun adminCreateGuestPass(
        label: String,
        startsInMinutes: Int,
        durationMinutes: Int,
        canUnlock: Boolean,
        canStream: Boolean,
        maxUnlocks: Int
    ): ApiResult<CreatedGuestPass> {
        val payload = JSONObject()
            .put("label", label.trim())
            .put("starts_in_minutes", startsInMinutes)
            .put("duration_minutes", durationMinutes)
            .put("can_unlock", canUnlock)
            .put("can_stream", canStream)
            .put("max_unlocks", maxUnlocks)
        return when (val r = requestJson("POST", "/api/admin/guest-passes", payload)) {
            is ApiResult.Success -> {
                val d = r.data
                ApiResult.Success(
                    CreatedGuestPass(
                        id = d.getInt("id"),
                        label = d.getString("label"),
                        passCode = d.getString("pass_code"),
                        validFromIso = d.getString("valid_from_iso"),
                        validUntilIso = d.getString("valid_until_iso"),
                        durationMinutes = d.getInt("duration_minutes"),
                        maxUnlocks = d.getInt("max_unlocks")
                    )
                )
            }
            is ApiResult.Error -> r
        }
    }

    suspend fun adminRevokeGuestPass(gid: Int): ApiResult<Unit> {
        return when (val r = requestJson("POST", "/api/admin/guest-passes/$gid/revoke")) {
            is ApiResult.Success -> ApiResult.Success(Unit)
            is ApiResult.Error -> r
        }
    }

    suspend fun adminSetLockdown(enabled: Boolean): ApiResult<Boolean> {
        val payload = JSONObject().put("enabled", enabled)
        return when (val r = requestJson("POST", "/api/admin/lockdown", payload)) {
            is ApiResult.Success -> ApiResult.Success(r.data.optBoolean("lockdown", enabled))
            is ApiResult.Error -> r
        }
    }

    private fun parseUser(o: JSONObject): UserProfile = UserProfile(
        id = if (o.isNull("id")) null else o.optInt("id"),
        username = o.optString("username", ""),
        email = o.optString("email", ""),
        role = o.optString("role", "user"),
        priority = o.optInt("priority", 40),
        approved = o.optBoolean("approved", false),
        remoteAllowed = o.optBoolean("remote_allowed", false),
        canUnlock = o.optBoolean("can_unlock", true),
        canStream = o.optBoolean("can_stream", true),
        maxUnlocks = o.optInt("max_unlocks", 0),
        unlocksUsed = o.optInt("unlocks_used", 0),
        validUntil = o.optDouble("valid_until", 0.0),
        remainingS = o.optInt("remaining_s", 0),
        lanVerified = o.optBoolean("lan_verified", false),
        hasActiveRemoteToken = o.optBoolean("has_active_remote_token", false),
        remoteTokenExpiresAt = o.optDouble("remote_token_expires_at", 0.0)
    )
}
