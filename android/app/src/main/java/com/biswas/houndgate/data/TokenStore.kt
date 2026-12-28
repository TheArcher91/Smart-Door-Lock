package com.biswas.houndgate.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class TokenStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences("houndgate_secure_prefs", Context.MODE_PRIVATE)

    companion object {
        private const val KEY_ALIAS = "houndgate_aes_gcm_v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LEN = 12
        private const val GCM_TAG_BITS = 128

        // Change this to your actual HTTPS GCP domain (no trailing slash)
        const val DEFAULT_SERVER_URL = "https://lock.example.com"

        private const val K_SERVER_URL = "server_url"
        private const val K_SESSION_TOKEN = "session_token_enc"
        private const val K_REMOTE_TOKEN = "remote_token_enc"
        private const val K_REMOTE_EXP = "remote_token_exp"
        private const val K_LAN_EXP = "lan_verified_exp"
        private const val K_USERNAME = "username"
        private const val K_ROLE = "role"
        private const val K_VOICE_AUTO_UNLOCK = "voice_auto_unlock"
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String?): String? {
        if (encoded.isNullOrBlank()) return null
        return try {
            val combined = Base64.decode(encoded, Base64.NO_WRAP)
            if (combined.size <= GCM_IV_LEN) return null
            val iv = combined.copyOfRange(0, GCM_IV_LEN)
            val ciphertext = combined.copyOfRange(GCM_IV_LEN, combined.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    var serverUrl: String
        get() = prefs.getString(K_SERVER_URL, DEFAULT_SERVER_URL)?.trim()?.trimEnd('/')
            ?: DEFAULT_SERVER_URL
        set(value) {
            val clean = value.trim().trimEnd('/')
            if (clean.startsWith("https://")) {
                prefs.edit().putString(K_SERVER_URL, clean).apply()
            }
        }

    var sessionToken: String?
        get() = decrypt(prefs.getString(K_SESSION_TOKEN, null))
        set(value) {
            prefs.edit().apply {
                if (value.isNullOrBlank()) remove(K_SESSION_TOKEN)
                else putString(K_SESSION_TOKEN, encrypt(value))
            }.apply()
        }

    var remoteToken: String?
        get() {
            val exp = remoteTokenExpiresAt
            val nowSec = System.currentTimeMillis() / 1000.0
            if (exp > 0 && nowSec >= exp - 30) return null
            return decrypt(prefs.getString(K_REMOTE_TOKEN, null))
        }
        set(value) {
            prefs.edit().apply {
                if (value.isNullOrBlank()) {
                    remove(K_REMOTE_TOKEN)
                    remove(K_REMOTE_EXP)
                } else {
                    putString(K_REMOTE_TOKEN, encrypt(value))
                }
            }.apply()
        }

    var remoteTokenExpiresAt: Double
        get() = prefs.getLong(K_REMOTE_EXP, 0L).toDouble()
        set(value) = prefs.edit().putLong(K_REMOTE_EXP, value.toLong()).apply()

    var lanVerifiedUntil: Double
        get() = prefs.getLong(K_LAN_EXP, 0L).toDouble()
        set(value) = prefs.edit().putLong(K_LAN_EXP, value.toLong()).apply()

    var username: String?
        get() = prefs.getString(K_USERNAME, null)
        set(value) = prefs.edit().putString(K_USERNAME, value).apply()

    var role: String?
        get() = prefs.getString(K_ROLE, null)
        set(value) = prefs.edit().putString(K_ROLE, value).apply()

    // Opt-in safety toggle: controls whether "Hey Google, open HoundGate Unlock" fires immediately
    var voiceAutoUnlockEnabled: Boolean
        get() = prefs.getBoolean(K_VOICE_AUTO_UNLOCK, true)
        set(value) = prefs.edit().putBoolean(K_VOICE_AUTO_UNLOCK, value).apply()

    fun saveRemoteToken(token: String, expiresAtSec: Double) {
        remoteToken = token
        remoteTokenExpiresAt = expiresAtSec
    }

    fun clearSession() {
        prefs.edit()
            .remove(K_SESSION_TOKEN)
            .remove(K_REMOTE_TOKEN)
            .remove(K_REMOTE_EXP)
            .remove(K_LAN_EXP)
            .remove(K_USERNAME)
            .remove(K_ROLE)
            .apply()
    }
}
