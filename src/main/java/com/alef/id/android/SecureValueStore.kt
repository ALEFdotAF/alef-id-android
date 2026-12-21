package com.alef.id.android

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal interface SecureValueStore {
    fun read(key: String): String?
    fun write(key: String, value: String)
    fun clear(key: String)
}

internal class KeystoreValueStore(
    context: Context,
    preferenceName: String = "com.alef.id.android.secure",
    keyAlias: String = "com.alef.id.android.refresh-key",
) : SecureValueStore {
    private val preferences: SharedPreferences =
        context.applicationContext.getSharedPreferences(preferenceName, Context.MODE_PRIVATE)
    private val keyAlias = keyAlias
    private val lock = Any()

    override fun read(key: String): String? = synchronized(lock) {
        val encoded = preferences.getString(key, null) ?: return@synchronized null
        try {
            val envelope = Base64.decode(encoded, Base64.NO_WRAP)
            require(envelope.size > IV_BYTES + TAG_BYTES) { "Invalid encrypted envelope" }
            val iv = envelope.copyOfRange(0, IV_BYTES)
            val ciphertext = envelope.copyOfRange(IV_BYTES, envelope.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        } catch (_: Exception) {
            preferences.edit().remove(key).commit()
            null
        }
    }

    override fun write(key: String, value: String) = synchronized(lock) {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
            val envelope = cipher.iv + encrypted
            val encoded = Base64.encodeToString(envelope, Base64.NO_WRAP)
            if (!preferences.edit().putString(key, encoded).commit()) {
                throw AlefIdException.SecureStorage()
            }
        } catch (error: AlefIdException) {
            throw error
        } catch (error: Exception) {
            throw AlefIdException.SecureStorage(error)
        }
    }

    override fun clear(key: String): Unit = synchronized(lock) {
        if (!preferences.edit().remove(key).commit()) throw AlefIdException.SecureStorage()
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BYTES = 16
        const val TAG_BITS = 128
    }
}
