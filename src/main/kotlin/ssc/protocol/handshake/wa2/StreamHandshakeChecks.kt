package ssc.protocol.handshake.wa2

import ssc.crypto.AeadCipher
import ssc.crypto.ProtectionKeys
import java.security.MessageDigest
import java.time.Clock

internal object StreamHandshakeChecks {
    fun time(issuedAt: Long, expiresAt: Long, now: Long) {
        require(issuedAt in 0..253402300649L && expiresAt in 0..253402300799L)
        require(expiresAt - issuedAt in 1..30 && issuedAt <= now + 5 && expiresAt > now) { "Stream handshake expired or future" }
    }

    fun equal(left: ByteArray, right: ByteArray) { require(MessageDigest.isEqual(left, right)) }

    fun protectFinished(suite: StreamSuite, protection: ProtectionKeys, plaintext: ByteArray, aad: ByteArray): ByteArray =
        useKeys(protection) { key, iv -> AeadCipher(suite.cipher, 128).encrypt(plaintext, key, iv, aad) }

    fun openFinished(suite: StreamSuite, protection: ProtectionKeys, ciphertext: ByteArray, aad: ByteArray): ByteArray =
        useKeys(protection) { key, iv -> AeadCipher(suite.cipher, 128).decrypt(ciphertext, key, iv, aad) }

    private fun <T> useKeys(protection: ProtectionKeys, action: (ByteArray, ByteArray) -> T): T {
        val key = protection.key.copyBytes()
        val iv = protection.iv.copyBytes()
        return try {
            action(key, iv)
        } finally {
            key.fill(0)
            iv.fill(0)
        }
    }
}

/** Retained for the server lifetime, across connections. Restart still requires a fresh server nonce/ECDHE/Finished. */
class StreamReplayCache(private val clock: Clock = Clock.systemUTC(), private val maximum: Int = 4096) {
    private val used = mutableMapOf<String, Long>()
    @Synchronized
    fun remember(proxyId: String, nonce: ByteArray, expiresAt: Long) {
        val now = clock.instant().epochSecond
        used.entries.removeIf { it.value <= now }
        require(nonce.size == 32 && expiresAt > now)
        val key = proxyId + ":" + java.util.Base64.getEncoder().encodeToString(nonce)
        require(key !in used) { "Stream handshake nonce already used" }
        check(used.size < maximum) { "Stream handshake replay cache full" }
        used[key] = expiresAt
    }
}
