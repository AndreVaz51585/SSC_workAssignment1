/* Explicit WA2 policy: TLS1.3-inspired names, existing WA1 AEAD adapters and suite-specific HKDF hash. */
package ssc.protocol.handshake.wa2

import ssc.config.CipherSuite
import ssc.config.dto.HandshakeConfig
import ssc.crypto.AeadCipher
import java.security.MessageDigest

enum class StreamSuite(val wireId: Int, val cipher: CipherSuite, val keyBytes: Int, val hash: String, val hashBytes: Int) {
    TLS_AES_128_GCM_SHA256(0x1301, CipherSuite.AES_GCM, 16, "SHA-256", 32),
    TLS_AES_256_GCM_SHA384(0x1302, CipherSuite.AES_GCM, 32, "SHA-384", 48),
    TLS_CHACHA20_POLY1305_SHA256(0x1303, CipherSuite.CHACHA20_POLY1305, 32, "SHA-256", 32);

    fun digest(vararg parts: ByteArray): ByteArray = MessageDigest.getInstance(hash).run {
        parts.forEach(::update)
        digest()
    }
    fun checkAvailability() = AeadCipher(cipher, 128).checkAvailability(keyBytes * 8)
    fun settings() = HandshakeConfig("secp256r1", "HKDF-$hash", "ECDSA-X509-JWT", 128, 32, 65536, 15000, 1L shl 32)

    companion object {
        val defaultPolicy = listOf(TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256)
        fun fromWire(id: Int) = entries.singleOrNull { it.wireId == id } ?: error("Unsupported stream suite")
        fun validatePolicy(suites: List<StreamSuite>) {
            require(suites.size in 1..3 && suites.distinct().size == suites.size)
            suites.forEach { it.checkAvailability() }
        }
    }
}
