/* Lab4.2/4-ECDH/CryptoUtils.java generateECDHKeyPair/deriveSharedSecret, with a one-use lifecycle. */
package ssc.protocol.handshake.wa2

import ssc.auth.identity.IdentitySignatures
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

class EphemeralEcdh : AutoCloseable {
    private var privateKey: PrivateKey?
    val publicKey: ByteArray

    init {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        privateKey = pair.private
        publicKey = pair.public.encoded
    }

    fun agree(remotePublicKey: ByteArray): ByteArray {
        val local = checkNotNull(privateKey) { "ECDHE key already consumed" }
        return try {
            // Same SPKI import/profile validation as identity keys; not an identity authentication step.
            val remote = IdentitySignatures.decodePublicKey(remotePublicKey)
            KeyAgreement.getInstance("ECDH").run {
                init(local)
                doPhase(remote, true)
                generateSecret().also { require(it.size == 32 && it.any { byte -> byte != 0.toByte() }) }
            }
        } finally { close() }
    }

    override fun close() {
        privateKey?.let { runCatching { it.destroy() } }
        privateKey = null // Best effort: JVM/provider copies cannot be guaranteed erased.
    }
}
