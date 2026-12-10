/* Same purpose/direction separation as WA1 HandshakeKeySchedule; ECDH only, no configured PSK. */
package ssc.protocol.handshake.wa2

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import ssc.config.dto.KeyMaterial
import ssc.crypto.ProtectionKeys
import ssc.crypto.SessionKeys

class StreamKeySchedule(private val suite: StreamSuite) {
    fun handshakeSecret(ecdh: ByteArray, clientNonce: ByteArray, serverNonce: ByteArray, transcript: ByteArray): ByteArray =
        derive(ecdh, suite.digest(clientNonce, serverNonce), "handshake secret", transcript, suite.hashBytes)

    fun finished(secret: ByteArray, transcript: ByteArray): ProtectionKeys = protection(secret, "proxy finished", transcript)

    fun traffic(secret: ByteArray, transcript: ByteArray) = SessionKeys(
        protection(secret, "proxy to server traffic", transcript),
        protection(secret, "server to proxy traffic", transcript),
    )

    private fun protection(secret: ByteArray, label: String, transcript: ByteArray) = ProtectionKeys(
        KeyMaterial(derive(secret, byteArrayOf(), "$label key", transcript, suite.keyBytes)),
        KeyMaterial(derive(secret, byteArrayOf(), "$label iv", transcript, 12)),
    )

    private fun derive(secret: ByteArray, salt: ByteArray, label: String, transcript: ByteArray, length: Int): ByteArray {
        val info = "SSC-WA2/stream/1/$label\u0000".toByteArray(Charsets.US_ASCII) + transcript
        val digest = if (suite.hashBytes == 48) SHA384Digest() else SHA256Digest()
        return HKDFBytesGenerator(digest).run {
            init(HKDFParameters(secret, salt, info))
            ByteArray(length).also { generateBytes(it, 0, it.size) }
        }
    }
}
