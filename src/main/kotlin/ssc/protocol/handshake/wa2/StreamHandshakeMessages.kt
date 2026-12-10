package ssc.protocol.handshake.wa2

import ssc.protocol.handshake.HandshakeSession
import java.security.cert.X509Certificate

data class StreamClientHello(
    val proxyId: String, val serverId: String, val token: String,
    val suites: List<StreamSuite>, val ephemeralPublicKey: ByteArray,
    val nonce: ByteArray, val issuedAt: Long, val expiresAt: Long,
    val media: String, val range: String?, val chain: List<X509Certificate>, val signature: ByteArray = byteArrayOf(),
) {
    override fun toString() = "StreamClientHello(proxy=$proxyId, server=$serverId, token=REDACTED)"
}

data class StreamServerHello(
    val proxyId: String, val serverId: String, val suite: StreamSuite,
    val requestHash: ByteArray, val ephemeralPublicKey: ByteArray, val nonce: ByteArray,
    val issuedAt: Long, val expiresAt: Long, val chain: List<X509Certificate>, val signature: ByteArray = byteArrayOf(),
)

data class NegotiatedStreamSession(val session: HandshakeSession, val suite: StreamSuite, val userId: String)
