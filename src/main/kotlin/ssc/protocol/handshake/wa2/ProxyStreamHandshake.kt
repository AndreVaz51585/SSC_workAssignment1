/* WA1 ClientHello/ServerHello/Finished state flow; lab ECDH + certified signatures replace PSK bootstrap. */
package ssc.protocol.handshake.wa2

import ssc.auth.identity.*
import ssc.auth.token.AuthTokenService
import ssc.protocol.dto.MessageType
import ssc.protocol.handshake.HandshakeSession
import ssc.protocol.handshake.HandshakeWire
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Clock

class ProxyStreamHandshake(
    private val proxyId: String, private val serverId: String,
    private val identity: StoredIdentity, private val root: X509Certificate,
    private val tokens: AuthTokenService, private val suites: List<StreamSuite> = StreamSuite.defaultPolicy,
    private val clock: Clock = Clock.systemUTC(), private val event: (String) -> Unit = {},
) {
    init { StreamSuite.validatePolicy(suites) }

    fun perform(input: InputStream, output: OutputStream, token: String, media: String, range: String? = null): NegotiatedStreamSession {
        HandshakeWire.validateMedia(media)
        HandshakeWire.validateRange(range)
        val now = clock.instant()
        val proxyKey = CertificateValidation.validate(identity.chain, root, PeerIdentity(IdentityRole.PROXY, proxyId), now)
        val access = tokens.verify(token, serverId, proxyId, proxyKey)
        EphemeralEcdh().use { ephemeral ->
            val hello = StreamClientHello(proxyId, serverId, token, suites, ephemeral.publicKey, nonce(), now.epochSecond,
                minOf(now.epochSecond + 30, access.expiresAt), media, range, identity.chain)
            val signed = hello.copy(signature = IdentitySignatures.sign(identity.privateKey, StreamHandshakeCodec.clientBytes(hello)))
            val first = StreamHandshakeCodec.frame(MessageType.CLIENT_HELLO, StreamHandshakeCodec.encodeClient(signed))
            StreamHandshakeCodec.write(output, first)
            val second = StreamHandshakeCodec.read(input, MessageType.SERVER_HELLO)
            val response = StreamHandshakeCodec.decodeServer(second.payload)
            validateServer(signed, first, response)
            val transcript = response.suite.digest(StreamHandshakeCodec.bytes(first), StreamHandshakeCodec.bytes(second))
            val schedule = StreamKeySchedule(response.suite)
            val shared = ephemeral.agree(response.ephemeralPublicKey)
            val secret = try { schedule.handshakeSecret(shared, hello.nonce, response.nonce, transcript) }
            finally { shared.fill(0) }
            try {
                val third = sendFinished(output, response, secret, transcript, schedule)
                val complete = response.suite.digest(StreamHandshakeCodec.bytes(first), StreamHandshakeCodec.bytes(second), StreamHandshakeCodec.bytes(third))
                event("ECDHE_DERIVED_AND_FINISHED_SENT suite=${response.suite}")
                return NegotiatedStreamSession(HandshakeSession(schedule.traffic(secret, complete), media, 0, complete,
                    range, response.suite.cipher, protocolVersion = 2), response.suite, access.userId)
            } finally { secret.fill(0) }
        }
    }

    private fun validateServer(hello: StreamClientHello, first: ssc.protocol.dto.ProtocolMessage, response: StreamServerHello) {
        require(response.proxyId == proxyId && response.serverId == serverId && response.suite in hello.suites)
        StreamHandshakeChecks.time(response.issuedAt, response.expiresAt, clock.instant().epochSecond)
        require(response.expiresAt == hello.expiresAt && response.nonce.size == 32)
        StreamHandshakeChecks.equal(response.requestHash, response.suite.digest(StreamHandshakeCodec.bytes(first)))
        val key = CertificateValidation.validate(response.chain, root, PeerIdentity(IdentityRole.STREAM_SERVER, serverId), clock.instant())
        require(IdentitySignatures.verify(key, StreamHandshakeCodec.serverBytes(response), response.signature)) { "Invalid Stream Server signature" }
        event("STREAM_SERVER_CERTIFICATE_SIGNATURE_AND_NEGOTIATION_OK")
    }

    private fun sendFinished(
        output: OutputStream, response: StreamServerHello, secret: ByteArray, transcript: ByteArray, schedule: StreamKeySchedule,
    ): ssc.protocol.dto.ProtocolMessage {
        require(response.expiresAt > clock.instant().epochSecond)
        val plaintext = StreamHandshakeCodec.finishedBytes(response.nonce)
        val frame = StreamHandshakeCodec.frame(MessageType.CLIENT_FINISHED, ByteArray(plaintext.size + 16))
        val aad = ssc.protocol.ProtocolMessageCodec.encodeHeader(frame.header) + transcript
        val encrypted = StreamHandshakeChecks.protectFinished(response.suite, schedule.finished(secret, transcript), plaintext, aad)
        return frame.copy(payload = encrypted).also { StreamHandshakeCodec.write(output, it) }
    }

    private fun nonce() = ByteArray(32).also(SecureRandom()::nextBytes)
}
