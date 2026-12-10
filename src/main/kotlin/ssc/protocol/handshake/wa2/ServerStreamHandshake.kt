/* Server verifies certified proxy possession and AS JWT before deriving any stream traffic keys. */
package ssc.protocol.handshake.wa2

import ssc.auth.identity.*
import ssc.auth.token.AuthTokenService
import ssc.auth.token.VerifiedAccessToken
import ssc.protocol.ProtocolMessageCodec
import ssc.protocol.dto.MessageType
import ssc.protocol.handshake.HandshakeSession
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Clock

class ServerStreamHandshake(
    private val serverId: String, private val identity: StoredIdentity, private val root: X509Certificate,
    private val tokens: AuthTokenService, private val replay: StreamReplayCache,
    private val policy: List<StreamSuite> = StreamSuite.defaultPolicy,
    private val clock: Clock = Clock.systemUTC(), private val event: (String) -> Unit = {},
) {
    init { StreamSuite.validatePolicy(policy) }

    fun perform(input: InputStream, output: OutputStream): NegotiatedStreamSession {
        CertificateValidation.validate(identity.chain, root, PeerIdentity(IdentityRole.STREAM_SERVER, serverId), clock.instant())
        val first = StreamHandshakeCodec.read(input, MessageType.CLIENT_HELLO)
        val hello = StreamHandshakeCodec.decodeClient(first.payload)
        val access = authenticateProxy(hello)
        val selected = policy.firstOrNull { it in hello.suites } ?: error("No permitted common stream suite")
        replay.remember(hello.proxyId, hello.nonce, hello.expiresAt)
        EphemeralEcdh().use { ephemeral ->
            val response = StreamServerHello(hello.proxyId, serverId, selected, selected.digest(StreamHandshakeCodec.bytes(first)),
                ephemeral.publicKey, ByteArray(32).also(SecureRandom()::nextBytes), clock.instant().epochSecond,
                hello.expiresAt, identity.chain)
            val signed = response.copy(signature = IdentitySignatures.sign(identity.privateKey, StreamHandshakeCodec.serverBytes(response)))
            val second = StreamHandshakeCodec.frame(MessageType.SERVER_HELLO, StreamHandshakeCodec.encodeServer(signed))
            StreamHandshakeCodec.write(output, second)
            val transcript = selected.digest(StreamHandshakeCodec.bytes(first), StreamHandshakeCodec.bytes(second))
            val schedule = StreamKeySchedule(selected)
            val shared = ephemeral.agree(hello.ephemeralPublicKey)
            val secret = try { schedule.handshakeSecret(shared, hello.nonce, response.nonce, transcript) }
            finally { shared.fill(0) }
            try {
                val third = receiveFinished(input, response, secret, transcript, schedule)
                val complete = selected.digest(StreamHandshakeCodec.bytes(first), StreamHandshakeCodec.bytes(second), StreamHandshakeCodec.bytes(third))
                event("PROXY_FINISHED_OK_STREAM_AUTHORIZED suite=$selected user=${access.userId}")
                return NegotiatedStreamSession(HandshakeSession(schedule.traffic(secret, complete), hello.media, 0, complete,
                    hello.range, selected.cipher, protocolVersion = 2), selected, access.userId)
            } finally { secret.fill(0) }
        }
    }

    private fun authenticateProxy(hello: StreamClientHello): VerifiedAccessToken {
        require(hello.serverId == serverId)
        StreamHandshakeChecks.time(hello.issuedAt, hello.expiresAt, clock.instant().epochSecond)
        val key = CertificateValidation.validate(hello.chain, root, PeerIdentity(IdentityRole.PROXY, hello.proxyId), clock.instant())
        require(IdentitySignatures.verify(key, StreamHandshakeCodec.clientBytes(hello), hello.signature)) { "Invalid proxy stream signature" }
        event("PROXY_CERTIFICATE_AND_STREAM_SIGNATURE_OK")
        val access = tokens.verify(hello.token, serverId, hello.proxyId, key)
        require(hello.expiresAt <= access.expiresAt)
        event("AS_JWT_SIGNATURE_AUDIENCE_EXPIRY_AND_PROXY_BINDING_OK")
        return access
    }

    private fun receiveFinished(
        input: InputStream, response: StreamServerHello, secret: ByteArray, transcript: ByteArray, schedule: StreamKeySchedule,
    ): ssc.protocol.dto.ProtocolMessage {
        val third = StreamHandshakeCodec.read(input, MessageType.CLIENT_FINISHED)
        require(response.expiresAt > clock.instant().epochSecond)
        val aad = ProtocolMessageCodec.encodeHeader(third.header) + transcript
        val plaintext = StreamHandshakeChecks.openFinished(response.suite, schedule.finished(secret, transcript), third.payload, aad)
        try { StreamHandshakeCodec.validateFinished(plaintext, response.nonce) } finally { plaintext.fill(0) }
        return third
    }
}
