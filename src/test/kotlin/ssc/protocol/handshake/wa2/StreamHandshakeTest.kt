package ssc.protocol.handshake.wa2

import ssc.auth.credential.UserClaim
import ssc.auth.identity.*
import ssc.auth.setup.SetupCommand
import ssc.auth.token.AuthTokenService
import ssc.protocol.ProtocolMessageCodec
import ssc.protocol.dto.*
import ssc.protocol.stream.SecureStreamSender
import ssc.protocol.stream.SecureStreamReceiver
import java.io.*
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.time.Instant
import java.util.Comparator
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.*

class StreamHandshakeTest {
    private class Fixture : AutoCloseable {
        val directory = Files.createTempDirectory("wa2-stream-handshake-")
        val pki = directory.resolve("pki")
        private val password = "public-test-keystore-password".toCharArray()
        val root get() = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), password)
        val replay = StreamReplayCache()
        val tokens: AuthTokenService
        val token: String
        init {
            SetupCommand.create(pki, password)
            tokens = AuthTokenService("auth-01", identity(IdentityRole.AUTH_SERVER).chain, root)
            val now = Instant.now().epochSecond
            token = issue("stream-01", identity(IdentityRole.PROXY).chain.first().publicKey, now)
        }
        fun issue(audience: String, proxyKey: java.security.PublicKey, now: Long): String {
            val claim = UserClaim("alice@example.test", listOf("alice"), mapOf("course" to "SSC"), "proxy-01", "auth-01",
                audience, ByteArray(32) { 7 }, now, now + 120, ByteArray(32) { 1 }, identity(IdentityRole.USER).chain.first().publicKey.encoded)
            return tokens.issue(claim, proxyKey, identity(IdentityRole.AUTH_SERVER))
        }
        fun proxy(suites: List<StreamSuite> = StreamSuite.defaultPolicy) = ProxyStreamHandshake("proxy-01", "stream-01",
            identity(IdentityRole.PROXY), root, tokens, suites)
        fun server(policy: List<StreamSuite> = StreamSuite.defaultPolicy, cache: StreamReplayCache = replay) =
            ServerStreamHandshake("stream-01", identity(IdentityRole.STREAM_SERVER), root, tokens, cache, policy)
        fun hello(suites: List<StreamSuite> = StreamSuite.defaultPolicy): StreamClientHello = EphemeralEcdh().use {
            val now = Instant.now().epochSecond
            sign(StreamClientHello("proxy-01", "stream-01", token, suites, it.publicKey, random(), now, now + 30,
                "sample.mp4", "bytes=0-999", identity(IdentityRole.PROXY).chain))
        }
        fun sign(hello: StreamClientHello) = hello.copy(signature = IdentitySignatures.sign(identity(IdentityRole.PROXY).privateKey,
            StreamHandshakeCodec.clientBytes(hello)))
        fun frame(hello: StreamClientHello) = StreamHandshakeCodec.frame(MessageType.CLIENT_HELLO, StreamHandshakeCodec.encodeClient(hello))
        fun reject(hello: StreamClientHello): ByteArray {
            val output = ByteArrayOutputStream()
            assertFails { server().perform(ByteArrayInputStream(StreamHandshakeCodec.bytes(frame(hello))), output) }
            return output.toByteArray()
        }
        override fun close() {
            password.fill('\u0000')
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private class FrameOutput(
        private val target: OutputStream, private val transform: (ProtocolMessage) -> ProtocolMessage = { it },
    ) : OutputStream() {
        private val pending = ByteArrayOutputStream()
        val frames = mutableListOf<ProtocolMessage>()
        override fun write(value: Int) { pending.write(value) }
        override fun write(bytes: ByteArray, offset: Int, length: Int) { pending.write(bytes, offset, length) }
        override fun flush() {
            if (pending.size() == 0) return
            val frame = requireNotNull(ProtocolMessageCodec.read(ByteArrayInputStream(pending.toByteArray()), 65536))
            pending.reset(); frames.add(frame)
            ProtocolMessageCodec.write(target, transform(frame))
        }
    }

    private data class Exchange(
        val proxy: NegotiatedStreamSession, val server: NegotiatedStreamSession,
        val clientFrames: List<ProtocolMessage>, val data: ByteArray,
    )

    /** Real TCP on loopback; a successful client run must verify an authenticated media response too. */
    private fun exchange(
        f: Fixture, offered: List<StreamSuite> = StreamSuite.defaultPolicy, policy: List<StreamSuite> = StreamSuite.defaultPolicy,
        clientTransform: (ProtocolMessage) -> ProtocolMessage = { it }, serverTransform: (ProtocolMessage) -> ProtocolMessage = { it },
    ): Exchange {
        val data = ByteArray(16391) { (it * 31).toByte() }
        val pool = Executors.newSingleThreadExecutor()
        ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1")).use { listener ->
            val serverFuture = pool.submit(Callable {
                listener.accept().use { socket ->
                    socket.soTimeout = 4000
                    val output = FrameOutput(socket.getOutputStream(), serverTransform)
                    val negotiated = f.server(policy).perform(socket.getInputStream(), output)
                    SecureStreamSender(negotiated.session, negotiated.suite.settings()).send(ByteArrayInputStream(data),
                        socket.getOutputStream(), MediaResponseMetadata.full(data.size.toLong()))
                    negotiated
                }
            })
            try {
                Socket("127.0.0.1", listener.localPort).use { socket ->
                    socket.soTimeout = 4000
                    val output = FrameOutput(socket.getOutputStream(), clientTransform)
                    val negotiated = f.proxy(offered).perform(socket.getInputStream(), output, f.token, "sample.mp4", "bytes=0-999")
                    val received = ByteArrayOutputStream()
                    SecureStreamReceiver(negotiated.session, negotiated.suite.settings()).receive(socket.getInputStream(), received)
                    assertContentEquals(data, received.toByteArray())
                    return Exchange(negotiated, serverFuture.get(5, TimeUnit.SECONDS), output.frames.toList(), received.toByteArray())
                }
            } finally { pool.shutdownNow() }
        }
    }

    @Test
    fun `all three suites authenticate ECDHE and carry verified bytes over TCP`(): Unit = Fixture().use { f ->
        for (suite in StreamSuite.entries) {
            val result = exchange(f, listOf(suite))
            assertEquals(suite, result.server.suite)
            assertEquals(suite, result.proxy.suite)
            assertEquals("alice@example.test", result.server.userId)
            assertEquals("bytes=0-999", result.server.session.rangeHeader)
            assertEquals(2, result.server.session.protocolVersion)
            assertContentEquals(result.proxy.session.sessionId(), result.server.session.sessionId())
            assertEquals(suite.hashBytes, result.server.session.sessionId().size)
            assertEquals(suite.keyBytes * 8, result.server.session.keys.serverToProxy.key.sizeBits)
            assertContentEquals(result.proxy.session.keys.serverToProxy.key.copyBytes(), result.server.session.keys.serverToProxy.key.copyBytes())
            assertFalse(result.server.session.keys.serverToProxy.key.copyBytes().contentEquals(result.server.session.keys.proxyToServer.key.copyBytes()))
        }
    }

    @Test
    fun `server preference selects an offered suite and fresh sessions derive different keys`(): Unit = Fixture().use { f ->
        val offered = listOf(StreamSuite.TLS_AES_128_GCM_SHA256, StreamSuite.TLS_AES_256_GCM_SHA384)
        val first = exchange(f, offered)
        val second = exchange(f, offered)
        assertEquals(StreamSuite.TLS_AES_256_GCM_SHA384, first.server.suite)
        assertFalse(first.server.session.keys.serverToProxy.key.copyBytes().contentEquals(second.server.session.keys.serverToProxy.key.copyBytes()))
        assertFalse(first.server.session.sessionId().contentEquals(second.server.session.sessionId()))
    }

    @Test
    fun `ECDHE is symmetric ephemeral one use and rejects a different curve`() {
        EphemeralEcdh().use { alice -> EphemeralEcdh().use { bob ->
            val a = alice.agree(bob.publicKey); val b = bob.agree(alice.publicKey)
            try { assertContentEquals(a, b) } finally { a.fill(0); b.fill(0) }
            assertFails { alice.agree(bob.publicKey) }
        } }
        val other = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp384r1"))
        }.generateKeyPair()
        EphemeralEcdh().use { assertFails { it.agree(other.public.encoded) } }
    }

    @Test
    fun `changing signed offer public key suites or media fails before server response`(): Unit = Fixture().use { f ->
        val hello = f.hello()
        assertTrue(f.reject(hello.copy(media = "other.mp4")).isEmpty())
        assertTrue(f.reject(hello.copy(suites = listOf(StreamSuite.TLS_AES_128_GCM_SHA256))).isEmpty())
        val replacement = EphemeralEcdh().use { it.publicKey }
        assertTrue(f.reject(hello.copy(ephemeralPublicKey = replacement)).isEmpty())
        assertTrue(f.reject(hello.copy(signature = ByteArray(8))).isEmpty())
    }

    @Test
    fun `JWT signature audience and proxy key binding are enforced by stream server`(): Unit = Fixture().use { f ->
        val hello = f.hello()
        assertTrue(f.reject(f.sign(hello.copy(token = "invalid.jwt.token"))).isEmpty())
        val wrongAudience = f.issue("other-stream", f.identity(IdentityRole.PROXY).chain.first().publicKey, Instant.now().epochSecond)
        assertTrue(f.reject(f.sign(hello.copy(token = wrongAudience))).isEmpty())
        val wrongKey = f.issue("stream-01", f.identity(IdentityRole.ADMIN).chain.first().publicKey, Instant.now().epochSecond)
        assertTrue(f.reject(f.sign(hello.copy(token = wrongKey))).isEmpty())
    }

    @Test
    fun `expired JWT is rejected even when proxy signed a fresh hello`(): Unit = Fixture().use { f ->
        val original = com.nimbusds.jwt.SignedJWT.parse(f.token)
        val now = Instant.now().epochSecond
        val claims = com.nimbusds.jwt.JWTClaimsSet.Builder(original.jwtClaimsSet)
            .notBeforeTime(java.util.Date((now-121)*1000)).issueTime(java.util.Date((now-121)*1000))
            .expirationTime(java.util.Date((now-1)*1000)).build()
        val expired = com.nimbusds.jwt.SignedJWT(original.header, claims).apply {
            sign(com.nimbusds.jose.crypto.ECDSASigner(f.identity(IdentityRole.AUTH_SERVER).privateKey as java.security.interfaces.ECPrivateKey))
        }.serialize()
        assertTrue(f.reject(f.sign(f.hello().copy(token = expired))).isEmpty())
    }

    @Test
    fun `certificate role target identity and handshake time are checked`(): Unit = Fixture().use { f ->
        val hello = f.hello()
        assertTrue(f.reject(f.sign(hello.copy(chain = f.identity(IdentityRole.ADMIN).chain))).isEmpty())
        assertTrue(f.reject(f.sign(hello.copy(serverId = "other-stream"))).isEmpty())
        val now = Instant.now().epochSecond
        assertTrue(f.reject(f.sign(hello.copy(issuedAt = now-31, expiresAt = now-1))).isEmpty())
        assertTrue(f.reject(f.sign(hello.copy(issuedAt = now+10, expiresAt = now+30))).isEmpty())
    }

    @Test
    fun `replayed client hello is rejected across connections on the same server`(): Unit = Fixture().use { f ->
        val hello = f.hello()
        // First run lacks Finished and cannot authorize a stream, but consumes this valid nonce.
        assertTrue(f.reject(hello).isNotEmpty())
        assertTrue(f.reject(hello).isEmpty())
    }

    @Test
    fun `altered server negotiation signature certificate or request binding aborts proxy`(): Unit = Fixture().use { f ->
        for (alter in listOf<(StreamServerHello) -> StreamServerHello>(
            { it.copy(signature = ByteArray(8)) },
            { it.copy(requestHash = ByteArray(it.suite.hashBytes)) },
            { it.copy(chain = f.identity(IdentityRole.ADMIN).chain) },
            { it.copy(suite = StreamSuite.TLS_CHACHA20_POLY1305_SHA256) },
        )) {
            assertFails {
                exchange(f, listOf(StreamSuite.TLS_AES_128_GCM_SHA256), serverTransform = { frame ->
                    val changed = alter(StreamHandshakeCodec.decodeServer(frame.payload))
                    StreamHandshakeCodec.frame(MessageType.SERVER_HELLO, StreamHandshakeCodec.encodeServer(changed))
                })
            }
        }
    }

    @Test
    fun `server never returns a stream session for modified Finished`(): Unit = Fixture().use { f ->
        assertFails {
            exchange(f, clientTransform = { frame ->
                if (frame.header.message != MessageType.CLIENT_FINISHED) frame
                else frame.copy(payload = frame.payload.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() })
            })
        }
    }

    @Test
    fun `recorded Finished cannot authorize a stream after server replay cache restart`(): Unit = Fixture().use { f ->
        val original = exchange(f)
        val replayed = original.clientFrames.flatMap { StreamHandshakeCodec.bytes(it).asIterable() }.toByteArray()
        val output = ByteArrayOutputStream()
        assertFails { f.server(cache = StreamReplayCache()).perform(ByteArrayInputStream(replayed), output) }
        assertTrue(output.size() > 0) // Fresh ServerHello existed; the old Finished still failed.
    }

    @Test
    fun `no common suite and modified signed suite list cannot force fallback`(): Unit = Fixture().use { f ->
        assertFails { exchange(f, listOf(StreamSuite.TLS_AES_128_GCM_SHA256), listOf(StreamSuite.TLS_AES_256_GCM_SHA384)) }
        assertFails {
            exchange(f, clientTransform = { frame ->
                if (frame.header.message != MessageType.CLIENT_HELLO) frame
                else StreamHandshakeCodec.frame(MessageType.CLIENT_HELLO, StreamHandshakeCodec.encodeClient(
                    StreamHandshakeCodec.decodeClient(frame.payload).copy(suites = listOf(StreamSuite.TLS_AES_128_GCM_SHA256))))
            })
        }
    }

    @Test
    fun `codec and wire reject oversized truncated trailing and WA1 versioned handshakes`(): Unit = Fixture().use { f ->
        val frame = f.frame(f.hello())
        assertFails { StreamHandshakeCodec.decodeClient(frame.payload + byteArrayOf(1)) }
        assertFails { StreamHandshakeCodec.decodeClient(frame.payload.copyOf(frame.payload.size-1)) }
        assertFails { StreamHandshakeCodec.decodeClient(ByteArray(100000)) }
        val old = frame.copy(header = frame.header.copy(version = 1))
        assertFails { f.server().perform(ByteArrayInputStream(StreamHandshakeCodec.bytes(old)), ByteArrayOutputStream()) }
    }

    companion object { private fun random() = ByteArray(32).also(java.security.SecureRandom()::nextBytes) }
}
