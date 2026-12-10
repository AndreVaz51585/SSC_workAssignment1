package ssc.streaming

import ssc.auth.credential.UserClaim
import ssc.auth.identity.*
import ssc.auth.setup.SetupCommand
import ssc.auth.token.AuthTokenService
import ssc.protocol.ProtocolMessageCodec
import ssc.protocol.dto.MessageHeader
import ssc.protocol.dto.MessageType
import ssc.protocol.handshake.wa2.*
import ssc.protocol.stream.SecureStreamReceiver
import java.io.ByteArrayOutputStream
import java.io.RandomAccessFile
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.file.Files
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.*

class StreamConnectionTimeoutTest {
    private class Fixture : AutoCloseable {
        val directory = Files.createTempDirectory("wa2-connection-timeout-")
        val pki = directory.resolve("pki")
        val media = Files.createDirectory(directory.resolve("media"))
        val secret = "public-test-keystore-password".toCharArray()
        val timedOutTransfers = CountDownLatch(4)
        val server: AuthenticatedStreamServer
        val proxy: ProxyStreamHandshake
        val token: String
        init {
            SetupCommand.create(pki, secret)
            val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
            fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), secret)
            val signing = identity(IdentityRole.AUTH_SERVER)
            val proxyIdentity = identity(IdentityRole.PROXY)
            val tokens = AuthTokenService("auth-01", signing.chain, root)
            val now = Instant.now().epochSecond
            token = tokens.issue(UserClaim("alice@example.test", listOf("alice"), mapOf("course" to "SSC"),
                "proxy-01", "auth-01", "stream-01", ByteArray(32) { 7 }, now, now + 120,
                ByteArray(32) { 1 }, identity(IdentityRole.USER).chain.first().publicKey.encoded),
                proxyIdentity.chain.first().publicKey, signing)
            RandomAccessFile(media.resolve("large.mp4").toFile(), "rw").use { it.setLength(128L * 1024 * 1024) }
            Files.write(media.resolve("small.mp4"), byteArrayOf(1, 2, 3))
            server = AuthenticatedStreamServer(InetSocketAddress("127.0.0.1", 0), media,
                ServerStreamHandshake("stream-01", identity(IdentityRole.STREAM_SERVER), root, tokens, StreamReplayCache()),
                handshakeTimeoutMillis = 1000, transferIdleMillis = 600,
                event = { if (it == "STREAM_CONNECTION_TIMED_OUT stage=transfer") timedOutTransfers.countDown() }).start()
            proxy = ProxyStreamHandshake("proxy-01", "stream-01", proxyIdentity, root, tokens)
        }
        fun connect() = Socket().apply {
            receiveBufferSize = 1024
            connect(InetSocketAddress("127.0.0.1", server.port), 1000)
            soTimeout = 2500
        }
        fun legitimateDownload() = connect().use { socket ->
            val session = proxy.perform(socket.getInputStream(), socket.getOutputStream(), token, "small.mp4")
            val output = ByteArrayOutputStream()
            SecureStreamReceiver(session.session, session.suite.settings()).receive(socket.getInputStream(), output)
            assertContentEquals(byteArrayOf(1, 2, 3), output.toByteArray())
        }
        override fun close() {
            server.close(); secret.fill('\u0000')
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    @Test
    fun `slow incomplete Hellos cannot keep all four workers occupied`() = Fixture().use { f ->
        val sockets = List(4) { f.connect() }
        val writer = Executors.newSingleThreadScheduledExecutor()
        try {
            val header = ProtocolMessageCodec.encodeHeader(MessageHeader(2, 1, MessageType.CLIENT_HELLO, 60_000))
            sockets.forEach { it.getOutputStream().write(header) }
            writer.scheduleAtFixedRate({ sockets.forEach { runCatching { it.getOutputStream().write(0) } } },
                0, 100, TimeUnit.MILLISECONDS)
            // Bytes keep arriving well within SO_TIMEOUT; only the absolute deadline releases these workers.
            f.legitimateDownload()
        } finally { writer.shutdownNow(); sockets.forEach { it.close() } }
    }

    @Test
    fun `authenticated nonreading consumers are closed and workers recover`() = Fixture().use { f ->
        val sockets = List(4) { f.connect() }
        try {
            sockets.forEach { f.proxy.perform(it.getInputStream(), it.getOutputStream(), f.token, "large.mp4") }
            // No media reads: the large response fills the kernel send buffer and blocks the server write.
            assertTrue(f.timedOutTransfers.await(5, TimeUnit.SECONDS), "All four blocked writes must time out")
            f.legitimateDownload()
        } finally { sockets.forEach { it.close() } }
    }
}
