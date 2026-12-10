package ssc.streaming

import ssc.HttpUtil
import ssc.auth.api.authentication.*
import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.domain.*
import ssc.auth.api.http.AuthHttpServer
import ssc.auth.api.repository.UserRepository
import ssc.auth.api.service.UserService
import ssc.auth.authentication.*
import ssc.auth.browser.*
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import ssc.auth.password.PasswordProof
import ssc.auth.setup.SetupCommand
import ssc.auth.token.AuthTokenService
import ssc.metrics.StreamMetricsSnapshot
import ssc.protocol.handshake.wa2.*
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.*
import java.util.Comparator
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.*

class IntegratedStreamingTest {
    private class MutableClock(var time: Instant = Instant.now()) : Clock() {
        override fun instant() = time
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId): Clock = this
    }

    private class Fixture(
        val policy: List<StreamSuite> = StreamSuite.defaultPolicy,
        offered: List<StreamSuite> = policy,
    ) : AutoCloseable {
        val directory = Files.createTempDirectory("wa2-integrated-stream-")
        val pki = directory.resolve("pki")
        val media = Files.createDirectory(directory.resolve("media"))
        val bytes = ByteArray(66001) { (it * 17).toByte() }
        val unicode = "vídeo + teste.mp4"
        private val password = "public-test-keystore-password".toCharArray()
        private val accountPassword = "public-test-account-password".toCharArray()
        val root get() = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), password)
        val clock = MutableClock()
        val sessions = BrowserSessionStore(clock)
        val http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        val measurements = LinkedBlockingQueue<StreamMetricsSnapshot>()
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val asServer: AuthHttpServer
        val origin: AuthenticatedStreamServer
        val browser: BrowserProxyServer
        val authProxy: ProxyAuthentication
        val login: ProxyLoginServer

        init {
            SetupCommand.create(pki, password)
            Files.write(media.resolve("sample.mp4"), bytes)
            Files.write(media.resolve(unicode), bytes.copyOf(517))
            Files.write(media.resolve("empty.mp4"), byteArrayOf())
            Files.write(directory.resolve("outside.mp4"), bytes)
            val database = AuthDatabase(directory.resolve("as/auth.db"))
            val repository = UserRepository(database)
            val users = UserService(repository, root, setOf("admin-01"))
            val input = UserInput("alice@example.test", listOf("alice"), mapOf("course" to "SSC"),
                certificateChain = identity(IdentityRole.USER).chain.map { it.encoded },
                passwordProof = PasswordProof.derive("alice@example.test", accountPassword))
            val now = Instant.now().epochSecond
            try { users.createUser(RequestReceipt("admin-01", UUID.randomUUID().toString(), now+60, now), 0, input) }
            finally { input.clearProof() }
            val signing = identity(IdentityRole.AUTH_SERVER)
            val encryption = identity(IdentityRole.AUTH_ENCRYPTION)
            asServer = AuthHttpServer(InetSocketAddress("127.0.0.1", 0), users, signing, encryption, root, "auth-01", setOf("admin-01"))
            asServer.registerAuthentication(AuthenticationHandler(AuthenticationService(AuthenticationRepository(database, repository),
                signing, encryption, root, "auth-01", setOf("stream-01"))))
            asServer.start()
            val tokens = AuthTokenService("auth-01", signing.chain, root)
            val serverHandshake = ServerStreamHandshake("stream-01", identity(IdentityRole.STREAM_SERVER), root, tokens,
                StreamReplayCache(), policy, event = { events.add(it) })
            origin = AuthenticatedStreamServer(InetSocketAddress("127.0.0.1", 0), media, serverHandshake) { events.add(it) }.start()
            val proxyHandshake = ProxyStreamHandshake("proxy-01", "stream-01", identity(IdentityRole.PROXY), root, tokens, offered)
            val relay = AuthenticatedStreamRelay("127.0.0.1", origin.port, proxyHandshake,
                metrics = { _, value -> measurements.add(value) })
            browser = BrowserProxyServer(0, sessions, relay).start()
            authProxy = ProxyAuthentication(URI("https://127.0.0.1:${asServer.port}"), identity(IdentityRole.PROXY), root)
            login = ProxyLoginServer(0, authProxy, identity(IdentityRole.PROXY), root, "proxy-01", "auth-01", "stream-01", sessions).start()
        }

        fun request(path: String, cookie: String? = null, vararg headers: String): HttpResponse<ByteArray> {
            val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:${browser.port}$path")).timeout(Duration.ofSeconds(15))
            if (cookie != null) builder.header("Cookie", "ssc_browser=$cookie")
            for (header in headers) builder.header(header.substringBefore(':'), header.substringAfter(':').trim())
            return http.send(builder.GET().build(), HttpResponse.BodyHandlers.ofByteArray())
        }
        private fun cookie(response: HttpResponse<ByteArray>) = response.headers().firstValue("Set-Cookie").orElseThrow()
            .substringAfter("ssc_browser=").substringBefore(';')

        fun authenticate(): String {
            val pending = cookie(request("/"))
            val code = assertNotNull(sessions.view(pending)?.pairingCode)
            Socket("127.0.0.1", login.port).use { socket ->
                socket.soTimeout = 10000
                val output = DataOutputStream(socket.getOutputStream())
                val input = DataInputStream(socket.getInputStream())
                val nc = LocalCredentialPreparation.newClientChallenge()
                AuthenticationCodec.writeFrame(output, nc)
                val offer = AuthenticationCodec.decodeOffer(AuthenticationCodec.readFrame(input))
                LocalCredentialPreparation.validateOffer(offer, root, "proxy-01", "auth-01", "stream-01", nc)
                AuthenticationCodec.writeFrame(output, code.toByteArray(Charsets.US_ASCII))
                val encrypted = LocalCredentialPreparation.prepare(offer, "proxy-01", "auth-01", "stream-01", nc,
                    "alice@example.test", listOf("alice"), mapOf("course" to "SSC"), accountPassword,
                    identity(IdentityRole.USER), identity(IdentityRole.AUTH_ENCRYPTION).chain, root)
                AuthenticationCodec.writeFrame(output, AuthenticationCodec.encodeCredential(encrypted))
                val request = AuthenticationCodec.decodeRequest(AuthenticationCodec.readFrame(input))
                val response = AuthenticationCodec.decodeResponse(AuthenticationCodec.readFrame(input))
                assertNotNull(ProxyAuthentication.validateResponse(request, response, "stream-01", root))
            }
            return cookie(request("/session/status", pending))
        }

        fun metric() = assertNotNull(measurements.poll(5, TimeUnit.SECONDS))
        override fun close() {
            login.close(); browser.close(); origin.close(); authProxy.close(); asServer.close(); http.close()
            password.fill('\u0000'); accountPassword.fill('\u0000')
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    @Test
    fun `all suites integrate local login AS JWT browser catalog and protected content`(): Unit {
        for (suite in StreamSuite.entries) Fixture(listOf(suite)).use { f ->
            val cookie = f.authenticate()
            val catalog = f.request("/catalog", cookie)
            assertEquals(200, catalog.statusCode())
            assertTrue(catalog.body().toString(Charsets.UTF_8).split('\n').contains(HttpUtil.encodeName(f.unicode)))
            assertTrue(f.metric().completed)
            val response = f.request("/video/sample.mp4", cookie)
            assertEquals(200, response.statusCode())
            assertEquals("video/mp4", response.headers().firstValue("Content-Type").orElseThrow())
            assertEquals(f.bytes.size.toString(), response.headers().firstValue("Content-Length").orElseThrow())
            assertContentEquals(f.bytes, response.body())
            val metric = f.metric()
            assertTrue(metric.completed)
            assertEquals(f.bytes.size.toLong(), metric.decryptedMediaBytes)
            assertEquals(f.bytes.size.toLong(), metric.forwardedMediaBytes)
            assertEquals(metric.encryptedMediaBlocksReceived, metric.forwardedMediaBlocks)
            assertEquals(f.bytes.size.toLong(), metric.metadata?.totalLength)
            assertTrue(f.events.any { it.contains("STREAM_REQUEST_ACCEPTED suite=$suite") })
        }
    }

    @Test
    fun `ranges preserve exact closed open suffix and oversized byte selection`(): Unit = Fixture().use { f ->
        val cookie = f.authenticate()
        for ((range, start, end) in listOf(Triple("bytes=1000-1999", 1000, 1999),
            Triple("bytes=65000-", 65000, f.bytes.lastIndex), Triple("bytes=-500", f.bytes.size-500, f.bytes.lastIndex),
            Triple("bytes=65000-999999999999999999", 65000, f.bytes.lastIndex))) {
            val response = f.request("/video/sample.mp4", cookie, "Range: $range")
            assertEquals(206, response.statusCode())
            assertEquals("bytes $start-$end/${f.bytes.size}", response.headers().firstValue("Content-Range").orElseThrow())
            assertContentEquals(f.bytes.copyOfRange(start, end+1), response.body())
            val metric = f.metric()
            assertEquals(f.bytes.size.toLong(), metric.metadata?.totalLength)
            assertEquals((end-start+1).toLong(), metric.forwardedMediaBytes)
        }
    }

    @Test
    fun `missing empty and unsatisfiable resources remain authenticated empty HTTP responses`(): Unit = Fixture().use { f ->
        val cookie = f.authenticate()
        for ((path, expected, headers) in listOf(
            Triple("/video/missing.mp4", 404, emptyArray<String>()),
            Triple("/video/empty.mp4", 200, emptyArray<String>()),
            Triple("/video/sample.mp4", 416, arrayOf("Range: bytes=${f.bytes.size}-")),
        )) {
            val response = f.request(path, cookie, *headers)
            assertEquals(expected, response.statusCode())
            assertTrue(response.body().isEmpty())
            assertTrue(f.metric().completed)
            if (expected==416) assertEquals("bytes */${f.bytes.size}", response.headers().firstValue("Content-Range").orElseThrow())
        }
    }

    @Test
    fun `malformed multipart and If Range conservatively request full content`(): Unit = Fixture().use { f ->
        val cookie = f.authenticate()
        for (headers in listOf(arrayOf("Range: bytes=0-1,5-6"), arrayOf("Range: bytes=10-1"),
            arrayOf("Range: bytes=0-99", "If-Range: \"unknown\""))) {
            val response = f.request("/video/sample.mp4", cookie, *headers)
            assertEquals(200, response.statusCode())
            assertContentEquals(f.bytes, response.body())
            assertTrue(f.metric().completed)
        }
    }

    @Test
    fun `unicode filenames and traversal protections survive the authenticated bridge`(): Unit = Fixture().use { f ->
        val cookie = f.authenticate()
        val response = f.request("/video/"+HttpUtil.encodeName(f.unicode), cookie)
        assertEquals(200, response.statusCode())
        assertContentEquals(f.bytes.copyOf(517), response.body())
        f.metric()
        assertEquals(404, f.request("/video/"+HttpUtil.encodeName("../outside.mp4"), cookie).statusCode())
        assertTrue(f.metric().completed)
    }

    @Test
    fun `unauthenticated or expired browser never initiates an origin request`(): Unit = Fixture().use { f ->
        assertEquals(401, f.request("/catalog").statusCode())
        assertEquals(401, f.request("/video/sample.mp4").statusCode())
        assertTrue(f.events.isEmpty())
        val cookie = f.authenticate()
        f.clock.time = f.clock.time.plusSeconds(151)
        assertEquals(401, f.request("/catalog", cookie).statusCode())
        assertTrue(f.events.isEmpty())
        assertTrue(f.measurements.isEmpty())
    }

    @Test
    fun `streaming validates AS token offline after successful authentication`(): Unit = Fixture().use { f ->
        val cookie = f.authenticate()
        f.asServer.close()
        val response = f.request("/video/sample.mp4", cookie)
        assertEquals(200, response.statusCode())
        assertContentEquals(f.bytes, response.body())
        assertTrue(f.metric().completed)
    }

    @Test
    fun `unreachable origin fails as 502 without plaintext or PSK fallback`(): Unit = Fixture().use { f ->
        val cookie = f.authenticate()
        f.origin.close()
        assertEquals(502, f.request("/video/sample.mp4", cookie).statusCode())
        assertTrue(f.measurements.isEmpty())
    }

    @Test
    fun `no common suite fails closed at HTTP bridge`(): Unit = Fixture(
        listOf(StreamSuite.TLS_AES_256_GCM_SHA384), listOf(StreamSuite.TLS_AES_128_GCM_SHA256),
    ).use { f ->
        val cookie = f.authenticate()
        assertEquals(502, f.request("/catalog", cookie).statusCode())
        assertTrue(f.events.none { it.startsWith("STREAM_REQUEST_ACCEPTED") })
        assertTrue(f.measurements.isEmpty())
    }
}
