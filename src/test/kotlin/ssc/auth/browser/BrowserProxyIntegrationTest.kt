package ssc.auth.browser

import ssc.auth.api.authentication.*
import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.domain.*
import ssc.auth.api.http.AuthHttpServer
import ssc.auth.api.repository.UserRepository
import ssc.auth.api.service.UserService
import ssc.auth.authentication.*
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import ssc.auth.password.PasswordProof
import ssc.auth.setup.SetupCommand
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.URI
import java.net.Socket
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.*
import java.util.Comparator
import java.util.UUID
import kotlin.test.*

class BrowserProxyIntegrationTest {
    private class MutableClock(var time: Instant = Instant.now()) : Clock() {
        override fun instant() = time
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId): Clock = this
    }

    private class Fixture : AutoCloseable {
        val directory = Files.createTempDirectory("wa2-browser-")
        val pki = directory.resolve("pki")
        val password = "public-test-keystore-password".toCharArray()
        val accountPassword = "public-test-account-password".toCharArray()
        val clock = MutableClock()
        val sessions = BrowserSessionStore(clock)
        val http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
        val root get() = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), password)
        val repository: UserRepository
        val asServer: AuthHttpServer
        val proxy: ProxyAuthentication
        val browser: BrowserProxyServer
        val login: ProxyLoginServer
        val origin get() = "http://127.0.0.1:${browser.port}"

        init {
            SetupCommand.create(pki, password)
            val database = AuthDatabase(directory.resolve("as/auth.db"))
            repository = UserRepository(database)
            val users = UserService(repository, root, setOf("admin-01"))
            val input = UserInput("alice@example.test", listOf("alice"), mapOf("course" to "SSC"),
                certificateChain = identity(IdentityRole.USER).chain.map { it.encoded },
                passwordProof = PasswordProof.derive("alice@example.test", accountPassword))
            try {
                val now = Instant.now().epochSecond
                users.createUser(RequestReceipt("admin-01", UUID.randomUUID().toString(), now + 60, now), 0, input)
            } finally { input.clearProof() }
            val signing = identity(IdentityRole.AUTH_SERVER)
            val encryption = identity(IdentityRole.AUTH_ENCRYPTION)
            asServer = AuthHttpServer(java.net.InetSocketAddress("127.0.0.1", 0), users, signing, encryption, root, "auth-01", setOf("admin-01"))
            asServer.registerAuthentication(AuthenticationHandler(AuthenticationService(
                AuthenticationRepository(database, repository), signing, encryption, root, "auth-01", setOf("stream-01"))))
            asServer.start()
            proxy = ProxyAuthentication(URI("https://127.0.0.1:${asServer.port}"), identity(IdentityRole.PROXY), root)
            browser = BrowserProxyServer(0, sessions).start()
            login = ProxyLoginServer(0, proxy, identity(IdentityRole.PROXY), root, "proxy-01", "auth-01", "stream-01", sessions).start()
        }

        fun request(path: String, cookie: String? = null, method: String = "GET", body: String = "", origin: String? = null): HttpResponse<String> {
            val builder = HttpRequest.newBuilder(URI(this.origin + path)).timeout(Duration.ofSeconds(10))
            if (cookie != null) builder.header("Cookie", "ssc_browser=$cookie")
            if (origin != null) builder.header("Origin", origin)
            if (method == "POST") builder.header("Content-Type", "application/x-www-form-urlencoded")
            return http.send(builder.method(method, if (body.isEmpty()) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString())
        }

        fun cookie(response: HttpResponse<String>): String = response.headers().firstValue("Set-Cookie").orElseThrow().substringAfter("ssc_browser=").substringBefore(';')
        fun openBrowser(): String = cookie(request("/"))
        fun authenticate(code: String, password: CharArray = accountPassword): AuthenticationResponse = Socket("127.0.0.1", login.port).use { socket ->
            socket.soTimeout = 10_000
            val output = DataOutputStream(socket.getOutputStream())
            val input = DataInputStream(socket.getInputStream())
            val nc = LocalCredentialPreparation.newClientChallenge()
            AuthenticationCodec.writeFrame(output, nc)
            val offer = AuthenticationCodec.decodeOffer(AuthenticationCodec.readFrame(input))
            LocalCredentialPreparation.validateOffer(offer, root, "proxy-01", "auth-01", "stream-01", nc)
            AuthenticationCodec.writeFrame(output, code.toByteArray(Charsets.US_ASCII))
            val credential = LocalCredentialPreparation.prepare(offer, "proxy-01", "auth-01", "stream-01", nc,
                "alice@example.test", listOf("alice"), mapOf("course" to "SSC"), password,
                identity(IdentityRole.USER), identity(IdentityRole.AUTH_ENCRYPTION).chain, root)
            AuthenticationCodec.writeFrame(output, AuthenticationCodec.encodeCredential(credential))
            val request = AuthenticationCodec.decodeRequest(AuthenticationCodec.readFrame(input))
            AuthenticationCodec.decodeResponse(AuthenticationCodec.readFrame(input)).also {
                ProxyAuthentication.validateResponse(request, it, "stream-01", root)
            }
        }

        override fun close() {
            login.close(); browser.close(); proxy.close(); asServer.close(); http.close()
            password.fill('\u0000'); accountPassword.fill('\u0000')
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    @Test
    fun `browser is denied until real USER proxy AS authentication and cookie rotation`(): Unit = Fixture().use { f ->
        assertEquals(401, f.request("/catalog").statusCode())
        val pending = f.openBrowser()
        val otherBrowser = f.openBrowser()
        val code = assertNotNull(f.sessions.view(pending)?.pairingCode)
        val auth = f.authenticate(code)
        assertTrue(auth.accepted)
        assertEquals(401, f.request("/catalog", pending).statusCode())
        val activated = f.request("/session/status", pending)
        val activeCookie = f.cookie(activated)
        assertNotEquals(pending, activeCookie)
        assertTrue(activated.body().contains("\"authenticated\":true"))
        assertFalse(activated.body().contains(auth.token))
        assertTrue(activated.headers().firstValue("Set-Cookie").orElseThrow().contains("HttpOnly; SameSite=Strict"))
        assertEquals(401, f.request("/catalog", otherBrowser).statusCode())
        assertEquals(401, f.request("/catalog", pending).statusCode())
        assertEquals(503, f.request("/catalog", activeCookie).statusCode())
        assertEquals(503, f.request("/video/sample.mp4", activeCookie).statusCode())
        assertFails { f.sessions.requirePairing(code) }
    }

    @Test
    fun `wrong password never activates browser and records account failure`(): Unit = Fixture().use { f ->
        val cookie = f.openBrowser()
        val code = assertNotNull(f.sessions.view(cookie)?.pairingCode)
        assertFalse(f.authenticate(code, "wrong-account-password".toCharArray()).accepted)
        assertEquals(1, f.repository.find("alice@example.test")?.failedAttempts)
        assertTrue(f.request("/session/status", cookie).body().contains("\"authenticated\":false"))
        assertEquals(401, f.request("/catalog", cookie).statusCode())
        // Retry uses a fresh authentication nonce while the browser pairing remains pending.
        assertTrue(f.authenticate(code).accepted)
    }

    @Test
    fun `expired pairing is rejected before contacting AS`(): Unit = Fixture().use { f ->
        val cookie = f.openBrowser()
        val code = assertNotNull(f.sessions.view(cookie)?.pairingCode)
        f.clock.time = f.clock.time.plusSeconds(121)
        assertFails { f.authenticate(code) }
        assertEquals(0, f.repository.find("alice@example.test")?.failedAttempts)
        assertEquals(401, f.request("/session/status", cookie).statusCode())
    }

    @Test
    fun `logout requires same origin and CSRF then invalidates cookie`(): Unit = Fixture().use { f ->
        val pending = f.openBrowser()
        f.authenticate(assertNotNull(f.sessions.view(pending)?.pairingCode))
        val cookie = f.cookie(f.request("/session/status", pending))
        val csrf = assertNotNull(f.sessions.view(cookie)).csrf
        assertEquals(400, f.request("/session/logout", cookie, "POST", "csrf=$csrf", "http://attacker.test").statusCode())
        assertEquals(400, f.request("/session/logout", cookie, "POST", "csrf=$csrf").statusCode())
        assertEquals(403, f.request("/session/logout", cookie, "POST", "csrf=wrong", f.origin).statusCode())
        assertEquals(503, f.request("/catalog", cookie).statusCode())
        assertEquals(303, f.request("/session/logout", cookie, "POST", "csrf=$csrf", f.origin).statusCode())
        assertEquals(401, f.request("/catalog", cookie).statusCode())
    }

    @Test
    fun `browser session expires with JWT and never authorizes fresh unauthenticated browser`(): Unit = Fixture().use { f ->
        val pending = f.openBrowser()
        f.authenticate(assertNotNull(f.sessions.view(pending)?.pairingCode))
        val cookie = f.cookie(f.request("/session/status", pending))
        f.clock.time = f.clock.time.plusSeconds(151)
        assertEquals(401, f.request("/catalog", cookie).statusCode())
        assertEquals(401, f.request("/session/status", cookie).statusCode())
        assertEquals(401, f.request("/catalog", f.openBrowser()).statusCode())
    }

    @Test
    fun `unknown or reused browser pairing never grants session`(): Unit = Fixture().use { f ->
        assertFails { f.authenticate("A".repeat(43)) }
        val pending = f.openBrowser()
        val code = assertNotNull(f.sessions.view(pending)?.pairingCode)
        f.authenticate(code)
        assertFails { f.authenticate(code) }
        assertEquals(401, f.request("/catalog").statusCode())
    }

    @Test
    fun `HTTP rejects hostile Host Origin and duplicate session cookies`(): Unit = Fixture().use { f ->
        assertEquals(400, f.request("/", origin = "http://attacker.test").statusCode())
        Socket("127.0.0.1", f.browser.port).use { socket ->
            socket.soTimeout = 5000
            socket.getOutputStream().write("GET / HTTP/1.1\r\nHost: attacker.test\r\nConnection: close\r\n\r\n".toByteArray())
            assertTrue(socket.getInputStream().bufferedReader().readLine().contains("400"))
        }
        val cookie = f.openBrowser()
        val request = HttpRequest.newBuilder(URI(f.origin + "/catalog"))
            .header("Cookie", "ssc_browser=$cookie; ssc_browser=$cookie").build()
        assertEquals(400, f.http.send(request, HttpResponse.BodyHandlers.ofString()).statusCode())
    }

    @Test
    fun `login page has restrictive CSP no credential form and bounded session allocation`(): Unit = Fixture().use { f ->
        val page = f.request("/")
        assertTrue(page.headers().firstValue("Content-Security-Policy").orElseThrow().contains("frame-ancestors 'none'"))
        assertEquals("same-origin", page.headers().firstValue("Referrer-Policy").orElseThrow())
        assertEquals("no-store", page.headers().firstValue("Cache-Control").orElseThrow())
        assertFalse(page.body().contains("type=\"password\""))
        repeat(31) { assertEquals(200, f.request("/").statusCode()) }
        assertEquals(429, f.request("/").statusCode())
    }
}
