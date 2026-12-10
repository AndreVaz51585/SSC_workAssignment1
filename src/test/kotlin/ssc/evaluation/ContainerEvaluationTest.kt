package ssc.evaluation

import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Order
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.TestMethodOrder
import org.junit.jupiter.api.MethodOrderer
import ssc.auth.api.domain.*
import ssc.auth.api.http.AdminClient
import ssc.auth.authentication.*
import ssc.auth.browser.*
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import ssc.auth.password.PasswordProof
import ssc.auth.token.AuthTokenService
import ssc.metrics.StreamMetricsSnapshot
import ssc.protocol.handshake.wa2.*
import ssc.streaming.AuthenticatedStreamRelay
import java.net.URI
import java.net.http.*
import java.nio.file.*
import java.security.MessageDigest
import java.time.*
import java.util.Locale
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.*

/** Real container servers + host-side driver using the actual application components. No secrets in CSV/logs. */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation::class)
class ContainerEvaluationTest {
    private val directory = Path.of("runtime/evaluation")
    private val evidence = Path.of("docs/evaluation")
    private val pki = directory.resolve("pki")
    private val password = Files.readString(directory.resolve("keystore.secret")).toCharArray()
    private val account = Files.readString(directory.resolve("account.secret")).toCharArray()
    private val root = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
    private fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), password)
    private val encryption = identity(IdentityRole.AUTH_ENCRYPTION)
    private val signing = identity(IdentityRole.AUTH_SERVER)
    private val proxyIdentity = identity(IdentityRole.PROXY)
    private val base = URI("https://127.0.0.1:18443")
    private val admin = AdminClient(base, "admin-01", "auth-01", identity(IdentityRole.ADMIN), root, encryption.chain)
    private val auth = ProxyAuthentication(base, proxyIdentity, root)
    private val checks = mutableListOf<List<String>>()
    private val runs = mutableListOf<List<String>>()
    private var revision = 0L

    @BeforeAll fun registerDisposableUser() {
        Files.createDirectories(evidence)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(40)
        while (true) {
            try { revision = admin.execute(UserOperation.LIST).revision; break }
            catch (error: Exception) {
                if (System.nanoTime() >= deadline) throw error
                Thread.sleep(200)
            }
        }
        val existing = admin.execute(UserOperation.LIST)
        revision = existing.revision
        if (existing.users.any { it.userId == "alice@example.test" })
            revision = admin.execute(UserOperation.DELETE, "alice@example.test", expectedRevision = revision).revision
        val input = UserInput("alice@example.test", listOf("alice"), mapOf("course" to "SSC"), failedAttemptLimit = 3,
            certificateChain = identity(IdentityRole.USER).chain.map { it.encoded },
            passwordProof = PasswordProof.derive("alice@example.test", account))
        try { revision = admin.execute(UserOperation.CREATE, input = input, expectedRevision = revision).revision }
        finally { input.clearProof() }
        checkResult("CRUD-01", "user registered by signed encrypted ADMIN API", true)
    }

    private fun request(secret: CharArray = account): AuthenticationRequest {
        val nc = LocalCredentialPreparation.newClientChallenge()
        val offer = LocalCredentialPreparation.createOffer("proxy-01", "auth-01", "stream-01", proxyIdentity, root, nc)
        val encrypted = LocalCredentialPreparation.prepare(offer, "proxy-01", "auth-01", "stream-01", nc,
            "alice@example.test", listOf("alice"), mapOf("course" to "SSC"), secret, identity(IdentityRole.USER), encryption.chain, root)
        return auth.prepare(encrypted, offer)
    }

    private fun authenticate(): Pair<AuthenticationResponse, ssc.auth.token.VerifiedAccessToken> {
        val request = request()
        val response = auth.send(request)
        return response to assertNotNull(auth.validateResponse(request, response, "stream-01"))
    }

    @Test @Order(1) fun authenticationAndRejections() {
        val request = request()
        val response = auth.send(request)
        val verified = auth.validateResponse(request, response, "stream-01")
        checkResult("AUTH-01", "valid user proxy certificates signatures password and JWT", verified != null)
        val replay = auth.send(request)
        checkResult("AUTH-02", "replayed authentication denied without another token", !replay.accepted && replay.token.isEmpty())
        val changed = request.copy(signature = ByteArray(8))
        checkResult("AUTH-03", "invalid proxy signature denied", !auth.send(changed).accepted)
        val tokenService = AuthTokenService("auth-01", signing.chain, root)
        checkResult("JWT-01", "wrong audience rejected", runCatching {
            tokenService.verify(response.token, "wrong-stream", "proxy-01", proxyIdentity.chain.first().publicKey)
        }.isFailure)
        checkResult("JWT-02", "wrong proxy key rejected", runCatching {
            tokenService.verify(response.token, "stream-01", "proxy-01", identity(IdentityRole.ADMIN).chain.first().publicKey)
        }.isFailure)
        val expiredClock = Clock.fixed(Instant.now().plusSeconds(151), ZoneOffset.UTC)
        checkResult("JWT-03", "expired token rejected by controlled clock", runCatching {
            AuthTokenService("auth-01", signing.chain, root, expiredClock)
                .verify(response.token, "stream-01", "proxy-01", proxyIdentity.chain.first().publicKey)
        }.isFailure)
        repeat(3) { attempt ->
            checkResult("AUTH-FAIL-${attempt+1}", "wrong password denied and failure persisted", !auth.send(request("wrong-evaluation-password".toCharArray())).accepted)
        }
        val blocked = admin.execute(UserOperation.GET, "alice@example.test")
        checkResult("AUTH-04", "threshold blocks account with three recorded failures",
            blocked.users.single().status == AccountStatus.BLOCKED && blocked.users.single().failedAttempts == 3)
        checkResult("AUTH-05", "correct password cannot bypass blocked account", !auth.send(request()).accepted)
        revision = admin.execute(UserOperation.UNBLOCK, "alice@example.test", expectedRevision = blocked.revision).revision
        checkResult("AUTH-06", "administrative unblock restores successful authentication", authenticate().second.userId == "alice@example.test")
    }

    @Test @Order(2) fun realMovieDownloadsAndRangesInEverySuite() {
        for ((suite, port) in listOf(StreamSuite.TLS_AES_128_GCM_SHA256 to 18082,
            StreamSuite.TLS_AES_256_GCM_SHA384 to 18083, StreamSuite.TLS_CHACHA20_POLY1305_SHA256 to 18084)) {
            val (response, verified) = authenticate()
            val sessions = BrowserSessionStore()
            val pending = assertNotNull(sessions.view(null, true))
            sessions.completePairing(assertNotNull(pending.pairingCode), BrowserSession(response.token, verified))
            val active = assertNotNull(sessions.view(pending.cookie))
            val measurements = LinkedBlockingQueue<StreamMetricsSnapshot>()
            val handshake = ProxyStreamHandshake("proxy-01", "stream-01", proxyIdentity, root,
                AuthTokenService("auth-01", signing.chain, root), listOf(suite))
            val relay = AuthenticatedStreamRelay("127.0.0.1", port, handshake, metrics = { _, metric -> measurements.add(metric) })
            BrowserProxyServer(0, sessions, relay).use { browser ->
                browser.start()
                HttpClient.newHttpClient().use { http ->
                    fun get(path: String, cookie: Boolean = true, range: String? = null): HttpResponse<ByteArray> {
                        val request = HttpRequest.newBuilder(URI("http://127.0.0.1:${browser.port}$path")).timeout(Duration.ofSeconds(30))
                        if (cookie) request.header("Cookie", "ssc_browser=${active.cookie}")
                        if (range != null) request.header("Range", range)
                        return http.send(request.GET().build(), HttpResponse.BodyHandlers.ofByteArray())
                    }
                    checkResult("BROWSER-$suite", "unauthenticated catalog denied", get("/catalog", false).statusCode() == 401)
                    val catalog = get("/catalog")
                    assertNotNull(measurements.poll(5, TimeUnit.SECONDS))
                    checkResult("CATALOG-$suite", "catalog received over authenticated channel", catalog.statusCode() == 200 && catalog.body().toString(Charsets.UTF_8).contains("sintel.mp4"))
                    for (movie in listOf("sintel.mp4", "bunny.mp4")) {
                        val original = Files.readAllBytes(Path.of("media", movie))
                        // One range request warms provider/JIT paths; exclude it from comparison CSV.
                        get("/video/$movie", range = "bytes=0-16383")
                        assertNotNull(measurements.poll(5, TimeUnit.SECONDS))
                        repeat(3) { repetition ->
                            val started = System.nanoTime()
                            val downloaded = get("/video/$movie")
                            val requestMs = (System.nanoTime()-started)/1e6
                            val metric = assertNotNull(measurements.poll(5, TimeUnit.SECONDS))
                            val exact = downloaded.statusCode()==200 && MessageDigest.isEqual(sha(original), sha(downloaded.body()))
                            checkResult("DOWNLOAD-$suite-$movie-${repetition+1}", "full bytes and SHA256 match; END complete", exact && metric.completed)
                            check(metric.forwardedMediaBytes == original.size.toLong())
                            check(metric.forwardedMediaBlocks == metric.encryptedMediaBlocksReceived)
                            runs.add(listOf(suite.name, movie, (repetition+1).toString(), original.size.toString(), hex(sha(original)),
                                metric.encryptedMediaBlocksReceived.toString(), metric.forwardedMediaBlocks.toString(), metric.recordBytesReceived.toString(),
                                number(metric.elapsedNanos/1e6), number(metric.throughputKBps), number(requestMs)))
                            println("[METRICS] suite=$suite movie=$movie run=${repetition+1} bytes=${metric.forwardedMediaBytes} blocks=${metric.forwardedMediaBlocks} mediaMs=${number(metric.elapsedNanos/1e6)} kBps=${number(metric.throughputKBps)}")
                        }
                        val partial = get("/video/$movie", range = "bytes=1000-1999")
                        val metric = assertNotNull(measurements.poll(5, TimeUnit.SECONDS))
                        checkResult("RANGE-$suite-$movie", "206 exact byte selection and original length", partial.statusCode()==206 &&
                            partial.body().contentEquals(original.copyOfRange(1000,2000)) && metric.metadata?.totalLength==original.size.toLong())
                    }
                    val invalid = get("/video/sintel.mp4", range = "bytes=999999999999-")
                    assertNotNull(measurements.poll(5, TimeUnit.SECONDS))
                    checkResult("RANGE416-$suite", "unsatisfiable range rejected as authenticated 416", invalid.statusCode()==416)
                }
            }
        }
    }

    @Test @Order(3) fun activeNetworkAttacksAgainstContainerOrigin() {
        for (attack in TamperingBridge.Attack.entries) {
            val (response, _) = authenticate()
            val output = java.io.ByteArrayOutputStream()
            val metrics = ssc.metrics.StreamMetrics()
            TamperingBridge(18083, attack).use { adversary ->
                val outcome = runCatching {
                    java.net.Socket("127.0.0.1", adversary.port).use { socket ->
                        socket.soTimeout=5000
                        val handshake = ProxyStreamHandshake("proxy-01", "stream-01", proxyIdentity, root,
                            AuthTokenService("auth-01", signing.chain, root))
                        val session = handshake.perform(socket.getInputStream(), socket.getOutputStream(), response.token, "sintel.mp4")
                        ssc.protocol.stream.SecureStreamReceiver(session.session, session.suite.settings(), metrics)
                            .receive(socket.getInputStream(), output)
                    }
                }
                checkResult("NETWORK-$attack", "active fault rejected; no complete plaintext stream",
                    outcome.isFailure && metrics.result?.completed != true && output.size() < Files.size(Path.of("media/sintel.mp4")))
                println("[ATTACK] $attack accepted=false forwardedBytes=${output.size()} transferComplete=false")
            }
        }
    }

    @Test @Order(4) fun accountAndReplayProtectionSurviveContainerRestart() {
        val request = request()
        check(auth.send(request).accepted)
        val before = admin.execute(UserOperation.GET, "alice@example.test").users.single()
        val restart = ProcessBuilder("docker", "compose", "-p", "ssc-wa2-evaluation", "-f", "compose.wa2.yaml", "restart", "auth-server")
            .redirectErrorStream(true).start()
        restart.inputStream.bufferedReader().use { it.readText() }
        check(restart.waitFor(40, TimeUnit.SECONDS) && restart.exitValue()==0) { "Evaluation AS restart failed" }
        val deadline = System.nanoTime()+TimeUnit.SECONDS.toNanos(30)
        var after: UserView
        while(true) {
            try { after=admin.execute(UserOperation.GET,"alice@example.test").users.single(); break }
            catch(error:Exception) { if(System.nanoTime()>=deadline)throw error; Thread.sleep(200) }
        }
        checkResult("PERSIST-01", "account state survives Docker AS restart", before==after)
        check(Instant.now().epochSecond < request.expiresAt) { "Replay experiment expired before retry" }
        val replay = auth.send(request)
        checkResult("PERSIST-02", "completed authentication nonce remains rejected after Docker AS restart", !replay.accepted && replay.token.isEmpty())
    }

    @AfterAll fun saveEvidence() {
        writeCsv(evidence.resolve("container-checks.csv"), listOf("scenario", "expectation", "result"), checks)
        writeCsv(evidence.resolve("container-metrics.csv"), listOf("suite", "movie", "run", "originalBytes", "sha256",
            "encryptedBlocks", "forwardedBlocks", "protocolBytes", "mediaMs", "throughputKBps", "requestMs"), runs)
        Files.writeString(evidence.resolve("environment.txt"), "JVM=${System.getProperty("java.runtime.version")}\nOS=${System.getProperty("os.name")} ${System.getProperty("os.version")} ${System.getProperty("os.arch")}\nServers=Docker Linux; driver/browser proxy=host; loopback port mappings\nTrials=3 per movie/suite after one excluded warmup range; local cached files; no claim of statistical significance\n")
        auth.close()
        admin.transport.close()
        password.fill('\u0000'); account.fill('\u0000')
    }

    private fun checkResult(id: String, expected: String, pass: Boolean) {
        checks.add(listOf(id, expected, if(pass) "PASS" else "FAIL"))
        println("[${if(pass) "PASS" else "FAIL"}] $id: $expected")
        check(pass) { "Evaluation scenario failed: $id" }
    }
    private fun writeCsv(path: Path, header: List<String>, rows: List<List<String>>) {
        fun line(row: List<String>) = row.joinToString(",") { "\""+it.replace("\"","\"\"")+"\"" }
        Files.writeString(path, (listOf(header)+rows).joinToString("\n",postfix="\n",transform=::line))
    }
    private fun number(value: Double) = String.format(Locale.ROOT,"%.3f",value)
    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun hex(bytes: ByteArray) = java.util.HexFormat.of().formatHex(bytes)
}
