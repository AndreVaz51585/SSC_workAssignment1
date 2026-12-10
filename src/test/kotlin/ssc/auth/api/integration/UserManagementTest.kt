package ssc.auth.api.integration

import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.domain.*
import ssc.auth.api.http.*
import ssc.auth.identity.*
import ssc.auth.password.PasswordHashing
import ssc.auth.password.PasswordProof
import ssc.auth.api.repository.UserRepository
import ssc.auth.api.service.UserService
import ssc.auth.setup.SetupCommand
import ssc.auth.api.transport.TlsContexts
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.Comparator
import java.util.concurrent.Executors
import kotlin.test.*

class UserManagementTest {
    private class Fixture : AutoCloseable {
        val directory = Files.createTempDirectory("wa2-management-")
        val pki = directory.resolve("pki")
        val password = "public-test-keystore-password".toCharArray()
        val dbPath = directory.resolve("as/auth.db")
        lateinit var database: AuthDatabase
        lateinit var repository: UserRepository
        lateinit var server: AuthHttpServer
        lateinit var client: AdminClient
        val root get() = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val base get() = URI("https://127.0.0.1:${server.port}")
        fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), password)

        init { SetupCommand.create(pki, password); start() }
        private fun start() {
            database = AuthDatabase(dbPath)
            repository = UserRepository(database)
            val service = UserService(repository, root, setOf("admin-01"))
            server = AuthHttpServer(InetSocketAddress("127.0.0.1", 0), service,
                identity(IdentityRole.AUTH_SERVER), identity(IdentityRole.AUTH_ENCRYPTION), root, "auth-01", setOf("admin-01")).start()
            client = AdminClient(base, "admin-01", "auth-01", identity(IdentityRole.ADMIN), root,
                identity(IdentityRole.AUTH_ENCRYPTION).chain)
        }
        fun restart() { client.transport.close(); server.close(); start() }
        fun input(status: AccountStatus = AccountStatus.ACTIVE, course: String = "SSC", withProof: Boolean = true): UserInput {
            val pass = "public-test-account-password".toCharArray()
            val proof = try { if (withProof) PasswordProof.derive("alice@example.test", pass) else null }
            finally { pass.fill('\u0000') }
            return UserInput("alice@example.test", listOf("alice"), mapOf("course" to course), status,
                certificateChain = identity(IdentityRole.USER).chain.map { it.encoded }, passwordProof = proof)
        }
        override fun close() {
            client.transport.close(); server.close(); password.fill('\u0000')
            Files.walk(directory).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    private fun expectStatus(status: Int, action: () -> Unit): OperationFailure =
        assertFailsWith<OperationFailure>(block = action).also { assertEquals(status, it.status) }

    @Test
    fun `https CRUD persists across restart and never exposes password verifier`(): Unit = Fixture().use { f ->
        assertEquals(0L, f.client.execute(UserOperation.LIST).revision)
        val input = f.input()
        val created = f.client.execute(UserOperation.CREATE, input.userId, input, 0)
        assertEquals(1L, created.revision)
        val stored = assertNotNull(f.repository.find(input.userId))
        assertEquals(3, stored.certificateChain.size)
        val proofInput = PasswordProof.verifierInput(requireNotNull(input.passwordProof))
        assertTrue(PasswordHashing.verify(proofInput, stored.passwordVerifier)); proofInput.fill('\u0000')
        val responseBytes = ManagementCodec.encodeResult(created)
        assertFalse(responseBytes.toString(Charsets.UTF_8).contains(stored.passwordVerifier.hashBase64))
        f.restart()
        assertEquals("SSC", f.client.execute(UserOperation.GET, input.userId).users.single().attributes["course"])
        val updated = f.client.execute(UserOperation.UPDATE, input.userId, f.input(course = "Updated", withProof = false), 1)
        assertEquals(2L, updated.revision)
        assertEquals("Updated", updated.users.single().attributes["course"])
        assertEquals(stored.passwordVerifier, f.repository.find(input.userId)?.passwordVerifier)
        assertEquals(3L, f.client.execute(UserOperation.DELETE, input.userId, expectedRevision = 2).revision)
        f.restart()
        assertTrue(f.client.execute(UserOperation.LIST).users.isEmpty())
        expectStatus(404) { f.client.execute(UserOperation.GET, input.userId) }
        input.clearProof()
    }

    @Test
    fun `replay remains rejected after server restart`(): Unit = Fixture().use { f ->
        val request = f.client.prepare(UserOperation.CREATE, input = f.input(), expectedRevision = 0)
        assertEquals(1L, f.client.send(request).revision)
        assertEquals("replayed_request", expectStatus(409) { f.client.send(request) }.code)
        f.restart()
        val replay = HttpRequest.newBuilder(request) { _, _ -> true }.uri(f.base.resolve(request.uri().rawPath)).build()
        assertEquals("replayed_request", expectStatus(409) { f.client.send(replay) }.code)
        assertEquals(1, f.client.execute(UserOperation.LIST).users.size)
    }

    @Test
    fun `proxy certificate and missing TLS client certificate cannot manage users`(): Unit = Fixture().use { f ->
        val signedAdminRequest = f.client.prepare(UserOperation.LIST)
        HttpClient.newBuilder().sslContext(TlsContexts.create(f.identity(IdentityRole.PROXY), f.root))
            .sslParameters(TlsContexts.parameters(true)).connectTimeout(Duration.ofSeconds(3)).build().use { proxyClient ->
                // Even a captured valid ADMIN application signature cannot be used with a PROXY TLS identity.
                assertEquals(403, proxyClient.send(signedAdminRequest, HttpResponse.BodyHandlers.ofByteArray()).statusCode())
            }
        HttpClient.newBuilder().sslContext(TlsContexts.create(null, f.root)).sslParameters(TlsContexts.parameters(true))
            .connectTimeout(Duration.ofSeconds(3)).build().use { anonymous ->
                assertFails { anonymous.send(signedAdminRequest, HttpResponse.BodyHandlers.ofByteArray()) }
            }
        assertTrue(f.client.execute(UserOperation.LIST).users.isEmpty())
    }

    @Test
    fun `signature body path and expiration checks precede any mutation`(): Unit = Fixture().use { f ->
        val request = f.client.prepare(UserOperation.CREATE, input = f.input(), expectedRevision = 0)
        val header = request.headers().firstValue(ManagementCodec.AUTH_HEADER).orElseThrow()
        val original = ManagementCodec.decodeRequestAuth(header)
        val badSignature = original.copy(signature = original.signature.copyOf().also { it[0] = 0 })
        val tampered = HttpRequest.newBuilder(request) { _, _ -> true }
            .setHeader(ManagementCodec.AUTH_HEADER, ManagementCodec.encodeRequestAuth(badSignature)).build()
        expectStatus(403) { f.client.send(tampered) }
        val changedBody = HttpRequest.newBuilder(request) { _, _ -> true }
            .POST(HttpRequest.BodyPublishers.ofByteArray(ByteArray(120))).build()
        expectStatus(403) { f.client.send(changedBody) }
        val changedPath = HttpRequest.newBuilder(request) { _, _ -> true }
            .uri(f.base.resolve("/management/users/other")).build()
        expectStatus(403) { f.client.send(changedPath) }
        val old = original.copy(issuedAt = Instant.now().epochSecond - 120, expiresAt = Instant.now().epochSecond - 60)
        val signedOld = old.copy(signature = IdentitySignatures.sign(f.identity(IdentityRole.ADMIN).privateKey,
            ManagementCodec.requestSigningBytes(old)))
        expectStatus(403) { f.client.send(HttpRequest.newBuilder(request) { _, _ -> true }
            .setHeader(ManagementCodec.AUTH_HEADER, ManagementCodec.encodeRequestAuth(signedOld)).build()) }
        assertEquals(0L, f.client.execute(UserOperation.LIST).revision)
    }

    @Test
    fun `enrolment rejects a certificate for another user and missing proof`(): Unit = Fixture().use { f ->
        expectStatus(400) { f.client.execute(UserOperation.CREATE, input = f.input().copy(userId = "bob@example.test"), expectedRevision = 0) }
        expectStatus(400) { f.client.execute(UserOperation.CREATE, input = f.input(withProof = false), expectedRevision = 0) }
        assertTrue(f.client.execute(UserOperation.LIST).users.isEmpty())
    }

    @Test
    fun `block and explicit unblock preserve account credentials`(): Unit = Fixture().use { f ->
        f.client.execute(UserOperation.CREATE, input = f.input(), expectedRevision = 0)
        val before = assertNotNull(f.repository.find("alice@example.test"))
        val blocked = f.client.execute(UserOperation.UPDATE, "alice@example.test", f.input(AccountStatus.BLOCKED, withProof = false), 1)
        assertEquals(AccountStatus.BLOCKED, blocked.users.single().status)
        expectStatus(409) { f.client.execute(UserOperation.UPDATE, "alice@example.test", f.input(withProof = false), 2) }
        val unblocked = f.client.execute(UserOperation.UNBLOCK, "alice@example.test", expectedRevision = 2)
        assertEquals(AccountStatus.ACTIVE, unblocked.users.single().status)
        assertEquals(0, unblocked.users.single().failedAttempts)
        assertEquals(before.passwordVerifier, f.repository.find("alice@example.test")?.passwordVerifier)
    }

    @Test
    fun `concurrent changes with the same revision cannot silently overwrite one another`(): Unit = Fixture().use { f ->
        f.client.execute(UserOperation.CREATE, input = f.input(), expectedRevision = 0)
        val one = f.client.prepare(UserOperation.UPDATE, "alice@example.test", f.input(course = "one", withProof = false), 1)
        val two = f.client.prepare(UserOperation.UPDATE, "alice@example.test", f.input(course = "two", withProof = false), 1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val futures = listOf(one, two).map { request -> pool.submit<Int> {
                try { f.client.send(request); 200 } catch (e: OperationFailure) { e.status }
            } }
            assertEquals(listOf(200, 409), futures.map { it.get() }.sorted())
        } finally { pool.shutdownNow() }
        val state = f.client.execute(UserOperation.GET, "alice@example.test")
        assertEquals(2L, state.revision)
        assertTrue(state.users.single().attributes["course"] in listOf("one", "two"))
    }

    @Test
    fun `SQL parameter values retain quotes without becoming SQL statements`(): Unit = Fixture().use { f ->
        val value = "x'); DROP TABLE users; --"
        val created = f.client.execute(UserOperation.CREATE, input = f.input(course = value), expectedRevision = 0)
        assertEquals(value, created.users.single().attributes["course"])
        assertNotNull(f.repository.find("alice@example.test"))
        assertEquals(1, f.client.execute(UserOperation.LIST).users.size)
    }

    @Test
    fun `failure during update rolls back account changes and nonce consumption`(): Unit = Fixture().use { f ->
        f.client.execute(UserOperation.CREATE, input = f.input(), expectedRevision = 0)
        f.database.connect().use { connection -> connection.createStatement().use {
            it.execute("""CREATE TRIGGER test_failure BEFORE INSERT ON attributes
                WHEN NEW.value='rollback-test' BEGIN SELECT RAISE(ABORT,'controlled test failure'); END""")
        } }
        val request = f.client.prepare(UserOperation.UPDATE, "alice@example.test", f.input(course = "rollback-test", withProof = false), 1)
        expectStatus(500) { f.client.send(request) }
        val state = f.client.execute(UserOperation.GET, "alice@example.test")
        assertEquals(1L, state.revision)
        assertEquals("SSC", state.users.single().attributes["course"])
        f.database.connect().use { connection -> connection.createStatement().use { it.execute("DROP TRIGGER test_failure") } }
        // The failed transaction consumed neither the mutation nor its nonce; retry may complete.
        assertEquals(2L, f.client.send(request).revision)
    }

    @Test
    fun `a second user with independent key and trusted certificate can be registered`(): Unit = Fixture().use { f ->
        val bobDirectory = f.directory.resolve("bob")
        SetupCommand.issueUser(f.pki, f.password, "bob@example.test", bobDirectory, f.password)
        val certificate = IdentityStore.readCertificate(bobDirectory.resolve("user.pem"))
        val alice = f.input()
        val bobPassword = "public-bob-test-password".toCharArray()
        val proof = try { PasswordProof.derive("bob@example.test", bobPassword) } finally { bobPassword.fill('\u0000') }
        val bob = UserInput("bob@example.test", listOf("bob"), mapOf("course" to "SSC"),
            certificateChain = listOf(certificate.encoded) + alice.certificateChain.drop(1), passwordProof = proof)
        f.client.execute(UserOperation.CREATE, input = alice, expectedRevision = 0)
        val result = f.client.execute(UserOperation.CREATE, input = bob, expectedRevision = 1)
        assertEquals("bob@example.test", result.users.single().userId)
        assertEquals(2, f.client.execute(UserOperation.LIST).users.size)
        assertFalse(requireNotNull(f.repository.find("alice@example.test")).publicKey.contentEquals(
            requireNotNull(f.repository.find("bob@example.test")).publicKey))
        alice.clearProof(); bob.clearProof()
    }
}
