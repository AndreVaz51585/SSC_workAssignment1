package ssc.auth.authentication

import ssc.auth.api.authentication.*
import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.domain.*
import ssc.auth.api.http.AuthHttpServer
import ssc.auth.api.repository.UserRepository
import ssc.auth.api.service.UserService
import ssc.auth.credential.*
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import ssc.auth.password.PasswordProof
import ssc.auth.setup.SetupCommand
import ssc.auth.token.AuthTokenService
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Files
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Comparator
import java.util.UUID
import kotlin.test.*

class AuthenticationIntegrationTest {
    private class Fixture : AutoCloseable {
        val directory = Files.createTempDirectory("wa2-authentication-")
        val pki = directory.resolve("pki")
        val password = "public-test-keystore-password".toCharArray()
        val accountPassword = "public-test-account-password".toCharArray()
        val userId = "alice@example.test"
        val root get() = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        lateinit var database: AuthDatabase
        lateinit var repository: UserRepository
        lateinit var users: UserService
        lateinit var server: AuthHttpServer
        lateinit var proxy: ProxyAuthentication
        fun identity(role: IdentityRole) = IdentityStore.load(pki.resolve("identities/${role.name.lowercase()}.p12"), password)
        fun receipt() = RequestReceipt("admin-01", UUID.randomUUID().toString(), Instant.now().epochSecond + 60, Instant.now().epochSecond)
        fun revision() = users.listUsers(receipt()).revision
        init {
            SetupCommand.create(pki, password)
            start()
            val input = UserInput(userId, listOf("alice"), mapOf("course" to "SSC"), failedAttemptLimit = 2,
                certificateChain = identity(IdentityRole.USER).chain.map { it.encoded },
                passwordProof = PasswordProof.derive(userId, accountPassword))
            try { users.createUser(receipt(), 0, input) } finally { input.clearProof() }
        }
        private fun start() {
            database = AuthDatabase(directory.resolve("as/auth.db"))
            repository = UserRepository(database)
            users = UserService(repository, root, setOf("admin-01"))
            val signing = identity(IdentityRole.AUTH_SERVER)
            val encryption = identity(IdentityRole.AUTH_ENCRYPTION)
            server = AuthHttpServer(InetSocketAddress("127.0.0.1", 0), users, signing, encryption, root, "auth-01", setOf("admin-01"))
            val auth = AuthenticationService(AuthenticationRepository(database, repository), signing, encryption, root,
                "auth-01", setOf("stream-01"), event = { events.add(it) })
            server.registerAuthentication(AuthenticationHandler(auth))
            server.start()
            proxy = ProxyAuthentication(URI("https://127.0.0.1:${server.port}"), identity(IdentityRole.PROXY), root)
        }
        fun restart() { proxy.close(); server.close(); start() }
        fun request(password: CharArray = accountPassword): AuthenticationRequest {
            val nc = LocalCredentialPreparation.newClientChallenge()
            val offer = LocalCredentialPreparation.createOffer("proxy-01", "auth-01", "stream-01", identity(IdentityRole.PROXY), root, nc)
            val encrypted = LocalCredentialPreparation.prepare(offer, "proxy-01", "auth-01", "stream-01", nc,
                userId, listOf("alice"), mapOf("course" to "SSC"), password, identity(IdentityRole.USER),
                identity(IdentityRole.AUTH_ENCRYPTION).chain, root)
            return proxy.prepare(encrypted, offer)
        }
        fun resign(request: AuthenticationRequest): AuthenticationRequest = request.copy(signature = IdentitySignatures.sign(
            identity(IdentityRole.PROXY).privateKey, AuthenticationCodec.requestBytes(request)))
        fun send(request: AuthenticationRequest): AuthenticationResponse = proxy.send(request).also {
            proxy.validateResponse(request, it, "stream-01")
        }
        fun tokens(clock: Clock = Clock.systemUTC()) = AuthTokenService("auth-01", identity(IdentityRole.AUTH_SERVER).chain, root, clock)
        override fun close() {
            proxy.close(); server.close(); password.fill('\u0000'); accountPassword.fill('\u0000')
            Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    @Test
    fun `real HTTPS authenticates both peers and user then verifies JWT offline`(): Unit = Fixture().use { f ->
        val request = f.request()
        val response = f.send(request)
        assertTrue(response.accepted)
        val token = f.tokens().verify(response.token, "stream-01", "proxy-01", f.identity(IdentityRole.PROXY).chain.first().publicKey)
        assertEquals(f.userId, token.userId)
        assertEquals(AuthTokenService.encode(request.credential.nonce), token.nonce)
        assertTrue(f.events.containsAll(listOf("PROXY_CERTIFICATE_AND_TLS_OK", "PROXY_SIGNATURE_OK",
            "USER_CREDENTIAL_ECIES_DECRYPTED", "REGISTERED_USER_CERTIFICATE_OK", "USER_SIGNATURE_OK",
            "PASSWORD_AND_REGISTERED_FIELDS_OK", "AUTH_ACCEPTED_JWT_ISSUED")))
        assertFalse(response.token.contains("password"))
    }

    @Test
    fun `wrong password commits failure once and blocks persistently at threshold`(): Unit = Fixture().use { f ->
        val request = f.request("wrong-password".toCharArray())
        assertFalse(f.send(request).accepted)
        assertEquals(1, f.repository.find(f.userId)?.failedAttempts)
        assertFalse(f.send(request).accepted)
        assertEquals(1, f.repository.find(f.userId)?.failedAttempts)
        assertFalse(f.send(f.request("still-wrong".toCharArray())).accepted)
        f.restart()
        assertEquals(AccountStatus.BLOCKED, f.repository.find(f.userId)?.status)
        assertFalse(f.send(f.request()).accepted)
        f.users.unblockUser(f.receipt(), f.revision(), f.userId)
        assertTrue(f.send(f.request()).accepted)
        assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
    }

    @Test
    fun `successful nonce replay is rejected after restart without issuing another token`(): Unit = Fixture().use { f ->
        val request = f.request()
        assertTrue(f.send(request).accepted)
        f.restart()
        val response = f.send(request)
        assertFalse(response.accepted)
        assertEquals("", response.token)
        assertTrue("REPLAY_REJECTED" in f.events)
    }

    @Test
    fun `invalid proxy signature and altered ECIES do not increment user failures`(): Unit = Fixture().use { f ->
        val request = f.request()
        assertFalse(f.send(request.copy(signature = byteArrayOf(1,2,3,4,5,6,7,8))).accepted)
        val broken = request.credential.ciphertext.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        assertFalse(f.send(f.resign(request.copy(credential = request.credential.copy(ciphertext = broken)))).accepted)
        assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
        assertTrue(f.send(request).accepted)
    }

    @Test
    fun `registered key and signature are required before attributing failures`(): Unit = Fixture().use { f ->
        val request = f.request()
        val signed = LocalCredentialPreparation.open(request.credential, f.identity(IdentityRole.AUTH_ENCRYPTION))
        try {
            val invalid = signed.copy(signature = IdentitySignatures.sign(f.identity(IdentityRole.ADMIN).privateKey, CredentialCodec.signingBytes(signed.claim)))
            val encrypted = LocalCredentialPreparation.seal(invalid, f.identity(IdentityRole.AUTH_ENCRYPTION).chain, f.root)
            assertFalse(f.send(f.resign(request.copy(credential = encrypted))).accepted)
            assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
        } finally { signed.claim.destroyProof() }
    }

    @Test
    fun `expired request is denied before counting password failures`(): Unit = Fixture().use { f ->
        val request = f.request()
        val now = Instant.now().epochSecond
        val expired = f.resign(request.copy(issuedAt = now - 121, expiresAt = now - 1))
        val response = f.proxy.send(expired)
        assertFalse(response.accepted)
        assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
        assertFails { f.proxy.validateResponse(expired, response, "stream-01") }
    }

    @Test
    fun `JWT rejects tampering wrong audience wrong proxy key and expiry`(): Unit = Fixture().use { f ->
        val response = f.send(f.request())
        val key = f.identity(IdentityRole.PROXY).chain.first().publicKey
        assertFails { f.tokens().verify(response.token, "other-stream", "proxy-01", key) }
        assertFails { f.tokens().verify(response.token, "stream-01", "proxy-01", f.identity(IdentityRole.ADMIN).chain.first().publicKey) }
        assertFails { f.tokens().verify(response.token, "stream-01", "other-proxy", key) }
        val parts = response.token.split('.').toMutableList()
        parts[1] = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"attacker\"}".toByteArray())
        assertFails { f.tokens().verify(parts.joinToString("."), "stream-01", "proxy-01", key) }
        parts[0] = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".toByteArray())
        assertFails { f.tokens().verify(parts.joinToString("."), "stream-01", "proxy-01", key) }
        val future = Clock.fixed(Instant.now().plusSeconds(151), ZoneOffset.UTC)
        assertFails { f.tokens(future).verify(response.token, "stream-01", "proxy-01", key) }
    }

    @Test
    fun `M2 signature nonce request hash and acceptance cannot be substituted`(): Unit = Fixture().use { f ->
        val request = f.request()
        val response = f.send(request)
        assertFails { f.proxy.validateResponse(request, response.copy(nonce = ByteArray(32)), "stream-01") }
        assertFails { f.proxy.validateResponse(request, response.copy(requestHash = ByteArray(32)), "stream-01") }
        assertFails { f.proxy.validateResponse(request, response.copy(accepted = false, token = ""), "stream-01") }
        assertFails { f.proxy.validateResponse(f.request(), response, "stream-01") }
    }

    @Test
    fun `signed wrong registration fields count as failure and success resets counter`(): Unit = Fixture().use { f ->
        val request = f.request()
        val signed = LocalCredentialPreparation.open(request.credential, f.identity(IdentityRole.AUTH_ENCRYPTION))
        try {
            val claim = signed.claim.copy(attributes = mapOf("course" to "wrong"))
            val changed = SignedUserClaim(claim, IdentitySignatures.sign(f.identity(IdentityRole.USER).privateKey, CredentialCodec.signingBytes(claim)))
            val encrypted = LocalCredentialPreparation.seal(changed, f.identity(IdentityRole.AUTH_ENCRYPTION).chain, f.root)
            assertFalse(f.send(f.resign(request.copy(credential = encrypted))).accepted)
            assertEquals(1, f.repository.find(f.userId)?.failedAttempts)
            assertTrue(f.send(f.request()).accepted)
            assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
        } finally { signed.claim.destroyProof() }
    }

    @Test
    fun `certificate roles and TLS proxy identity must agree with M1`(): Unit = Fixture().use { f ->
        val request = f.request()
        ProxyAuthentication(URI("https://127.0.0.1:${f.server.port}"), f.identity(IdentityRole.ADMIN), f.root).use { admin ->
            val response = admin.send(request)
            assertFalse(response.accepted)
            assertNull(admin.validateResponse(request, response, "stream-01"))
        }
        val changed = f.resign(request.copy(proxyChain = f.identity(IdentityRole.ADMIN).chain))
        assertFalse(f.send(changed).accepted)
        assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
    }

    @Test
    fun `concurrent copies of M1 issue exactly one token`(): Unit = Fixture().use { f ->
        val request = f.request()
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val tasks = List(2) { java.util.concurrent.Callable { f.send(request).accepted } }
            val results = executor.invokeAll(tasks).map { it.get() }
            assertEquals(1, results.count { it })
            assertEquals(0, f.repository.find(f.userId)?.failedAttempts)
        } finally { executor.shutdownNow() }
    }

    @Test
    fun `valid JWT signature does not excuse invalid issuer times or missing proxy binding`(): Unit = Fixture().use { f ->
        val response = f.send(f.request())
        val original = com.nimbusds.jwt.SignedJWT.parse(response.token)
        fun sign(claims: com.nimbusds.jwt.JWTClaimsSet): String = com.nimbusds.jwt.SignedJWT(original.header, claims).apply {
            sign(com.nimbusds.jose.crypto.ECDSASigner(f.identity(IdentityRole.AUTH_SERVER).privateKey as java.security.interfaces.ECPrivateKey))
        }.serialize()
        val key = f.identity(IdentityRole.PROXY).chain.first().publicKey
        val wrongIssuer = com.nimbusds.jwt.JWTClaimsSet.Builder(original.jwtClaimsSet).issuer("untrusted-as").build()
        assertFails { f.tokens().verify(sign(wrongIssuer), "stream-01", "proxy-01", key) }
        val futureStart = com.nimbusds.jwt.JWTClaimsSet.Builder(original.jwtClaimsSet)
            .notBeforeTime(java.util.Date.from(Instant.now().plusSeconds(30)))
            .expirationTime(java.util.Date.from(Instant.now().plusSeconds(150))).build()
        assertFails { f.tokens().verify(sign(futureStart), "stream-01", "proxy-01", key) }
        val noBinding = com.nimbusds.jwt.JWTClaimsSet.Builder(original.jwtClaimsSet).claim("cnf", null).build()
        assertFails { f.tokens().verify(sign(noBinding), "stream-01", "proxy-01", key) }
    }

    @Test
    fun `codec and local framing reject trailing truncated oversized data`(): Unit = Fixture().use { f ->
        val request = f.request()
        val bytes = AuthenticationCodec.encodeRequest(request)
        assertFails { AuthenticationCodec.decodeRequest(bytes + byteArrayOf(1)) }
        assertFails { AuthenticationCodec.decodeRequest(bytes.copyOf(bytes.size - 1)) }
        assertFails { AuthenticationCodec.decodeRequest(ByteArray(100_000)) }
        val frame = java.io.ByteArrayOutputStream().also {
            java.io.DataOutputStream(it).writeInt(Int.MAX_VALUE)
        }.toByteArray()
        assertFails { AuthenticationCodec.readFrame(java.io.DataInputStream(java.io.ByteArrayInputStream(frame))) }
    }
}
