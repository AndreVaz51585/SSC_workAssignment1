/* One-shot local USER client and separate loopback proxy process for phase-04 terminal experiments. */
package ssc.auth.authentication

import ssc.auth.api.cli.ConsoleSecrets
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import ssc.auth.token.AuthTokenService
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest

object LocalAuthenticationCommand {
    fun proxy(args: Array<String>) {
        require(args.size in 2..3) { "Uso: auth-proxy <pkiDir> <https-as-url> [localPort=8787]" }
        val pki = Path.of(args[0])
        val root = root(pki)
        val proxy = loadIdentity(pki.resolve("identities/proxy.p12"), "PROXY")
        val port = (args.getOrNull(2) ?: "8787").toInt().also { require(it in 1..65535) }
        ProxyAuthentication(URI(args[1]), proxy, root).use { client ->
            ProxyLoginServer(port, client, proxy, root, proxyId(), asId(), audience(),
                acceptedToken = { saveToken(pki, it) }, event = { println("[PROXY] $it") }).use { server ->
                Runtime.getRuntime().addShutdownHook(Thread { server.close() })
                server.start()
                println("[PROXY] LOCAL_LISTENING 127.0.0.1:${server.port}; USER private key/password are never loaded here")
                java.util.concurrent.CountDownLatch(1).await()
            }
        }
    }

    fun client(args: Array<String>) {
        require(args.size in 2..6 && (args.size < 6 || args[5] == "--browser")) { "Uso: auth-client <pkiDir> <userId> [username=alice] [course=SSC] [localPort=8787] [--browser]" }
        val pki = Path.of(args[0])
        val userId = args[1]
        val root = root(pki)
        val user = loadIdentity(pki.resolve("identities/user.p12"), "USER")
        val challenge = LocalCredentialPreparation.newClientChallenge()
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", (args.getOrNull(4) ?: "8787").toInt()), 5000)
            socket.soTimeout = 20_000
            val input = DataInputStream(socket.getInputStream())
            val output = DataOutputStream(socket.getOutputStream())
            AuthenticationCodec.writeFrame(output, challenge)
            val offer = AuthenticationCodec.decodeOffer(AuthenticationCodec.readFrame(input))
            LocalCredentialPreparation.validateOffer(offer, root, proxyId(), asId(), audience(), challenge)
            println("[CLIENT] PROXY_CERTIFICATE_SIGNATURE_AND_CLIENT_CHALLENGE_OK")
            if (args.getOrNull(5) == "--browser") {
                val code = ConsoleSecrets.read("Código de associação mostrado no browser", "SSC_BROWSER_PAIRING_FILE")
                try {
                    require(code.size == 43 && code.all { it.isLetterOrDigit() || it == '-' || it == '_' })
                    AuthenticationCodec.writeFrame(output, String(code).toByteArray(Charsets.US_ASCII))
                } finally { code.fill('\u0000') }
            }
            val password = ConsoleSecrets.read("Password do utilizador", "SSC_USER_PASSWORD_FILE")
            val encrypted = try {
                LocalCredentialPreparation.prepare(offer, proxyId(), asId(), audience(), challenge, userId,
                    listOf(args.getOrNull(2) ?: "alice"), mapOf("course" to (args.getOrNull(3) ?: "SSC")),
                    password, user, encryptionChain(pki), root)
            } finally { password.fill('\u0000') }
            println("[CLIENT] USER_CLAIM_SIGNED_AND_ECIES_ENCRYPTED_FOR_AS")
            AuthenticationCodec.writeFrame(output, AuthenticationCodec.encodeCredential(encrypted))
            val request = AuthenticationCodec.decodeRequest(AuthenticationCodec.readFrame(input))
            require(MessageDigest.isEqual(AuthenticationCodec.encodeCredential(encrypted), AuthenticationCodec.encodeCredential(request.credential)))
            val response = AuthenticationCodec.decodeResponse(AuthenticationCodec.readFrame(input))
            val verified = ProxyAuthentication.validateResponse(request, response, audience(), root)
            println("[CLIENT] AS_CERTIFICATE_SIGNATURE_AND_RESPONSE_BINDING_OK")
            if (verified == null) {
                println("[CLIENT] AUTH_DENIED")
            } else {
                require(verified.userId == userId)
                println("[CLIENT] AUTH_ACCEPTED JWT_ES256_OK user=${verified.userId} expires=${verified.expiresAt}")
            }
        }
    }

    fun checkToken(args: Array<String>) {
        require(args.size in 2..3) { "Uso: auth-token-check <pkiDir> <tokenFile> [audience=stream-01]" }
        val pki = Path.of(args[0])
        val chain = listOf(IdentityStore.readCertificate(pki.resolve("public/auth_server.pem")),
            IdentityStore.readCertificate(pki.resolve("trust/issuer.pem")), root(pki))
        val proxy = IdentityStore.readCertificate(pki.resolve("public/proxy.pem"))
        val expectedAudience = args.getOrNull(2) ?: audience()
        val key = CertificateValidation.validate(listOf(proxy, chain[1], chain[2]), root(pki), PeerIdentity(IdentityRole.PROXY, proxyId()))
        val file = Path.of(args[1])
        require(Files.size(file) in 1..8192)
        val verified = AuthTokenService(asId(), chain, root(pki)).verify(Files.readString(file).trim(), expectedAudience, proxyId(), key)
        println("[TOKEN] OFFLINE_SIGNATURE_ISSUER_AUDIENCE_EXPIRY_AND_PROXY_KEY_OK")
        println("[TOKEN] user=${verified.userId} proxy=${verified.proxyId} audience=${verified.audience} expires=${verified.expiresAt}")
        println("[TOKEN] No AS connection used. Proof of proxy private-key possession belongs to the stream handshake (phase 06).")
    }

    private fun loadIdentity(path: Path, role: String): StoredIdentity {
        val password = ConsoleSecrets.read("Password do keystore $role", "SSC_${role}_KEYSTORE_PASSWORD_FILE")
        return try { IdentityStore.load(path, password) } finally { password.fill('\u0000') }
    }

    private fun saveToken(pki: Path, token: String) {
        val directory = pki.resolve("proxy")
        if (!Files.exists(directory)) IdentityStore.createPrivateDirectory(directory)
        require(Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS))
        val file = directory.resolve("access.jwt")
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            val attributes = if (Files.getFileStore(directory).supportsFileAttributeView("posix"))
                arrayOf(PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))) else emptyArray()
            Files.createFile(file, *attributes)
        }
        require(Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
        Files.writeString(file, token, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)
    }

    private fun root(pki: Path) = IdentityStore.readCertificate(pki.resolve("trust/root.pem"))
    private fun encryptionChain(pki: Path) = listOf(IdentityStore.readCertificate(pki.resolve("public/auth_encryption.pem")),
        IdentityStore.readCertificate(pki.resolve("trust/issuer.pem")), root(pki))
    private fun proxyId() = System.getenv("SSC_PROXY_ID") ?: "proxy-01"
    private fun asId() = System.getenv("SSC_AS_ID") ?: "auth-01"
    private fun audience() = System.getenv("SSC_STREAM_ID") ?: "stream-01"
}
