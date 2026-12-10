/* Cliente HTTPS da gestão; prepara corpos ECIES, assina pedidos e verifica respostas/identidade AS. */
package ssc.auth.api.http

import ssc.auth.credential.CredentialProtection
import ssc.auth.api.domain.*
import ssc.auth.identity.*
import ssc.auth.api.transport.TlsContexts
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration

class AdminClient(
    private val base: URI, private val adminId: String, private val asId: String,
    private val identity: StoredIdentity, private val root: X509Certificate,
    private val asEncryptionChain: List<X509Certificate>, private val clock: Clock = Clock.systemUTC(),
) {
    internal val transport: HttpClient
    init {
        require(base.scheme == "https" && base.userInfo == null && base.query == null && base.fragment == null && base.path in listOf("", "/"))
        CertificateValidation.validate(identity.chain, root, PeerIdentity(IdentityRole.ADMIN, adminId), clock.instant())
        CertificateValidation.validate(asEncryptionChain, root, PeerIdentity(IdentityRole.AUTH_ENCRYPTION, asId), clock.instant())
        transport = HttpClient.newBuilder().sslContext(TlsContexts.create(identity, root))
            .sslParameters(TlsContexts.parameters(client = true)).connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1).build()
    }

    fun execute(operation: UserOperation, userId: String? = null, input: UserInput? = null,
                expectedRevision: Long = -1): ManagementResult = send(prepare(operation, userId, input, expectedRevision))

    /** Exposed so callers/tests can keep the exact signed request for a controlled replay test. */
    fun prepare(operation: UserOperation, userId: String? = null, input: UserInput? = null,
                expectedRevision: Long = -1): HttpRequest {
        val collection = "/management/users"
        val path = when (operation) {
            UserOperation.LIST, UserOperation.CREATE -> collection
            else -> "$collection/${URLEncoder.encode(requireNotNull(userId), UTF_8)}" +
                if (operation == UserOperation.UNBLOCK) "/unblock" else ""
        }
        val method = when (operation) {
            UserOperation.LIST, UserOperation.GET -> "GET"
            UserOperation.CREATE, UserOperation.UNBLOCK -> "POST"
            UserOperation.UPDATE -> "PUT"
            UserOperation.DELETE -> "DELETE"
        }
        val now = clock.instant().epochSecond
        val unsigned = ManagementRequestAuth(adminId, asId, method, path, ByteArray(32).also(SecureRandom()::nextBytes),
            now, now + 60, expectedRevision, byteArrayOf())
        val body = if (input != null) {
            val bytes = ManagementCodec.encodeInput(input)
            try {
                CredentialProtection.encrypt(asEncryptionChain.first().publicKey, bytes, ManagementCodec.requestContext(unsigned))
            } finally { bytes.fill(0) }
        } else byteArrayOf()
        val request = unsigned.copy(bodyHash = ManagementCodec.sha256(body))
        val signed = request.copy(signature = IdentitySignatures.sign(identity.privateKey, ManagementCodec.requestSigningBytes(request)))
        return HttpRequest.newBuilder(base.resolve(path)).timeout(Duration.ofSeconds(10))
            .header(ManagementCodec.AUTH_HEADER, ManagementCodec.encodeRequestAuth(signed))
            .header("Content-Type", ManagementCodec.CONTENT_TYPE)
            .method(method, if (body.isEmpty()) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(body)).build()
    }

    fun send(request: HttpRequest): ManagementResult {
        val response = transport.send(request, HttpResponse.BodyHandlers.ofInputStream())
        val body = response.body().use { it.readNBytes(ManagementCodec.MAX_RESPONSE + 1) }
        require(body.size <= ManagementCodec.MAX_RESPONSE)
        val session = response.sslSession().orElseThrow { SecurityException("Resposta sem TLS") }
        require(session.protocol == "TLSv1.3")
        val key = CertificateValidation.validate(session.peerCertificates.map { it as X509Certificate }, root,
            PeerIdentity(IdentityRole.AUTH_SERVER, asId), clock.instant())
        val responseHeader = response.headers().firstValue(ManagementCodec.RESPONSE_HEADER)
            .orElseThrow { SecurityException("Resposta não assinada") }
        val auth = ManagementCodec.decodeResponseAuth(responseHeader)
        val rawRequest = request.headers().firstValue(ManagementCodec.AUTH_HEADER).orElseThrow()
        val original = ManagementCodec.decodeRequestAuth(rawRequest)
        require(auth.asId == asId && auth.status == response.statusCode() &&
            MessageDigest.isEqual(auth.nonce, original.nonce) &&
            MessageDigest.isEqual(auth.requestHash, ManagementCodec.sha256(rawRequest.toByteArray(UTF_8))) &&
            MessageDigest.isEqual(auth.bodyHash, ManagementCodec.sha256(body)) &&
            auth.issuedAt <= clock.instant().epochSecond + 5 && auth.issuedAt >= clock.instant().epochSecond - 60 &&
            IdentitySignatures.verify(key, ManagementCodec.responseSigningBytes(auth), auth.signature)) {
            "Resposta inválida ou não corresponde ao pedido"
        }
        if (response.statusCode() !in 200..299) throw OperationFailure(response.statusCode(), body.toString(UTF_8))
        return ManagementCodec.decodeResult(body)
    }
}
