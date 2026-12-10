/* Proxy M1/M2 over mTLS. Only encrypted user credentials enter this component. */
package ssc.auth.authentication

import ssc.auth.api.transport.TlsContexts
import ssc.auth.credential.EncryptedUserClaim
import ssc.auth.flow.ProxyAuthOffer
import ssc.auth.identity.*
import ssc.auth.token.AuthTokenService
import ssc.auth.token.VerifiedAccessToken
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration

class ProxyAuthentication(
    base: URI, private val proxy: StoredIdentity, private val root: X509Certificate,
    private val clock: Clock = Clock.systemUTC(),
) : AutoCloseable {
    private val endpoint: URI
    private val transport = HttpClient.newBuilder().sslContext(TlsContexts.create(proxy, root))
        .sslParameters(TlsContexts.parameters(client = true)).connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1).build()

    init {
        require(base.scheme == "https" && base.userInfo == null && base.query == null && base.fragment == null && base.path in listOf("", "/"))
        endpoint = base.resolve("/auth")
    }

    fun prepare(credential: EncryptedUserClaim, offer: ProxyAuthOffer): AuthenticationRequest {
        require(credential.proxyId == offer.proxyId && credential.asId == offer.asId &&
            MessageDigest.isEqual(credential.nonce, offer.nonce))
        val request = AuthenticationRequest(credential, offer.notBefore, offer.expiresAt, proxy.chain)
        return request.copy(signature = IdentitySignatures.sign(proxy.privateKey, AuthenticationCodec.requestBytes(request)))
    }

    fun send(request: AuthenticationRequest): AuthenticationResponse {
        val httpRequest = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(15))
            .header("Content-Type", AuthenticationCodec.CONTENT_TYPE)
            .POST(HttpRequest.BodyPublishers.ofByteArray(AuthenticationCodec.encodeRequest(request))).build()
        val response = transport.send(httpRequest, HttpResponse.BodyHandlers.ofInputStream())
        val bytes = response.body().use { it.readNBytes(AuthenticationCodec.MAX_MESSAGE + 1) }
        require(response.statusCode() == 200 && bytes.size <= AuthenticationCodec.MAX_MESSAGE)
        require(response.headers().firstValue("Content-Type").orElse("") == AuthenticationCodec.CONTENT_TYPE)
        val tls = response.sslSession().orElseThrow()
        require(tls.protocol == "TLSv1.3")
        val key = CertificateValidation.validate(tls.peerCertificates.map { it as X509Certificate }, root,
            PeerIdentity(IdentityRole.AUTH_SERVER, request.credential.asId), clock.instant())
        return AuthenticationCodec.decodeResponse(bytes).also {
            require(MessageDigest.isEqual(key.encoded, it.asChain.first().publicKey.encoded))
        }
    }

    /** Also usable by the local client, which independently validates the signed AS response. */
    fun validateResponse(
        request: AuthenticationRequest, response: AuthenticationResponse, audience: String,
    ): VerifiedAccessToken? = validateResponse(request, response, audience, root, clock)

    override fun close() { transport.close() }

    companion object {
        fun validateResponse(
            request: AuthenticationRequest, response: AuthenticationResponse, audience: String,
            root: X509Certificate, clock: Clock = Clock.systemUTC(),
        ): VerifiedAccessToken? {
            val now = clock.instant().epochSecond
            require(response.asId == request.credential.asId && response.issuedAt in (now - 15)..(now + 5))
            require(request.expiresAt > now)
            require(MessageDigest.isEqual(response.nonce, request.credential.nonce) && MessageDigest.isEqual(
                response.requestHash, AuthenticationCodec.hash(AuthenticationCodec.encodeRequest(request))))
            val key = CertificateValidation.validate(response.asChain, root,
                PeerIdentity(IdentityRole.AUTH_SERVER, response.asId), clock.instant())
            require(IdentitySignatures.verify(key, AuthenticationCodec.responseBytes(response), response.signature))
            require(response.accepted == response.token.isNotEmpty())
            if (!response.accepted) return null
            val proxyKey = CertificateValidation.validate(request.proxyChain, root,
                PeerIdentity(IdentityRole.PROXY, request.credential.proxyId), clock.instant())
            val token = AuthTokenService(response.asId, response.asChain, root, clock)
                .verify(response.token, audience, request.credential.proxyId, proxyKey)
            require(token.nonce == AuthTokenService.encode(request.credential.nonce) && token.expiresAt == request.expiresAt)
            return token
        }
    }
}
