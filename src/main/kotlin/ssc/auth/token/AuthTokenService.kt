/* JWT ES256: AS issues; proxy and future stream handshake validate with provisioned AS certificates. */
package ssc.auth.token

import com.nimbusds.jose.*
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import ssc.auth.credential.UserClaim
import ssc.auth.identity.*
import java.security.MessageDigest
import java.security.PublicKey
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.util.Base64
import java.util.Date
import java.util.UUID

data class VerifiedAccessToken(
    val userId: String, val proxyId: String, val audience: String,
    val expiresAt: Long, val tokenId: String, val nonce: String,
)

class AuthTokenService(
    private val asId: String, private val asChain: List<X509Certificate>,
    private val root: X509Certificate, private val clock: Clock = Clock.systemUTC(),
) {
    fun issue(claim: UserClaim, proxyKey: PublicKey, signingIdentity: StoredIdentity): String {
        val trustedKey = trustedSigningKey()
        require(MessageDigest.isEqual(signingIdentity.chain.first().publicKey.encoded, trustedKey.encoded))
        val now = clock.instant().epochSecond
        require(claim.expiresAt > now && claim.expiresAt - claim.notBefore in 30..150)
        val claims = JWTClaimsSet.Builder()
            .issuer(asId).subject(claim.userId).audience(claim.audience)
            .issueTime(Date.from(clock.instant())).notBeforeTime(Date(claim.notBefore * 1000))
            .expirationTime(Date(claim.expiresAt * 1000)).jwtID(UUID.randomUUID().toString())
            .claim("proxy_id", claim.proxyId).claim("nonce", encode(claim.nonce))
            .claim("cnf", mapOf("proxy_spki_sha256" to fingerprint(proxyKey))).build()
        val header = JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType("at+jwt")).keyID(asId).build()
        return SignedJWT(header, claims).apply {
            sign(ECDSASigner(signingIdentity.privateKey as ECPrivateKey))
        }.serialize()
    }

    /** No key is accepted from the JWT itself or fetched from an untrusted jku/x5u URL. */
    fun verify(token: String, audience: String, proxyId: String, proxyKey: PublicKey): VerifiedAccessToken {
        require(token.length in 1..8192)
        val signed = SignedJWT.parse(token)
        val header = signed.header
        require(header.algorithm == JWSAlgorithm.ES256 && header.type == JOSEObjectType("at+jwt") && header.keyID == asId)
        require(header.criticalParams.isNullOrEmpty() && header.jwk == null && header.getJWKURL() == null &&
            header.x509CertURL == null && header.x509CertChain.isNullOrEmpty() && header.isBase64URLEncodePayload)
        require(signed.verify(ECDSAVerifier(trustedSigningKey() as ECPublicKey))) { "Assinatura JWT inválida" }
        return validateClaims(signed.jwtClaimsSet, audience, proxyId, proxyKey)
    }

    private fun validateClaims(claims: JWTClaimsSet, audience: String, proxyId: String, key: PublicKey): VerifiedAccessToken {
        val now = clock.instant().epochSecond
        require(claims.issuer == asId && claims.audience == listOf(audience))
        val userId = requireNotNull(claims.subject)
        PeerIdentity(IdentityRole.USER, userId)
        val start = requireNotNull(claims.notBeforeTime).toInstant().epochSecond
        val end = requireNotNull(claims.expirationTime).toInstant().epochSecond
        val issued = requireNotNull(claims.issueTime).toInstant().epochSecond
        require(start in 0..253402300649L && end in 0..253402300799L && end - start in 30..150)
        require(start <= now + 5 && end > now && issued in (start - 5)..(now + 5) && issued < end)
        require(claims.getStringClaim("proxy_id") == proxyId)
        require(claims.getJSONObjectClaim("cnf") == mapOf("proxy_spki_sha256" to fingerprint(key)))
        val nonce = claims.getStringClaim("nonce")
        require(Base64.getUrlDecoder().decode(nonce).size == 32)
        val tokenId = claims.jwtid
        require(UUID.fromString(tokenId).toString() == tokenId)
        return VerifiedAccessToken(userId, proxyId, audience, end, tokenId, nonce)
    }

    private fun trustedSigningKey(): PublicKey = CertificateValidation.validate(
        asChain, root, PeerIdentity(IdentityRole.AUTH_SERVER, asId), clock.instant(),
    )

    companion object {
        fun fingerprint(key: PublicKey): String = encode(MessageDigest.getInstance("SHA-256").digest(key.encoded))
        fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }
}
