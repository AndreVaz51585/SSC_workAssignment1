package ssc.auth.flow

import ssc.auth.credential.CredentialCodec
import ssc.auth.credential.CredentialProtection
import ssc.auth.credential.EncryptedUserClaim
import ssc.auth.credential.SignedUserClaim
import ssc.auth.credential.UserClaim
import ssc.auth.identity.CertificateValidation
import ssc.auth.identity.IdentityRole
import ssc.auth.identity.IdentitySignatures
import ssc.auth.identity.PeerIdentity
import ssc.auth.identity.StoredIdentity
import ssc.auth.password.PasswordProof

import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant

/** Local offer is not an extra Proxy-AS message. It authenticates the proxy to its local user client. */
data class ProxyAuthOffer(
    val proxyId: String,
    val asId: String,
    val audience: String,
    val nonce: ByteArray,
    val clientChallenge: ByteArray,
    val notBefore: Long,
    val expiresAt: Long,
    val chain: List<X509Certificate>,
    val signature: ByteArray,
)

/** Connects phase-02 primitives without yet implementing sockets, enrolment or AS password checks. */
object LocalCredentialPreparation {
    /** The local client generates and retains this before requesting the proxy's offer. */
    fun newClientChallenge(): ByteArray = ByteArray(32).also(SecureRandom()::nextBytes)

    /** Called in the separate local user process, never in the proxy process. */
    // we call this the local client, which is the process responsible for receveing the password of the user, uses the
    // private key of the user to sign the credential first, then the AS public key (ECIES) to encrypt the signed credential.
    // it is also responsible by the proxy authentication.
    fun prepare(
        offer: ProxyAuthOffer,
        expectedProxy: String,
        expectedAs: String,
        expectedAudience: String,
        clientChallenge: ByteArray,
        userId: String,
        secondaryIds: List<String>,
        attributes: Map<String, String>,
        password: CharArray,
        user: StoredIdentity,
        asEncryptionChain: List<X509Certificate>,
        root: X509Certificate,
        now: Instant = Instant.now(),
    ): EncryptedUserClaim {
        validateOffer(offer, root, expectedProxy, expectedAs, expectedAudience, clientChallenge, now)
        val userKey = CertificateValidation.validate(user.chain, root, PeerIdentity(IdentityRole.USER, userId), now)
        val claim = UserClaim(userId, secondaryIds, attributes, expectedProxy, expectedAs, expectedAudience,
            offer.nonce.copyOf(), offer.notBefore, offer.expiresAt, PasswordProof.derive(userId, password), userKey.encoded)
        return try {
            val signed = SignedUserClaim(claim, IdentitySignatures.sign(user.privateKey, CredentialCodec.signingBytes(claim)))
            seal(signed, asEncryptionChain, root, now)
        } finally { claim.destroyProof() }
    }

    fun createOffer(
        proxyId: String, asId: String, audience: String,
        proxy: StoredIdentity, root: X509Certificate, clientChallenge: ByteArray, now: Instant = Instant.now(),
    ): ProxyAuthOffer {
        require(clientChallenge.size == 32) { "Desafio do cliente inválido" }
        CertificateValidation.validate(proxy.chain, root, PeerIdentity(IdentityRole.PROXY, proxyId), now)
        PeerIdentity(IdentityRole.AUTH_SERVER, asId)
        PeerIdentity(IdentityRole.STREAM_SERVER, audience)
        val offer = ProxyAuthOffer(proxyId, asId, audience, ByteArray(32).also(SecureRandom()::nextBytes),
            clientChallenge.copyOf(), now.epochSecond, now.epochSecond + 120, proxy.chain, byteArrayOf())
        return offer.copy(signature = IdentitySignatures.sign(proxy.privateKey, offerBytes(offer)))
    }

    fun validateOffer(
        offer: ProxyAuthOffer, root: X509Certificate, expectedProxy: String, expectedAs: String,
        expectedAudience: String, expectedClientChallenge: ByteArray, now: Instant = Instant.now(),
    ) {
        require(offer.proxyId == expectedProxy && offer.asId == expectedAs && offer.audience == expectedAudience)
        require(offer.nonce.size == 32 && offer.expiresAt in 0..253402300799L && offer.notBefore in 0..253402300649L)
        require(expectedClientChallenge.size == 32 && offer.clientChallenge.size == 32 &&
            MessageDigest.isEqual(expectedClientChallenge, offer.clientChallenge)) {
            "Oferta não corresponde ao desafio desta operação do cliente"
        }
        require(offer.expiresAt - offer.notBefore in 30..150)
        require(offer.notBefore <= now.epochSecond + 5 && offer.expiresAt > now.epochSecond) { "Oferta expirada ou futura" }
        val key = CertificateValidation.validate(offer.chain, root, PeerIdentity(IdentityRole.PROXY, expectedProxy), now)
        require(IdentitySignatures.verify(key, offerBytes(offer), offer.signature)) { "Assinatura do proxy inválida" }
    }

    fun seal(
        signed: SignedUserClaim, asEncryptionChain: List<X509Certificate>, root: X509Certificate,
        now: Instant = Instant.now(),
    ): EncryptedUserClaim {
        val claim = signed.claim
        val asKey = CertificateValidation.validate(asEncryptionChain, root,
            PeerIdentity(IdentityRole.AUTH_ENCRYPTION, claim.authenticationServerId), now)
        val plaintext = CredentialCodec.encode(signed)
        return try {
            val context = CredentialCodec.context(claim.proxyId, claim.authenticationServerId, claim.nonce)
            EncryptedUserClaim(claim.proxyId, claim.authenticationServerId, claim.nonce.copyOf(),
                CredentialProtection.encrypt(asKey, plaintext, context))
        } finally { plaintext.fill(0) }
    }

    fun open(encrypted: EncryptedUserClaim, asIdentity: StoredIdentity): SignedUserClaim {
        val context = CredentialCodec.context(encrypted.proxyId, encrypted.asId, encrypted.nonce)
        val plaintext = CredentialProtection.decrypt(asIdentity.privateKey, encrypted.ciphertext, context)
        return try {
            CredentialCodec.decode(plaintext).also {
                require(it.claim.proxyId == encrypted.proxyId && it.claim.authenticationServerId == encrypted.asId &&
                    MessageDigest.isEqual(it.claim.nonce, encrypted.nonce)) { "Contexto exterior e credencial diferem" }
            }
        } finally { plaintext.fill(0) }
    }

    private fun offerBytes(offer: ProxyAuthOffer) = CredentialCodec.write { out ->
        CredentialCodec.text(out, "SSC-WA2/local-proxy-offer/2")
        CredentialCodec.text(out, offer.proxyId)
        CredentialCodec.text(out, offer.asId)
        CredentialCodec.text(out, offer.audience)
        CredentialCodec.blob(out, offer.nonce)
        CredentialCodec.blob(out, offer.clientChallenge)
        out.writeLong(offer.notBefore)
        out.writeLong(offer.expiresAt)
    }
}
