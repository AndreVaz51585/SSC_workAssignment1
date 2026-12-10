/* AS: independent proxy/user proofs, password verification, persistent replay/blocking, signed M2. */
package ssc.auth.api.authentication

import ssc.auth.api.domain.AccountStatus
import ssc.auth.authentication.*
import ssc.auth.credential.CredentialCodec
import ssc.auth.flow.LocalCredentialPreparation
import ssc.auth.identity.*
import ssc.auth.password.PasswordHashing
import ssc.auth.password.PasswordProof
import ssc.auth.token.AuthTokenService
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.io.ByteArrayInputStream
import java.time.Clock

class AuthenticationService(
    private val repository: AuthenticationRepository, private val signing: StoredIdentity,
    private val encryption: StoredIdentity, private val root: X509Certificate,
    private val asId: String, private val audiences: Set<String>,
    private val clock: Clock = Clock.systemUTC(), private val event: (String) -> Unit = {},
) {
    private val tokens = AuthTokenService(asId, signing.chain, root, clock)

    fun authenticate(request: AuthenticationRequest, tlsChain: List<X509Certificate>): AuthenticationResponse {
        val token = try {
            val proxyKey = authenticateProxy(request, tlsChain)
            authenticateUser(request, proxyKey)
        } catch (_: Exception) {
            // Return a generic signed denial. Do not disclose identity/password/SQL/certificate details.
            event("AUTH_REJECTED")
            null
        }
        val response = AuthenticationResponse(
            asId, request.credential.nonce.copyOf(), AuthenticationCodec.hash(AuthenticationCodec.encodeRequest(request)),
            clock.instant().epochSecond, token != null, token ?: "", signing.chain,
        )
        return response.copy(signature = IdentitySignatures.sign(signing.privateKey, AuthenticationCodec.responseBytes(response)))
    }

    private fun authenticateProxy(request: AuthenticationRequest, tlsChain: List<X509Certificate>): PublicKey {
        require(request.credential.asId == asId)
        val now = clock.instant()
        require(request.issuedAt in 0..253402300649L && request.expiresAt in 0..253402300799L)
        require(request.expiresAt - request.issuedAt in 30..150 && request.issuedAt <= now.epochSecond + 5 && request.expiresAt > now.epochSecond)
        val peer = PeerIdentity(IdentityRole.PROXY, request.credential.proxyId)
        val key = CertificateValidation.validate(request.proxyChain, root, peer, now)
        val tlsKey = CertificateValidation.validate(tlsChain, root, peer, now)
        require(MessageDigest.isEqual(key.encoded, tlsKey.encoded))
        event("PROXY_CERTIFICATE_AND_TLS_OK")
        require(IdentitySignatures.verify(key, AuthenticationCodec.requestBytes(request), request.signature))
        event("PROXY_SIGNATURE_OK")
        return key
    }

    private fun authenticateUser(request: AuthenticationRequest, proxyKey: PublicKey): String? {
        val signed = LocalCredentialPreparation.open(request.credential, encryption)
        event("USER_CREDENTIAL_ECIES_DECRYPTED")
        val claim = signed.claim
        try {
            require(claim.audience in audiences && claim.notBefore == request.issuedAt && claim.expiresAt == request.expiresAt)
            return repository.transaction {
                val user = findUser(claim.userId) ?: return@transaction deny()
                val chain = user.certificateChain.map { bytes ->
                    CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
                }
                val userKey = CertificateValidation.validate(chain, root, PeerIdentity(IdentityRole.USER, user.userId), clock.instant())
                require(MessageDigest.isEqual(userKey.encoded, user.publicKey))
                event("REGISTERED_USER_CERTIFICATE_OK")
                require(CredentialCodec.verifyRegisteredUser(signed, userKey))
                event("USER_SIGNATURE_OK")
                if (!consumeNonce(claim.proxyId, AuthTokenService.encode(claim.nonce), claim.expiresAt, clock.instant().epochSecond))
                    return@transaction deny("REPLAY_REJECTED")
                if (user.status != AccountStatus.ACTIVE) return@transaction deny("ACCOUNT_BLOCKED")
                val passwordInput = PasswordProof.verifierInput(claim.passwordProof)
                val passwordMatches = try { PasswordHashing.verify(passwordInput, user.passwordVerifier) }
                finally { passwordInput.fill('\u0000') }
                val registrationMatches = claim.secondaryIds == user.secondaryIds && claim.attributes == user.attributes
                if (!passwordMatches || !registrationMatches) {
                    recordFailure(user)
                    return@transaction deny("CREDENTIAL_REJECTED_FAILURE_RECORDED")
                }
                event("PASSWORD_AND_REGISTERED_FIELDS_OK")
                resetFailures(user)
                tokens.issue(claim, proxyKey, signing)
            }.also { if (it != null) event("AUTH_ACCEPTED_JWT_ISSUED") }
        } finally {
            claim.destroyProof()
        }
    }

    private fun deny(reason: String = "AUTH_REJECTED"): String? { event(reason); return null }
}
