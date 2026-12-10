/* Autentica o administrador e liga métodos, caminhos, corpo e resposta às assinaturas ECDSA. */
package ssc.auth.api.http

import ssc.auth.api.domain.OperationFailure
import ssc.auth.identity.*
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.time.Instant

object ManagementSecurity {
    fun authorize(
        auth: ManagementRequestAuth, method: String, path: String, body: ByteArray,
        peerChain: List<X509Certificate>, root: X509Certificate, asId: String,
        administrators: Set<String>, now: Instant,
    ) {
        if (auth.adminId !in administrators || auth.asId != asId || auth.method != method || auth.path != path)
            throw OperationFailure(403, "forbidden")
        if (auth.issuedAt !in 0..253402300649L || auth.expiresAt !in 0..253402300799L ||
            auth.expiresAt - auth.issuedAt !in 1..150 || auth.issuedAt > now.epochSecond + 5 || auth.expiresAt <= now.epochSecond)
            throw OperationFailure(403, "expired_request")
        try {
            val key = CertificateValidation.validate(peerChain, root, PeerIdentity(IdentityRole.ADMIN, auth.adminId), now)
            if (!MessageDigest.isEqual(auth.bodyHash, ManagementCodec.sha256(body)) ||
                !IdentitySignatures.verify(key, ManagementCodec.requestSigningBytes(auth), auth.signature))
                throw OperationFailure(403, "invalid_request_signature")
        } catch (e: OperationFailure) { throw e }
        catch (_: Exception) { throw OperationFailure(403, "forbidden") }
    }
}
