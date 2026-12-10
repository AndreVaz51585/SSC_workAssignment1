/* Two application messages Proxy→AS→Proxy; the user claim remains opaque to the proxy. */
package ssc.auth.authentication

import ssc.auth.credential.EncryptedUserClaim
import java.security.cert.X509Certificate

data class AuthenticationRequest(
    val credential: EncryptedUserClaim, val issuedAt: Long, val expiresAt: Long,
    val proxyChain: List<X509Certificate>, val signature: ByteArray = byteArrayOf(),
)

data class AuthenticationResponse(
    val asId: String, val nonce: ByteArray, val requestHash: ByteArray,
    val issuedAt: Long, val accepted: Boolean, val token: String,
    val asChain: List<X509Certificate>, val signature: ByteArray = byteArrayOf(),
) {
    override fun toString() = "AuthenticationResponse(accepted=$accepted, token=REDACTED)"
}
