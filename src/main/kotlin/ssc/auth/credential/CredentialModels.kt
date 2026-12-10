/*
 * Responsabilidade: Define apenas dados: UserClaim, SignedUserClaim e EncryptedUserClaim.
 * Ligação: Utilizador/assinatura interior versus envelope cifrado recebido pelo proxy. Sem operações criptográficas.
 */
package ssc.auth.credential

/** Password proof is secret input to authentication, NOT the stored Argon2id verifier. */
data class UserClaim(
    val userId: String,
    val secondaryIds: List<String>,
    val attributes: Map<String, String>,
    val proxyId: String,
    val authenticationServerId: String,
    val audience: String,
    val nonce: ByteArray,
    val notBefore: Long,
    val expiresAt: Long,
    val passwordProof: ByteArray,
    val userPublicKey: ByteArray,
) {
    override fun toString() = "UserClaim(credentials=REDACTED)"
    fun destroyProof() = passwordProof.fill(0)
}

data class SignedUserClaim(val claim: UserClaim, val signature: ByteArray) {
    override fun toString() = "SignedUserClaim(credentials=REDACTED)"
}

data class EncryptedUserClaim(val proxyId: String, val asId: String, val nonce: ByteArray, val ciphertext: ByteArray) {
    override fun toString() = "EncryptedUserClaim(content=REDACTED)"
}
