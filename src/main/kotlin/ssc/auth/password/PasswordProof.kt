/*
 * Responsabilidade: Deriva P secreto a partir de utilizador/password e prepara entrada para Argon2id.
 * Ligação: P vai dentro da credencial cifrada; o registo guarda Argon2id, não P em claro.
 */
package ssc.auth.password

import ssc.auth.identity.IdentityRole
import ssc.auth.identity.PeerIdentity

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.Base64

/**
 * Fixed-size, user-bound password equivalent for the encrypted Claiming Credential.
 * P = SHA256(domain || len(userId) || userId || UTF8(password)).
 * P IS A SECRET, not a public hash and not the stored password verifier.
 * Enrolment stores Argon2id(Base64(P), fresh random salt) using PasswordHashing.
 * The AS verifies the same P after ECIES decryption, without an extra salt request.
 * This fast encoding adds no password-guessing resistance; Argon2id provides that.
 */
object PasswordProof {
    fun derive(userId: String, password: CharArray): ByteArray {
        PeerIdentity(IdentityRole.USER, userId)
        require(password.size in 1..1024)
        val encoded = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .encode(CharBuffer.wrap(password))
        return try {
            MessageDigest.getInstance("SHA-256").run {
                update("SSC-WA2/password-proof/1\u0000".toByteArray(Charsets.UTF_8))
                val identifier = userId.toByteArray(Charsets.UTF_8)
                update(ByteBuffer.allocate(4).putInt(identifier.size).array())
                update(identifier)
                update(encoded)
                digest()
            }
        } finally {
            if (encoded.hasArray()) encoded.array().fill(0)
        }
    }

    /** Avoid creating an immutable String containing the secret password equivalent. */
    fun verifierInput(proof: ByteArray): CharArray {
        require(proof.size == 32)
        val bytes = Base64.getEncoder().encode(proof)
        return try { CharArray(bytes.size) { bytes[it].toInt().toChar() } }
        finally { bytes.fill(0) }
    }
}
