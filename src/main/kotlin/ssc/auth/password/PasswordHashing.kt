    /*
 * Responsabilidade: Cria e verifica o verificador persistente Argon2id com salt e parâmetros.
 * Ligação: Será usado pelo registo/AS. Não cifra a credencial nem transmite a password.
 */
package ssc.auth.password

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Persistent verifier, never the value to send as an authentication proof. */
data class PasswordVerifier(
    val saltBase64: String,
    val hashBase64: String,
    val algorithm: String = "argon2id",
    val version: Int = Argon2Parameters.ARGON2_VERSION_13,
    val memoryKiB: Int = 64 * 1024, // advantage of using argon2id instead of bcrypt, on argon2id we can define the memory cost.
    // the algo uses aprox 64 Mib of work memory + overhead on implementation. The objective is to turn every attempt of computing it into a costly operation.
    val iterations: Int = 3,
    val parallelism: Int = 2,
) {
    // Avoid accidental disclosure through interpolation or repository logging.
    override fun toString() = "PasswordVerifier(algorithm=$algorithm, credentials=REDACTED)"
}

/**
 * Adapted from labs/Lab4.2/5-AuthProtocol/Common.java, Common.argon2.
 * Keeps the lab's Argon2id v1.3, 64 MiB, 3 passes, 2 lanes, 32-byte output.
 * Adds fresh per-account salt, bounded inputs, stored parameters and verification.
 * Caller owns the char[] and must clear it when no longer needed.
 */
object PasswordHashing {
    private const val MAX_PASSWORD_CHARS = 1024
    private val random = SecureRandom()

    /**
    * The hash is not computed here, the cryptographic operation is done one derive.
     * Here we just call the fun and convert A 32 byteArray in to a base64 encoded, readbly format.
     * And return the PasswordVerifier, neither the salt or version is private.
    * */
    fun hash(password: CharArray): PasswordVerifier {
        require(password.size in 1..MAX_PASSWORD_CHARS) { "Comprimento de password inválido" }
        val salt = ByteArray(16).also(random::nextBytes)
        val result = derive(password, salt)
        return try {
            PasswordVerifier(Base64.getEncoder().encodeToString(salt), Base64.getEncoder().encodeToString(result))
        } finally {
            result.fill(0)
        }
    }

    /**
     * Verifies a password against a stored hash.
     * Only accepts a specif profile.
     * */
    fun verify(password: CharArray, stored: PasswordVerifier): Boolean {
        if (password.size !in 1..MAX_PASSWORD_CHARS) return false
        // Only our provisioned profile is accepted. Untrusted metadata cannot request
        // arbitrary memory/CPU work. Algorithm migration requires an explicit policy.
        if (stored.algorithm != "argon2id" || stored.version != Argon2Parameters.ARGON2_VERSION_13 ||
            stored.memoryKiB != 64 * 1024 || stored.iterations != 3 || stored.parallelism != 2) return false
        if (stored.saltBase64.length != 24 || stored.hashBase64.length != 44) return false
        val salt: ByteArray
        val expected: ByteArray
        try {
            salt = Base64.getDecoder().decode(stored.saltBase64)
            expected = Base64.getDecoder().decode(stored.hashBase64)
        } catch (_: IllegalArgumentException) {
            return false
        }
        if (salt.size != 16 || expected.size != 32) return false
        val actual = derive(password, salt)
        return try {
            MessageDigest.isEqual(expected, actual)
        } finally {
            actual.fill(0)
            expected.fill(0)
        }
    }

    /**
     * Returns the 32 byteArray, containing the result after applying pass + salt + version + memory + passages + paralelism
     * Computes the has here.
     */
    private fun derive(password: CharArray, salt: ByteArray): ByteArray {
        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(3)
            .withMemoryAsKB(64 * 1024)
            .withParallelism(2)
            .withSalt(salt)
            .build()
        return try {
            val generator = Argon2BytesGenerator()
            generator.init(parameters)
            ByteArray(32).also { generator.generateBytes(password, it) }
        } finally {
            parameters.clear()
        }
    }
}
