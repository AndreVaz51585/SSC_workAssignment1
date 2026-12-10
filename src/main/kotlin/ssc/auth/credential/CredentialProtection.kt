/*
 * Responsabilidade: Cifra para a pública do AS e decifra com a privada AS, usando ECIES/SHA-256.
 * Ligação: Protege a credencial já assinada e o contexto; não é a assinatura do utilizador.
 */
package ssc.auth.credential

import ssc.auth.identity.IdentitySignatures

import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.IESParameterSpec
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.interfaces.ECKey
import javax.crypto.Cipher

/**
 * Adapted from Lab5/5.2-ECC-Encyption-Decryption/ECIESEncryptDecrypt.java.
 * Fixed profile: P-256, ECDH + KDF2/SHA-256 + XOR stream + HMAC-SHA256,
 * 256-bit MAC key, uncompressed ephemeral public point. No static-static mode.
 * BC generates a fresh ephemeral key pair per encryption and checks the MAC
 * before returning plaintext. Encoding vector authenticates the request context.
 */
object CredentialProtection {
    private val provider = BouncyCastleProvider()
    private val random = SecureRandom()
    private val domain = "SSC-WA2/ECIES/1".toByteArray(Charsets.UTF_8)
    const val MAX_PLAINTEXT_BYTES = 16 * 1024
    private const val OVERHEAD_BYTES = 65 + 32 // P-256 ephemeral point + HMAC-SHA256

    fun encrypt(publicKey: PublicKey, plaintext: ByteArray, context: ByteArray): ByteArray {
        IdentitySignatures.requireP256(publicKey as? ECKey)
        require(plaintext.size in 1..MAX_PLAINTEXT_BYTES)
        require(context.size in 1..1024)
        return Cipher.getInstance("ECIESwithSHA256", provider).run {
            init(Cipher.ENCRYPT_MODE, publicKey, IESParameterSpec(domain, context, 256), random)
            doFinal(plaintext)
        }
    }

    fun decrypt(privateKey: PrivateKey, ciphertext: ByteArray, context: ByteArray): ByteArray {
        IdentitySignatures.requireP256(privateKey as? ECKey)
        require(ciphertext.size in (OVERHEAD_BYTES + 1)..(MAX_PLAINTEXT_BYTES + OVERHEAD_BYTES))
        require(context.size in 1..1024)
        return Cipher.getInstance("ECIESwithSHA256", provider).run {
            init(Cipher.DECRYPT_MODE, privateKey, IESParameterSpec(domain, context, 256))
            doFinal(ciphertext)
        }
    }
}
