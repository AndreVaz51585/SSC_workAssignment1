/*
 * Responsabilidade: Gera pares P-256 e assina/verifica bytes com SHA256withECDSA.
 * Ligação: Usado pelo fluxo, codec e setup. Importar uma pública não autentica a identidade.
 */
package ssc.auth.identity

import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.security.interfaces.ECKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec

/**
 * Adapted from Lab4.2/4-ECDH/CryptoUtils.java: generateECDSAKeyPair, sign,
 * verify and decodePublicKey. Public-key import is NOT certificate validation.
 * Uses JCA DER signatures; JWT ES256 encoding must be handled by its JOSE library.
 * ECDSA - eliptic curve digital signature algorithm
 */
object IdentitySignatures {
    private val curve = AlgorithmParameters.getInstance("EC").apply {
        init(ECGenParameterSpec("secp256r1"))
    }.getParameterSpec(ECParameterSpec::class.java)

    /**
     * Generates a new ECDSA key pair for digital signatures.
     */
    fun generateKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray {
        requireP256(privateKey as? ECKey)
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(message)
            sign()
        }
    }

    fun verify(publicKey: PublicKey, message: ByteArray, signature: ByteArray): Boolean {
        requireP256(publicKey as? ECKey)
        if (signature.size !in 8..72) return false
        return try {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(publicKey)
                update(message)
                verify(signature)
            }
        } catch (_: SignatureException) {
            false
        }
    }

    fun decodePublicKey(encoded: ByteArray): PublicKey {
        require(encoded.size in 1..256) { "Tamanho de chave pública inválido" }
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded)).also {
            requireP256(it as? ECKey)
        }
    }

    internal fun requireP256(key: ECKey?) {
        val params = key?.params
        require(params != null && params.curve == curve.curve && params.generator == curve.generator &&
            params.order == curve.order && params.cofactor == curve.cofactor) { "Exigida chave EC P-256" }
    }
}
