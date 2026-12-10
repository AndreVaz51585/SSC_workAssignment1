/*
 * Responsabilidade: Valida cadeia PKIX, identidade/papel esperado, validade, uso e curva.
 * Ligação: Recebe cadeia + raiz confiável + identidade esperada; devolve a pública validada.
 */
package ssc.auth.identity

import java.security.PublicKey
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

/** PKIX checks the chain; explicit SAN/role/usage checks authenticate the expected participant. */
object CertificateValidation {
    fun validate(
        chain: List<X509Certificate>, trustedRoot: X509Certificate,
        expected: PeerIdentity, at: Instant = Instant.now(),
    ): PublicKey {
        require(chain.size in 2..3) { "Cadeia de certificados inválida" }
        require(trustedRoot.basicConstraints >= 0 && trustedRoot.keyUsage?.getOrNull(5) == true) {
            "Âncora de confiança inválida"
        }
        trustedRoot.checkValidity(Date.from(at))
        // The last certificate, when present, must equal the independently provisioned root.
        val pathCertificates = if (chain.last() == trustedRoot) chain.dropLast(1) else chain
        require(pathCertificates.isNotEmpty())
        val path = CertificateFactory.getInstance("X.509").generateCertPath(pathCertificates)
        val parameters = PKIXParameters(setOf(TrustAnchor(trustedRoot, null))).apply {
            date = Date.from(at)
            // Local offline PKI: no CRL/OCSP service. Explicit scope, not a network soft-fail.
            isRevocationEnabled = false
        }
        CertPathValidator.getInstance("PKIX").validate(path, parameters)
        val leaf = pathCertificates.first()
        require(leaf.basicConstraints == -1) { "Exigido certificado de participante, não CA" }
        val uriNames = leaf.subjectAlternativeNames.orEmpty().filter { it[0] == 6 }.map { it[1] }
        require(uriNames == listOf(expected.certificateName)) { "Identidade ou papel do certificado incorreto" }
        val keyUsage = requireNotNull(leaf.keyUsage) { "Utilização da chave não definida" }
        val requiredUsage = if (expected.role == IdentityRole.AUTH_ENCRYPTION) 4 else 0
        require(keyUsage.getOrNull(requiredUsage) == true) { "Utilização da chave incompatível" }
        if (expected.role == IdentityRole.AUTH_ENCRYPTION)
            require(keyUsage.getOrNull(0) != true) { "Chave de cifragem não deve assinar" }
        else require(keyUsage.getOrNull(4) != true) { "Chave de assinatura não deve cifrar/acordar segredos" }
        val requiredEku = when (expected.role) {
            IdentityRole.AUTH_SERVER -> "1.3.6.1.5.5.7.3.1" // TLS server authentication
            IdentityRole.PROXY, IdentityRole.ADMIN -> "1.3.6.1.5.5.7.3.2" // TLS client authentication
            else -> null
        }
        if (requiredEku != null)
            require(leaf.extendedKeyUsage?.contains(requiredEku) == true) { "Finalidade do certificado incompatível" }
        // Validate the fixed P-256 profile even for a certificate with a sound PKIX path.
        return IdentitySignatures.decodePublicKey(leaf.publicKey.encoded)
    }
}
