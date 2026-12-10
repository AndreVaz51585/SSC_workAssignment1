/* TLS 1.3/JSSE: keystores em memória e confiança apenas na raiz provisionada, sem trust-all. */
package ssc.auth.api.transport

import ssc.auth.identity.StoredIdentity
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.*

object TlsContexts {
    val suites = arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")

    fun create(identity: StoredIdentity?, root: X509Certificate): SSLContext {
        val password = CharArray(32).also { array ->
            val random = SecureRandom(); array.indices.forEach { array[it] = ('!'.code + random.nextInt(90)).toChar() }
        }
        return try {
            val keyManagers = identity?.let {
                val store = KeyStore.getInstance("PKCS12").apply {
                    load(null, password); setKeyEntry("identity", it.privateKey, password, it.chain.toTypedArray())
                }
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }.keyManagers
            }
            val trust = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("root", root) }
            val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }.trustManagers
            SSLContext.getInstance("TLSv1.3").apply { init(keyManagers, trustManagers, SecureRandom()) }
        } finally { password.fill('\u0000') }
    }

    fun parameters(client: Boolean): SSLParameters = SSLParameters(suites, arrayOf("TLSv1.3")).apply {
        if (client) endpointIdentificationAlgorithm = "HTTPS" else needClientAuth = true
    }
}
