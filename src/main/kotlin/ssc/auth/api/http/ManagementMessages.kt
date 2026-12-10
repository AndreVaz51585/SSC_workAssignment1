/* DTOs HTTPS: metadados assinados separados do corpo, sem password em URL/argumentos. */
package ssc.auth.api.http

data class ManagementRequestAuth(
    val adminId: String, val asId: String, val method: String, val path: String,
    val nonce: ByteArray, val issuedAt: Long, val expiresAt: Long, val expectedRevision: Long,
    val bodyHash: ByteArray, val signature: ByteArray = byteArrayOf(),
)

data class ManagementResponseAuth(
    val asId: String, val status: Int, val nonce: ByteArray, val requestHash: ByteArray,
    val bodyHash: ByteArray, val issuedAt: Long, val signature: ByteArray = byteArrayOf(),
)
