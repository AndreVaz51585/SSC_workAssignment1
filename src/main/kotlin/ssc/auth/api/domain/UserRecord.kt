/* Modelos da conta, independentes de JDBC e HTTP. P/password/privadas nunca são persistidos. */
package ssc.auth.api.domain

import ssc.auth.password.PasswordVerifier

enum class AccountStatus { ACTIVE, BLOCKED }

data class UserRecord(
    val userId: String,
    val secondaryIds: List<String>,
    val attributes: Map<String, String>,
    val status: AccountStatus,
    val failedAttemptLimit: Int,
    val failedAttempts: Int,
    val passwordVerifier: PasswordVerifier,
    val publicKey: ByteArray,
    val certificateChain: List<ByteArray>,
) {
    override fun toString() = "UserRecord(userId=$userId, status=$status, credentials=REDACTED)"
    fun view(details: Boolean = true) = UserView(userId, if (details) secondaryIds else emptyList(),
        if (details) attributes else emptyMap(), status, failedAttemptLimit, failedAttempts)
}

/** Administrative output deliberately excludes password verifier and cryptographic credentials. */
data class UserView(
    val userId: String, val secondaryIds: List<String>, val attributes: Map<String, String>,
    val status: AccountStatus, val failedAttemptLimit: Int, val failedAttempts: Int,
)

data class UserInput(
    val userId: String, val secondaryIds: List<String>, val attributes: Map<String, String>,
    val status: AccountStatus = AccountStatus.ACTIVE, val failedAttemptLimit: Int = 5,
    val certificateChain: List<ByteArray>, val passwordProof: ByteArray? = null,
) {
    override fun toString() = "UserInput(credentials=REDACTED)"
    fun clearProof() = passwordProof?.fill(0)
}

enum class UserOperation { LIST, GET, CREATE, UPDATE, DELETE, UNBLOCK }
data class ManagementResult(val revision: Long, val users: List<UserView>)
data class RequestReceipt(val principal: String, val nonce: String, val expiresAt: Long, val now: Long)

/** Safe status/code for the HTTP boundary; never include SQL or credential data in responses. */
class OperationFailure(val status: Int, val code: String) : RuntimeException(code)
