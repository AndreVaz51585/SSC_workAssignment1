/* Operações administrativas explícitas. Validação e regras aqui; SQL apenas no repositório. */
package ssc.auth.api.service

import ssc.auth.api.domain.*
import ssc.auth.api.repository.UserRepository
import ssc.auth.identity.CertificateValidation
import ssc.auth.identity.IdentityRole
import ssc.auth.identity.PeerIdentity
import ssc.auth.password.PasswordHashing
import ssc.auth.password.PasswordProof
import ssc.auth.password.PasswordVerifier
import java.io.ByteArrayInputStream
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock

class UserService(
    private val repository: UserRepository,
    private val trustedRoot: X509Certificate,
    private val administrators: Set<String>,
    private val clock: Clock = Clock.systemUTC(),
) {
    fun listUsers(receipt: RequestReceipt): ManagementResult =
        manage(receipt, mutation = false) { listUsers() }

    fun getUser(receipt: RequestReceipt, userId: String): ManagementResult {
        validateUserId(userId)
        return manage(receipt, mutation = false) { listOf(requireUser(userId).view()) }
    }

    fun createUser(receipt: RequestReceipt, revision: Long, input: UserInput): ManagementResult {
        authorize(receipt)
        val publicKey = validateInput(input)
        val verifier = hashProof(input) ?: throw OperationFailure(400, "password_proof_required")
        val user = buildRecord(input, publicKey, verifier)
        return manage(receipt, revision) {
            if (findUser(user.userId) != null) throw OperationFailure(409, "user_exists")
            if (countUsers() >= 100) throw OperationFailure(409, "user_limit")
            createUser(user)
            listOf(user.view())
        }
    }

    fun updateUser(receipt: RequestReceipt, revision: Long, userId: String, input: UserInput): ManagementResult {
        authorize(receipt)
        require(input.userId == userId)
        val publicKey = validateInput(input)
        // Expensive Argon2 work happens before acquiring the SQLite write transaction.
        val newVerifier = hashProof(input)
        return manage(receipt, revision) {
            val current = requireUser(userId)
            if (current.status == AccountStatus.BLOCKED && input.status == AccountStatus.ACTIVE)
                throw OperationFailure(409, "use_unblock_operation")
            val updated = buildRecord(input, publicKey, newVerifier ?: current.passwordVerifier, current.failedAttempts)
            updateUser(updated)
            listOf(updated.view())
        }
    }

    fun deleteUser(receipt: RequestReceipt, revision: Long, userId: String): ManagementResult {
        validateUserId(userId)
        return manage(receipt, revision) {
            requireUser(userId)
            deleteUser(userId)
            emptyList()
        }
    }

    fun unblockUser(receipt: RequestReceipt, revision: Long, userId: String): ManagementResult {
        validateUserId(userId)
        return manage(receipt, revision) {
            val current = requireUser(userId)
            unblockUser(userId)
            listOf(current.copy(status = AccountStatus.ACTIVE, failedAttempts = 0).view())
        }
    }

    private fun manage(
        receipt: RequestReceipt, revision: Long = -1, mutation: Boolean = true,
        action: UserRepository.Session.() -> List<UserView>,
    ): ManagementResult {
        authorize(receipt)
        val timedReceipt = receipt.copy(now = clock.instant().epochSecond)
        return repository.transaction(timedReceipt, revision, mutation, action)
    }

    private fun authorize(receipt: RequestReceipt) {
        if (receipt.principal !in administrators) throw OperationFailure(403, "forbidden")
        if (receipt.expiresAt <= clock.instant().epochSecond) throw OperationFailure(403, "expired_request")
    }

    private fun UserRepository.Session.requireUser(userId: String): UserRecord =
        findUser(userId) ?: throw OperationFailure(404, "user_not_found")

    private fun validateUserId(userId: String) { PeerIdentity(IdentityRole.USER, userId) }

    private fun validateInput(input: UserInput): PublicKey {
        validateUserId(input.userId)
        require(input.failedAttemptLimit in 1..100)
        require(input.secondaryIds.size in 1..8 && input.secondaryIds.distinct().size == input.secondaryIds.size)
        require(input.secondaryIds.all { validText(it, 256) })
        require(input.attributes.size in 1..16 && input.attributes.all { validText(it.key, 64) && validText(it.value, 1024) })
        return validateCertificate(input)
    }

    private fun validateCertificate(input: UserInput): PublicKey {
        require(input.certificateChain.size in 2..3 && input.certificateChain.all { it.size in 1..8192 })
        val factory = CertificateFactory.getInstance("X.509")
        val chain = input.certificateChain.map { encoded ->
            ByteArrayInputStream(encoded).use { stream ->
                (factory.generateCertificate(stream) as X509Certificate).also { require(stream.available() == 0) }
            }
        }
        return CertificateValidation.validate(
            chain, trustedRoot, PeerIdentity(IdentityRole.USER, input.userId), clock.instant(),
        )
    }

    private fun hashProof(input: UserInput): PasswordVerifier? {
        val proof = input.passwordProof ?: return null
        val passwordInput = PasswordProof.verifierInput(proof)
        return try { PasswordHashing.hash(passwordInput) } finally { passwordInput.fill('\u0000') }
    }

    private fun buildRecord(
        input: UserInput, publicKey: PublicKey, verifier: PasswordVerifier, failures: Int = 0,
    ): UserRecord {
        val status = if (failures >= input.failedAttemptLimit) AccountStatus.BLOCKED else input.status
        return UserRecord(
            input.userId, input.secondaryIds.toList(), input.attributes.toMap(), status,
            input.failedAttemptLimit, failures, verifier, publicKey.encoded, input.certificateChain.map { it.copyOf() },
        )
    }

    private fun validText(value: String, maximum: Int) = value.isNotEmpty() &&
        value.none { it.isISOControl() } && Charsets.UTF_8.newEncoder().canEncode(value) &&
        value.toByteArray(Charsets.UTF_8).size <= maximum
}
