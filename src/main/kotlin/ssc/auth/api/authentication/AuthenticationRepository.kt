/* Authentication state changes and nonce consumption commit together, including failed passwords. */
package ssc.auth.api.authentication

import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.domain.UserRecord
import ssc.auth.api.repository.UserRepository
import java.sql.Connection
import java.sql.SQLException

class AuthenticationRepository(private val database: AuthDatabase, private val users: UserRepository) {
    fun <T> transaction(action: Session.() -> T): T = database.transaction { Session(it).action() }

    inner class Session internal constructor(private val connection: Connection) {
        fun findUser(id: String): UserRecord? = users.find(connection, id)

        fun consumeNonce(proxyId: String, nonce: String, expiresAt: Long, now: Long): Boolean {
            connection.prepareStatement("DELETE FROM used_requests WHERE expires_at < ?").use {
                it.setLong(1, now - 5); it.executeUpdate()
            }
            return try {
                connection.prepareStatement("INSERT INTO used_requests VALUES ('authentication',?,?,?)").use {
                    it.setString(1, proxyId); it.setString(2, nonce); it.setLong(3, expiresAt); it.executeUpdate()
                }
                true
            } catch (error: SQLException) {
                if (error.errorCode != 19) throw error
                false
            }
        }

        fun recordFailure(user: UserRecord) {
            connection.prepareStatement("""UPDATE users SET failed_attempts=failed_attempts+1,
                status=CASE WHEN failed_attempts+1>=failed_limit THEN 'BLOCKED' ELSE status END WHERE user_id=?""").use {
                it.setString(1, user.userId); it.executeUpdate()
            }
            incrementRevision()
        }

        fun resetFailures(user: UserRecord) {
            if (user.failedAttempts == 0) return
            connection.prepareStatement("UPDATE users SET failed_attempts=0 WHERE user_id=?").use {
                it.setString(1, user.userId); it.executeUpdate()
            }
            incrementRevision()
        }

        private fun incrementRevision() {
            connection.createStatement().use { it.executeUpdate("UPDATE metadata SET revision=revision+1 WHERE id=1") }
        }
    }
}
