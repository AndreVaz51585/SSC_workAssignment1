/* Queries parametrizadas, transação operação+replay e ResultSet→domain. Sem HTTP/criptografia. */
package ssc.auth.api.repository

import ssc.auth.api.database.AuthDatabase
import ssc.auth.api.domain.*
import ssc.auth.password.PasswordVerifier
import java.sql.Connection
import java.sql.ResultSet
import java.sql.SQLException

class UserRepository(private val database: AuthDatabase) {
    fun find(userId: String): UserRecord? = database.connect().use { find(it, userId) }

    /** One connection and transaction for replay checks, account reads and writes. */
    fun transaction(
        receipt: RequestReceipt, expectedRevision: Long, mutation: Boolean,
        action: Session.() -> List<UserView>,
    ): ManagementResult = database.transaction { connection ->
        consume(connection, receipt)
        val revision = readRevision(connection)
        if (mutation && expectedRevision != revision) throw OperationFailure(409, "stale_revision")
        val views = Session(connection).action()
        if (mutation) connection.createStatement().use {
            it.executeUpdate("UPDATE metadata SET revision=revision+1 WHERE id=1")
        }
        ManagementResult(revision + if (mutation) 1 else 0, views)
    }

    /** Scoped to the enclosing transaction; no method opens an additional connection. */
    inner class Session internal constructor(private val connection: Connection) {
        fun findUser(userId: String): UserRecord? = find(connection, userId)

        fun listUsers(): List<UserView> = connection.prepareStatement(
            "SELECT user_id,status,failed_limit,failed_attempts FROM users ORDER BY user_id"
        ).use { statement ->
            statement.executeQuery().use { rows ->
                buildList {
                    while (rows.next()) add(UserView(
                        rows.getString(1), emptyList(), emptyMap(), AccountStatus.valueOf(rows.getString(2)),
                        rows.getInt(3), rows.getInt(4),
                    ))
                }
            }
        }

        fun countUsers(): Int = connection.createStatement().use { statement ->
            statement.executeQuery("SELECT count(*) FROM users").use { rows -> rows.next(); rows.getInt(1) }
        }

        fun createUser(user: UserRecord) = insert(connection, user)

        fun updateUser(user: UserRecord) {
            connection.prepareStatement("""UPDATE users SET status=?, failed_limit=?, failed_attempts=?,
                pw_algorithm=?, pw_version=?, pw_memory=?, pw_iterations=?, pw_parallelism=?,
                pw_salt=?, pw_hash=?, public_key=? WHERE user_id=?""").use { statement ->
                val verifier = user.passwordVerifier
                statement.setString(1, user.status.name)
                statement.setInt(2, user.failedAttemptLimit)
                statement.setInt(3, user.failedAttempts)
                statement.setString(4, verifier.algorithm)
                statement.setInt(5, verifier.version)
                statement.setInt(6, verifier.memoryKiB)
                statement.setInt(7, verifier.iterations)
                statement.setInt(8, verifier.parallelism)
                statement.setString(9, verifier.saltBase64)
                statement.setString(10, verifier.hashBase64)
                statement.setBytes(11, user.publicKey)
                statement.setString(12, user.userId)
                statement.executeUpdate()
            }
            for (table in listOf("secondary_ids", "attributes", "certificates")) {
                connection.prepareStatement("DELETE FROM $table WHERE user_id=?").use { statement ->
                    statement.setString(1, user.userId)
                    statement.executeUpdate()
                }
            }
            insertDetails(connection, user)
        }

        fun deleteUser(userId: String) = remove(connection, userId)

        fun unblockUser(userId: String) {
            connection.prepareStatement("UPDATE users SET status='ACTIVE', failed_attempts=0 WHERE user_id=?").use {
                it.setString(1, userId)
                it.executeUpdate()
            }
        }
    }

    private fun readRevision(connection: Connection): Long = connection.createStatement().use { statement ->
        statement.executeQuery("SELECT revision FROM metadata WHERE id=1").use { rows ->
            rows.next()
            rows.getLong(1)
        }
    }

    private fun consume(connection: Connection, receipt: RequestReceipt) {
        connection.prepareStatement("DELETE FROM used_requests WHERE expires_at < ?").use {
            it.setLong(1, receipt.now - 5); it.executeUpdate()
        }
        try {
            connection.prepareStatement("INSERT INTO used_requests(kind,principal,nonce,expires_at) VALUES ('management',?,?,?)").use {
                it.setString(1, receipt.principal); it.setString(2, receipt.nonce); it.setLong(3, receipt.expiresAt); it.executeUpdate()
            }
        } catch (e: SQLException) {
            if (e.errorCode == 19) throw OperationFailure(409, "replayed_request")
            throw e
        }
    }

    private fun remove(connection: Connection, userId: String) {
        connection.prepareStatement("DELETE FROM users WHERE user_id=?").use { it.setString(1, userId); it.executeUpdate() }
    }

    private fun insert(connection: Connection, user: UserRecord) {
        connection.prepareStatement("INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").use { st ->
            val pw = user.passwordVerifier
            st.setString(1, user.userId); st.setString(2, user.status.name)
            st.setInt(3, user.failedAttemptLimit); st.setInt(4, user.failedAttempts)
            st.setString(5, pw.algorithm); st.setInt(6, pw.version); st.setInt(7, pw.memoryKiB)
            st.setInt(8, pw.iterations); st.setInt(9, pw.parallelism)
            st.setString(10, pw.saltBase64); st.setString(11, pw.hashBase64); st.setBytes(12, user.publicKey)
            st.executeUpdate()
        }
        insertDetails(connection, user)
    }

    private fun insertDetails(connection: Connection, user: UserRecord) {
        user.secondaryIds.forEachIndexed { index, value ->
            connection.prepareStatement("INSERT INTO secondary_ids VALUES (?,?,?)").use {
                it.setString(1, user.userId); it.setInt(2, index); it.setString(3, value); it.executeUpdate()
            }
        }
        user.attributes.toSortedMap().forEach { (name, value) ->
            connection.prepareStatement("INSERT INTO attributes VALUES (?,?,?)").use {
                it.setString(1, user.userId); it.setString(2, name); it.setString(3, value); it.executeUpdate()
            }
        }
        user.certificateChain.forEachIndexed { index, der ->
            connection.prepareStatement("INSERT INTO certificates VALUES (?,?,?)").use {
                it.setString(1, user.userId); it.setInt(2, index); it.setBytes(3, der); it.executeUpdate()
            }
        }
    }

    internal fun find(connection: Connection, userId: String): UserRecord? = connection.prepareStatement("SELECT * FROM users WHERE user_id=?").use { st ->
        st.setString(1, userId)
        st.executeQuery().use { rs -> if (rs.next()) map(connection, rs) else null }
    }

    private fun map(connection: Connection, rs: ResultSet): UserRecord {
        val id = rs.getString("user_id")
        val secondary = connection.prepareStatement("SELECT value FROM secondary_ids WHERE user_id=? ORDER BY position").use {
            it.setString(1, id); it.executeQuery().use { rows -> buildList { while (rows.next()) add(rows.getString(1)) } }
        }
        val attributes = connection.prepareStatement("SELECT name,value FROM attributes WHERE user_id=? ORDER BY name").use {
            it.setString(1, id); it.executeQuery().use { rows -> buildMap { while (rows.next()) put(rows.getString(1), rows.getString(2)) } }
        }
        val chain = connection.prepareStatement("SELECT der FROM certificates WHERE user_id=? ORDER BY position").use {
            it.setString(1, id); it.executeQuery().use { rows -> buildList { while (rows.next()) add(rows.getBytes(1)) } }
        }
        val verifier = PasswordVerifier(rs.getString("pw_salt"), rs.getString("pw_hash"), rs.getString("pw_algorithm"),
            rs.getInt("pw_version"), rs.getInt("pw_memory"), rs.getInt("pw_iterations"), rs.getInt("pw_parallelism"))
        return UserRecord(id, secondary, attributes, AccountStatus.valueOf(rs.getString("status")),
            rs.getInt("failed_limit"), rs.getInt("failed_attempts"), verifier, rs.getBytes("public_key"), chain)
    }
}
