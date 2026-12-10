/* Ligações SQLite e esquema. SQL de operações e mapping ficam no repository. */
package ssc.auth.api.database

import org.sqlite.SQLiteConfig
import ssc.auth.identity.IdentityStore
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.sql.Connection
import java.sql.DriverManager

class AuthDatabase(path: Path) {
    val path: Path = path.toAbsolutePath().normalize()

    init {
        Class.forName("org.sqlite.JDBC")
        if (!Files.exists(this.path.parent)) IdentityStore.createPrivateDirectory(this.path.parent)
        require(Files.isDirectory(this.path.parent) && !Files.isSymbolicLink(this.path))
        // The entire directory contains DB/WAL/SHM and is restricted before SQLite opens it.
        if (Files.getFileStore(this.path.parent).supportsFileAttributeView("posix"))
            Files.setPosixFilePermissions(this.path.parent, PosixFilePermissions.fromString("rwx------"))
        connect().use { connection ->
            connection.createStatement().use { statement ->
                statement.execute("PRAGMA journal_mode=WAL")
                val version = statement.executeQuery("PRAGMA user_version").use { it.next(); it.getInt(1) }
                require(version == 0 || version == 1) { "Versão de base de dados não suportada" }
                if (version == 0) {
                    connection.autoCommit = false
                    try {
                        schema.forEach(statement::execute)
                        statement.execute("PRAGMA user_version=1")
                        connection.commit()
                    } catch (e: Exception) { connection.rollback(); throw e }
                }
            }
        }
        if (Files.getFileStore(this.path).supportsFileAttributeView("posix"))
            Files.setPosixFilePermissions(this.path, PosixFilePermissions.fromString("rw-------"))
    }

    fun connect(): Connection {
        val config = SQLiteConfig().apply {
            enforceForeignKeys(true)
            setBusyTimeout(5000)
            setSynchronous(SQLiteConfig.SynchronousMode.FULL)
            setTransactionMode(SQLiteConfig.TransactionMode.IMMEDIATE)
        }
        return DriverManager.getConnection("jdbc:sqlite:$path", config.toProperties())
    }

    fun <T> transaction(action: (Connection) -> T): T = connect().use { connection ->
        connection.autoCommit = false
        try { action(connection).also { connection.commit() } }
        catch (e: Exception) { connection.rollback(); throw e }
    }

    private val schema: List<String> get() = listOf(
        "CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL CHECK(revision>=0))",
        "INSERT INTO metadata VALUES (1,0)",
        """CREATE TABLE users (
            user_id TEXT PRIMARY KEY, status TEXT NOT NULL CHECK(status IN ('ACTIVE','BLOCKED')),
            failed_limit INTEGER NOT NULL CHECK(failed_limit BETWEEN 1 AND 100),
            failed_attempts INTEGER NOT NULL CHECK(failed_attempts>=0),
            pw_algorithm TEXT NOT NULL CHECK(pw_algorithm='argon2id'), pw_version INTEGER NOT NULL CHECK(pw_version=19),
            pw_memory INTEGER NOT NULL CHECK(pw_memory=65536), pw_iterations INTEGER NOT NULL CHECK(pw_iterations=3),
            pw_parallelism INTEGER NOT NULL CHECK(pw_parallelism=2),
            pw_salt TEXT NOT NULL CHECK(length(pw_salt)=24), pw_hash TEXT NOT NULL CHECK(length(pw_hash)=44),
            public_key BLOB NOT NULL)""",
        """CREATE TABLE secondary_ids (user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            position INTEGER NOT NULL, value TEXT NOT NULL,
            PRIMARY KEY(user_id,position), UNIQUE(user_id,value))""",
        """CREATE TABLE attributes (user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            name TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(user_id,name))""",
        """CREATE TABLE certificates (user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            position INTEGER NOT NULL, der BLOB NOT NULL, PRIMARY KEY(user_id,position))""",
        """CREATE TABLE used_requests (kind TEXT NOT NULL, principal TEXT NOT NULL, nonce TEXT NOT NULL,
            expires_at INTEGER NOT NULL, PRIMARY KEY(kind,principal,nonce))""",
    )
}
