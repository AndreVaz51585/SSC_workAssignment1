package ssc.auth.password

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

class PasswordHashingTest {
    @Test
    fun `password verification accepts correct unicode password and rejects wrong password`() {
        val password = "Açores-uma-password-de-teste!".toCharArray()
        try {
            val stored = PasswordHashing.hash(password)
            assertTrue(PasswordHashing.verify(password, stored))
            assertFalse(PasswordHashing.verify("outra-password".toCharArray(), stored))
            assertFalse(PasswordHashing.verify(charArrayOf(), stored))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun `equal passwords receive independent salts and redacted diagnostics`() {
        val password = "public-test-password".toCharArray()
        val first = PasswordHashing.hash(password)
        val second = PasswordHashing.hash(password)
        assertFalse(first.saltBase64 == second.saltBase64)
        assertFalse(first.hashBase64 == second.hashBase64)
        assertFalse(first.toString().contains(first.hashBase64))
        assertFalse(first.toString().contains(first.saltBase64))
        password.fill('\u0000')
    }

    @Test
    fun `invalid stored profiles and malformed hashes fail closed`() {
        val password = "public-test-password".toCharArray()
        val stored = PasswordHashing.hash(password)
        assertFalse(PasswordHashing.verify(password, stored.copy(memoryKiB = Int.MAX_VALUE)))
        assertFalse(PasswordHashing.verify(password, stored.copy(algorithm = "plaintext")))
        assertFalse(PasswordHashing.verify(password, stored.copy(version = 16)))
        assertFalse(PasswordHashing.verify(password, stored.copy(hashBase64 = "!".repeat(44))))
        assertFalse(PasswordHashing.verify(password, stored.copy(saltBase64 = "")))
        assertFailsWith<IllegalArgumentException> { PasswordHashing.hash(CharArray(1025)) }
        password.fill('\u0000')
    }

}
