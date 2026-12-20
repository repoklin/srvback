package com.repoklin.srvback.service

import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseToken
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito

class FirebaseAuthServiceUnitTest {
    private val firebaseAuth = Mockito.mock(FirebaseAuth::class.java)
    private val service = FirebaseAuthService(firebaseAuth)

    @Test
    fun alwaysAsksFirebaseAdminToCheckTokenRevocation() {
        val decoded = Mockito.mock(FirebaseToken::class.java)
        Mockito.`when`(decoded.uid).thenReturn("firebase-user")
        Mockito.`when`(decoded.claims).thenReturn(
            mapOf(
                "firebase" to mapOf("sign_in_provider" to "google.com"),
                "email" to "user@example.test",
                "email_verified" to true
            )
        )
        Mockito.`when`(firebaseAuth.verifyIdToken("valid-token", true)).thenReturn(decoded)

        val user = service.verifyIdToken("valid-token")

        assertEquals("firebase-user", user.uid)
        assertEquals("user@example.test", user.email)
        assertEquals(true, user.emailVerified)
        Mockito.verify(firebaseAuth).verifyIdToken("valid-token", true)
        Mockito.verifyNoMoreInteractions(firebaseAuth)
    }

    @Test
    fun revokedOrRejectedTokensFailClosedWithoutEchoingFirebaseDetails() {
        Mockito.doThrow(IllegalStateException("sensitive revoked-token details"))
            .`when`(firebaseAuth).verifyIdToken("revoked-token", true)

        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken("revoked-token")
        }
        Mockito.verify(firebaseAuth).verifyIdToken("revoked-token", true)
    }

    @Test
    fun rejectsBlankOrOversizedTokensBeforeCallingFirebase() {
        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken(" ")
        }
        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken("x".repeat(16_385))
        }

        Mockito.verifyNoInteractions(firebaseAuth)
    }
}
