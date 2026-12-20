package com.repoklin.srvback.service

import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseToken
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`

class FirebaseAuthServiceTest {
    private val firebaseAuth = mock(FirebaseAuth::class.java)
    private val service = FirebaseAuthService(firebaseAuth)

    @Test
    fun rejectsBlankTokensWithoutCallingFirebase() {
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken(" ") }
        verifyNoInteractions(firebaseAuth)
    }

    @Test
    fun rejectsOversizedTokensWithoutCallingFirebase() {
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken("x".repeat(16_385)) }
        verifyNoInteractions(firebaseAuth)
    }

    @Test
    fun acceptsVerifiedGoogleIdentityAndReturnsFirebaseUid() {
        val decoded = mock(FirebaseToken::class.java)
        `when`(firebaseAuth.verifyIdToken("valid-token", true)).thenReturn(decoded)
        `when`(decoded.uid).thenReturn("firebase-uid-123")
        `when`(decoded.claims).thenReturn(
            mapOf(
                "firebase" to mapOf("sign_in_provider" to "google.com"),
                "email" to "person@example.com",
                "email_verified" to true
            )
        )

        val identity = service.verifyIdToken("valid-token")
        assertEquals("firebase-uid-123", identity.uid)
        assertEquals("person@example.com", identity.email)
        assertEquals(true, identity.emailVerified)
    }

    @Test
    fun rejectsUnverifiedEmail() {
        val decoded = mock(FirebaseToken::class.java)
        `when`(firebaseAuth.verifyIdToken("unverified-token", true)).thenReturn(decoded)
        `when`(decoded.uid).thenReturn("firebase-uid-123")
        `when`(decoded.claims).thenReturn(
            mapOf("firebase" to mapOf("sign_in_provider" to "google.com"), "email_verified" to false)
        )
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken("unverified-token") }
    }

    @Test
    fun rejectsNonGoogleProvider() {
        val decoded = mock(FirebaseToken::class.java)
        `when`(firebaseAuth.verifyIdToken("password-token", true)).thenReturn(decoded)
        `when`(decoded.uid).thenReturn("firebase-uid-123")
        `when`(decoded.claims).thenReturn(
            mapOf("firebase" to mapOf("sign_in_provider" to "password"), "email_verified" to true)
        )
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken("password-token") }
    }

    @Test
    fun checksRevocationForEveryAcceptedToken() {
        val decoded = mock(FirebaseToken::class.java)
        `when`(firebaseAuth.verifyIdToken("valid-token", true)).thenReturn(decoded)
        `when`(decoded.uid).thenReturn("firebase-uid-123")
        `when`(decoded.claims).thenReturn(
            mapOf(
                "firebase" to mapOf("sign_in_provider" to "google.com"),
                "email_verified" to true
            )
        )

        service.verifyIdToken("valid-token")
        org.mockito.Mockito.verify(firebaseAuth).verifyIdToken("valid-token", true)
    }

    @Test
    /**
     * The Auth Emulator issues unsigned local test tokens and does not enforce production
     * expiry/revocation policy. This unit test verifies the Admin SDK verification boundary:
     * any Firebase rejection for expired, revoked or wrong-project tokens maps to 401.
     */
    fun rejectsExpiredRevokedAndWrongProjectTokensReportedByFirebase() {
        listOf("expired-token", "revoked-token", "wrong-project-token").forEach { token ->
            `when`(firebaseAuth.verifyIdToken(token, true))
                .thenThrow(IllegalArgumentException("Firebase rejected token"))
            assertThrows(InvalidCredentialsException::class.java) {
                service.verifyIdToken(token, checkRevoked = true)
            }
        }
    }

    @Test
    fun rejectsMissingGoogleProviderClaim() {
        val decoded = mock(FirebaseToken::class.java)
        `when`(firebaseAuth.verifyIdToken("missing-provider", true)).thenReturn(decoded)
        `when`(decoded.uid).thenReturn("firebase-uid-123")
        `when`(decoded.claims).thenReturn(mapOf("email_verified" to true))
        assertThrows(InvalidCredentialsException::class.java) {
            service.verifyIdToken("missing-provider")
        }
    }
}
