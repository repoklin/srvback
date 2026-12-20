package com.repoklin.srvback.security

import com.fasterxml.jackson.databind.ObjectMapper
import com.google.firebase.appcheck.FirebaseAppCheck
import com.repoklin.srvback.service.AuthenticatedUser
import com.repoklin.srvback.service.FirebaseAuthService
import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse

class FirebaseAuthenticationFilterTest {
    private val authService = mock(FirebaseAuthService::class.java)
    private val appCheck = mock(FirebaseAppCheck::class.java)
    private val mapper = ObjectMapper()

    private fun newFilter(
        enabled: Boolean = true,
        firestoreEmulatorHost: String = "",
        authEmulatorHost: String = "",
        enforceOnEmulator: Boolean = false,
        emulatorBypassEnabled: Boolean = false
    ) = FirebaseAuthenticationFilter(
        authService = authService,
        appCheck = appCheck,
        mapper = mapper,
        appCheckEnabled = enabled,
        firestoreEmulatorHost = firestoreEmulatorHost,
        authEmulatorHost = authEmulatorHost,
        enforceAppCheckOnEmulator = enforceOnEmulator,
        emulatorAppCheckBypassEnabled = emulatorBypassEnabled
    )

    private fun request(
        authorization: String? = "Bearer firebase-token",
        appCheckToken: String? = "valid-app-check-token"
    ): MockHttpServletRequest =
        MockHttpServletRequest("GET", "/api/vault").also {
            authorization?.let { value -> it.addHeader("Authorization", value) }
            appCheckToken?.let { value -> it.addHeader("X-Firebase-AppCheck", value) }
        }

    @Test
    fun rejectsProtectedRequestWhenAppCheckTokenIsMissing() {
        val httpRequest = request(appCheckToken = null)
        val response = MockHttpServletResponse()
        var reachedChain = false
        val chain = FilterChain { _, _ -> reachedChain = true }

        newFilter().doFilter(httpRequest, response, chain)

        assertEquals(401, response.status)
        assertFalse(reachedChain)
        verifyNoInteractions(authService)
        verifyNoInteractions(appCheck)
    }

    @Test
    fun rejectsProtectedRequestWhenAppCheckTokenIsInvalid() {
        doThrow(IllegalArgumentException("Invalid App Check token"))
            .`when`(appCheck).verifyToken("invalid-app-check-token")
        val httpRequest = request(appCheckToken = "invalid-app-check-token")
        val response = MockHttpServletResponse()
        var reachedChain = false
        val chain = FilterChain { _, _ -> reachedChain = true }

        newFilter().doFilter(httpRequest, response, chain)

        assertEquals(401, response.status)
        assertFalse(reachedChain)
        verify(appCheck).verifyToken("invalid-app-check-token")
        verifyNoInteractions(authService)
    }

    @Test
    fun skipsAppCheckInFirestoreEmulatorOnlyWhenNotExplicitlyEnforced() {
        `when`(authService.verifyIdToken("firebase-token"))
            .thenReturn(AuthenticatedUser("uid-1", "user@example.com", true))
        val httpRequest = request(appCheckToken = null)
        val response = MockHttpServletResponse()
        var reachedChain = false
        val chain = FilterChain { _, _ -> reachedChain = true }

        newFilter(
            enabled = true,
            firestoreEmulatorHost = "127.0.0.1:8080",
            enforceOnEmulator = false,
            emulatorBypassEnabled = true
        ).doFilter(httpRequest, response, chain)

        assertEquals(200, response.status)
        assertTrue(reachedChain)
        verifyNoInteractions(appCheck)
        verify(authService).verifyIdToken("firebase-token")
    }

    @Test
    fun doesNotBypassAppCheckForLocalEmulatorsWithoutExplicitOptIn() {
        val httpRequest = request(appCheckToken = null)
        val response = MockHttpServletResponse()
        var reachedChain = false
        val chain = FilterChain { _, _ -> reachedChain = true }

        newFilter(
            firestoreEmulatorHost = "localhost:8080",
            emulatorBypassEnabled = false
        ).doFilter(httpRequest, response, chain)

        assertEquals(401, response.status)
        assertFalse(reachedChain)
        verifyNoInteractions(authService)
        verifyNoInteractions(appCheck)
    }

    @Test
    fun neverBypassesAppCheckForRemoteOrMalformedEmulatorHosts() {
        val unsafeConfigurations = listOf(
            "firebase-emulator:8080" to "",
            "10.0.0.12:8080" to "",
            "localhost:bad-port" to "",
            "127.0.0.1:8080" to "firebase-auth:9099"
        )

        unsafeConfigurations.forEach { (firestoreHost, authHost) ->
            val httpRequest = request(appCheckToken = null)
            val response = MockHttpServletResponse()
            var reachedChain = false
            val chain = FilterChain { _, _ -> reachedChain = true }

            newFilter(
                firestoreEmulatorHost = firestoreHost,
                authEmulatorHost = authHost,
                emulatorBypassEnabled = true
            ).doFilter(httpRequest, response, chain)

            assertEquals(401, response.status, "Expected App Check enforcement for $firestoreHost / $authHost")
            assertFalse(reachedChain)
        }
        verifyNoInteractions(authService)
        verifyNoInteractions(appCheck)
    }

    @Test
    fun permitsExplicitBypassOnlyForRecognizedLoopbackEmulatorAddresses() {
        listOf("localhost:8080", "127.0.0.1:8080", "[::1]:8080").forEach { host ->
            `when`(authService.verifyIdToken("firebase-token"))
                .thenReturn(AuthenticatedUser("uid-1", "user@example.com", true))
            val httpRequest = request(appCheckToken = null)
            val response = MockHttpServletResponse()
            var reachedChain = false
            val chain = FilterChain { _, _ -> reachedChain = true }

            newFilter(
                firestoreEmulatorHost = host,
                emulatorBypassEnabled = true
            ).doFilter(httpRequest, response, chain)

            assertEquals(200, response.status, "Expected local emulator bypass for $host")
            assertTrue(reachedChain)
        }
        verifyNoInteractions(appCheck)
    }
    @Test
    fun enforcesAppCheckInEmulatorWhenConfigured() {
        val httpRequest = request(appCheckToken = null)
        val response = MockHttpServletResponse()
        var reachedChain = false
        val chain = FilterChain { _, _ -> reachedChain = true }

        newFilter(
            enabled = true,
            authEmulatorHost = "127.0.0.1:9099",
            enforceOnEmulator = true,
            emulatorBypassEnabled = true
        ).doFilter(httpRequest, response, chain)

        assertEquals(401, response.status)
        assertFalse(reachedChain)
        verifyNoInteractions(authService)
        verifyNoInteractions(appCheck)
    }

    @Test
    fun verifiesAppCheckOnProductionRequestsBeforeFirebaseAuth() {
        `when`(authService.verifyIdToken("firebase-token"))
            .thenReturn(AuthenticatedUser("uid-1", "user@example.com", true))
        val httpRequest = request()
        val response = MockHttpServletResponse()
        var reachedChain = false
        val chain = FilterChain { _, _ -> reachedChain = true }

        newFilter().doFilter(httpRequest, response, chain)

        assertTrue(reachedChain)
        verify(appCheck).verifyToken("valid-app-check-token")
        verify(authService).verifyIdToken("firebase-token")
    }
}
