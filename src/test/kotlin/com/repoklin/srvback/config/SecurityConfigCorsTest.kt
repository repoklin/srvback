package com.repoklin.srvback.config

import com.repoklin.srvback.security.FirebaseAuthenticationFilter
import com.repoklin.srvback.security.ApiRateLimitFilter
import com.repoklin.srvback.security.LocalFixedWindowRateLimiter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.web.filter.CorsFilter
import jakarta.servlet.FilterChain

class SecurityConfigCorsTest {
    private fun filter(allowedOrigins: String) = CorsFilter(
        SecurityConfig(
            firebaseAuthenticationFilter = mock(FirebaseAuthenticationFilter::class.java),
            apiRateLimitFilter = mock(ApiRateLimitFilter::class.java),
            allowedOrigins = allowedOrigins
        ).corsConfigurationSource()
    )

    @Test
    fun allowsConfiguredOriginAndRequiredHeadersOnPreflight() {
        val request = MockHttpServletRequest("OPTIONS", "/api/vault").apply {
            addHeader("Origin", "https://vault.example.com")
            addHeader("Access-Control-Request-Method", "POST")
            addHeader(
                "Access-Control-Request-Headers",
                "Authorization, Content-Type, X-Firebase-AppCheck"
            )
        }
        val response = MockHttpServletResponse()
        var reachedApplication = false

        filter("https://vault.example.com,http://localhost").doFilter(
            request,
            response,
            FilterChain { _, _ -> reachedApplication = true }
        )

        assertEquals(200, response.status)
        assertEquals("https://vault.example.com", response.getHeader("Access-Control-Allow-Origin"))
        assertTrue(response.getHeader("Access-Control-Allow-Headers")?.contains("X-Firebase-AppCheck") == true)
        assertFalse(response.getHeader("Access-Control-Allow-Credentials") == "true")
        assertFalse(reachedApplication)
    }

    @Test
    fun rejectsUnlistedOriginOnPreflight() {
        val request = MockHttpServletRequest("OPTIONS", "/api/vault").apply {
            addHeader("Origin", "https://attacker.example")
            addHeader("Access-Control-Request-Method", "POST")
            addHeader("Access-Control-Request-Headers", "Authorization")
        }
        val response = MockHttpServletResponse()
        var reachedApplication = false

        filter("https://vault.example.com").doFilter(
            request,
            response,
            FilterChain { _, _ -> reachedApplication = true }
        )

        assertEquals(403, response.status)
        assertFalse(response.containsHeader("Access-Control-Allow-Origin"))
        assertFalse(reachedApplication)
    }

    @Test
    fun neverUsesWildcardOrigins() {
        val configuration = SecurityConfig(
            firebaseAuthenticationFilter = mock(FirebaseAuthenticationFilter::class.java),
            apiRateLimitFilter = mock(ApiRateLimitFilter::class.java),
            allowedOrigins = "https://vault.example.com,http://localhost"
        ).corsConfigurationSource().getCorsConfiguration(
            MockHttpServletRequest("GET", "/api/vault")
        )

        assertEquals(
            listOf("https://vault.example.com", "http://localhost"),
            configuration?.allowedOrigins
        )
        assertFalse(configuration?.allowedOrigins?.contains("*") == true)
    }
}
