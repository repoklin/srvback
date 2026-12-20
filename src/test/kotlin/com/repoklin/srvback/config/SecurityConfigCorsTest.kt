package com.repoklin.srvback.config

import com.repoklin.srvback.security.FirebaseAuthenticationFilter
import com.repoklin.srvback.security.ApiRateLimitFilter
import com.repoklin.srvback.security.LocalFixedWindowRateLimiter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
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
    fun rejectsWildcardOriginsDuringConfiguration() {
        assertThrows(IllegalArgumentException::class.java) {
            filter("*")
        }
        assertThrows(IllegalArgumentException::class.java) {
            filter("https://*.example.com")
        }
    }

    @Test
    fun rejectsOriginsContainingPathsQueriesOrFragments() {
        listOf(
            "https://vault.example.com/app",
            "https://vault.example.com?tenant=one",
            "https://vault.example.com#fragment"
        ).forEach { origin ->
            assertThrows(IllegalArgumentException::class.java) {
                filter(origin)
            }
        }
    }

    @Test
    fun rejectsEmptyDuplicateAndNonHttpOrigins() {
        listOf(
            "https://vault.example.com,,http://localhost",
            "https://vault.example.com,https://vault.example.com",
            "ftp://vault.example.com"
        ).forEach { origins ->
            assertThrows(IllegalArgumentException::class.java) {
                filter(origins)
            }
        }
    }

    @Test
    fun normalizesCaseInsensitiveHttpSchemesForBrowserOriginMatching() {
        val configuration = SecurityConfig(
            firebaseAuthenticationFilter = mock(FirebaseAuthenticationFilter::class.java),
            apiRateLimitFilter = mock(ApiRateLimitFilter::class.java),
            allowedOrigins = "HTTPS://vault.example.com,HTTP://localhost:3000"
        ).corsConfigurationSource().getCorsConfiguration(
            MockHttpServletRequest("GET", "/api/vault")
        )

        assertEquals(
            listOf("https://vault.example.com", "http://localhost:3000"),
            configuration?.allowedOrigins
        )
    }

    @Test
    fun rejectsAnExplicitlyEmptyPortDelimiter() {
        assertThrows(IllegalArgumentException::class.java) {
            filter("https://vault.example.com:")
        }
        assertThrows(IllegalArgumentException::class.java) {
            filter("https://[::1]:")
        }
    }

    @Test
    fun keepsValidExplicitOriginsAndDoesNotEnableCredentials() {
        val configuration = SecurityConfig(
            firebaseAuthenticationFilter = mock(FirebaseAuthenticationFilter::class.java),
            apiRateLimitFilter = mock(ApiRateLimitFilter::class.java),
            allowedOrigins = "https://vault.example.com,http://localhost:3000"
        ).corsConfigurationSource().getCorsConfiguration(
            MockHttpServletRequest("GET", "/api/vault")
        )

        assertEquals(
            listOf("https://vault.example.com", "http://localhost:3000"),
            configuration?.allowedOrigins
        )
        assertFalse(configuration?.allowCredentials == true)
    }
}
