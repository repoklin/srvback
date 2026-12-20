package com.repoklin.srvback.security

import com.repoklin.srvback.service.AuthenticatedUser
import jakarta.servlet.FilterChain
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import java.util.concurrent.atomic.AtomicInteger

class ApiRateLimitFilterTest {
    private fun filter() = ApiRateLimitFilter(
        limiter = LocalFixedWindowRateLimiter(),
        authPerMinute = 1,
        transfersPerMinute = 1,
        vaultWritesPerMinute = 1,
        vaultReadsPerMinute = 1,
        trustedProxyCidrs = ""
    )

    @AfterEach
    fun clearSecurityContext() {
        SecurityContextHolder.clearContext()
    }

    @Test
    fun firebaseBootstrapIsLimitedByRemoteAddressAndIgnoresUntrustedForwardedHeaders() {
        val filter = filter()
        val passed = AtomicInteger()
        val chain = FilterChain { _, _ -> passed.incrementAndGet() }

        val first = request("POST", "/api/auth/firebase", "192.0.2.10").apply {
            addHeader("X-Forwarded-For", "198.51.100.1")
        }
        val firstResponse = MockHttpServletResponse()
        filter.doFilter(first, firstResponse, chain)

        val second = request("POST", "/api/auth/firebase", "192.0.2.10").apply {
            addHeader("X-Forwarded-For", "198.51.100.2")
        }
        val secondResponse = MockHttpServletResponse()
        filter.doFilter(second, secondResponse, chain)

        assertEquals(200, firstResponse.status)
        assertEquals(429, secondResponse.status)
        assertEquals("60", secondResponse.getHeader("Retry-After"))
        assertEquals(1, passed.get())
    }

    @Test
    fun vaultWritesAreLimitedByVerifiedFirebaseUidRatherThanRemoteAddress() {
        val filter = filter()
        val passed = AtomicInteger()
        val chain = FilterChain { _, _ -> passed.incrementAndGet() }

        authenticateAs("uid-owner-a")
        val firstResponse = MockHttpServletResponse()
        filter.doFilter(request("POST", "/api/vault", "192.0.2.10"), firstResponse, chain)

        SecurityContextHolder.clearContext()
        authenticateAs("uid-owner-a")
        val secondResponse = MockHttpServletResponse()
        filter.doFilter(request("POST", "/api/vault", "192.0.2.11"), secondResponse, chain)

        SecurityContextHolder.clearContext()
        authenticateAs("uid-owner-b")
        val otherUserResponse = MockHttpServletResponse()
        filter.doFilter(request("POST", "/api/vault", "192.0.2.10"), otherUserResponse, chain)

        assertEquals(200, firstResponse.status)
        assertEquals(429, secondResponse.status)
        assertEquals(200, otherUserResponse.status)
        assertEquals(2, passed.get())
    }

    @Test
    fun keyTransferCreationAndClaimShareTheUidQuota() {
        val filter = filter()
        val passed = AtomicInteger()
        val chain = FilterChain { _, _ -> passed.incrementAndGet() }

        authenticateAs("uid-owner-a")
        val createResponse = MockHttpServletResponse()
        filter.doFilter(request("POST", "/api/vault/key-transfers", "192.0.2.10"), createResponse, chain)

        val claimResponse = MockHttpServletResponse()
        filter.doFilter(request("POST", "/api/vault/key-transfers/0123456789abcdef0123456789abcdef/claim", "192.0.2.10"), claimResponse, chain)

        assertEquals(200, createResponse.status)
        assertEquals(429, claimResponse.status)
        assertEquals(1, passed.get())
    }

    @Test
    fun optionsAndHealthRequestsAreNotThrottled() {
        val filter = filter()
        val passed = AtomicInteger()
        val chain = FilterChain { _, _ -> passed.incrementAndGet() }

        repeat(5) {
            filter.doFilter(request("OPTIONS", "/api/vault", "192.0.2.10"), MockHttpServletResponse(), chain)
            filter.doFilter(request("GET", "/actuator/health", "192.0.2.10"), MockHttpServletResponse(), chain)
        }

        assertEquals(10, passed.get())
        assertTrue(SecurityContextHolder.getContext().authentication == null)
    }

    private fun authenticateAs(uid: String) {
        SecurityContextHolder.getContext().authentication =
            UsernamePasswordAuthenticationToken(
                AuthenticatedUser(uid, null, true),
                null,
                emptyList()
            )
    }

    private fun request(method: String, path: String, remoteAddress: String) =
        MockHttpServletRequest(method, path).apply {
            setRemoteAddr(remoteAddress)
        }
}
