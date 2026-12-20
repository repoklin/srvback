package com.repoklin.srvback.security

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class LocalFixedWindowRateLimiterTest {
    @Test
    fun allowsExactlyTheConfiguredNumberAndReturnsRetryTimeAfterLimit() {
        val limiter = LocalFixedWindowRateLimiter(windowMillis = 60_000, maximumKeys = 100)

        val first = limiter.acquire("auth:ip-a", limit = 2, nowMillis = 10_000)
        val second = limiter.acquire("auth:ip-a", limit = 2, nowMillis = 10_100)
        val third = limiter.acquire("auth:ip-a", limit = 2, nowMillis = 10_200)

        assertTrue(first.allowed)
        assertEquals(1, first.remaining)
        assertTrue(second.allowed)
        assertEquals(0, second.remaining)
        assertFalse(third.allowed)
        assertEquals(2, third.limit)
        assertEquals(60L, third.retryAfterSeconds)
    }

    @Test
    fun independentIdentitiesReceiveIndependentWindows() {
        val limiter = LocalFixedWindowRateLimiter(windowMillis = 60_000, maximumKeys = 100)

        assertTrue(limiter.acquire("vault-write:uid-a", 1, 5_000).allowed)
        assertFalse(limiter.acquire("vault-write:uid-a", 1, 5_001).allowed)
        assertTrue(limiter.acquire("vault-write:uid-b", 1, 5_001).allowed)
    }

    @Test
    fun windowRollsOverAfterSixtySeconds() {
        val limiter = LocalFixedWindowRateLimiter(windowMillis = 60_000, maximumKeys = 100)

        assertTrue(limiter.acquire("vault-read:uid-a", 1, 1_000).allowed)
        assertFalse(limiter.acquire("vault-read:uid-a", 1, 2_000).allowed)

        val afterWindow = limiter.acquire("vault-read:uid-a", 1, 61_000)

        assertTrue(afterWindow.allowed)
        assertEquals(0, afterWindow.remaining)
    }

    @Test
    fun expiredKeysAreRemovedAndCardinalityRemainsBounded() {
        val limiter = LocalFixedWindowRateLimiter(windowMillis = 60_000, maximumKeys = 2)

        assertTrue(limiter.acquire("ip-a", 10, 1_000).allowed)
        assertTrue(limiter.acquire("ip-b", 10, 1_000).allowed)
        limiter.removeExpired(nowMillis = 61_000)
        assertEquals(0, limiter.trackedKeyCount())

        assertTrue(limiter.acquire("ip-c", 10, 61_000).allowed)
        assertTrue(limiter.acquire("ip-d", 10, 61_000).allowed)
        assertFalse(limiter.acquire("ip-e", 10, 61_000).allowed)
        assertEquals(2, limiter.trackedKeyCount())
    }
}
