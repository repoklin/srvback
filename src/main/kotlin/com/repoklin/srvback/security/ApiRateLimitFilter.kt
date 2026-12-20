package com.repoklin.srvback.security

import com.repoklin.srvback.service.AuthenticatedUser
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpStatus
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.util.matcher.IpAddressMatcher
import java.net.InetAddress
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class RateLimitDecision(
    val allowed: Boolean,
    val limit: Int,
    val remaining: Int,
    val retryAfterSeconds: Long
)

/**
 * Per-instance fixed-window limiter with bounded memory.
 *
 * This is defense-in-depth only. Production multi-instance deployments must also configure
 * a shared gateway/WAF rate limiter; this in-memory store is deliberately not presented as
 * a distributed quota.
 */
class LocalFixedWindowRateLimiter(
    private val windowMillis: Long = 60_000,
    private val maximumKeys: Int = 20_000
) {
    private data class Window(val startedAt: Long, val used: Int)

    private val windows = ConcurrentHashMap<String, Window>()
    private val operations = AtomicLong()

    init {
        require(windowMillis > 0)
        require(maximumKeys > 0)
    }

    fun acquire(key: String, limit: Int, nowMillis: Long): RateLimitDecision {
        require(key.isNotBlank())
        require(limit > 0)

        if (operations.incrementAndGet() % 512L == 0L || windows.size >= maximumKeys) {
            removeExpired(nowMillis)
        }

        if (!windows.containsKey(key) && windows.size >= maximumKeys) {
            return RateLimitDecision(
                allowed = false,
                limit = limit,
                remaining = 0,
                retryAfterSeconds = (windowMillis + 999L) / 1_000L
            )
        }

        val window = windows.compute(key) { _, current ->
            if (current == null || nowMillis < current.startedAt ||
                nowMillis - current.startedAt >= windowMillis
            ) {
                Window(nowMillis, 1)
            } else {
                current.copy(used = current.used + 1)
            }
        }!!

        val retryAfter = ((window.startedAt + windowMillis - nowMillis).coerceAtLeast(0L) + 999L) / 1_000L
        val allowed = window.used <= limit
        return RateLimitDecision(
            allowed = allowed,
            limit = limit,
            remaining = (limit - window.used).coerceAtLeast(0),
            retryAfterSeconds = retryAfter.coerceAtLeast(1L)
        )
    }

    internal fun removeExpired(nowMillis: Long) {
        windows.entries.removeIf { (_, value) ->
            nowMillis < value.startedAt || nowMillis - value.startedAt >= windowMillis
        }
    }

    internal fun trackedKeyCount(): Int = windows.size
}

@Component
class ApiRateLimitFilter(
    private val limiter: LocalFixedWindowRateLimiter,
    @Value("\${app.security.rate-limit.auth-per-minute:10}") private val authPerMinute: Int,
    @Value("\${app.security.rate-limit.transfers-per-minute:10}") private val transfersPerMinute: Int,
    @Value("\${app.security.rate-limit.vault-writes-per-minute:120}") private val vaultWritesPerMinute: Int,
    @Value("\${app.security.rate-limit.vault-reads-per-minute:240}") private val vaultReadsPerMinute: Int,
    @Value("\${app.security.trusted-proxy-cidrs:}") trustedProxyCidrs: String
) : OncePerRequestFilter() {

    private val trustedProxyMatchers = trustedProxyCidrs.split(',')
        .map(String::trim)
        .filter(String::isNotBlank)
        .map(::IpAddressMatcher)

    private data class Policy(val name: String, val limit: Int, val identity: IdentityKind)
    private enum class IdentityKind { REMOTE_IP, FIREBASE_UID }

    override fun shouldNotFilter(request: HttpServletRequest): Boolean =
        request.method.equals("OPTIONS", ignoreCase = true) ||
            request.requestURI == "/actuator/health"

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        chain: FilterChain
    ) {
        val policy = policyFor(request)
        if (policy == null) {
            chain.doFilter(request, response)
            return
        }

        val identity = when (policy.identity) {
            IdentityKind.REMOTE_IP -> "ip:${resolveClientIp(request)}"
            IdentityKind.FIREBASE_UID -> {
                val user = SecurityContextHolder.getContext().authentication?.principal as? AuthenticatedUser
                if (user != null) "uid:${user.uid}" else "ip:${request.remoteAddr ?: "unknown"}"
            }
        }
        val decision = limiter.acquire(
            key = "${policy.name}:$identity",
            limit = policy.limit,
            nowMillis = System.currentTimeMillis()
        )

        response.setHeader("X-RateLimit-Limit", decision.limit.toString())
        response.setHeader("X-RateLimit-Remaining", decision.remaining.toString())
        if (!decision.allowed) {
            response.status = HttpStatus.TOO_MANY_REQUESTS.value()
            response.setHeader("Retry-After", decision.retryAfterSeconds.toString())
            response.contentType = "application/json"
            response.characterEncoding = Charsets.UTF_8.name()
            response.writer.write("""{"error":"Too many requests"}""")
            return
        }

        chain.doFilter(request, response)
    }

    /**
     * Forwarded addresses are accepted only when the direct peer matches an explicitly
     * trusted proxy CIDR. Walk the proxy chain from right to left so client-supplied
     * values prepended to X-Forwarded-For cannot override the address added by the proxy.
     */
    private fun resolveClientIp(request: HttpServletRequest): String {
        val remoteAddress = request.remoteAddr?.takeIf(::isIpAddress) ?: return "unknown"
        if (trustedProxyMatchers.none { it.matches(remoteAddress) }) return remoteAddress

        val headerValues = request.getHeaders("X-Forwarded-For")
        val forwarded = buildList {
            while (headerValues.hasMoreElements()) {
                headerValues.nextElement()
                    .split(',')
                    .mapTo(this, String::trim)
            }
        }.takeIf { it.isNotEmpty() } ?: return remoteAddress

        val chain = forwarded + remoteAddress
        for (hop in chain.asReversed()) {
            if (!isIpAddress(hop)) return remoteAddress
            if (trustedProxyMatchers.none { it.matches(hop) }) return hop
        }
        return remoteAddress
    }

    private fun isIpAddress(value: String): Boolean {
        if (value.isBlank() || !value.matches(Regex("[0-9a-fA-F:.]+"))) return false
        return runCatching { InetAddress.getByName(value) }.isSuccess
    }

    private fun policyFor(request: HttpServletRequest): Policy? {
        val method = request.method.uppercase()
        val path = request.requestURI

        if (method == "POST" && path == "/api/auth/firebase") {
            return Policy("auth", authPerMinute, IdentityKind.REMOTE_IP)
        }

        if (path == "/api/vault/key-transfers" || path.startsWith("/api/vault/key-transfers/")) {
            return Policy("key-transfer", transfersPerMinute, IdentityKind.FIREBASE_UID)
        }

        if (path == "/api/vault" || path.startsWith("/api/vault/")) {
            if (method in setOf("POST", "PUT", "PATCH", "DELETE")) {
                return Policy("vault-write", vaultWritesPerMinute, IdentityKind.FIREBASE_UID)
            }
            if (method == "GET" && (path == "/api/vault" || path == "/api/vault/page")) {
                return Policy("vault-read", vaultReadsPerMinute, IdentityKind.FIREBASE_UID)
            }
        }

        return null
    }
}
