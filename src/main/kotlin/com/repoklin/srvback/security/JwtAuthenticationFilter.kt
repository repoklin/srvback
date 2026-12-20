package com.repoklin.srvback.security

import com.fasterxml.jackson.databind.ObjectMapper
import com.google.firebase.appcheck.FirebaseAppCheck
import com.repoklin.srvback.service.AuthenticatedUser
import com.repoklin.srvback.service.FirebaseAuthService
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpHeaders
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.net.URI
import java.util.Locale

@Component
class FirebaseAuthenticationFilter(
    private val authService: FirebaseAuthService,
    private val appCheck: FirebaseAppCheck,
    private val mapper: ObjectMapper,
    @Value("\${app.security.app-check.enabled:true}") private val appCheckEnabled: Boolean,
    @Value("\${firebase.emulator-host:}") private val firestoreEmulatorHost: String,
    @Value("\${firebase.auth-emulator-host:}") private val authEmulatorHost: String,
    @Value("\${app.security.app-check.enforce-on-emulator:false}") private val enforceAppCheckOnEmulator: Boolean,
    @Value("\${app.security.app-check.emulator-bypass-enabled:false}") private val emulatorAppCheckBypassEnabled: Boolean
) : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val isPublicEndpoint = request.requestURI == "/actuator/health" || request.requestURI == "/api/auth/firebase" || request.method == "OPTIONS"
        val configuredEmulatorHosts = listOf(firestoreEmulatorHost, authEmulatorHost)
            .filter(String::isNotBlank)
        val localEmulatorMode = configuredEmulatorHosts.isNotEmpty() &&
            configuredEmulatorHosts.all(::isLoopbackEmulatorHost)
        val mayBypassAppCheck = localEmulatorMode &&
            emulatorAppCheckBypassEnabled &&
            !enforceAppCheckOnEmulator
        val shouldVerifyAppCheck = appCheckEnabled && !mayBypassAppCheck
        if (shouldVerifyAppCheck && !isPublicEndpoint) {
            val appCheckToken = request.getHeader("X-Firebase-AppCheck")
            if (appCheckToken.isNullOrBlank()) { reject(response); return }
            try { appCheck.verifyToken(appCheckToken) } catch (_: Exception) { reject(response); return }
        }
        val header = request.getHeader(HttpHeaders.AUTHORIZATION)
        if (header != null) {
            if (!header.startsWith("Bearer ", ignoreCase = true)) { reject(response); return }
            val principal: AuthenticatedUser = try { authService.verifyIdToken(header.substringAfter(' ').trim()) }
            catch (_: Exception) { reject(response); return }
            SecurityContextHolder.getContext().authentication = UsernamePasswordAuthenticationToken(
                principal, null, listOf(SimpleGrantedAuthority("ROLE_USER"))
            )
        }
        chain.doFilter(request, response)
    }

    /**
     * The App Check development bypass is restricted to emulator endpoints on
     * loopback. A remote host or an unrecognized host must never create an
     * authentication exemption, even when the opt-in flag is accidentally set.
     */
    private fun isLoopbackEmulatorHost(hostAndPort: String): Boolean {
        val uri = runCatching { URI("http://$hostAndPort") }.getOrNull() ?: return false
        val host = uri.host?.removeSurrounding("[", "]")?.lowercase(Locale.ROOT) ?: return false
        return uri.rawUserInfo == null &&
            uri.rawPath.isNullOrEmpty() &&
            uri.rawQuery == null &&
            uri.rawFragment == null &&
            uri.rawAuthority?.endsWith(":") != true &&
            (uri.port == -1 || uri.port in 1..65535) &&
            host in setOf("localhost", "127.0.0.1", "::1")
    }

    private fun reject(response: HttpServletResponse) {
        response.status = HttpServletResponse.SC_UNAUTHORIZED
        response.contentType = "application/json"
        mapper.writeValue(response.writer, mapOf("error" to "Unauthorized"))
    }
}
