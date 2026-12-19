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

@Component
class FirebaseAuthenticationFilter(
    private val authService: FirebaseAuthService,
    private val appCheck: FirebaseAppCheck,
    private val mapper: ObjectMapper,
    @Value("\${app.security.app-check.enabled:true}") private val appCheckEnabled: Boolean
) : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val isPublicEndpoint = request.requestURI == "/actuator/health" || request.requestURI == "/api/auth/firebase" || request.method == "OPTIONS"
        if (appCheckEnabled && !isPublicEndpoint) {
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

    private fun reject(response: HttpServletResponse) {
        response.status = HttpServletResponse.SC_UNAUTHORIZED
        response.contentType = "application/json"
        mapper.writeValue(response.writer, mapOf("error" to "Unauthorized"))
    }
}
