package com.repoklin.srvback.security

import com.fasterxml.jackson.databind.ObjectMapper
import com.repoklin.srvback.service.FirebaseAuthService
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.http.HttpHeaders
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

@Component
class FirebaseAuthenticationFilter(
    private val firebaseAuthService: FirebaseAuthService,
    private val objectMapper: ObjectMapper
) : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val header = request.getHeader(HttpHeaders.AUTHORIZATION)
        if (header != null) {
            if (!header.startsWith("Bearer ", ignoreCase = true)) {
                unauthorized(response)
                return
            }
            val token = header.substringAfter(' ').trim()
            val principal = try { firebaseAuthService.verifyIdToken(token) } catch (_: Exception) {
                unauthorized(response)
                return
            }
            val authentication = UsernamePasswordAuthenticationToken(
                principal, null, listOf(SimpleGrantedAuthority("ROLE_USER"))
            )
            SecurityContextHolder.getContext().authentication = authentication
        }
        chain.doFilter(request, response)
    }

    private fun unauthorized(response: HttpServletResponse) {
        response.status = HttpServletResponse.SC_UNAUTHORIZED
        response.contentType = "application/json"
        objectMapper.writeValue(response.writer, mapOf("error" to "Unauthorized"))
    }
}
