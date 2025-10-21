package com.repoklin.srvback.security

import com.repoklin.srvback.model.User
import com.repoklin.srvback.security.JwtService
import com.repoklin.srvback.service.UserService
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

@Component
class JwtAuthenticationFilter(
    private val jwtService: JwtService,
    private val userService: UserService
) : OncePerRequestFilter() {

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val header = request.getHeader("Authorization")

        if (header != null && header.startsWith("Bearer ")) {
            val token = header.substring(7)

            val username = jwtService.extractUsernameSafe(token)
            val userId = jwtService.extractUserIdSafe(token)

            if (username != null && userId != null &&
                SecurityContextHolder.getContext().authentication == null
            ) {
                val user: User = userService.findById(userId)
                val auth = UsernamePasswordAuthenticationToken(
                    user, null, listOf(SimpleGrantedAuthority("ROLE_USER"))
                )
                SecurityContextHolder.getContext().authentication = auth
            }
        }

        filterChain.doFilter(request, response)
    }
}
