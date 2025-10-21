package com.repoklin.srvback.controller

import com.repoklin.srvback.security.CustomUserDetails
import com.repoklin.srvback.security.JwtService
import com.repoklin.srvback.service.UserService
import jakarta.validation.Valid
import org.springframework.http.ResponseEntity
import org.springframework.security.authentication.AuthenticationManager
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.web.bind.annotation.*

data class AuthRequest(val email: String, val password: String)

@RestController
@RequestMapping("/api/auth")
class AuthController(
    private val authenticationManager: AuthenticationManager,
    private val userService: UserService,
    private val jwtService: JwtService
) {

    @PostMapping("/register")
    fun register(@Valid @RequestBody request: AuthRequest): ResponseEntity<Any> {
        val user = userService.createUser(request.email, request.password)
        return ResponseEntity.ok(user)
    }

    @PostMapping("/login")
    fun login(@Valid @RequestBody request: AuthRequest): ResponseEntity<Any> {
        val user = userService.login(request.email, request.password)
        val token = jwtService.generateToken(user.email, user.id!!)
        return ResponseEntity.ok(mapOf("token" to token, "userId" to user.id))
    }

}
