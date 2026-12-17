package com.repoklin.srvback.controller

import com.repoklin.srvback.security.JwtService
import com.repoklin.srvback.service.FirebaseAuthService
import com.repoklin.srvback.service.UserService
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*

data class FirebaseAuthRequest(val idToken: String)

@RestController
@RequestMapping("/api/auth")
class AuthController(
    private val userService: UserService,
    private val jwtService: JwtService,
    private val firebaseAuthService: FirebaseAuthService
) {

    @PostMapping("/firebase")
    fun firebaseLogin(@RequestBody request: FirebaseAuthRequest): ResponseEntity<Any> {
        val firebaseUser = firebaseAuthService.verifyIdToken(request.idToken)
        val user = userService.findOrCreateExternalUser(firebaseUser.email)
        val token = jwtService.generateToken(user.email, user.id!!)
        return ResponseEntity.ok(
            mapOf(
                "token" to token,
                "userId" to user.id,
                "email" to user.email,
                "firebaseUid" to firebaseUser.localId
            )
        )
    }
}
