package com.repoklin.srvback.controller

import com.repoklin.srvback.service.FirebaseAuthService
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*

data class FirebaseAuthRequest(val idToken: String)
data class FirebaseAuthResponse(val uid: String, val email: String?, val emailVerified: Boolean)

@RestController
@RequestMapping("/api/auth")
class AuthController(private val firebaseAuthService: FirebaseAuthService) {
    @PostMapping("/firebase")
    fun verify(@RequestBody request: FirebaseAuthRequest): ResponseEntity<FirebaseAuthResponse> {
        val user = firebaseAuthService.verifyIdToken(request.idToken)
        return ResponseEntity.ok(FirebaseAuthResponse(user.uid, user.email, user.emailVerified))
    }
}
