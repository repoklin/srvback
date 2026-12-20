package com.repoklin.srvback.controller

import com.repoklin.srvback.service.AuthenticatedUser
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@RestController
@RequestMapping("/api/test")
class TestController {
    @GetMapping("/protected")
    fun protectedEndpoint(@AuthenticationPrincipal user: AuthenticatedUser): Map<String, Any?> =
        mapOf("message" to "Protected route", "userId" to user.uid, "email" to user.email)
}
