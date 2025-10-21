package com.repoklin.srvback.controller

import com.repoklin.srvback.model.User
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@RestController
@RequestMapping("/api/test")
class TestController {

    @GetMapping("/protected")
    fun protectedEndpoint(@AuthenticationPrincipal user: User): Map<String, Any> {
        return mapOf(
            "message" to "Você acessou uma rota protegida!",
            "userId" to user.id!!,
            "email" to user.email
        )
    }
}
