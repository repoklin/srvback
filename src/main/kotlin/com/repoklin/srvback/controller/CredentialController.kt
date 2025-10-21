package com.repoklin.srvback.controller

import com.repoklin.srvback.model.User
import com.repoklin.srvback.service.CredentialService
import com.repoklin.srvback.service.UserService
import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/api/credentials")
class CredentialController(
    private val credentialService: CredentialService,
    private val userService: UserService
) {

    // 👉 criar uma nova credencial
    @PostMapping
    fun create(
        @RequestParam userId: String,
        @RequestParam title: String,
        @RequestParam username: String,
        @RequestParam password: String
    ): Any {
        val user = userService.findById(userId)
        val credential = credentialService.createCredential(user, title, username, password)
        return mapOf("id" to credential.id, "title" to credential.title)
    }

    // 👉 listar todas as credenciais do usuário
    @GetMapping
    fun list(@RequestParam userId: String): Any {
        val user = userService.findById(userId)
        return credentialService.getUserCredentials(user)
    }

    // 👉 excluir uma credencial
    @DeleteMapping("/{id}")
    fun delete(@PathVariable id: String, @RequestParam userId: String): Any {
        val user = userService.findById(userId)
        credentialService.deleteCredential(id, user)
        return mapOf("deleted" to true)
    }
}
