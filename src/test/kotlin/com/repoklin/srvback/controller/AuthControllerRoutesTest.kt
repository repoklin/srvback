package com.repoklin.srvback.controller

import com.repoklin.srvback.security.JwtService
import com.repoklin.srvback.service.UserService
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.get
import org.springframework.test.web.servlet.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthControllerRoutesTest(
    @Autowired val mockMvc: MockMvc,
    @Autowired val userService: UserService,
    @Autowired val jwtService: JwtService
) {
    @Test
    fun `nao deve acessar rota protegida sem token`() {
        mockMvc.get("/api/test/protected")
            .andExpect {
                status().isUnauthorized
            }
    }

    @Test
    fun `nao deve acessar rota protegida com token invalido`() {
        mockMvc.get("/api/test/protected") {
            header("Authorization", "Bearer token-invalido")
        }.andExpect {
            status().isUnauthorized
        }
    }

    @Test
    fun `deve acessar rota protegida com token valido`() {
        val user = userService.findOrCreateExternalUser("rota-google@teste.com")
        val token = jwtService.generateToken(user.email, user.id!!)
        mockMvc.get("/api/test/protected") {
            header("Authorization", "Bearer $token")
        }.andExpect {
            status { isOk() }
            jsonPath("$.email").value(user.email)
        }
    }

    @Test
    fun `nao deve expor rotas de cadastro ou senha`() {
        val user = userService.findOrCreateExternalUser("rotas-google@teste.com")
        val token = jwtService.generateToken(user.email, user.id!!)

        listOf("/api/auth/register", "/api/auth/login").forEach { path ->
            mockMvc.post(path) {
                header("Authorization", "Bearer $token")
            }.andExpect {
                status().isNotFound
            }
        }
    }
}