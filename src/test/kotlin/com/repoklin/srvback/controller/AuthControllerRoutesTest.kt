package com.repoklin.srvback.controller

import com.fasterxml.jackson.databind.ObjectMapper
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.MediaType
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
    @Autowired val objectMapper: ObjectMapper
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
        // 1. registra usuário
        val register = mapOf("email" to "rota@teste.com", "password" to "123456")
        mockMvc.post("/api/auth/register") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(register)
        }

        // 2. faz login e pega token
        val login = mapOf("email" to "rota@teste.com", "password" to "123456")
        val result = mockMvc.post("/api/auth/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andReturn()

        val responseJson = result.response.contentAsString
        val token = objectMapper.readTree(responseJson).get("token").asText()

        // 3. acessa rota protegida com token válido
        mockMvc.get("/api/test/protected") {
            header("Authorization", "Bearer $token")
        }.andExpect {
            status { isOk() }
            jsonPath("$.email").value("rota@teste.com")
        }
    }
}