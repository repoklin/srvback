package com.repoklin.srvback.controller

import com.fasterxml.jackson.databind.ObjectMapper
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.MediaType
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest
@ActiveProfiles("test")
@AutoConfigureMockMvc
class AuthControllerLoginTest(
    @Autowired val mockMvc: MockMvc,
    @Autowired val objectMapper: ObjectMapper
) {

    @Test
    fun `nao deve logar com senha em branco`() {
        val login = mapOf("email" to "teste@teste.com", "password" to "")

        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isBadRequest
            jsonPath("$.password").value("Senha é obrigatória")
        }
    }

    @Test
    fun `nao deve logar com email em branco`() {
        val login = mapOf("email" to "", "password" to "123456")

        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isBadRequest
            jsonPath("$.email").value("Email é obrigatório")
        }
    }

    @Test
    fun `nao deve logar com email invalido`() {
        val login = mapOf("email" to "email-invalido", "password" to "123456")

        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isBadRequest
            jsonPath("$.email").value("Email inválido")
        }
    }

    @Test
    fun `nao deve logar com senha muito curta`() {
        val login = mapOf("email" to "teste@teste.com", "password" to "123")

        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isBadRequest
            jsonPath("$.password").value("Senha deve ter pelo menos 6 caracteres")
        }
    }

    @Test
    fun `nao deve logar com senha incorreta`() {
        val register = mapOf("email" to "senhaerrada@teste.com", "password" to "123456")

        // registra usuário
        mockMvc.post("/api/users/register") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(register)
        }

        // tenta logar com senha errada
        val login = mapOf("email" to "senhaerrada@teste.com", "password" to "errada")
        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isUnauthorized
        }
    }

    @Test
    fun `nao deve logar com email nao cadastrado`() {
        val login = mapOf("email" to "naocadastrado@teste.com", "password" to "123456")

        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isUnauthorized
        }
    }

    @Test
    fun `deve logar com sucesso e retornar token`() {
        val register = mapOf("email" to "login@teste.com", "password" to "123456")

        // registra usuário
        mockMvc.post("/api/users/register") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(register)
        }

        // login correto
        val login = mapOf("email" to "login@teste.com", "password" to "123456")
        mockMvc.post("/api/users/login") {
            contentType = MediaType.APPLICATION_JSON
            content = objectMapper.writeValueAsString(login)
        }.andExpect {
            status().isOk
            jsonPath("$.token").exists()
            jsonPath("$.userId").exists()
        }
    }
}
