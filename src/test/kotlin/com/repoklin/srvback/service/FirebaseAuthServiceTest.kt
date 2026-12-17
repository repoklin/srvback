package com.repoklin.srvback.service

import com.fasterxml.jackson.databind.ObjectMapper
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class FirebaseAuthServiceTest {
    private val service = FirebaseAuthService("test-key", ObjectMapper())

    @Test
    fun `accepts verified Google accounts`() {
        val user = service.parseUserInfo(
            """{"users":[{"localId":"google-uid","email":"google@example.com","emailVerified":true,"providerUserInfo":[{"providerId":"google.com"}]}]}"""
        )

        assertEquals("google-uid", user.localId)
        assertEquals("google@example.com", user.email)
    }

    @Test
    fun `rejects unverified accounts`() {
        val response =
            """{"users":[{"localId":"uid","email":"user@example.com","emailVerified":false,"providerUserInfo":[{"providerId":"google.com"}]}]}"""

        assertThrows(InvalidCredentialsException::class.java) {
            service.parseUserInfo(response)
        }
    }

    @Test
    fun `rejects accounts not linked to Google`() {
        val response =
            """{"users":[{"localId":"uid","email":"user@example.com","emailVerified":true,"providerUserInfo":[{"providerId":"password"}]}]}"""

        assertThrows(InvalidCredentialsException::class.java) {
            service.parseUserInfo(response)
        }
    }
}
