package com.repoklin.srvback.controller

import com.google.firebase.auth.FirebaseAuth
import com.repoklin.srvback.exception.InvalidCredentialsException
import com.repoklin.srvback.service.FirebaseAuthService
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions

class FirebaseAuthServiceTests {
    private val firebaseAuth = mock(FirebaseAuth::class.java)
    private val service = FirebaseAuthService(firebaseAuth)

    @Test
    fun rejectsEmptyTokenBeforeCallingFirebase() {
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken("") }
        verifyNoInteractions(firebaseAuth)
    }

    @Test
    fun rejectsOversizedTokenBeforeCallingFirebase() {
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken("x".repeat(16_385)) }
        verifyNoInteractions(firebaseAuth)
    }
}
