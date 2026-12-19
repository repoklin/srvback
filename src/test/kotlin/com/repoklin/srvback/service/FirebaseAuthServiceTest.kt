package com.repoklin.srvback.service

import com.google.firebase.auth.FirebaseAuth
import com.repoklin.srvback.exception.InvalidCredentialsException
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions

class FirebaseAuthServiceTest {
    private val firebaseAuth = mock(FirebaseAuth::class.java)
    private val service = FirebaseAuthService(firebaseAuth)

    @Test
    fun rejectsBlankTokensWithoutCallingFirebase() {
        assertThrows(InvalidCredentialsException::class.java) { service.verifyIdToken(" ") }
        verifyNoInteractions(firebaseAuth)
    }
}
