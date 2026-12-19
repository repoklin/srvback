package com.repoklin.srvback

import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryRepository
import com.repoklin.srvback.service.VaultEntryService
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Answers
import org.mockito.Mockito.mock
import org.mockito.Mockito.withSettings
import org.mockito.stubbing.Answer

class VaultEntryServiceTests {
    private val repository = mock(
        VaultEntryRepository::class.java,
        withSettings().defaultAnswer(Answer { invocation ->
            if (invocation.method.name == "save") {
                invocation.getArgument<VaultEntry>(0)
            } else {
                Answers.RETURNS_DEFAULTS.answer(invocation)
            }
        })
    )
    private val service = VaultEntryService(repository)

    @Test
    fun rejectsBlankTitleAndEmptyCiphertext() {
        assertThrows(IllegalArgumentException::class.java) {
            service.create("firebase-uid", VaultKind.NOTE, " ", "ciphertext", "nonce", false)
        }
        assertThrows(IllegalArgumentException::class.java) {
            service.create("firebase-uid", VaultKind.NOTE, "Private note", " ", "nonce", false)
        }
    }

    @Test
    fun requiresBoundedCiphertextAndNonce() {
        assertThrows(IllegalArgumentException::class.java) {
            service.create("firebase-uid", VaultKind.NOTE, "Private note", "x".repeat(1_000_001), "nonce", false)
        }
        assertThrows(IllegalArgumentException::class.java) {
            service.create("firebase-uid", VaultKind.NOTE, "Private note", "ciphertext", " ", false)
        }
    }

    @Test
    fun keepsFirebaseUidAsOwner() {
        val created = service.create("firebase-uid-123", VaultKind.NOTE, "Private note", "ciphertext", "nonce", true)
        assertEquals("firebase-uid-123", created.uid)
        assertEquals(true, created.favorite)
    }
}
