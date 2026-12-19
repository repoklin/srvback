package com.repoklin.srvback

import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryRepository
import com.repoklin.srvback.service.VaultEntryService
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`

class VaultEntryServiceTests {
    private val repository = mock(VaultEntryRepository::class.java)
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
        `when`(repository.save(any(com.repoklin.srvback.model.VaultEntry::class.java)))
            .thenAnswer { invocation -> invocation.getArgument(0) }
        val created = service.create("firebase-uid-123", VaultKind.NOTE, "Private note", "ciphertext", "nonce", true)
        assertEquals("firebase-uid-123", created.uid)
        assertEquals(true, created.favorite)
    }
}
