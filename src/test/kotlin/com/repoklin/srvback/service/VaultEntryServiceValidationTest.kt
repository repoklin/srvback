package com.repoklin.srvback.service

import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.repository.VaultEntryRepository
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito
import java.time.Instant
import java.util.Base64

class VaultEntryServiceValidationTest {
    private val repository = Mockito.mock(VaultEntryRepository::class.java)
    private val service = VaultEntryService(repository)

    private val uid = "firebase-owner"
    private val id = "a".repeat(32)
    private val fingerprint = "f".repeat(64)
    private val nonce = Base64.getEncoder().encodeToString(ByteArray(12))
    private val ciphertext = Base64.getEncoder().encodeToString(ByteArray(16))

    private fun create(
        owner: String = uid,
        entryId: String = id,
        keyFingerprint: String = fingerprint,
        title: String = "Private note",
        algorithm: String = "AES-256-GCM",
        schemaVersion: Int = 1,
        payloadNonce: String = nonce,
        payloadCiphertext: String = ciphertext
    ) = service.create(
        uid = owner,
        id = entryId,
        keyFingerprint = keyFingerprint,
        kind = VaultKind.NOTE,
        title = title,
        algorithm = algorithm,
        schemaVersion = schemaVersion,
        nonce = payloadNonce,
        ciphertext = payloadCiphertext,
        favorite = false
    )

    @Test
    fun rejectsInvalidIdentityTitleAndEncryptionMetadataBeforeRepositoryWrites() {
        assertThrows(IllegalArgumentException::class.java) { create(owner = "") }
        assertThrows(IllegalArgumentException::class.java) { create(entryId = "not-a-stable-id") }
        assertThrows(IllegalArgumentException::class.java) { create(keyFingerprint = "bad-fingerprint") }
        assertThrows(IllegalArgumentException::class.java) { create(title = "   ") }
        assertThrows(IllegalArgumentException::class.java) { create(title = "x".repeat(161)) }
        assertThrows(IllegalArgumentException::class.java) { create(algorithm = "AES-CBC") }
        assertThrows(IllegalArgumentException::class.java) { create(schemaVersion = 2) }

        Mockito.verifyNoInteractions(repository)
    }

    @Test
    fun rejectsInvalidNonceAndCiphertextEncodingOrLengthsBeforeRepositoryWrites() {
        assertThrows(IllegalArgumentException::class.java) {
            create(payloadNonce = "not-base64")
        }
        assertThrows(IllegalArgumentException::class.java) {
            create(payloadNonce = Base64.getEncoder().encodeToString(ByteArray(11)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            create(payloadCiphertext = "not-base64")
        }
        assertThrows(IllegalArgumentException::class.java) {
            create(payloadCiphertext = Base64.getEncoder().encodeToString(ByteArray(15)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            create(payloadCiphertext = "A".repeat(1_400_001))
        }

        Mockito.verifyNoInteractions(repository)
    }

    @Test
    fun createTrimsTitleAndUsesServerGeneratedCanonicalTimestamps() {
        Mockito.`when`(repository.create(any(VaultEntry::class.java)))
            .thenAnswer { invocation -> invocation.getArgument<VaultEntry>(0) }

        val created = create(title = "  Private note  ")

        assertEquals("Private note", created.title)
        assertTrue(created.createdAt.isAfter(Instant.EPOCH))
        assertEquals(created.createdAt, created.updatedAt)
        assertFalse(created.favorite)
        Mockito.verify(repository).create(any(VaultEntry::class.java))
    }

    @Test
    fun updatePreservesCreationTimeAndAdvancesUpdateTimeAndFavoriteState() {
        val originalCreatedAt = Instant.parse("2026-01-01T00:00:00Z")
        val existing = VaultEntry(
            id = id,
            uid = uid,
            keyFingerprint = fingerprint,
            kind = VaultKind.NOTE,
            title = "Old title",
            algorithm = "AES-256-GCM",
            schemaVersion = 1,
            nonce = nonce,
            ciphertext = ciphertext,
            favorite = false,
            createdAt = originalCreatedAt,
            updatedAt = originalCreatedAt
        )
        Mockito.`when`(repository.findById(uid, id)).thenReturn(existing)
        Mockito.`when`(repository.save(any(VaultEntry::class.java)))
            .thenAnswer { invocation -> invocation.getArgument<VaultEntry>(0) }

        Thread.sleep(5)
        val updated = service.update(
            id = id,
            uid = uid,
            requestId = id,
            keyFingerprint = fingerprint,
            kind = VaultKind.NOTE,
            title = " Updated title ",
            algorithm = "AES-256-GCM",
            schemaVersion = 1,
            nonce = nonce,
            ciphertext = ciphertext,
            favorite = true
        )

        assertEquals(originalCreatedAt, updated.createdAt)
        assertTrue(updated.updatedAt.isAfter(originalCreatedAt))
        assertEquals("Updated title", updated.title)
        assertTrue(updated.favorite)
        Mockito.verify(repository).findById(uid, id)
        Mockito.verify(repository).save(any(VaultEntry::class.java))
    }

    @Test
    fun rejectsMismatchedUpdateIdsAndInvalidDeleteInputsBeforeRepositoryCalls() {
        assertThrows(IllegalArgumentException::class.java) {
            service.update(
                id = id,
                uid = uid,
                requestId = "b".repeat(32),
                keyFingerprint = fingerprint,
                kind = VaultKind.NOTE,
                title = "Private note",
                algorithm = "AES-256-GCM",
                schemaVersion = 1,
                nonce = nonce,
                ciphertext = ciphertext,
                favorite = false
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            service.delete("bad-id", uid, fingerprint)
        }
        assertThrows(IllegalArgumentException::class.java) {
            service.delete(id, uid, "bad-fingerprint")
        }
        assertThrows(IllegalArgumentException::class.java) {
            service.pageByUid(uid, 0, null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            service.pageByUid(uid, 101, null)
        }

        Mockito.verifyNoInteractions(repository)
    }
}
