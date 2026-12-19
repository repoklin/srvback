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
import java.util.Base64

class VaultEntryServiceTests {
    private val repository = mock(
        VaultEntryRepository::class.java,
        withSettings().defaultAnswer(Answer { invocation ->
            if (invocation.method.name == "create" || invocation.method.name == "save") {
                invocation.getArgument(0)
            } else {
                Answers.RETURNS_DEFAULTS.answer(invocation)
            }
        })
    )
    private val service = VaultEntryService(repository)

    private val validId = "a".repeat(32)
    private val validNonce = Base64.getEncoder().encodeToString(ByteArray(12))
    private val validCiphertext = Base64.getEncoder().encodeToString(ByteArray(16))

    private fun create(
        title: String = "Private note",
        nonce: String = validNonce,
        ciphertext: String = validCiphertext,
        algorithm: String = VaultEntryService.ENCRYPTION_ALGORITHM,
        schemaVersion: Int = VaultEntryService.CURRENT_SCHEMA_VERSION
    ) = service.create(
        uid = "firebase-uid-123",
        id = validId,
        keyFingerprint = "f".repeat(64),
        kind = VaultKind.NOTE,
        title = title,
        algorithm = algorithm,
        schemaVersion = schemaVersion,
        nonce = nonce,
        ciphertext = ciphertext,
        favorite = true
    )

    @Test
    fun rejectsBlankTitleAndEmptyCiphertext() {
        assertThrows(IllegalArgumentException::class.java) { create(title = " ") }
        assertThrows(IllegalArgumentException::class.java) { create(ciphertext = " ") }
    }

    @Test
    fun requiresValidIdAlgorithmVersionNonceAndCiphertext() {
        assertThrows(IllegalArgumentException::class.java) { create(nonce = "not-base64") }
        assertThrows(IllegalArgumentException::class.java) {
            create(nonce = Base64.getEncoder().encodeToString(ByteArray(11)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            create(ciphertext = Base64.getEncoder().encodeToString(ByteArray(15)))
        }
        assertThrows(IllegalArgumentException::class.java) { create(algorithm = "AES-CBC") }
        assertThrows(IllegalArgumentException::class.java) { create(schemaVersion = 99) }
        assertThrows(IllegalArgumentException::class.java) {
            service.create(
                "firebase-uid-123", "invalid-id", "f".repeat(64), VaultKind.NOTE, "Private note",
                VaultEntryService.ENCRYPTION_ALGORITHM, 1, validNonce, validCiphertext, false
            )
        }
    }

    @Test
    fun rejectsOversizedCiphertext() {
        assertThrows(IllegalArgumentException::class.java) {
            create(ciphertext = "A".repeat(1_400_001))
        }
    }

    @Test
    fun keepsFirebaseUidAndClientGeneratedIdAsOwnerAndDocumentIdentity() {
        val created = create()
        assertEquals("firebase-uid-123", created.uid)
        assertEquals(validId, created.id)
        assertEquals(VaultEntryService.ENCRYPTION_ALGORITHM, created.algorithm)
        assertEquals(1, created.schemaVersion)
        assertEquals(true, created.favorite)
    }
}
