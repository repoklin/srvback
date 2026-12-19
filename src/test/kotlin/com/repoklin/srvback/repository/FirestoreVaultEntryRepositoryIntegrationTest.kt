package com.repoklin.srvback.repository

import com.google.auth.oauth2.AccessToken
import com.google.auth.oauth2.GoogleCredentials
import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.FirestoreOptions
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.time.Instant
import java.util.Date
import java.util.UUID

class FirestoreVaultEntryRepositoryIntegrationTest {
    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun isolatesVaultEntriesByFirebaseUidAndPersistsMutations() {
        val emulatorHost = System.getenv("FIRESTORE_EMULATOR_HOST")
        val firestore: Firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(emulatorHost)
            .setCredentials(GoogleCredentials.create(AccessToken("owner", Date(Long.MAX_VALUE))))
            .build()
            .service

        val repository = VaultEntryRepository(firestore)
        val ownerUid = "owner-${UUID.randomUUID()}"
        val otherUid = "other-${UUID.randomUUID()}"
        try {
            val created = repository.save(
                VaultEntry(
                    id = "",
                    uid = ownerUid,
                    kind = VaultKind.NOTE,
                    title = "Encrypted test note",
                    encryptedPayload = "ciphertext-v1",
                    iv = "nonce-v1",
                    favorite = false,
                    createdAt = Instant.EPOCH,
                    updatedAt = Instant.EPOCH
                )
            )

            assertNotNull(created.id)
            assertEquals(1, repository.findAllByUid(ownerUid).size)
            assertEquals(0, repository.findAllByUid(otherUid).size)
            assertNotNull(repository.findById(ownerUid, created.id))
            assertNull(repository.findById(otherUid, created.id))
            assertFalse(repository.delete(otherUid, created.id))
            assertNotNull(repository.findById(ownerUid, created.id))

            val updated = repository.save(created.copy(favorite = true, title = "Updated encrypted note"))
            assertEquals(true, updated.favorite)
            assertEquals("Updated encrypted note", repository.findById(ownerUid, created.id)?.title)
            assertEquals(1, repository.findAllByUid(ownerUid).size)

            assertEquals(true, repository.delete(ownerUid, created.id))
            assertNull(repository.findById(ownerUid, created.id))
        } finally {
            firestore.close()
        }
    }
}
