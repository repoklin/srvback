package com.repoklin.srvback.repository

import com.google.auth.oauth2.AccessToken
import com.google.auth.oauth2.GoogleCredentials
import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.FirestoreOptions
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import com.repoklin.srvback.service.VaultKeyTransferService
import com.repoklin.srvback.service.VaultKeyMetadataService
import com.repoklin.srvback.exception.VaultKeyConflictException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import java.time.Instant
import java.util.Base64
import java.util.UUID

class FirestoreVaultEntryRepositoryIntegrationTest {
    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun isolatesVaultEntriesByFirebaseUidAndPersistsMutations() {
        val emulatorHost = System.getenv("FIRESTORE_EMULATOR_HOST")
        val firestore: Firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(emulatorHost)
            .setCredentials(GoogleCredentials.create(AccessToken("owner", java.util.Date(Long.MAX_VALUE))))
            .build()
            .service

        val repository = VaultEntryRepository(firestore)
        val keyMetadataService = VaultKeyMetadataService(VaultKeyMetadataRepository(firestore))
        val ownerUid = "owner-${UUID.randomUUID()}"
        val keyFingerprint = "a".repeat(64)
        keyMetadataService.registerOrVerify(ownerUid, keyFingerprint, 1)
        val otherUid = "other-${UUID.randomUUID()}"
        val entryId = UUID.randomUUID().toString().replace("-", "")
        val nonce = Base64.getEncoder().encodeToString(ByteArray(12))
        val ciphertext = Base64.getEncoder().encodeToString(ByteArray(32))
        try {
            val created = repository.create(
                VaultEntry(
                    id = entryId,
                    uid = ownerUid,
                    keyFingerprint = keyFingerprint,
                    kind = VaultKind.NOTE,
                    title = "Encrypted test note",
                    algorithm = "AES-256-GCM",
                    schemaVersion = 1,
                    nonce = nonce,
                    ciphertext = ciphertext,
                    favorite = false,
                    createdAt = Instant.EPOCH,
                    updatedAt = Instant.EPOCH
                )
            )

            assertEquals(entryId, created.id)
            assertNotNull(created.id)
            assertTrue(created.createdAt.isAfter(Instant.EPOCH))
            assertEquals(created.createdAt, created.updatedAt)
            assertEquals(1, repository.findAllByUid(ownerUid).size)
            assertEquals(0, repository.findAllByUid(otherUid).size)
            assertNotNull(repository.findById(ownerUid, created.id))
            assertNull(repository.findById(otherUid, created.id))
            assertThrows(VaultKeyConflictException::class.java) {
                repository.delete(otherUid, created.id, keyFingerprint)
            }
            assertNotNull(repository.findById(ownerUid, created.id))

            Thread.sleep(5)
            val updated = repository.save(created.copy(favorite = true, title = "Updated encrypted note"))
            assertEquals(created.createdAt, updated.createdAt)
            assertTrue(updated.updatedAt.isAfter(created.updatedAt))
            assertTrue(updated.favorite)
            val persistedUpdate = repository.findById(ownerUid, created.id)
            assertEquals(true, persistedUpdate?.favorite)
            assertEquals("Updated encrypted note", persistedUpdate?.title)
            assertEquals(created.createdAt, persistedUpdate?.createdAt)
            assertTrue(persistedUpdate!!.updatedAt.isAfter(created.updatedAt))
            assertEquals(1, repository.findAllByUid(ownerUid).size)

            assertEquals(true, repository.delete(ownerUid, created.id, keyFingerprint))
            assertNull(repository.findById(ownerUid, created.id))
        } finally {
            firestore.close()
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun persistedEntriesRemainReadableAfterFirestoreClientReinitialization() {
        val emulatorHost = System.getenv("FIRESTORE_EMULATOR_HOST")
        fun newFirestore(): Firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(emulatorHost)
            .setCredentials(GoogleCredentials.create(AccessToken("owner", java.util.Date(Long.MAX_VALUE))))
            .build()
            .service

        val firstClient = newFirestore()
        var secondClient: Firestore? = null
        val uid = "restart-owner-${UUID.randomUUID()}"
        val fingerprint = "b".repeat(64)
        val id = UUID.randomUUID().toString().replace("-", "")
        val nonce = Base64.getEncoder().encodeToString(ByteArray(12))
        val ciphertext = Base64.getEncoder().encodeToString(ByteArray(32))

        try {
            val firstRepository = VaultEntryRepository(firstClient)
            VaultKeyMetadataService(VaultKeyMetadataRepository(firstClient))
                .registerOrVerify(uid, fingerprint, 1)
            val written = firstRepository.create(
                VaultEntry(
                    id = id,
                    uid = uid,
                    keyFingerprint = fingerprint,
                    kind = VaultKind.NOTE,
                    title = "Persisted across client restart",
                    algorithm = "AES-256-GCM",
                    schemaVersion = 1,
                    nonce = nonce,
                    ciphertext = ciphertext,
                    favorite = true,
                    createdAt = Instant.EPOCH,
                    updatedAt = Instant.EPOCH
                )
            )
            firstClient.close()

            secondClient = newFirestore()
            val restartedRepository = VaultEntryRepository(secondClient!!)
            val restored = restartedRepository.findById(uid, id)

            assertEquals(written.id, restored?.id)
            assertEquals(uid, restored?.uid)
            assertEquals(fingerprint, restored?.keyFingerprint)
            assertEquals("Persisted across client restart", restored?.title)
            assertTrue(restored?.favorite == true)
            assertEquals(written.createdAt, restored?.createdAt)
            assertEquals(written.updatedAt, restored?.updatedAt)
        } finally {
            runCatching { firstClient.close() }
            secondClient?.close()
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun keyTransferIsUidScopedExpiresAndCanBeClaimedOnlyOnce() {
        val emulatorHost = System.getenv("FIRESTORE_EMULATOR_HOST")
        val firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(emulatorHost)
            .setCredentials(GoogleCredentials.create(AccessToken("owner", java.util.Date(Long.MAX_VALUE))))
            .build()
            .service
        val repository = VaultKeyTransferRepository(firestore)
        val service = VaultKeyTransferService(repository)
        val ownerUid = "transfer-owner-${UUID.randomUUID()}"
        val otherUid = "transfer-other-${UUID.randomUUID()}"
        val transferId = UUID.randomUUID().toString().replace("-", "")
        val nonce = Base64.getEncoder().encodeToString(ByteArray(12))
        val ciphertext = Base64.getEncoder().encodeToString(ByteArray(48))
        try {
            val created = service.create(
                uid = ownerUid,
                id = transferId,
                algorithm = VaultKeyTransferService.ALGORITHM,
                schemaVersion = VaultKeyTransferService.SCHEMA_VERSION,
                nonce = nonce,
                ciphertext = ciphertext
            )
            assertEquals(transferId, created.id)
            assertTrue(created.expiresAt.isAfter(Instant.now()))
            assertNull(repository.consume(otherUid, transferId))

            val claimed = service.claim(ownerUid, transferId)
            assertEquals(transferId, claimed.id)
            assertEquals(ciphertext, claimed.ciphertext)
            assertNull(repository.consume(ownerUid, transferId))
            assertThrows(NoSuchElementException::class.java) {
                service.claim(ownerUid, transferId)
            }
        } finally {
            firestore.close()
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun vaultKeyFingerprintIsAtomicAndCannotChangeAfterFirstEntry() {
        val firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(System.getenv("FIRESTORE_EMULATOR_HOST"))
            .setCredentials(GoogleCredentials.create(AccessToken("owner", java.util.Date(Long.MAX_VALUE))))
            .build()
            .service
        val repository = VaultKeyMetadataRepository(firestore)
        val service = VaultKeyMetadataService(repository)
        val uid = "key-metadata-${UUID.randomUUID()}"
        val firstFingerprint = "a".repeat(64)
        val secondFingerprint = "b".repeat(64)
        val thirdFingerprint = "c".repeat(64)
        try {
            val first = service.registerOrVerify(uid, firstFingerprint, 1)
            assertEquals(firstFingerprint, first.keyFingerprint)
            assertEquals(firstFingerprint, service.registerOrVerify(uid, firstFingerprint, 1).keyFingerprint)

            val pendingTransferId = UUID.randomUUID().toString().replace("-", "")
            firestore.collection("users").document(uid).collection("vaultKeyTransfers")
                .document(pendingTransferId)
                .set(mapOf(
                    "expiresAt" to java.util.Date.from(Instant.now().plusSeconds(300)),
                    "ciphertext" to "opaque"
                )).get()
            assertThrows(VaultKeyConflictException::class.java) {
                service.registerOrVerify(uid, secondFingerprint, 1)
            }
            firestore.collection("users").document(uid).collection("vaultKeyTransfers")
                .document(pendingTransferId).delete().get()

            // Empty vaults can safely reinitialize only when no ciphertext or pending transfer exists.
            assertEquals(secondFingerprint, service.registerOrVerify(uid, secondFingerprint, 1).keyFingerprint)

            firestore.collection("users").document(uid).collection("vaultEntries")
                .document("record-created-after-key-init")
                .set(mapOf("test" to true)).get()

            assertThrows(VaultKeyConflictException::class.java) {
                service.registerOrVerify(uid, thirdFingerprint, 1)
            }
            assertEquals(secondFingerprint, service.registerOrVerify(uid, secondFingerprint, 1).keyFingerprint)
        } finally {
            firestore.close()
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun vaultWritesRejectStaleFingerprintAtomically() {
        val firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(System.getenv("FIRESTORE_EMULATOR_HOST"))
            .setCredentials(GoogleCredentials.create(AccessToken("owner", java.util.Date(Long.MAX_VALUE))))
            .build()
            .service
        val repository = VaultEntryRepository(firestore)
        val metadataService = VaultKeyMetadataService(VaultKeyMetadataRepository(firestore))
        val uid = "fingerprint-write-${UUID.randomUUID()}"
        val validFingerprint = "1".repeat(64)
        val staleFingerprint = "2".repeat(64)
        val id = UUID.randomUUID().toString().replace("-", "")
        metadataService.registerOrVerify(uid, validFingerprint, 1)

        fun entry(fingerprint: String, entryId: String = id) = VaultEntry(
            id = entryId,
            uid = uid,
            keyFingerprint = fingerprint,
            kind = VaultKind.NOTE,
            title = "Opaque",
            algorithm = "AES-256-GCM",
            schemaVersion = 1,
            nonce = Base64.getEncoder().encodeToString(ByteArray(12)),
            ciphertext = Base64.getEncoder().encodeToString(ByteArray(32)),
            favorite = false,
            createdAt = Instant.EPOCH,
            updatedAt = Instant.EPOCH
        )

        try {
            assertThrows(VaultKeyConflictException::class.java) {
                repository.create(entry(staleFingerprint))
            }
            val created = repository.create(entry(validFingerprint))
            assertEquals(validFingerprint, created.keyFingerprint)

            assertThrows(VaultKeyConflictException::class.java) {
                repository.save(created.copy(keyFingerprint = staleFingerprint, favorite = true))
            }
            assertEquals(false, repository.findById(uid, id)?.favorite)
            assertThrows(VaultKeyConflictException::class.java) {
                repository.delete(uid, id, staleFingerprint)
            }
            assertEquals(true, repository.delete(uid, id, validFingerprint))
            assertNull(repository.findById(uid, id))
        } finally {
            firestore.close()
        }
    }
    @Test
    @EnabledIfEnvironmentVariable(named = "FIRESTORE_EMULATOR_HOST", matches = ".+")
    fun vaultPagesAreBoundedStableAndScopedToTheAuthenticatedUid() {
        val firestore = FirestoreOptions.newBuilder()
            .setProjectId("kripta-test")
            .setEmulatorHost(System.getenv("FIRESTORE_EMULATOR_HOST"))
            .setCredentials(GoogleCredentials.create(AccessToken("owner", java.util.Date(Long.MAX_VALUE))))
            .build()
            .service
        val repository = VaultEntryRepository(firestore)
        val metadata = VaultKeyMetadataService(VaultKeyMetadataRepository(firestore))
        val ownerUid = "page-owner-${UUID.randomUUID()}"
        val otherUid = "page-other-${UUID.randomUUID()}"
        val fingerprint = "d".repeat(64)
        val otherFingerprint = "e".repeat(64)
        metadata.registerOrVerify(ownerUid, fingerprint, 1)
        metadata.registerOrVerify(otherUid, otherFingerprint, 1)

        fun entry(uid: String, id: String, keyFingerprint: String) = VaultEntry(
            id = id,
            uid = uid,
            keyFingerprint = keyFingerprint,
            kind = VaultKind.NOTE,
            title = "Encrypted page fixture",
            algorithm = "AES-256-GCM",
            schemaVersion = 1,
            nonce = Base64.getEncoder().encodeToString(ByteArray(12)),
            ciphertext = Base64.getEncoder().encodeToString(ByteArray(32)),
            favorite = false,
            createdAt = Instant.EPOCH,
            updatedAt = Instant.EPOCH
        )

        try {
            (1..7).forEach { index ->
                repository.create(entry(ownerUid, index.toString(16).padStart(32, '0'), fingerprint))
            }
            repository.create(entry(otherUid, "f".repeat(32), otherFingerprint))

            val collected = mutableListOf<VaultEntry>()
            var cursor: String? = null
            var pageCount = 0
            do {
                val page = repository.findPageByUid(ownerUid, limit = 3, cursor = cursor)
                assertTrue(page.entries.size <= 3)
                collected += page.entries
                cursor = page.nextCursor
                pageCount += 1
            } while (cursor != null && pageCount < 10)

            assertEquals(3, pageCount)
            assertEquals(7, collected.size)
            assertEquals(7, collected.map { it.id }.toSet().size)
            assertEquals(
                (1..7).map { it.toString(16).padStart(32, '0') },
                collected.map { it.id }
            )
            assertTrue(collected.all { it.uid == ownerUid })
            assertThrows(IllegalArgumentException::class.java) {
                repository.findPageByUid(ownerUid, 0, null)
            }
            assertThrows(IllegalArgumentException::class.java) {
                repository.findPageByUid(ownerUid, 101, null)
            }
            assertThrows(IllegalArgumentException::class.java) {
                repository.findPageByUid(ownerUid, 3, "not-a-valid-cursor")
            }
            assertThrows(IllegalArgumentException::class.java) {
                repository.findPageByUid(ownerUid, 3, "a".repeat(32))
            }
        } finally {
            firestore.close()
        }
    }

}
