package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.repoklin.srvback.exception.VaultKeyConflictException
import com.repoklin.srvback.model.VaultKeyMetadata
import org.springframework.stereotype.Repository
import java.time.Instant
import java.util.concurrent.ExecutionException

@Repository
class VaultKeyMetadataRepository(private val firestore: Firestore) {
    fun registerOrVerify(uid: String, fingerprint: String, schemaVersion: Int): VaultKeyMetadata {
        val user = firestore.collection("users").document(uid)
        val metadataRef = user.collection("vaultMetadata").document("current")
        val entriesQuery = user.collection("vaultEntries").limit(1)
        val transfersQuery = user.collection("vaultKeyTransfers").limit(1)

        return try {
            firestore.runTransaction<VaultKeyMetadata> { transaction ->
                // Read every transactional document/query before any write.
                val current = transaction.get(metadataRef).get()
                val hasEntries = transaction.get(entriesQuery).get().documents.isNotEmpty()
                val hasPendingTransfers = transaction.get(transfersQuery).get().documents.isNotEmpty()

                if (current.exists()) {
                    val existingFingerprint = current.getString("keyFingerprint")
                    val existingVersion = current.getLong("schemaVersion")?.toInt()
                    if (existingFingerprint == fingerprint && existingVersion == schemaVersion) {
                        return@runTransaction VaultKeyMetadata(
                            uid = uid,
                            keyFingerprint = fingerprint,
                            schemaVersion = schemaVersion,
                            createdAt = Instant.parse(current.getString("createdAt") ?: Instant.EPOCH.toString())
                        )
                    }

                    // A vault with no ciphertext and no outstanding transfer can be
                    // safely reinitialized. Once either exists, the original key is
                    // required and a different fingerprint must be rejected.
                    if (hasEntries || hasPendingTransfers) {
                        throw VaultKeyConflictException(
                            "This vault already contains encrypted data or a pending trusted-device transfer. Recover the registered key from a trusted device."
                        )
                    }
                } else if (hasEntries || hasPendingTransfers) {
                    throw VaultKeyConflictException(
                        "Existing vault data has no registered encryption key. Complete the legacy migration before writing."
                    )
                }

                val createdAt = Instant.now()
                transaction.set(
                    metadataRef,
                    mapOf(
                        "keyFingerprint" to fingerprint,
                        "schemaVersion" to schemaVersion,
                        "createdAt" to createdAt.toString()
                    )
                )
                VaultKeyMetadata(
                    uid = uid,
                    keyFingerprint = fingerprint,
                    schemaVersion = schemaVersion,
                    createdAt = createdAt
                )
            }.get()
        } catch (error: ExecutionException) {
            throw (error.cause as? RuntimeException)
                ?: IllegalStateException("Vault key registration failed", error.cause ?: error)
        }
    }
}
