package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.repoklin.srvback.model.VaultKeyTransfer
import org.springframework.stereotype.Repository
import java.time.Instant

@Repository
class VaultKeyTransferRepository(private val firestore: Firestore) {
    private fun collection(uid: String) =
        firestore.collection("users").document(uid).collection("vaultKeyTransfers")

    fun create(transfer: VaultKeyTransfer): VaultKeyTransfer {
        collection(transfer.uid).document(transfer.id).create(
            mapOf(
                "algorithm" to transfer.algorithm,
                "schemaVersion" to transfer.schemaVersion,
                "nonce" to transfer.nonce,
                "ciphertext" to transfer.ciphertext,
                "expiresAt" to java.util.Date.from(transfer.expiresAt)
            )
        ).get()
        return transfer
    }

    /**
     * Atomically consumes a transfer so only one recipient can claim it.
     * Expired transfer documents are deleted and never returned.
     */
    fun consume(uid: String, id: String): VaultKeyTransfer? {
        val reference = collection(uid).document(id)
        return firestore.runTransaction<VaultKeyTransfer?> { transaction ->
            val snapshot = transaction.get(reference).get()
            if (!snapshot.exists()) {
                return@runTransaction null
            }

            val data = snapshot.data
            if (data == null) {
                transaction.delete(reference)
                return@runTransaction null
            }

            val expiresAt = when (val rawExpiry = data["expiresAt"]) {
                is com.google.cloud.Timestamp -> rawExpiry.toDate().toInstant()
                is java.util.Date -> rawExpiry.toInstant()
                is String -> runCatching { Instant.parse(rawExpiry) }.getOrNull()
                else -> null
            }

            if (expiresAt == null || !expiresAt.isAfter(Instant.now())) {
                transaction.delete(reference)
                return@runTransaction null
            }

            val transfer = VaultKeyTransfer(
                id = snapshot.id,
                uid = uid,
                algorithm = data["algorithm"] as? String ?: return@runTransaction null,
                schemaVersion = (data["schemaVersion"] as? Number)?.toInt()
                    ?: return@runTransaction null,
                nonce = data["nonce"] as? String ?: return@runTransaction null,
                ciphertext = data["ciphertext"] as? String ?: return@runTransaction null,
                expiresAt = expiresAt
            )
            transaction.delete(reference)
            transfer
        }.get()
    }
}
