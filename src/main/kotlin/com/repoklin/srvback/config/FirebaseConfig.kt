package com.repoklin.srvback.config

import com.google.auth.oauth2.GoogleCredentials
import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.FirestoreOptions
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.auth.FirebaseAuth
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.io.IOException

@Configuration
class FirebaseConfig(
    @Value("${firebase.project-id}") private val projectId: String,
    @Value("${firebase.database-id:(default)}") private val databaseId: String,
    @Value("${firebase.emulator-host:}") private val firestoreEmulatorHost: String
) {
    @Bean
    fun firebaseApp(): FirebaseApp {
        FirebaseApp.getApps().firstOrNull { it.name == FirebaseApp.DEFAULT_APP_NAME }?.let { return it }
        val credentials = GoogleCredentials.getApplicationDefault()
        return FirebaseApp.initializeApp(
            FirebaseOptions.builder()
                .setCredentials(credentials)
                .setProjectId(projectId)
                .build()
        )
    }

    @Bean
    fun firebaseAuth(app: FirebaseApp): FirebaseAuth = FirebaseAuth.getInstance(app)

    @Bean
    fun firestore(): Firestore {
        val builder = FirestoreOptions.newBuilder()
            .setProjectId(projectId)
            .setCredentials(GoogleCredentials.getApplicationDefault())
        if (databaseId.isNotBlank() && databaseId != "(default)") {
            builder.setDatabaseId(databaseId)
        }
        if (firestoreEmulatorHost.isNotBlank()) {
            val parts = firestoreEmulatorHost.split(":")
            require(parts.size == 2) { "FIRESTORE_EMULATOR_HOST must be host:port" }
            builder.setEmulatorHost(firestoreEmulatorHost)
        }
        return builder.build().service
    }
}
