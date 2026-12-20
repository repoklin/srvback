# Firestore and Firebase security deployment

This backend is the only Firestore data plane. Clients must call the Spring
Boot API; they must not read or write Firestore documents directly.

## Service identity and IAM

Run the backend with a dedicated workload identity or service account. Do not
ship a service-account JSON file inside the client or container image. Prefer
Application Default Credentials from the hosting platform's workload identity.

Grant only the permissions required by the backend:

- Firestore document/query read and write access for the configured database.
  The predefined `roles/datastore.user` role is the baseline role for the
  Firestore data plane. For stricter environments, use a custom role limited
  to the Firestore entity/database read and write permissions actually used.
- Firebase Authentication user lookup permission required by revoked-token
  checks. Use the narrow Firebase Authentication viewer permission rather
  than Firebase Authentication Admin.
- Do not grant Project Owner, Editor, Firebase Admin, or service-account key
  administration to the runtime identity.

The exact role bindings depend on whether the project uses the default or a
named Firestore database. Bind permissions at the narrowest database/project
scope supported by the chosen IAM role, and test them with the deployed
workload identity before release.

## Deny direct client access

The root repository's `firestore.rules` denies all direct client operations.
Deploy it with:

    firebase deploy --only firestore:rules --project YOUR_FIREBASE_PROJECT

Firestore Security Rules do **not** protect calls made by the Admin SDK. Every
Spring endpoint must derive the owner UID from the verified Firebase ID token;
never accept an owner UID from a request body or query parameter. Repository
methods must apply that UID to every Firestore path.

## Firebase Authentication and App Check

- Enable Google as the only supported Firebase Authentication provider.
- Require verified email and the Google sign-in provider claim.
- Keep ID-token revocation checking enabled.
- Require Firebase App Check on every authenticated API endpoint.
- Register each Android, iOS, Web and Wasm app in Firebase App Check and
  configure the corresponding provider before exposing production traffic.
- The Desktop target currently uses only an explicitly registered App Check
  debug token. It is not a production-supported target until a production
  attestation strategy exists.
- App Check emulator bypass is disabled by default. For local development
  only, it can be explicitly enabled with
  `FIREBASE_APP_CHECK_EMULATOR_BYPASS_ENABLED=true`, and only when every
  configured emulator host is one of `localhost`, `127.0.0.1`, or `::1`.
  Remote, malformed, or mixed local/remote emulator endpoints never bypass
  App Check. `FIREBASE_APP_CHECK_ENFORCE_ON_EMULATOR=true` always takes
  precedence over the bypass.
- Keep `FIREBASE_APP_CHECK_EMULATOR_BYPASS_ENABLED=false` in production.
  Do not configure either emulator host in production, and never disable
  `FIREBASE_APP_CHECK_ENABLED` for a production deployment.

## Device-key metadata and recovery

The client generates a uniformly random 256-bit key and stores it using the
platform secure-storage provider. The backend stores only a UID/schema-bound
SHA-256 fingerprint. That fingerprint is immutable after initialization and
is checked in the same Firestore transaction as every create, update, and
delete operation.

Trusted-device transfer documents live in
`users/{uid}/vaultKeyTransfers/{transferId}`. They contain only an AES-GCM
envelope, expire after five minutes, and are consumed atomically once. The
temporary wrapping secret is shared in the pairing code and is never stored
in Firestore.

Enable Firestore TTL on the timestamp field so abandoned transfer records are
eventually removed automatically:

    gcloud firestore fields ttls update expiresAt \
      --collection-group=vaultKeyTransfers \
      --enable-ttl \
      --project=YOUR_FIREBASE_PROJECT

Application code still checks `expiresAt` and deletes an expired transfer
when a client attempts to claim it. Firestore TTL cleanup is asynchronous and
must not be treated as the security expiry check.

## API perimeter and operations

- Use an explicit production CORS allowlist containing only the real client
  origins.
- Terminate TLS at the hosting platform and do not expose Firestore Emulator
  ports publicly.
- The application enforces first-line per-instance fixed-window limits: 10
  Firebase bootstrap attempts/minute/IP, 10 key-transfer operations/minute/UID,
  120 vault writes/minute/UID, and 240 vault reads/minute/UID. Responses over
  quota return HTTP 429 with `Retry-After`; the bounded in-memory key store
  expires old windows.
- Configure shared/distributed gateway/WAF rate limits per IP and authenticated
  UID across all replicas for sign-in, key-transfer creation/claim, and vault
  writes. The application limiter is defense-in-depth, not a substitute for
  distributed limits. App Check is an abuse signal, not a substitute for either.
- Monitor Firestore document read/write counts and query costs. Add pagination
  before accounts are allowed to accumulate large vaults.
- Redact Authorization, App Check tokens, pairing codes, Firebase ID tokens,
  plaintext secrets, and request bodies from application and proxy logs.
- Keep a backup/retention plan for Firestore data. A backup of ciphertext is
  useful only while the account's vault data key can still be recovered.

## Emulator tests

Run both emulators locally:

    firebase emulators:start --only firestore,auth --project kripta-test

In another shell:

    export FIRESTORE_EMULATOR_HOST=127.0.0.1:8080
    export FIREBASE_AUTH_EMULATOR_HOST=127.0.0.1:9099
    export FIREBASE_APP_CHECK_EMULATOR_BYPASS_ENABLED=true
    ./gradlew test bootJar --no-daemon

The bypass flag is an explicit local-development opt-in and is honored only
for loopback emulator hosts. Do not export emulator variables or enable the
bypass in production environments.
