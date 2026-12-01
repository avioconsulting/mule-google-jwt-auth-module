# AGENTS.md

This Mule XML SDK module exchanges a signed Google service-account JWT for an access token and caches the response.

## Build and verification

- Run `./mvnw verify` on Temurin 17 to mirror `Build-Maven` in `.github/workflows/build.yml`. CI enables the Mule EE Maven repository.
- The repository has test logging configuration but no checked-in behavioral test suite. Packaging success does not establish that signing, Google token exchange, or the Object Store cache works.

## Consumer contract

- `src/main/resources/module-google-jwt-auth.xml` defines the public `get-google-access-token` operation and global configuration. Use that descriptor to resolve discrepancies with `README.md`.
- `src/main/java/com/avioconsulting/utils/GoogleJWTAuth.java` implements JWT generation; the XML operation handles the HTTP exchange and internal Object Store caching.
- Ask before changing the operation or configuration names, inputs, token response, or cache behavior. For a behavior fix use test-only keys, synthetic claims, and a stubbed token response.

## AI issue triage and fixes

- Use `bug` for incorrect behavior, `enhancement` for new capability, and `question` for configuration help. Use `need information` for missing evidence and `ai-triaged` once classified, where available.
- Request module, Mule runtime, and Java versions and a minimal sanitized global configuration and invocation. Ask whether the failure is at signing, exchange, or cache retrieval, whether impersonation is used, and for a redacted status/error.
- Do not ask for JWTs, private keys, access tokens, service-account addresses, or raw debug logs. Use dummy scope and identity values in reproductions.
- Verify the affected stage with a local fixture and check `Build-Maven` on the PR.
