# API (version 1, signed installations)

Base path: `/api/v1`. All requests and responses are JSON.

## Enrollment (unsigned, token-protected)

`POST /api/v1/installations/enroll`

Body fields (only these are accepted):

`enrollmentToken`, `hotelCode`, `hotelName`, `product` (`pms` or `booking`),
`name`, `environment`, `appVersion`, `runtimeVersion`, `os`, `arch`, `domain`,
`installationUuid`

Response: `installationId`, `hotelId`, `hotelCode`, `product`, `keyId`,
`secret`, `config`.

The token is single-use, expires, and can be bound to one hotel and one
product. The secret is returned once. Store it owner-only (mode `0600`).

## Signed requests

Every other installation request sends these headers:

- `X-Nexuzy-Installation`: installation id
- `X-Nexuzy-Key-Id`: credential key id
- `X-Nexuzy-Timestamp`: milliseconds since the Unix epoch
- `X-Nexuzy-Nonce`: random string, 8 to 80 characters, used once
- `X-Nexuzy-Signature`: lowercase hex HMAC-SHA256

Signature input (exact bytes, newline `\n` between parts, no trailing newline):

```
METHOD\nCANONICAL_PATH\nTIMESTAMP\nNONCE\nSHA256_HEX(BODY)
```

- `METHOD` is upper case (`POST`, `GET`).
- `CANONICAL_PATH` starts with `/api/v1`, for example
  `/api/v1/diagnostics/events`. It has no query string and no host.
- `SHA256_HEX(BODY)` is the SHA-256 of the exact request body bytes. For `GET`
  the body is empty, so use the SHA-256 of `""`.
- HMAC key is the installation `secret`.

The server rejects a timestamp older or newer than 5 minutes, used nonces
(replay), inactive credentials and unknown keys. A request can be sent once.

## Endpoints

| Method | Path | Body | Result |
| --- | --- | --- | --- |
| GET | `/health` | - | Public health check |
| POST | `/installations/enroll` | enrollment fields | Credentials |
| POST | `/installations/heartbeat` | `appVersion`, `runtimeVersion`, `os`, `arch`, `domain`, `status` | `config` |
| GET | `/installations/config` | - | `config` |
| POST | `/installations/rotate-credentials` | `{}` | New `keyId`, `secret` |
| POST | `/diagnostics/events` | `{ "events": [ ... ] }` (1-50) | `accepted`, `duplicates` |
| POST | `/diagnostics/crashes` | `{ "crashes": [ ... ] }` (1-50) | `accepted`, `grouped` |
| POST | `/security/events` | `{ "events": [ ... ] }` (1-50) | `accepted`, `duplicates` |
| POST | `/health/snapshots` | `{ "snapshots": [ ... ] }` (1-20) | `accepted` |
| POST | `/findings` | `{ "findings": [ ... ] }` (1-100) | `accepted` |

## Allowed data

Events: `eventType`, `category`, `severity`, `errorCode`, `title`, `message`,
`module`, `stackTrace`, `fingerprint`, `appVersion`, `runtimeVersion`, `os`,
`arch`, `occurredAt`, `count`, `metadata`, `idempotencyKey`, `eventCode`.

Crashes: `errorTitle`, `errorCode`, `message`, `module`, `stackTrace`,
`fingerprint`, `appVersion`, `runtimeVersion`, `os`, `arch`, `occurredAt`,
`count`, `metadata`, `idempotencyKey`, `severity`.

Security events: `category`, `severity`, `title`, `detail`, `occurredAt`,
`count`, `metadata`, `idempotencyKey`.

Health snapshots: `appVersion`, `runtimeVersion`, `os`, `arch`, `capturedAt`,
`runtimeOk`, `databaseOk`, `diskFreeBand`, `memoryBand`, `cpuBand`, `details`.
Bands are `ok`, `warning`, `critical` or `unknown`.

Findings: `findingType` (`malware`, `dependency`, `secret`, `config`,
`website`, `vulnerability`), `engine`, `title`, `description`, `severity`,
`confidence`, `filePath`, `fileHash`, `ruleId`, `packageName`,
`installedVersion`, `fixedVersion`, `cve`, `remediation`, `evidence`,
`repository`, `branch`, `commitId`, `file`, `line`, `osvId`, `exploitability`,
`status`.

Severities: `critical`, `high`, `medium`, `low`, `info`.

`metadata`, `details`, `evidence`: JSON objects with simple values only.
Keys that look like guest, financial or secret data are rejected. Text is
redacted for email addresses, phone numbers, bearer tokens, JWT values, secret
patterns and local user names.

Clients must not send guest, payment, secret or raw-request data. The server
rejects unknown fields and forbidden keys.
