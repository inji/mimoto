# Verifiable Credential Revocation and Suspension Check Support

**Issue:** [inji-wallet#2606](https://github.com/inji/inji-wallet/issues/2606)  
**Components:** Mimoto, `vc-verifier`  
**Date:** 22 November 2026

When a credential is downloaded, and again when status is refreshed for a stored credential, Mimoto uses `vc-verifier` to check revocation and suspension when the credential includes a status pointer. This applies to both **`ldp_vc`** and **`mso_mdoc`**. `vc-verifier` reads the format-specific status pointer, fetches and validates the status list, and returns a purpose map. On success, Mimoto stores that map. Credentials with no status list reference are stored as usual. If a status list is referenced but cannot be validated during download, the credential is still stored without status checks. Crypto or malformed-credential failures still block download. During refresh, the previously stored status is left unchanged when the status list cannot be validated.

For **LDP VC** revocation / status-list behaviour (Status List 2021, `credentialStatus`, bit interpretation), see [inji-wallet revocation-support.md](https://github.com/inji/inji-wallet/blob/master/docs/revocation-support.md). The sections below focus on the shared Mimoto / `vc-verifier` flow and on **mso_mdoc** Token Status List details.

## Scope

- Credential status check during the download flow for logged-in users (`storeDownloadedCredential`), including persisting `statusChecks`, `statusLastCheckedAt`, and `isExpired`. In guest mode, status is used for PDF display and is not persisted
- API to check status manually for a stored credential (`GET .../credentials/{id}/status`)
- Status purposes from `mosip.inji.credential.status.purpose-list`

## 1. Who does what

| Component | Owns |
|---|---|
| `vc-verifier` | Crypto verification; for `mso_mdoc` read MSO `{uri, idx}` and validate Token Status List CWT; for `ldp_vc` read `credentialStatus` and validate the status list; return a purpose map. HTTP for the status URI is handled here. |
| Mimoto | Invoke `vc-verifier` during credential download and status refresh (same call for `ldp_vc` and `mso_mdoc`), persist the returned purpose map for logged-in users, and apply wallet vs guest policy |
| Inji Web | Show stored status (`valid` per purpose, `isExpired`) or retry when status is unavailable |

## 2. Download flow

```text
Issuer
  ldp_vc:    put credentialStatus on the VC
  mso_mdoc:  put status.status_list { uri, idx } in the signed MSO
  publish status list at the referenced URI
        |
        |  OpenID4VCI  (format = ldp_vc | mso_mdoc)
        v
Mimoto  CredentialServiceImpl.storeDownloadedCredential()
  processor.downloadCredential(...)
  CredentialVerifierServiceImpl.verify(response)
        |
        v
      CredentialsVerifier.verifyAndGetCredentialStatus(cred, format, purposes)
        // one call: crypto + status for ldp_vc and mso_mdoc
        // purposes from mosip.inji.credential.status.purpose-list
        |
        |  verificationStatus == false
        v
      VCVerificationException(library errorCode, message)   // do not store
        |
        |  verificationStatus == true
        v
      collectStatus(map):
          empty map            -> no pointer; persist empty (null on the row)
          purpose + error      -> status unavailable; store credential without statusChecks
          purpose + isValid    -> persist as-is (revoked/suspended still stored)
      isExpired:
          errorCode contains EXPIRED  -> true; still store
        |
        v
Inji Web
  200 + credentialId, statusChecks, lastCheckedAt, isExpired
  400 + library crypto / malformed credential error
```

In guest mode, Mimoto still downloads the credential and runs the same `verify()` call, then puts the result in the PDF only. The credential is not stored. Signature or other crypto failure still fails the request.

## 3. What is in the credential

### `ldp_vc`

Status is carried in the VC’s `credentialStatus` entry. For field layout, fetch/decode flow, and bit interpretation for LDP VC revocation, see [inji-wallet revocation-support.md](https://github.com/inji/inji-wallet/blob/master/docs/revocation-support.md).

### `mso_mdoc`

For an `mso_mdoc` credential, the credential field is a base64url CBOR IssuerSigned document (ISO Shape A). Status lives in the signed MSO, so `uri` and `idx` cannot be changed without breaking `issuerAuth`.

```text
{
  "issuerAuth":  COSE_Sign1 over the MSO,     // tag 18
  "nameSpaces": { ... }
}
```

MSO (text keys):

```text
{
  "validityInfo": { "validFrom": ..., "validUntil": ... },
  "status": {
    "status_list": {
      "idx": 42,
      "uri": "https://issuer.example/statuslists/1"
    }
  }
}
```

| MSO field | Purpose |
|---|---|
| `issuerAuth` | Cryptographic proof over the MSO. `vc-verifier` validates this first; only then are MSO fields trusted. |
| `validityInfo.validUntil` | Credential expiry. If verification reports expiry, the credential is still stored with `isExpired=true`. Other crypto failures block storage. |
| `status.status_list.uri` | URL of the issuer’s Token Status List. When present, `vc-verifier` fetches this URL to check revocation/suspension. |
| `status.status_list.idx` | Index of this credential’s entry in that status list, used after the status list CWT is validated. |

If the MSO does not include a `status` / `status_list` pointer, the issuer is not using a status list for this credential. No status list URL is fetched. The credential is stored without `statusChecks`. `statusLastCheckedAt` is still set to record that verification ran.

### Status list CWT (GET body)

```text
18( [ protected, unprotected, payload, signature ] )   // COSE_Sign1

protected:  { 1: alg, 16: "application/statuslist+cwt", 33: x5chain }
payload:    {
              2:     uri (must equal MSO uri),
              6:     iat,
              4:     exp,
              65534: ttl,
              65533: { "bits": 1 or 2, "lst": ZLIB+DEFLATE }
            }
```

| Value in `lst` at `idx` | Meaning |
|---|---|
| `0` | VALID |
| `1` | INVALID |
| `2` | SUSPENDED (`bits` = 2) |

## 4. vc-verifier contract

One call:

```text
credentialsVerifier.verifyAndGetCredentialStatus(credential, format, configuredPurposes)
```

Mimoto passes purposes from `mosip.inji.credential.status.purpose-list` (default `revocation,suspension`). In `vc-verifier`, `statusPurposeList` defaults to an empty list; an empty list means no purpose filter is applied, and the computed status results are returned as-is.

The call returns a verification summary: overall credential verification result, plus a status map keyed by purpose (for example `revocation`, `suspension`). Each map entry says whether that purpose is valid and any error from the status check.

### Status map (persist as-is)

The status list entry at `idx` is a numeric value. How that value is interpreted depends on `bits` (the status list bit width):

| Status at `idx` | When `bits` is | Meaning | Purpose map returned |
|---|---|---|---|
| No `status` in MSO | — | Issuer did not attach a status list | Empty map |
| `0` (VALID) | `1` | Not revoked | `revocation=true` |
| `0` (VALID) | `2` | Not revoked and not suspended | `revocation=true`, `suspension=true` |
| `1` (INVALID) | `1` or `2` | Revoked | `revocation=false` |
| `2` (SUSPENDED) | `2` only | Suspended | `suspension=false` |

Notes:
- With `bits=1`, only revocation is represented. Suspension does not apply.
- With `bits=2`, both revocation and suspension can be represented.
- If the status list cannot be fetched or validated, or the value is unsupported (for example unused value `3`), the returned purposes have `isValid=false` and an error. Do not treat that as VALID.

## 5. Mimoto changes

`CredentialServiceImpl` already calls `credentialVerifierService.verify()` before encrypt/store.

### `CredentialVerifierServiceImpl.verify(response)`

For **any format**:

1. `verifyAndGetCredentialStatus(credential, format, configuredPurposes)`.
2. If `verificationStatus == false` → `VCVerificationException` with the library code and message (download is blocked).
3. Copy the status map into `CredentialStatusCheck(purpose, valid)`. Any entry with `error != null` → `CredentialStatusException(CREDENTIAL_STATUS_UNAVAILABLE)`. On download, this is caught and the credential is still stored without `statusChecks`. On refresh, it returns 502 and leaves stored status unchanged.
4. `isExpired` if `verificationErrorCode` contains `EXPIRED` (and crypto still passed).

### Wallet vs guest

| Path | Crypto fail | Status list error | Revoked / suspended | Expired (crypto still ok) |
|---|---|---|---|---|
| `storeDownloadedCredential` | throw; do not store | store without `statusChecks` | store `valid=false` | store `isExpired=true` |
| `generateCredentialPdf` | `signature_verification_failed` | ignore; still PDF | ignore; still PDF | ignore; still PDF |
| `checkCredentialStatus` | 400; leave stored status unchanged | 502; leave stored status unchanged | save `valid=false` | save `isExpired=true` |

Guest PDF uses the same configured purposes. It does not persist status.

### Persistence

On `verifiable_credentials`:

| Column | Content |
|---|---|
| `status_checks` | JSON list of `{purpose, valid}`. Empty map stored as null. APIs return `[]` when the column is null. |
| `status_last_checked_at` | Set on every successful verify (including empty map / no status pointer). `NULL` when status list check failed, or when the credential has never been checked (including pre-migration rows). |
| `is_expired` | From the verifier result. |

### APIs

`POST /wallets/{walletId}/credentials`

Response includes `statusChecks`, `lastCheckedAt`, `isExpired`.

`GET /wallets/{walletId}/credentials/{credentialId}/status`

Decrypts the stored VC, runs the same `verify()`, writes the new map. If verify throws, the previous row is left as-is.

OpenAPI: `docs/api-documentation-openapi.json`. Postman: Check Credential Status. Purposes come from `mosip.inji.credential.status.purpose-list`.

### Error codes

| Code | When | HTTP |
|---|---|---|
| library crypto code (e.g. `err_signature_verification_failed`, `err_vc_expired`) | `verificationStatus == false` | **400** |
| `signature_verification_failed` | guest PDF, crypto fail that is not expiry | existing PDF error |

No `credential_revoked` / `credential_suspended` / `credential_expired` download errors. Those states are data on the credential. Status-list fetch/validation failures do not fail download; the credential is stored without status checks. Refresh returns HTTP 502 and leaves the previous status fields unchanged.

`CredentialStatusException` extends `VCVerificationException`.

Guest PDF catches `CredentialStatusException` if thrown and still generates the PDF.

## 6. Download decision table

| Crypto | Status map | Store? | Result |
|---|---|---|---|
| fail (`verificationStatus` false) | ignored | No | `VCVerificationException` |
| pass | empty | Yes | `statusChecks` null |
| pass | `"revocation"` valid | Yes | `valid=true` |
| pass | `"revocation"` invalid | Yes | `valid=false` |
| pass | `"suspension"` invalid | Yes | `valid=false` |
| pass | purpose + `error` | Yes | store without `statusChecks` |
| pass + errorCode contains `EXPIRED` | as above | Yes | `isExpired=true` |

## 7. SVG PDF templates

HTML PDFs already receive `$status`, `$statusColor`, and `$statusIcon`. SVG templates need matching Mustache placeholders. For LDP VC and mdoc SVG rendering, the PDF generator adds a render-only object named `displayStatus` on the JSON passed to InjiVcRenderer. Issuer claims, including a `credentialSubject.CredentialStatus` field, stay as issued.

Add these placeholders to the SVG template:

```text
{{/displayStatus/value}}
{{/displayStatus/color}}
{{/displayStatus/icon}}
```

Example badge fragment:

```xml
<image href="{{/displayStatus/icon}}" x="20" y="20" width="18" height="18"/>
<text x="44" y="34" fill="{{/displayStatus/color}}">{{/displayStatus/value}}</text>
```

| Field | Content |
|---|---|
| `displayStatus.value` | Localized label: Valid, Revoked, Suspended, Expired, or Pending |
| `displayStatus.color` | Status color, for example `#2E7D32` |
| `displayStatus.icon` | Status icon as a `data:image/...` URI |

Issuer `CredentialStatus` claims stay on `{{/credentialSubject/CredentialStatus/...}}` when the credential has that field. `displayStatus` is a generic display field on the render copy; it is not stored, verified, or shared as part of the credential. Hosted SVG templates in inji-config need these placeholders before the badge appears on the PDF.

## 8. Inji Web

Inji Web does not fetch the list. It consumes the wallet APIs.

| Response | UI |
|---|---|
| 200 download / status + `statusChecks` | show per-purpose `valid`; revoked/suspended still on the card |
| 200 + `isExpired=true` | expired copy; credential is stored |
| download 200 with empty `statusChecks` after status-list failure | credential kept; status unknown until a later successful check |
| refresh 502 after status-list failure | stored status left unchanged; retry the check |
| crypto `VCVerificationException` | existing signature / verifier copy; not stored |

## 9. Out of scope

- Caching the status list CWT based on ttl (every check GETs a live list; no offline reuse)
- Attestation Revocation List (ARL)

- [inji-wallet#2606](https://github.com/inji/inji-wallet/issues/2606)
- [inji-wallet revocation-support.md](https://github.com/inji/inji-wallet/blob/master/docs/revocation-support.md) — LDP VC revocation details
- [inji-mock-services MDOC-TESTING.md](https://github.com/inji/inji-mock-services/blob/develop/mock-issuer-service/MDOC-TESTING.md) — test mso_mdoc credentials with status (valid / revoked / suspended / invalid status) from the Inji mock issuer
- [W3C Bitstring Status List](https://www.w3.org/TR/vc-bitstring-status-list/) — LDP VC status lists
- [IETF Token Status List draft 21](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html) — holder may fetch §1, §8; values §7.1; verify credential first §8.3
- [ISO/IEC 18013-5:2021](https://mosip.atlassian.net/wiki/spaces/Inji/pages/1547206743/Reference+Resources) — MSO / `issuerAuth`
- [ISO/IEC 18013-5 edition 2 / mdoc status lists](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/issues/84#:~:text=The%20first%20edition,List+for+mdocs.)
