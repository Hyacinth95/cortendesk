# Device-bound address book enrollment

Use this API for an already registered device whose ID the operator has verified. The current implementation requires CortenDesk's embedded ID server. It reads the registered Ed25519 key and peer GUID from the embedded database using a read-only connection. Both values are pinned when the token is issued. A released ID, a new installation with a different peer GUID or key, or a device moved to the recycle bin requires a fresh token.

Issue a token from the console's environment. The named operator must be active and authorized to manage both API tokens and address books. The target must be a shared address book.

```shell
php artisan cortendesk:issue-device-enrollment <operator-username> <address-book-id> <verified-rustdesk-id>
```

The command prints a five-minute secret once. Deliver it only to the intended device over a trusted channel. Revoke it from the console's API token list. Issuance and API activity are audited without recording the secret.

1. POST to `/api/v1/address-books/{book}/enrollment-challenge` with the token as the Bearer credential. The server returns `data.nonce`, a 64-character lowercase hexadecimal string. A challenge expires after 60 seconds or when the token expires. A new challenge replaces the previous one for that token.
2. Trim the note, then hash its UTF-8 bytes with SHA-256. Use the lowercase hexadecimal digest. Sign the following UTF-8 message with the device's existing Ed25519 private key. Separate the five fields with a single line feed and omit a trailing line feed.

```text
cortendesk-device-enrollment-v1
<nonce>
<numerical address book id>
<RustDesk device id>
<note sha256>
```

3. POST JSON with `rustdesk_id`, `note`, `nonce` and `signature` to `/api/v1/address-books/{book}/enrollment` using the same Bearer credential. Encode the detached signature with standard padded Base64. The note is required and has a 300-character limit.

A new entry returns HTTP 201 and `data.id`. If the request succeeded but its response was lost, obtain a fresh challenge and sign the same note again to receive HTTP 200 with the existing ID. A different existing note or a consumed, expired or replaced challenge returns HTTP 409. A token for this API cannot use the general address book add or read routes. The device's approval and the controller's sign-in are still governed by their existing policies.

The Windows host-only candidate supports this flow through `deploy-host-only.ps1 -AddressBookId <book>`. The script displays its confirmed device ID before prompting for the token. Verify this ID and use it with the issuance command above. The Windows service signs the challenge through authenticated local IPC and keeps the private key inside the service. The deployment script can retry on an existing installation with `-EnrollOnly -AddressBookId <book>`.
