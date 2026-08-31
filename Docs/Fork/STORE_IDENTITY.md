# Authenticated pod/store identity

Restricted `pod-lead` and `delegate` MCP servers fail closed unless the
long-term `.wax` store carries the exact signed identity configured by the pod
gateway. The identity is a non-searchable system frame inside the Wax file, not
a caller-supplied memory field or a filename convention.

## Security contract

- The provisioning authority signs `{version, pod_id, store_id, issued_at_ms,
  issuer_key_id}` with Ed25519.
- The broker receives the signed claim and public verification key. It never
  receives the issuer private key.
- An empty store is labelled on first restricted open. A populated unlabelled
  store is rejected and requires an explicit offline migration.
- A valid but foreign claim returns `foreign_store_scope` before the broker
  socket or MCP server becomes available.
- An altered or incorrectly signed claim returns `store_identity_untrusted`.
- A different signed claim for the same pod returns
  `store_identity_claim_mismatch`; the stable store UUID must also match.
- Successful broker payloads carry a server-owned `provenance` object. Array
  entries under `results`, `hits`, or `matches` carry the same provenance.

The provenance object contains `identity_version`, `pod_id`, `store_id`,
`issued_at_ms`, `issuer_key_id`, and `scope_verified: true`. It does not expose
the signature or any signing material.

## Provisioning

Generate an issuer key pair outside every pod runtime:

```sh
wax-cli store-identity keygen \
  --private-key-out ./issuer.private \
  --public-key-out ./issuer.public
```

Keep `issuer.private` outside pod sandboxes. Issue one claim per physical
long-term store and retain it beside the deployment receipt:

```sh
wax-cli store-identity issue \
  --pod-id pod-a \
  --private-key-file ./issuer.private \
  --output ./pod-a.identity.json
```

The key and claim commands refuse to overwrite existing files and create their
outputs with mode 0600. Verify a claim without a private key:

```sh
wax-cli store-identity inspect \
  --claim-file ./pod-a.identity.json \
  --public-key-file ./issuer.public
```

Start a restricted MCP server with server-owned bindings:

```sh
wax-mcp \
  --access-role pod-lead \
  --bound-pod-id pod-a \
  --bound-project ExampleProject \
  --store-identity-claim-file ./pod-a.identity.json \
  --store-identity-public-key-file ./issuer.public
```

Environment equivalents are `WAX_MCP_BOUND_POD_ID`,
`WAX_MCP_STORE_IDENTITY_CLAIM_FILE`, and
`WAX_MCP_STORE_IDENTITY_PUBLIC_KEY_FILE`.

## Boundary

Identity verification prevents a restricted query service from accepting a
foreign store and makes accepted responses attributable. It does not encrypt
the Wax payload and does not replace filesystem/process isolation. A program
that bypasses the restricted broker and directly reads a copied file can still
read its bytes. Keep reciprocal pod sandboxes and owner-only file modes as the
data-access boundary.
