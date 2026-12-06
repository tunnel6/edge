# Local ML-DSA-87 CA migration

OpenYAT has **no Captain**. Every Edge owns one self-signed CA and directly signs
its TLS and device leaves. New installations use ML-DSA-87, PKCS#8 and TLS 1.3.
Use Go 1.27 or later to build Edge. Rust clients use the corresponding OpenYAT
transport/network revisions with the native aws-lc-rs provider.

Startup never replaces an existing legacy, expired or damaged CA automatically.
Leaf renewal reuses the existing CA and signing key, including renewal after
leaf expiry. A damaged leaf can be repaired without changing trust.

For an existing installation, schedule a maintenance window:

1. Back up the Edge data directory (CA/key, configuration, database and device
   identities). Stop Edge, using the same configuration/data/PID paths used to
   start it.
2. Run the explicit local command with those paths:

   ```sh
   edge --data /path/to/edge-data cert migrate \
     --config /path/to/edge.yaml \
     --pid-file /path/to/edge.pid \
     --acknowledge-repairing
   ```

3. Start the upgraded Edge. Generate fresh pairing tokens, including an Owner
   token for the administrator, and re-pair all clients. Re-export invitations /
   share packages with the new CA and valid invitation credentials.
4. Verify the new CA fingerprint through a trusted channel. Previous client
   certificates and old CA pins cannot authorize connections to the new CA.

The command checks that the configured Edge PID is stopped. It preserves Edge
ID, the database and Owner/Device data. It generates and validates all five
certificate/key files before publication, with private keys mode 0600 and secure
`.pki-backup-*` directories. An interrupted `.pki-pending` generation is completed
before the next certificate read. Backups are recovery material, never extra
trust anchors. The operator's full data backup is still required for rollback;
restore compatible old binaries and identity material together while stopped.

Owner/Device role, Edge ID and scopes remain signed certificate claims. CSR
subject/extension requests cannot elevate these privileges. The self-signed CA
has pathLen=0. Pairing discovery provides the CA with the TLS chain; normal
verification trusts only the pinned root.

The real Rust/Go pairing fixture can be run after precompiling both test binaries:

```sh
# In OpenYAT workspace
cargo test --locked -p yat-transport --test standalone_pair --no-run
# Terminal 1, in edge/
OPENYAT_INTEROP_DIR=/tmp/openyat-interop go test ./internal/server \
  -run '^TestStandaloneRustPairingInterop$' -count=1 -timeout=55s
# Terminal 2, after /tmp/openyat-interop/address has been updated
OPENYAT_INTEROP_DIR=/tmp/openyat-interop cargo test --locked -p yat-transport \
  --test standalone_pair -- --ignored --nocapture
```

This uses the actual token verifier, framed enrollment handler, signer and TLS
verifier. The Rust client generates the CSR, receives a device certificate and
reconnects with it over mTLS. Ordinary Go tests skip this external fixture;
ordinary Cargo tests visibly mark its counterpart ignored.
