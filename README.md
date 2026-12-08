# Cardputer Zero app catalogue

Hydro Workshop curates this feed for Cardputer Zero on Fedora AArch64. Review one
JSON file per app in [apps](apps/). The device fetches a single signed index at
[v1/index.json](https://hydro-workshop.github.io/cardputer-zero-catalogue/v1/index.json)
once Pages is enabled. Each package lives in its own app repository's public
GitHub Releases. The production source currently has zero entries.

[Store and release package contract](CONTRACT.md) defines the wire format,
compatibility checks and install boundary. The official allowlist includes Files, Terminal and Store. Add a listing only
once the Shell can launch and install that ID and its verified release is public.

## Check and build

Python 3.11+ and the libsodium runtime are sufficient. The standard library
handles parsing, tar, HTTPS and publication files. Python loads the system
libsodium for Ed25519. On Fedora the runtime package is `libsodium`.

    python3 catalogue.py check
    python3 -m unittest discover -s tests -v
    python3 catalogue.py build --revision 1 \
      --issued 2026-12-02T00:00:00Z --expires 2026-12-05T00:00:00Z

`build` produces an unsigned payload with fixed bytes for identical source and
arguments. The example timestamps serve reproducibility. CI checks source
structure and exercises fixture signatures and packages through local HTTP.

## Publish a reviewed revision

1. Release each app in its own Hydro Workshop repository. Build the executable
   and canonical manifest with the Shell app tooling, sign the manifest using
   the existing app release process, and package the exact members listed in
   the [contract](CONTRACT.md). Publish the asset at its versioned URL. Keep
   released tags and assets immutable. Replace a faulty binary with a new app
   version so old URLs continue to identify specific bytes.
2. Add or update the matching `apps/<id>.json`. Review the owning repo,
   version, target, protocol, asset filename, byte count and digest. Obtain
   the Shell release public key from the trusted Shell pin and check its
   fingerprint. Pass its 32-byte Ed25519 public key to
   `python3 catalogue.py check --release-public "$app_release_public"` to
   fetch the public assets and verify their bytes, ELF identity and app manifest
   signatures against that pin. If the trusted pin is supplied as an Ed25519
   PEM public key, convert it to DER and compare the complete DER SHA-256
   against the Shell's trusted fingerprint. On a match, take the final 32
   bytes of the 44-byte DER public key.

       openssl pkey -pubin -in "$trusted_shell_pem" -outform DER -out "$shell_public_der"
       sha256sum "$shell_public_der"
       test "$(wc -c < "$shell_public_der")" -eq 44
       tail -c 32 "$shell_public_der" > "$app_release_public"

   Merge the reviewed source after CI passes.
3. Sign from the exact reviewed commit, with a single release operator
   serializing revision assignment. Keep the last assigned revision and its
   payload SHA-256 in the release record, including any signed candidate
   that was staged or shared. Set `last` to that revision, or zero before
   the first signing. Assign `revision=$((last + 1))`. The operator checks
   the current Pages branch head and prior release record before signing.
   Choose a current UTC issue time and a short expiry, up to seven days. Plan
   renewal before the expiry even when the entries stay the same. The
   catalogue private seed is a 32-byte file owned by the signer with mode
   `0600`, provisioned outside every checkout by the authorized release
   operator. Store pins separately and distribute the catalogue public pin
   through the trusted Store installation path. These variables refer to
   paths supplied by the release operator. Derive the raw public pin from
   the provisioned seed on the signing host if needed.

       python3 -c 'from pathlib import Path; import ed25519, sys; from catalogue import seed_from; sys.stdout.buffer.write(ed25519.keypair(seed_from(Path(sys.argv[1])))[0])' "$catalogue_seed" > "$catalogue_public"

       mkdir -p "$stage/v1"
       touch "$stage/.nojekyll"
       issued="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
       expires="$(date -u -d '+3 days' +%Y-%m-%dT%H:%M:%SZ)"
       python3 catalogue.py sign --revision "$revision" --after-revision "$last" \
         --issued "$issued" --expires "$expires" --seed "$catalogue_seed" \
         --release-public "$app_release_public" --output "$stage/v1/index.json"
       python3 catalogue.py verify "$stage/v1/index.json" --public "$catalogue_public" \
         --floor "$revision"
       sha256sum "$stage/v1/index.json"

   Omit `--release-public` when signing an empty catalogue. Signing a nonempty
   one fetches and validates every release asset again before writing. Record
   the reviewed source commit, signed revision, payload hash and envelope hash.
4. Enable GitHub Pages once for the catalogue repository, with **Deploy from
   a branch**, branch `pages`, folder root. Prepare the publishing checkout
   from the remote. For the initial branch, clone with `git clone --no-checkout`
   and use `git switch --orphan pages` inside that clone. For subsequent
   publishes, check out the current remote `pages` branch and fast-forward
   before committing. In that checkout, copy in just the static files:

       mkdir -p "$publish/v1"
       cp "$stage/.nojekyll" "$publish/.nojekyll"
       cp "$stage/v1/index.json" "$publish/v1/index.json"
       git -C "$publish" add .nojekyll v1/index.json
       git -C "$publish" commit -m "Publish catalogue revision $revision"
       git -C "$publish" push origin HEAD:refs/heads/pages

   The index and its signature travel in one file and in one deploy commit.
   A client can receive a complete old or new index while Pages propagates.
   Use normal fast-forward pushes and publish corrections with a fresh
   revision. Avoid recycling a revision even if Pages never finished deploying.
5. Wait for the Pages deployment, then fetch the public endpoint over HTTPS
   as a guest. Run `verify` on that response with the pinned public key and
   expected revision floor, and compare its envelope SHA-256 to the release
   record. If propagation serves an older revision, recheck until the expected
   bytes are visible. The device needs public HTTPS access and the pin.

GitHub Pages and production trust provisioning require a separate authorized
launch. The staging layout is also directly servable with any static server.

The local CI configuration is available as `ci/github-actions-check.example.yml`. Run the tests above before publishing.

### Stable catalogue domain

Current Store versions use https://cpzstore.zerv.top/v1/index.json. The read-only Cloudflare Worker in `ops/cpzstore-worker.js` forwards only this path to GitHub Pages without modifying the signed bytes. The old address continues to serve clients while they update. The signed feed identifier and trust keys stay unchanged.
