export type CapabilityDepth =
  | "investigation-control"
  | "public-surface"
  | "published-metadata"
  | "manifest-semantics"
  | "generic-bytes"
  | "mobile-metadata"
  | "container-metadata"
  | "native-semantics"
  | "observed-behaviour";

export interface CapabilityRoute {
  readonly id: string;
  readonly subject: string;
  readonly acceptedInput: string;
  readonly depth: CapabilityDepth;
  readonly depthLabel: string;
  readonly state: "Current" | "Partial" | "Surface only";
  readonly outputs: readonly string[];
  readonly gaps: readonly string[];
  readonly command: string;
  readonly docsPath: string;
}

/**
 * The public capability contract. Keep this deliberately narrower than the
 * set of formats Resurgam can name: a recognised container is not equivalent
 * to a semantic analyser for the software that container happens to hold.
 */
export const capabilityRoutes: readonly CapabilityRoute[] = [
  {
    id: "investigation",
    subject: "Existing investigation case",
    acceptedInput: "A local case, an optional target subject, and an analyst goal",
    depth: "investigation-control",
    depthLabel: "Plan + bounded next actions",
    state: "Partial",
    outputs: [
      "A deterministic projection of completed, partial, failed, unavailable, and currently unhandled capabilities for the scoped case or target",
      "Registry-backed next steps with provider/contact metadata and an exact plan digest; approved registered collector work can run from the CLI",
    ],
    gaps: [
      "Not yet one automatic profile/decompose/analyse/re-plan workflow; analyser, comparison, reconstruction, and model-selected execution remain outside the collector-only harness",
    ],
    command: "resurgam investigate report --case CASE",
    docsPath: "/docs/investigation",
  },
  {
    id: "website",
    subject: "Website",
    acceptedInput: "One authorised public domain",
    depth: "public-surface",
    depthLabel: "Public surface",
    state: "Current",
    outputs: [
      "Timestamped A/AAAA answers; one HTTPS-root final URL, status, selected delivery/security headers, response size/digest, and separately verified TLS-leaf facts",
      "Supported script/style/manifest/icon references, referenced origins, inline-script hashes, generator markers, and rule-based Vercel/Next.js/WordPress/Nuxt/Vite indications from the returned root HTML",
    ],
    gaps: [
      "Referenced resources are not fetched; no crawl, browser execution, bundle/source-map retrieval, route discovery, subdomain enumeration, origin discovery, login, or backend architecture claim",
    ],
    command:
      "resurgam collect domain example.org --case CASE --collector dns --collector web-surface",
    docsPath: "/docs/technical-osint",
  },
  {
    id: "certificate-history",
    subject: "Certificate history / candidate names",
    acceptedInput: "One authorised public domain",
    depth: "public-surface",
    depthLabel: "Passive log-derived candidates",
    state: "Current",
    outputs: [
      "Bounded apex and wildcard crt.sh results merged into certificate-log-entry, issuing-authority, and canonical domain records",
      "Certificate-to-name, issuer, and proper-subdomain relationships without resolving or contacting the target domain",
    ],
    gaps: [
      "Logged issuance is not current existence, reachability, ownership, deployment, or runtime use; the result can expand into many candidate names",
    ],
    command:
      "resurgam collect domain example.org --case CASE --collector certificate-transparency",
    docsPath: "/docs/technical-osint",
  },
  {
    id: "server",
    subject: "Live server",
    acceptedInput: "A public domain, or server software/configuration supplied as files",
    depth: "public-surface",
    depthLabel: "Input surfaces only",
    state: "Surface only",
    outputs: [
      "The domain route can preserve the bounded website evidence above",
      "A supplied server binary, package, archive, or configuration is analysed by its own artifact route—not by contacting the host",
    ],
    gaps: [
      "No port scan, service/version enumeration, network map, cloud/account access, database discovery, exploitation, or whole-server inspection",
    ],
    command:
      "resurgam artifact analyse ./authorised-server-binary --case CASE",
    docsPath: "/docs/capabilities",
  },
  {
    id: "frontend",
    subject: "Frontend / source tree",
    acceptedInput: "Supplied JS, JSON, text, ZIP, TAR, or gzip source bytes",
    depth: "manifest-semantics",
    depthLabel: "Manifests + generic bytes",
    state: "Partial",
    outputs: [
      "Archive-member lineage, bounded strings, and exact content identity",
      "When present: package.json/package-lock identity, declared dependency scopes, lock records, scripts, and technology signals derived from declarations",
    ],
    gaps: [
      "No JavaScript/TypeScript AST, source-map recovery, route/API extraction, dataflow, DOM/browser trace, or proof that a declared framework executed",
    ],
    command:
      "resurgam artifact analyse ./frontend-source.tgz --case CASE",
    docsPath: "/docs/artifact-analysis",
  },
  {
    id: "github",
    subject: "GitHub project",
    acceptedInput: "One public OWNER/REPOSITORY identifier",
    depth: "published-metadata",
    depthLabel: "Release metadata",
    state: "Current",
    outputs: [
      "The first bounded API page of public releases and release-asset records, including names, sizes, URLs, timestamps, and API-provided digests",
      "Repository, release, and asset entities with cited publish/asset relationships",
    ],
    gaps: [
      "No source, commit, issue, or pull-request collection; no asset download/rehash; no automatic tag-to-commit or archive provenance proof",
    ],
    command:
      "resurgam collect repository OWNER/REPO --case CASE --collector github-releases",
    docsPath: "/docs/technical-osint",
  },
  {
    id: "cve",
    subject: "CVE / GHSA",
    acceptedInput: "One already-published CVE or GHSA identifier",
    depth: "published-metadata",
    depthLabel: "Attributed record",
    state: "Current",
    outputs: [
      "The OSV record, aliases, references, and published affected-package declarations with source attribution",
      "Vulnerability, package, and URL entities with cited relationships",
    ],
    gaps: [
      "No artifact scan, presence/applicability proof, reachability, exploitability validation, exploit execution, or zero-day discovery",
    ],
    command:
      "resurgam collect cve CVE-2021-44228 --case CASE --collector osv",
    docsPath: "/docs/technical-osint",
  },
  {
    id: "npm",
    subject: "npm package",
    acceptedInput: "Supplied npm tarball/archive, package.json, or package-lock.json",
    depth: "manifest-semantics",
    depthLabel: "Declared package semantics",
    state: "Current",
    outputs: [
      "Package name/version/runtime declaration, dependency scopes and constraints, lock records, scripts, and manifest diagnostics",
      "Declared technology signals plus package, manifest, dependency, script, and lock relationships in the evidence graph",
    ],
    gaps: [
      "No install, lifecycle-script execution, registry resolution, transitive solver, source-code semantics, SBOM attestation, or package-to-CVE applicability proof",
    ],
    command: "resurgam artifact analyse ./package.tgz --case CASE",
    docsPath: "/docs/artifact-analysis",
  },
  {
    id: "python",
    subject: "Python package",
    acceptedInput: "Supplied wheel/source archive, pyproject.toml, or wheel metadata",
    depth: "manifest-semantics",
    depthLabel: "Declared package semantics",
    state: "Current",
    outputs: [
      "Project/wheel identity, Requires-Python, declared dependencies and optional groups, scripts/entry points, WHEEL control records, and parse diagnostics",
      "Declared technology signals plus package and dependency relationships with immutable analysis receipts",
    ],
    gaps: [
      "No package import or build, environment resolution, import graph, transitive dependency solver, runtime trace, or package-to-CVE applicability proof",
    ],
    command: "resurgam artifact analyse ./package.whl --case CASE",
    docsPath: "/docs/artifact-analysis",
  },
  {
    id: "sbom",
    subject: "Software bill of materials",
    acceptedInput: "Supplied CycloneDX 1.4–1.6 JSON, or package facts already in a case",
    depth: "manifest-semantics",
    depthLabel: "Interchange, not discovery",
    state: "Current",
    outputs: [
      "Deterministic CycloneDX 1.6 export of recorded package/package-version identities, dependency edges, observation links, and coverage annotations",
      "Bounded CycloneDX import whose Package URL and dependency claims remain attributed supplied assertions",
    ],
    gaps: [
      "No installed-file discovery, package-hash verification, VEX decision, complete artifact inventory, reachability, or vulnerability applicability conclusion",
    ],
    command: "resurgam sbom export --case CASE --output case.cdx.json",
    docsPath: "/docs/sbom",
  },
  {
    id: "native",
    subject: "Native executable",
    acceptedInput: "Supplied ELF, PE, or Mach-O bytes",
    depth: "native-semantics",
    depthLabel: "Native semantics",
    state: "Current",
    outputs: [
      "ELF isolated inventory: binary identity, symbols, imports, exports, and bounded strings",
      "Optional pinned Ghidra route: functions, calls, control-flow blocks, decompiled text, and p-code with graph provenance",
    ],
    gaps: [
      "The isolated inventory is proven narrowly for ELF; PE/Mach-O otherwise receive generic inventory unless Ghidra is explicitly available",
      "Decompilation is partial evidence—not original source recovery or behavioural proof",
    ],
    command:
      "resurgam artifact analyse ./program --case CASE --ghidra --ghidra-image resurgam-ghidra:12.1.2",
    docsPath: "/docs/artifact-analysis",
  },
  {
    id: "mobile",
    subject: "Mobile app",
    acceptedInput: "Supplied APK, AAB, or IPA bytes",
    depth: "mobile-metadata",
    depthLabel: "Bounded mobile metadata",
    state: "Partial",
    outputs: [
      "IPA: bounded application/extension plist declarations, URL schemes, ATS, framework/native-member and signing-material evidence, plus limited main-executable encryption-command evidence",
      "APK/AAB: opaque manifest/module evidence, DEX/native member paths and hashes/content magic, signing-container or block-marker presence, encrypted-member evidence, immutable receipts, and graph relationships",
    ],
    gaps: [
      "No Android manifest permission/component/resource decoding, DEX semantics, iOS entitlement/provisioning decoding, signature validity, Objective-C/Swift recovery, device access, runtime behaviour, or emulation",
    ],
    command: "resurgam artifact analyse ./app.apk --case CASE",
    docsPath: "/docs/artifact-analysis",
  },
  {
    id: "container",
    subject: "Container image",
    acceptedInput: "Supplied Docker-save or OCI image-layout uncompressed TAR",
    depth: "container-metadata",
    depthLabel: "Bounded image metadata",
    state: "Partial",
    outputs: [
      "Image references/digest basis, platform/created values, declared entrypoint/command with recognised secret-shaped values redacted, environment key names, workdir/user/ports/volumes, and ordered layer descriptors",
      "Immutable metadata and tool receipts plus evidence-linked container-image/container-layer lineage; OCI manifest/config blobs are integrity-checked when read",
    ],
    gaps: [
      "No layer-content verification, whiteout-aware root filesystem, installed-package inventory, native-child routing, SBOM, registry access, or runtime/container execution",
    ],
    command: "resurgam artifact analyse ./image.tar --case CASE",
    docsPath: "/docs/artifact-analysis",
  },
  {
    id: "firmware",
    subject: "Firmware / device image",
    acceptedInput: "Supplied firmware, ROM, disk-image, or extracted binary bytes",
    depth: "generic-bytes",
    depthLabel: "Generic byte inventory",
    state: "Partial",
    outputs: [
      "Exact digest, shallow header/format facts where magic is recognised, bounded strings, and immutable receipts",
      "An independently extracted native executable can use the native route",
    ],
    gaps: [
      "No partition/filesystem carving, architecture/service recovery, secret validation, hardware model, live-device access, firmware emulation, or automatic child orchestration",
    ],
    command: "resurgam artifact analyse ./firmware.bin --case CASE",
    docsPath: "/docs/capabilities",
  },
  {
    id: "cli",
    subject: "Deterministic JSON CLI",
    acceptedInput: "Authorised narrow Linux x86-64 executable plus explicit I/O schema",
    depth: "observed-behaviour",
    depthLabel: "Executed behaviour",
    state: "Current",
    outputs: [
      "Sandboxed observations, learned behavioural rules, counterexamples, generated Python, and original-versus-clone differential results",
      "Executed stdout/stderr/JSON/termination/filesystem comparisons and generated-line-to-evidence mapping",
    ],
    gaps: [
      "Standalone workflow today; case-bound reconstruction only plans eligibility",
      "Agreement covers executed probes—not unobserved behaviour, general binaries, network services, GUIs, or original source recovery",
    ],
    command:
      "resurgam reconstruct ./owned-target --schema schema.json --runs 150 --output reconstructed",
    docsPath: "/docs/reconstruction",
  },
];
