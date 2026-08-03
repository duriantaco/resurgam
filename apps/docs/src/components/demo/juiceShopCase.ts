import type { DemoCase } from "./types";

const DNS_EVIDENCE =
  "observation_f64499f9ad459615c49f7bbb84cfe7fafcb0208a1d4378e88b1f2f7663d42b4f";
const WEB_EVIDENCE =
  "observation_df544ede32fe4bcfc73e95cf2d8155f1c0e2979986413c2cfa9dc80a0486ee45";
const RELEASE_EVIDENCE =
  "observation_40af6603d0b4156bd58d6fc0b7d60ba1a09f835e4cec16f28513c415388828c0";
const ARTIFACT_EVIDENCE =
  "observation_1a6752a7ef2bd04de769ec320123b3bb168f5b57136bddd30a7bf2dcde5761c2";
const DECOMPOSITION_EVIDENCE =
  "observation_195bd96f388c2db6eb11d2192a69a8d00d0ee33cc6b9e502fec5f1e9b2bf381f";

export const juiceShopCase: DemoCase = {
  schemaVersion: "resurgam.public-demo.v1",
  caseSlug: "juice-shop-public",
  title: "OWASP Juice Shop public software surface",
  target: "juice-shop.github.io",
  capturedAt: "2026-08-03T13:45:20Z",
  question:
    "What can public delivery evidence and a GitHub-generated archive for an official tag establish about OWASP Juice Shop?",
  answer:
    "The capture records a timestamped documentation-root HTTP 200 observation with a `server: GitHub.com` header, a large public release history, and source-archive bytes pinned to one digest. It emitted no technology inference and no vulnerability finding, and it does not prove that the docs site and repository share ownership or bind the tag archive to one exact commit.",
  findingContext:
    "OWASP describes Juice Shop as intentionally insecure. That is external project attribution: Resurgam emitted zero findings in this case and did not discover or validate a vulnerability.",
  counts: {
    entities: 3_066,
    relationships: 3_096,
    observations: 5,
    findings: 0,
  },
  web: {
    url: "https://juice-shop.github.io/",
    status: 200,
    bodyBytes: 16_149,
    bodySha256:
      "4349bc4b78b66cedc80465022f3ebd1fd39e4cbcdb021afa9aeb0a347f958db4",
    addresses: [
      "185.199.108.153",
      "185.199.109.153",
      "185.199.110.153",
      "185.199.111.153",
    ],
    server: "GitHub.com",
    tls: {
      subject: "commonName=*.github.io",
      issuer: "US / Let's Encrypt / YR2",
      validFrom: "2026-06-04T23:26:07Z",
      validUntil: "2026-09-02T23:26:06Z",
      sans: [
        "*.github.com",
        "*.github.io",
        "*.githubusercontent.com",
        "github.com",
        "github.io",
        "githubusercontent.com",
      ],
      sha256:
        "32491b26bfaf7bfb556029ef32299ac4374db34d09eecd4ffd01f21b2c5a8567",
    },
    selectedHeaders: [
      { name: "cache-control", value: "max-age=600" },
      { name: "content-length", value: "16149" },
      { name: "content-type", value: "text/html; charset=utf-8" },
      { name: "server", value: "GitHub.com" },
      {
        name: "strict-transport-security",
        value: "max-age=31556952",
      },
    ],
    technologies: [],
  },
  artifact: {
    name: "juice-shop",
    version: "20.1.1",
    filename: "juice-shop-v20.1.1-source.tar.gz",
    sourceUrl:
      "https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz",
    sha256:
      "4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
    size: 17_315_630,
    format: "gzip/tar source archive",
    memberOccurrences: 1_274,
    uniqueMembers: 1_241,
    duplicateOccurrences: 33,
    expandedBytes: 28_534_420,
    skippedMembers: 0,
  },
  release: {
    repository: "juice-shop/juice-shop",
    repositoryUrl: "https://github.com/juice-shop/juice-shop",
    tag: "v20.1.1",
    releaseUrl: "https://github.com/juice-shop/juice-shop/releases/tag/v20.1.1",
    publishedAt: "2026-06-23T23:08:27Z",
    releaseCount: 100,
    pageAssetCount: 1_715,
    selectedReleaseAssetCount: 18,
  },
  claims: [
    {
      id: "claim-web-response",
      section: "web",
      title: "The documentation root returned HTTP 200 at capture time",
      strength: "observed",
      detail:
        "The bounded capture retained the timestamped status, body digest and size, selected headers, and verified TLS certificate facts without retaining the body or fetching linked resources.",
      evidenceIds: [WEB_EVIDENCE],
    },
    {
      id: "claim-dns",
      section: "web",
      title: "juice-shop.github.io resolved to four public IPv4 addresses",
      strength: "observed",
      detail:
        "The system resolver returned four public IPv4 addresses at capture time. DNS is volatile, so this is a timestamped observation rather than permanent ownership proof.",
      evidenceIds: [DNS_EVIDENCE],
    },
    {
      id: "claim-no-technology",
      section: "web",
      title: "No technology inference was emitted",
      strength: "observed",
      detail:
        "Zero technology signals met the collector's detection rules in this response. That means no inference was produced; it does not prove that the site uses no framework or platform.",
      evidenceIds: [WEB_EVIDENCE],
    },
    {
      id: "claim-site-repository",
      section: "web",
      title: "Documentation-site to repository provenance remains unproven",
      strength: "unresolved",
      detail:
        "The domain capture and GitHub release capture are independent observations. Familiar naming and OWASP project context do not create an evidence-backed ownership or deployment edge between them.",
      evidenceIds: [WEB_EVIDENCE, RELEASE_EVIDENCE],
    },
    {
      id: "claim-release",
      section: "release",
      title: "The repository exposes a substantial public release history",
      strength: "observed",
      detail:
        "The first bounded GitHub API page returned 100 releases and 1,715 assets. The selected v20.1.1 release was published on 2026-06-23 with 18 attached assets.",
      evidenceIds: [RELEASE_EVIDENCE],
    },
    {
      id: "claim-source-archive",
      section: "release",
      title: "The captured source archive is identified by digest",
      strength: "observed",
      detail:
        "The captured v20.1.1 tag archive hashed to the recorded SHA-256 and decomposed into 1,274 member occurrences with no skipped entries. A fresh GitHub-generated archive must be rejected if it does not match.",
      evidenceIds: [ARTIFACT_EVIDENCE, DECOMPOSITION_EVIDENCE],
    },
    {
      id: "claim-tag-commit",
      section: "release",
      title: "Exact tag-archive to commit provenance remains unproven",
      strength: "unresolved",
      detail:
        "The archive URL names v20.1.1, but this evidence set does not retain a tag-object or commit digest that cryptographically binds the supplied bytes to one exact Git commit.",
      evidenceIds: [RELEASE_EVIDENCE, ARTIFACT_EVIDENCE],
    },
  ],
  evidence: [
    {
      id: DNS_EVIDENCE,
      collector: "dns.system-resolver",
      mode: "passive",
      sourceUri: "dns://juice-shop.github.io",
      capturedAt: "2026-08-03T13:45:14Z",
      rawSha256:
        "5a142c1ff42e2953b14e84b0df000e1090638ce9cd08eb8b267d64dce9ba3d94",
      summary: "Four globally routable IPv4 answers were retained.",
    },
    {
      id: WEB_EVIDENCE,
      collector: "web-surface",
      mode: "passive",
      sourceUri: "https://juice-shop.github.io/",
      capturedAt: "2026-08-03T13:45:14Z",
      rawSha256:
        "818b5cb0d9a077b06c66eec1ab6101c304d69b16ee2e123ef5d049cb8c265eee",
      summary:
        "The explicit HTTPS-root fetch retained timestamped status, selected headers, TLS facts, body size, and body digest. It emitted zero technology signals and retained no response body.",
    },
    {
      id: RELEASE_EVIDENCE,
      collector: "release.github",
      mode: "passive",
      sourceUri:
        "https://api.github.com/repos/juice-shop/juice-shop/releases?per_page=100",
      capturedAt: "2026-08-03T13:45:16Z",
      rawSha256:
        "391337b9e1f878abab731a8ce1f52151ae4f1d41d135f3b3772a499b7105db4e",
      summary:
        "The first bounded GitHub API page contained 100 releases and 1,715 assets; v20.1.1 had 18 attached assets.",
    },
    {
      id: ARTIFACT_EVIDENCE,
      collector: "artifact.supplied",
      mode: "supplied",
      sourceUri:
        "https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz",
      capturedAt: "2026-08-03T13:45:17Z",
      rawSha256:
        "4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
      summary:
        "The 17,315,630-byte supplied v20.1.1 source archive is stored by content digest and identified as a gzip-compressed tar archive.",
    },
    {
      id: DECOMPOSITION_EVIDENCE,
      collector: "analysis.archive-decomposition",
      mode: "derived",
      sourceUri:
        "sha256:4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911",
      capturedAt: "2026-08-03T13:45:20Z",
      rawSha256:
        "ef4ba26b5f5a2362c8677e15783fdb12f236553c86f48b3b646eb9eef821861c",
      summary:
        "Complete bounded decomposition emitted 1,274 member occurrences, 1,241 unique child digests, 33 duplicate occurrences, and no skipped members.",
    },
  ],
  graphNodes: [
    {
      id: "domain",
      label: "juice-shop.github.io",
      kind: "domain",
      x: 92,
      y: 88,
      evidenceIds: [DNS_EVIDENCE, WEB_EVIDENCE],
      detail: "The public domain seed for DNS and one bounded HTTPS capture.",
    },
    {
      id: "ip-set",
      label: "4 public addresses",
      kind: "ip-set",
      x: 322,
      y: 36,
      evidenceIds: [DNS_EVIDENCE],
      detail:
        "185.199.108.153 through 185.199.111.153 were observed at capture time.",
    },
    {
      id: "web",
      label: "Documentation HTTPS",
      kind: "web-service",
      x: 322,
      y: 126,
      evidenceIds: [WEB_EVIDENCE],
      detail:
        "One HTTP 200 response with bounded public delivery evidence and zero technology inferences.",
    },
    {
      id: "certificate",
      label: "TLS certificate",
      kind: "tls-certificate",
      x: 556,
      y: 72,
      evidenceIds: [WEB_EVIDENCE],
      detail:
        "The verified *.github.io leaf certificate presented by the public HTTPS service.",
    },
    {
      id: "repository",
      label: "juice-shop/juice-shop",
      kind: "repository",
      x: 92,
      y: 274,
      evidenceIds: [RELEASE_EVIDENCE],
      detail:
        "The separately collected public GitHub repository seed; no edge links it to the documentation domain.",
    },
    {
      id: "release",
      label: "v20.1.1",
      kind: "release",
      x: 322,
      y: 274,
      evidenceIds: [RELEASE_EVIDENCE],
      detail: "One of 100 public releases returned by the bounded API request.",
    },
    {
      id: "source-archive",
      label: "Source archive",
      kind: "artifact",
      x: 556,
      y: 274,
      evidenceIds: [ARTIFACT_EVIDENCE, DECOMPOSITION_EVIDENCE],
      detail:
        "Separately supplied v20.1.1 source bytes; no graph edge binds them to one exact commit.",
    },
  ],
  graphEdges: [
    {
      source: "domain",
      target: "ip-set",
      predicate: "resolves-to",
      evidenceIds: [DNS_EVIDENCE],
    },
    {
      source: "domain",
      target: "web",
      predicate: "exposes",
      evidenceIds: [WEB_EVIDENCE],
    },
    {
      source: "web",
      target: "certificate",
      predicate: "presents-certificate",
      evidenceIds: [WEB_EVIDENCE],
    },
    {
      source: "repository",
      target: "release",
      predicate: "publishes",
      evidenceIds: [RELEASE_EVIDENCE],
    },
  ],
  commands: [
    "resurgam case create juice-shop-public",
    "resurgam collect domain juice-shop.github.io --case juice-shop-public --collector dns --collector web-surface",
    "resurgam collect repository juice-shop/juice-shop --case juice-shop-public --collector github-releases",
    "curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 30 --max-filesize 20971520 --output juice-shop-v20.1.1-source.tar.gz 'https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz'",
    "printf '%s  %s\\n' '4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911' 'juice-shop-v20.1.1-source.tar.gz' | shasum -a 256 -c -",
    "resurgam artifact add juice-shop-v20.1.1-source.tar.gz --source-uri 'https://github.com/juice-shop/juice-shop/archive/refs/tags/v20.1.1.tar.gz' --case juice-shop-public",
    "resurgam artifact decompose 4fea62157f767b362e50a765b1ec2a54c6f2324236a3ee257bb4de3e2ad73911 --case juice-shop-public --max-depth 1",
    "resurgam dashboard --case juice-shop-public",
  ],
};
