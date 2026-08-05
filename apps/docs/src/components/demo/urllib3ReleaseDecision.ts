export type ReleaseCoverageStatus =
  | "complete"
  | "partial"
  | "not-applicable"
  | "unavailable";

export type ReleaseChangeStatus =
  | "changed"
  | "no-observed-change"
  | "not-compared";

export interface ReleaseArtifactRecord {
  readonly role: "Baseline" | "Candidate";
  readonly name: string;
  readonly version: string;
  readonly sha256: string;
  readonly size: number;
  readonly analysis: {
    readonly resultSha256: string;
    readonly observationId: string;
    readonly decompositionObservationId: string;
  };
}

export interface ReleaseDimensionRecord {
  readonly id: string;
  readonly label: string;
  readonly coverage: ReleaseCoverageStatus;
  readonly change: ReleaseChangeStatus;
  readonly modified: number;
  readonly methodology: {
    readonly status: "direct" | "comparable" | "not-applicable" | "not-run";
    readonly analyzers: readonly string[];
  };
  readonly explanation: string;
}

export interface ReleaseDecisionCase {
  readonly schemaVersion: "resurgam.public-release-comparison.v2";
  readonly question: string;
  readonly status: "partial";
  readonly disposition: "observed-field-delta";
  readonly dispositionLabel: string;
  readonly engineOutcome: {
    readonly summary: string;
    readonly reportSha256: string;
    readonly observationId: string;
    readonly observedChanges: number;
    readonly retainedChanges: number;
    readonly addedChanges: number;
    readonly removedChanges: number;
    readonly modifiedChanges: number;
  };
  readonly analystInterpretation: {
    readonly label: "Analyst-authored editorial interpretation";
    readonly headline: string;
    readonly summary: string;
    readonly nextAction: {
      readonly title: string;
      readonly action: string;
      readonly reason: string;
    };
  };
  readonly caveat: string;
  readonly baseline: ReleaseArtifactRecord;
  readonly candidate: ReleaseArtifactRecord;
  readonly changes: readonly {
    readonly id: string;
    readonly subject: string;
    readonly dimension: string;
    readonly before: string;
    readonly after: string;
    readonly consequence: string;
  }[];
  readonly unchangedSuppressed: {
    readonly members: number;
    readonly dependencyDeclarations: number;
  };
  readonly dimensions: readonly ReleaseDimensionRecord[];
  readonly verification: null;
}

export function releaseSuppressionMetric(
  suppressed: ReleaseDecisionCase["unchangedSuppressed"],
): { readonly value: string; readonly label: string } {
  const { members, dependencyDeclarations } = suppressed;
  return {
    value: String(members + dependencyDeclarations),
    label: `unchanged records suppressed (${members} shipped members + ${dependencyDeclarations} dependency declarations)`,
  };
}

const shippedMemberChanges = [
  [
    "urllib3/_base_connection.py",
    "4f57301f7461cecac187a073dc03865436e846c13bbde8a3a993d75d04d1d918",
    5_568,
    "1f37121077b1803ad152beb48cd9e20762908ddc3ded279d0f996e45f1ed0978",
    5_580,
  ],
  [
    "urllib3/_collections.py",
    "52f57b52ab464d229dbf0f0dfcbc56b848a464b9b9801d7315f4d9607f4a8409",
    17_595,
    "68e566da62a296fbaf4f579f006b6403ba62eb90b5342dc725fa45c6f6014bc0",
    17_522,
  ],
  [
    "urllib3/_version.py",
    "bca13ca2bd269aa82c16955bec5626b3e9cd39508f3c01227e0c55ad368f072c",
    704,
    "fa032b2a1b0f88e8f45f351ecd515ae7d7754ba4204222a0413e601a0c8cf3ec",
    520,
  ],
  [
    "urllib3/connection.py",
    "d5947682a7c5748cd36085301742b99dfb60dba84ba94e67af5c874dd29bed60",
    42_800,
    "668b37ab12835bdf8643a695a9f050551339b280742231f163fc575a925a1532",
    42_786,
  ],
  [
    "urllib3/connectionpool.py",
    "64486e76c6bc048b9b0f63345e8c4106c8f16ec5f0320512707ee843d8be8f56",
    43_371,
    "b0616775d5d8c25c7b282e0908fd602af74d18b34af984c22437460021a3dd8f",
    44_164,
  ],
  [
    "urllib3/contrib/emscripten/response.py",
    "ee854f10d6191eecc4191b46e341e89e91f9b402181ec19c1cf6c9b7667453e6",
    9_507,
    "083a58d0616896e47723110290cda01f9b837d80ccd042f5156afb07beb0b603",
    9_719,
  ],
  [
    "urllib3/contrib/pyopenssl.py",
    "e1ac138dae28ddb7931931a6996a3fdeb068120ce37bde50e1b816cf88a24b1f",
    19_724,
    "5d963e433c93eecf1de37aa2b00e28f9e49960178890fc8131986d8f69242d9b",
    19_734,
  ],
  [
    "urllib3/contrib/socks.py",
    "781d9e59fbbc5b3d5f9feaafaffa84fdd64071e724d8d72fed7435e4396f55b5",
    7_547,
    "ad2ba495f85ae3ebeda3ef2a48b8523e67f996644f218baa740c4a7bd6e0d910",
    7_639,
  ],
  [
    "urllib3/exceptions.py",
    "79e43bee726317dedb3fa4af08ae209b1e81a5064a53cca3bccf80203c19757f",
    9_952,
    "8503c7a2aa38cb0e3a7ac3525647225505d5520031580825b21e8c6f242d6be4",
    9_945,
  ],
  [
    "urllib3/fields.py",
    "1427fb5142d291fd7472e4d15164d0112cf1825d564fc7b6682cb791fc998a7b",
    10_829,
    "6862c5015669554f856c996596f7b8021834fa91fd659050d88cfb95fa648e43",
    10_801,
  ],
  [
    "urllib3/poolmanager.py",
    "3583f9be429f69d19d75a05a71493acfabbcad33fdc200851868d5b5fd6691c7",
    23_811,
    "734ae1d2b7140b5b79b431ae51e188800ce512b6ac3cec16c0b881ebb957f293",
    23_895,
  ],
  [
    "urllib3/response.py",
    "d950ed1fd2ab60d40b51b0d81d9dc6830cc7dc96698649ff268aad07ba3392dd",
    52_931,
    "f525f806491da0b82cc759deea1a6dfb93e772b9c3ccfcdea82d4369285273e3",
    53_219,
  ],
  [
    "urllib3/util/retry.py",
    "58e7081d56b129ff9d55bf3d9546e9bdca5e33bacd605fefb0ab0238ac35d19f",
    19_235,
    "d989d25fefc579c312843eb5331e6cebc274fdbb541d9aeb73f064155452d4fe",
    19_577,
  ],
  [
    "urllib3/util/ssl_.py",
    "63d44d9160887a10f1211bf21671d48e23253e8966dfaf0660cc9ad9874339a8",
    19_929,
    "3aa7b7ac88545377b7195819a1bda1c6647c43464386b84448f94f3ff18b6954",
    17_742,
  ],
  [
    "urllib3/util/ssl_match_hostname.py",
    "0e2ec353bce892896d6a94ff1744a3db57df631c1a4bf704e5aa4eb70b9e7b20",
    5_845,
    "16de38289cd3cc632629f7ff6573fdd658b65785a19af132d7a3ca05cbf8bd99",
    5_479,
  ],
  [
    "urllib3-<version>.dist-info/METADATA",
    "e91390cc9af49b019738f1d739b5cd925130c32e9d3e6acc0863c21c5d9882ef",
    6_901,
    "66147856d30bbb6bed01c6ce3326d0f48d84ed5f286ac177633a1486b82eace5",
    6_852,
  ],
  [
    "urllib3-<version>.dist-info/RECORD",
    "e3275f26124409e06313e0611ca50df745ea5edf12fcd908ee5b15e5d3e200b0",
    3_450,
    "4100397eb65d69ffbfcabfe99373cb59ab2b7c0261abf9a5bdfb2f263baef787",
    3_450,
  ],
  [
    "urllib3-<version>.dist-info/WHEEL",
    "58b82a17209f9bf2804afe161f2632d0fde933f9bb2792fd936b2474a2e2ac2f",
    87,
    "41c708c5adba6e097513ab8ccb9f1d7865a2fb469e22491a9e01dcc64da459fc",
    87,
  ],
] as const;

export const urllib3ReleaseDecision: ReleaseDecisionCase = {
  schemaVersion: "resurgam.public-release-comparison.v2",
  question: "What changed in the shipped urllib3 wheel?",
  status: "partial",
  disposition: "observed-field-delta",
  dispositionLabel: "Observed scoped field delta",
  engineOutcome: {
    summary:
      "Across the compared scope, Resurgam recorded 21 modified fields: two artifact-envelope/identity fields, 18 exact shipped members, and the package declaration from urllib3 2.6.3 / Python >=3.9 to urllib3 2.7.0 / Python >=3.10.",
    reportSha256: "3551840f1dc3a408c79310e1898489a860391bdbdcec5dae748d38efddf5ada8",
    observationId:
      "observation_583a1af01cba6fd2ac4d1058ef4cd8cc2d3957019dcfe8b2730a433383a2e01b",
    observedChanges: 21,
    retainedChanges: 21,
    addedChanges: 0,
    removedChanges: 0,
    modifiedChanges: 21,
  },
  analystInterpretation: {
    label: "Analyst-authored editorial interpretation",
    headline: "Candidate needs a Python-runtime compatibility check.",
    summary:
      "An analyst reading the declared-runtime delta would treat it as approval-relevant when Python 3.9 remains inside the consumer's supported runtime policy.",
    nextAction: {
      title: "Check the supported Python runtime matrix",
      action:
        "If Python 3.9 is still supported, hold the candidate. If consumers are already on Python 3.10+, run the normal test corpus across that supported matrix before approval.",
      reason:
        "This editorial recommendation uses the engine's static evidence to select one compatibility check; the comparison engine did not adjudicate the runtime policy or runtime behaviour.",
    },
  },
  caveat:
    "The question is review context, not an automatically adjudicated policy. This scoped comparison does not establish vulnerability applicability, reachability, safety, or behavioural equivalence.",
  baseline: {
    role: "Baseline",
    name: "urllib3",
    version: "2.6.3",
    sha256: "bf272323e553dfb2e87d9bfd225ca7b0f467b919d7bbd355436d3fd37cb0acd4",
    size: 131_584,
    analysis: {
      resultSha256: "1c5a7a34057233146f59c38f82597734d124751f2cc70f654bff6683ac4b64bf",
      observationId:
        "observation_69c7f056640176ef9f6515029a5d3d7e372f2910144155052f70dc35d4644848",
      decompositionObservationId:
        "observation_dacf49c6519b7dd5432de071c1b3c346fd439b5dd4b756f66688a5548269576b",
    },
  },
  candidate: {
    role: "Candidate",
    name: "urllib3",
    version: "2.7.0",
    sha256: "9fb4c81ebbb1ce9531cce37674bbc6f1360472bc18ca9a553ede278ef7276897",
    size: 131_087,
    analysis: {
      resultSha256: "e1b7c6e5f52bd7e8a73f2538c956469eefff21c4b4977a205d2ce187fc52c8dc",
      observationId:
        "observation_e61c4e6042c72c75bde1ca68359d700acb1b3e61434657ab94cb402e6a4bda8a",
      decompositionObservationId:
        "observation_22063b3bbe9e67e28638456de426dff16e07728d9631d71a632fd5202aa1a0f5",
    },
  },
  changes: [
    {
      id: "artifact-content-sha256",
      subject: "Artifact content SHA-256",
      dimension: "Artifact identity",
      before: "bf272323e553…0acd4",
      after: "9fb4c81ebbb1…6897",
      consequence:
        "The baseline and candidate are provably different byte streams. The exact full digests remain pinned above; this identity delta alone does not explain what changed inside the wheels.",
    },
    {
      id: "artifact-size",
      subject: "Artifact size",
      dimension: "Artifact envelope",
      before: "131,584 bytes",
      after: "131,087 bytes",
      consequence:
        "The exact candidate wheel is 497 bytes smaller. Size is envelope metadata and an observed difference, not an identity, quality, or safety verdict.",
    },
    ...shippedMemberChanges.map(
      ([subject, beforeHash, beforeSize, afterHash, afterSize], index) => ({
        id: `shipped-member-${String(index + 1).padStart(2, "0")}`,
        subject,
        dimension: "Shipped file content",
        before: `sha256:${beforeHash} · ${beforeSize.toLocaleString("en-US")} bytes`,
        after: `sha256:${afterHash} · ${afterSize.toLocaleString("en-US")} bytes`,
        consequence:
          "The exact unpacked member bytes changed. This hash/size delta does not explain the source edit, reachability, risk, or runtime effect.",
      }),
    ),
    {
      id: "declared-package",
      subject: "Declared package",
      dimension: "Declared composition",
      before: "urllib3 2.6.3 · Python >=3.9",
      after: "urllib3 2.7.0 · Python >=3.10",
      consequence:
        "The candidate metadata no longer declares Python 3.9 support. This observed fact does not evaluate any consumer runtime policy.",
    },
  ],
  unchangedSuppressed: {
    members: 24,
    dependencyDeclarations: 5,
  },
  dimensions: [
    {
      id: "artifact",
      label: "Artifact identity and envelope",
      coverage: "complete",
      change: "changed",
      modified: 2,
      methodology: { status: "direct", analyzers: [] },
      explanation: "The exact digest anchors each wheel; format, architecture, and size were compared as envelope metadata.",
    },
    {
      id: "shipped-files",
      label: "Shipped archive members",
      coverage: "complete",
      change: "changed",
      modified: 18,
      methodology: {
        status: "comparable",
        analyzers: ["archive.structure@1"],
      },
      explanation: "Both complete depth-one receipts contained 42 regular members under identical limits. Exact member hashes and sizes produced 18 modifications, zero additions, and zero removals; duplicate paths would be compared as multisets.",
    },
    {
      id: "composition",
      label: "Declared composition",
      coverage: "complete",
      change: "changed",
      modified: 1,
      methodology: {
        status: "comparable",
        analyzers: ["resurgam.ecosystem-manifest@1"],
      },
      explanation: "Supported wheel metadata and five dependency declarations were compared with matching tool, configuration, capability, and limit fingerprints.",
    },
    {
      id: "static",
      label: "Static binary inventory",
      coverage: "partial",
      change: "no-observed-change",
      modified: 0,
      methodology: { status: "comparable", analyzers: ["resurgam.static@1"] },
      explanation: "The static methods were comparable, but native symbol recovery was unavailable for these Python wheels. Member hashes establish byte differences, not Python semantics or code equivalence.",
    },
    {
      id: "container",
      label: "Container metadata",
      coverage: "not-applicable",
      change: "not-compared",
      modified: 0,
      methodology: { status: "not-applicable", analyzers: [] },
      explanation: "Neither supplied artifact is a supported container image.",
    },
    {
      id: "mobile",
      label: "Mobile metadata",
      coverage: "not-applicable",
      change: "not-compared",
      modified: 0,
      methodology: { status: "not-applicable", analyzers: [] },
      explanation: "Neither supplied artifact is a supported mobile package.",
    },
    {
      id: "vulnerability-applicability",
      label: "Vulnerability applicability",
      coverage: "unavailable",
      change: "not-compared",
      modified: 0,
      methodology: { status: "not-run", analyzers: [] },
      explanation: "No exact component/version-to-advisory applicability decision was run.",
    },
    {
      id: "reachability",
      label: "Code reachability",
      coverage: "unavailable",
      change: "not-compared",
      modified: 0,
      methodology: { status: "not-run", analyzers: [] },
      explanation: "No call, import, or data-flow result established reachability.",
    },
    {
      id: "behavior",
      label: "Runtime behaviour",
      coverage: "unavailable",
      change: "not-compared",
      modified: 0,
      methodology: { status: "not-run", analyzers: [] },
      explanation: "No baseline-versus-candidate execution corpus was run. These wheel records are not directly runnable verification targets; an owned entry point or target-specific harness is required.",
    },
  ],
  verification: null,
};
