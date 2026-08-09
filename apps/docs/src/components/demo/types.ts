export type ClaimStrength = "observed" | "inferred" | "unresolved";

export type DemoTab =
  | "brief"
  | "investigation-plan"
  | "web-surface"
  | "release-artifact"
  | "graph"
  | "evidence"
  | "reproduce";

export type AssessmentStatus = "verified" | "unresolved" | "not-tested";

export interface EvidenceRecord {
  readonly id: string;
  readonly collector: string;
  readonly mode: "passive" | "supplied" | "derived";
  readonly contact: string;
  readonly sourceUri: string;
  readonly capturedAt: string;
  readonly rawSha256: string;
  readonly summary: string;
}

export interface ScopeInputRecord {
  readonly id: string;
  readonly type: string;
  readonly value: string;
  readonly route: string;
  readonly contact: string;
  readonly yielded: string;
  readonly evidenceIds: readonly string[];
}

export interface AssessmentRecord {
  readonly id: string;
  readonly status: AssessmentStatus;
  readonly title: string;
  readonly detail: string;
  readonly evidenceIds: readonly string[];
}

export interface NextStepRecord {
  readonly objective: string;
  readonly action: string;
  readonly currentGap: string;
}

export interface InvestigationPolicyPreview {
  readonly maxSteps: number;
  readonly maxNetworkSteps: number;
  readonly networkPolicy: "propose" | "deny";
  readonly allowActive: boolean;
  readonly allowedCapabilities: readonly string[];
  readonly allowedProviderKinds: readonly ("collector" | "analyzer")[];
  readonly allowedRiskClasses: readonly string[];
}

export interface InvestigationWorkPreview {
  readonly capability: string | null;
  readonly title: string;
  readonly detail: string;
}

export interface CapabilityCallPreview {
  readonly order: number;
  readonly title: string;
  readonly capability: string;
  readonly provider: string;
  readonly providerKind: "collector" | "analyzer";
  readonly toolName: string;
  readonly toolVersion: string;
  readonly mode: string;
  readonly riskClass: string;
  readonly networkRequired: boolean;
  readonly approvalRequired: boolean;
  readonly contact: string;
  readonly retryPolicy: string;
  readonly command: string;
  readonly rationale: string;
  readonly limitSummary: readonly string[];
  readonly definitionSha256: string | null;
  readonly executionSha256: string | null;
}

export interface InvestigationCoordinatorPreview {
  readonly status: "deterministic-preview";
  readonly capturedExecution: false;
  readonly notice: string;
  readonly request: {
    readonly goal: string;
    readonly targetKind: string;
    readonly targetKey: string;
    readonly policy: InvestigationPolicyPreview;
  };
  readonly provenance: {
    readonly graphSha256: string | null;
    readonly coverageSha256: string | null;
    readonly ledgerDigest: string | null;
    readonly requestDigest: string | null;
    readonly planDigest: string | null;
  };
  readonly work: {
    readonly completed: readonly InvestigationWorkPreview[];
    readonly blocked: readonly InvestigationWorkPreview[];
    readonly unresolved: readonly InvestigationWorkPreview[];
  };
  readonly nextActions: readonly CapabilityCallPreview[];
  readonly remainingUnknowns: readonly string[];
  readonly generatePlanCommand: string;
}

export interface InventoryCountRecord {
  readonly label: string;
  readonly count: number;
}

export interface ClaimRecord {
  readonly id: string;
  readonly section: "web" | "release";
  readonly title: string;
  readonly strength: ClaimStrength;
  readonly detail: string;
  readonly evidenceIds: readonly string[];
}

export interface SubjectFactRecord {
  readonly id: string;
  readonly predicate: string;
  readonly value: string;
  readonly evidenceIds: readonly string[];
}

export interface GraphNodeRecord {
  readonly id: string;
  readonly label: string;
  readonly kind: string;
  readonly subjectKey: string;
  readonly identityBasis: string;
  readonly x: number;
  readonly y: number;
  readonly evidenceIds: readonly string[];
  readonly latestFacts: readonly SubjectFactRecord[];
  readonly gapAssessmentIds: readonly string[];
  readonly detail: string;
}

export interface GraphEdgeRecord {
  readonly source: string;
  readonly target: string;
  readonly predicate: string;
  readonly evidenceIds: readonly string[];
}

export interface DemoCase {
  readonly schemaVersion: "resurgam.public-demo.v1";
  readonly caseSlug: string;
  readonly title: string;
  readonly capturedAt: string;
  readonly question: string;
  readonly answer: string;
  readonly verdict: string;
  readonly decision: string;
  readonly findingContext: string;
  readonly scopedInputs: readonly ScopeInputRecord[];
  readonly assessments: readonly AssessmentRecord[];
  readonly nextSteps: readonly NextStepRecord[];
  readonly coordinatorPreview: InvestigationCoordinatorPreview;
  readonly counts: {
    readonly entities: number;
    readonly relationships: number;
    readonly observations: number;
    readonly findings: number;
  };
  readonly web: {
    readonly url: string;
    readonly status: number;
    readonly bodyBytes: number;
    readonly bodySha256: string;
    readonly addresses: readonly string[];
    readonly server: string;
    readonly tls: {
      readonly subject: string;
      readonly issuer: string;
      readonly validFrom: string;
      readonly validUntil: string;
      readonly sans: readonly string[];
      readonly sha256: string;
    };
    readonly selectedHeaders: readonly {
      readonly name: string;
      readonly value: string;
    }[];
    readonly technologies: readonly {
      readonly name: string;
      readonly category: string;
      readonly confidence: "high" | "medium";
      readonly indicators: readonly string[];
    }[];
  };
  readonly artifact: {
    readonly name: string;
    readonly version: string;
    readonly filename: string;
    readonly sourceUrl: string;
    readonly sha256: string;
    readonly size: number;
    readonly format: string;
    readonly memberOccurrences: number;
    readonly uniqueMembers: number;
    readonly duplicateOccurrences: number;
    readonly expandedBytes: number;
    readonly skippedMembers: number;
    readonly pathInventoryTotalGroups: number;
    readonly pathInventoryOmittedOccurrences: number;
    readonly pathInventory: readonly {
      readonly path: string;
      readonly files: number;
      readonly bytes: number;
    }[];
    readonly fileSignals: readonly {
      readonly label: string;
      readonly count: number;
      readonly detail: string;
    }[];
    readonly notablePaths: readonly string[];
  };
  readonly release: {
    readonly repository: string;
    readonly repositoryUrl: string;
    readonly tag: string;
    readonly releaseUrl: string;
    readonly publishedAt: string;
    readonly releaseCount: number;
    readonly pageAssetCount: number;
    readonly selectedReleaseAssetCount: number;
    readonly selectedAssetSummary: {
      readonly distributionArchiveRecords: number;
      readonly checksumSidecars: number;
      readonly publishedBytes: number;
      readonly filenameRuntimes: readonly string[];
      readonly filenamePlatforms: readonly string[];
    };
  };
  readonly graphInventory: {
    readonly entityKinds: readonly InventoryCountRecord[];
    readonly relationshipKinds: readonly InventoryCountRecord[];
  };
  readonly claims: readonly ClaimRecord[];
  readonly evidence: readonly EvidenceRecord[];
  readonly graphNodes: readonly GraphNodeRecord[];
  readonly graphEdges: readonly GraphEdgeRecord[];
  readonly commands: readonly string[];
}
