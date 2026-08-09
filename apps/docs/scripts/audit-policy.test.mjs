import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  evaluateAuditReport,
  findRiskyDocumentationImages,
} from "./audit-policy.mjs";

const allowedRoot = {
  source: 1138808,
  name: "image-size",
  dependency: "image-size",
  title: "Reviewed build-time parser advisory",
  url: "https://github.com/advisories/GHSA-w3rx-r6r6-pgpr",
  severity: "high",
  range: "<=2.0.2",
};

function reportWith(vulnerabilities) {
  return {
    auditReportVersion: 2,
    vulnerabilities,
    metadata: { vulnerabilities: { high: Object.keys(vulnerabilities).length } },
  };
}

function createDocumentationRoot() {
  const root = mkdtempSync(join(tmpdir(), "resurgam-doc-audit-"));
  for (const directory of ["docs", "src", "static", "public"]) {
    mkdirSync(join(root, directory));
  }
  return root;
}

function ftypDocument(compatibleBrands) {
  const boxSize = 16 + compatibleBrands.length * 4;
  const document = Buffer.alloc(boxSize);
  document.writeUInt32BE(boxSize, 0);
  document.write("ftyp", 4, "ascii");
  document.write("isom", 8, "ascii");
  document.writeUInt32BE(0, 12);
  for (const [index, brand] of compatibleBrands.entries()) {
    if (brand.length !== 4) {
      throw new Error(`test brand must contain four characters: ${brand}`);
    }
    document.write(brand, 16 + index * 4, "ascii");
  }
  return document;
}

describe("documentation audit policy", () => {
  it("accepts only the reviewed no-fix image-size chain", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [allowedRoot],
          fixAvailable: false,
        },
        "@docusaurus/mdx-loader": {
          severity: "high",
          isDirect: false,
          via: ["image-size"],
          fixAvailable: false,
        },
        "@docusaurus/core": {
          severity: "high",
          isDirect: true,
          via: ["@docusaurus/mdx-loader"],
          fixAvailable: false,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(true);
    expect(decision.waived).toBe(true);
  });

  it("rejects a new advisory even when it affects an allowed package name", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [
            allowedRoot,
            {
              ...allowedRoot,
              source: 9999999,
              url: "https://github.com/advisories/GHSA-unknown-new-advisory",
            },
          ],
          fixAvailable: false,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(false);
    expect(decision.errors.join("\n")).toContain("GHSA-unknown-new-advisory");
  });

  it("rejects a patchable high-severity dependency", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [allowedRoot],
          fixAvailable: false,
        },
        nanoid: {
          severity: "high",
          isDirect: false,
          via: [
            {
              dependency: "nanoid",
              severity: "high",
              url: "https://github.com/advisories/GHSA-2v37-7h3g-55p8",
            },
          ],
          fixAvailable: true,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(false);
    expect(decision.errors.join("\n")).toContain("nanoid: unapproved advisory");
  });

  it("rejects an unresolved advisory branch beside an allowed root", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [allowedRoot, "missing-chain"],
          fixAvailable: false,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(false);
    expect(decision.errors.join("\n")).toContain(
      "unresolved transitive advisory branch: missing-chain",
    );
  });

  it("accepts a dependency cycle when every branch reaches an approved advisory", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [allowedRoot],
          fixAvailable: false,
        },
        "cycle-a": {
          severity: "high",
          isDirect: true,
          via: ["cycle-b"],
          fixAvailable: false,
        },
        "cycle-b": {
          severity: "moderate",
          isDirect: false,
          via: ["cycle-a", "image-size"],
          fixAvailable: false,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(true);
    expect(decision.waived).toBe(true);
  });

  it("rejects a pure dependency cycle with no approved advisory exit", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [allowedRoot],
          fixAvailable: false,
        },
        "cycle-a": {
          severity: "high",
          isDirect: true,
          via: ["cycle-b"],
          fixAvailable: false,
        },
        "cycle-b": {
          severity: "moderate",
          isDirect: false,
          via: ["cycle-a"],
          fixAvailable: false,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(false);
    expect(decision.errors.join("\n")).toContain(
      "cycle-a: advisory branch cycle-a -> cycle-b cannot reach an approved root advisory",
    );
  });

  it("rejects a malformed branch even when another branch is allowed", () => {
    const decision = evaluateAuditReport(
      reportWith({
        "image-size": {
          severity: "high",
          isDirect: false,
          via: [allowedRoot, null],
          fixAvailable: false,
        },
      }),
      "2.0.2",
    );

    expect(decision.ok).toBe(false);
    expect(decision.errors.join("\n")).toContain(
      "image-size: invalid advisory branch image-size.via[1]",
    );
  });

  it("rejects risky image magic even when the filename looks harmless", () => {
    const root = createDocumentationRoot();
    try {
      writeFileSync(
        join(root, "docs", "harmless-name.png"),
        Buffer.from([0xff, 0x0a, 0x00, 0x00]),
      );

      expect(findRiskyDocumentationImages(root)).toEqual([
        `${join(root, "docs", "harmless-name.png")}: raw JPEG XL`,
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("allows the optional public input directory to be absent", () => {
    const root = createDocumentationRoot();
    try {
      rmSync(join(root, "public"), { recursive: true });

      expect(findRiskyDocumentationImages(root)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects a missing required documentation input directory", () => {
    const root = createDocumentationRoot();
    try {
      const docsRoot = join(root, "docs");
      rmSync(docsRoot, { recursive: true });

      expect(() => findRiskyDocumentationImages(root)).toThrow(
        `required documentation input is missing: ${docsRoot}`,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("finds a HEIF compatible brand beyond the initial 64 bytes", () => {
    const root = createDocumentationRoot();
    try {
      const harmlessBrands = Array.from({ length: 13 }, (_, index) =>
        `b${String(index).padStart(3, "0")}`,
      );
      const document = ftypDocument([...harmlessBrands, "heic"]);
      const path = join(root, "static", "late-compatible-brand.bin");
      writeFileSync(path, document);

      expect(findRiskyDocumentationImages(root)).toEqual([`${path}: HEIF`]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("refuses an ftyp box whose declared size exceeds the inspection bound", () => {
    const root = createDocumentationRoot();
    try {
      const document = Buffer.alloc(16);
      document.writeUInt32BE(64 * 1024 + 4, 0);
      document.write("ftyp", 4, "ascii");
      document.write("isom", 8, "ascii");
      const path = join(root, "public", "oversized-ftyp.bin");
      writeFileSync(path, document);

      expect(findRiskyDocumentationImages(root)).toEqual([
        `${path}: oversized ISO BMFF ftyp`,
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

});
