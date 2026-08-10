import { describe, expect, it } from "vitest";
import { capabilityRoutes } from "./capabilityRoutes";

describe("public capability contract", () => {
  it("separates every advertised subject from its accepted evidence input", () => {
    expect(capabilityRoutes.map((route) => route.subject)).toEqual([
      "Existing investigation case",
      "Website",
      "Certificate history / candidate names",
      "Live server",
      "Frontend / source tree",
      "GitHub project",
      "CVE / GHSA",
      "npm package",
      "Python package",
      "Software bill of materials",
      "Native executable",
      "Mobile app",
      "Container image",
      "Firmware / device image",
      "Deterministic JSON CLI",
    ]);
    expect(
      capabilityRoutes.every(
        (route) =>
          route.acceptedInput.length > 0 &&
          route.outputs.length > 0 &&
          route.gaps.length > 0,
      ),
    ).toBe(true);
  });

  it("advertises only the implemented npm and Python manifest evidence", () => {
    const npm = capabilityRoutes.find((route) => route.id === "npm");
    const python = capabilityRoutes.find((route) => route.id === "python");

    expect(npm?.state).toBe("Current");
    expect(npm?.outputs.join(" ")).toMatch(/dependency scopes.*lock records.*scripts/i);
    expect(npm?.gaps.join(" ")).toMatch(/no install.*cve applicability proof/i);
    expect(npm?.command).toBe(
      "resurgam artifact analyse ./package.tgz --case CASE",
    );

    expect(python?.state).toBe("Current");
    expect(python?.outputs.join(" ")).toMatch(
      /requires-python.*entry points.*control records/i,
    );
    expect(python?.gaps.join(" ")).toMatch(/no package import.*runtime trace/i);
  });

  it("shows the implemented coordination and interchange routes without overstating them", () => {
    const investigation = capabilityRoutes.find(
      (route) => route.id === "investigation",
    );
    const certificateHistory = capabilityRoutes.find(
      (route) => route.id === "certificate-history",
    );
    const sbom = capabilityRoutes.find((route) => route.id === "sbom");

    expect(investigation?.state).toBe("Partial");
    expect(investigation?.outputs.join(" ")).toMatch(/next steps.*plan digest/i);
    expect(investigation?.gaps.join(" ")).toMatch(/not yet one automatic/i);
    expect(certificateHistory?.outputs.join(" ")).toMatch(/crt\.sh.*domain/i);
    expect(certificateHistory?.gaps.join(" ")).toMatch(/issuance is not/i);
    expect(sbom?.state).toBe("Current");
    expect(sbom?.gaps.join(" ")).toMatch(/no installed-file discovery/i);
  });

  it("separates bounded mobile and container semantics from generic firmware bytes", () => {
    expect(capabilityRoutes.find((route) => route.id === "server")?.state).toBe(
      "Surface only",
    );
    const mobile = capabilityRoutes.find((route) => route.id === "mobile");
    const container = capabilityRoutes.find((route) => route.id === "container");
    const firmware = capabilityRoutes.find((route) => route.id === "firmware");

    expect(mobile?.state).toBe("Partial");
    expect(mobile?.depth).toBe("mobile-metadata");
    expect(mobile?.outputs.join(" ")).toMatch(/plist.*DEX.*signing/i);
    expect(container?.state).toBe("Partial");
    expect(container?.depth).toBe("container-metadata");
    expect(container?.outputs.join(" ")).toMatch(/entrypoint.*layer descriptors/i);
    expect(firmware?.state).toBe("Partial");
    expect(firmware?.depth).toBe("generic-bytes");
  });
});
