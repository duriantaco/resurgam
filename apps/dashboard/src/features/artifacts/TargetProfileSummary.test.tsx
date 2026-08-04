import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ContainerSummary, MobileSummary } from "../../api/types";
import { ContainerProfile, MobileProfile } from "./TargetProfileSummary";

describe("TargetProfileSummary", () => {
  it("separates declared container configuration from runtime observation", () => {
    const summary: ContainerSummary = {
      selected: true,
      status: "complete",
      counts: { images: 1, layers: 2, environment_keys: 2 },
      images: [
        {
          id: "image-1",
          layout: "docker-save",
          references: ["example/demo:1.0"],
          image_digest: null,
          digest_basis: "configuration-diff-ids",
          config_digest: `sha256:${"b".repeat(64)}`,
          created: "2026-08-03T00:00:00Z",
          architecture: "amd64",
          os: "linux",
          variant: null,
          platform_basis: "configuration",
          entrypoint: ["python3", "-m", "demo"],
          cmd: [],
          env_keys: ["API_TOKEN", "PATH"],
          working_dir: "/app",
          user: "65532",
          ports: ["8000/tcp"],
          volumes: ["/data"],
          layers: [
            {
              ordinal: 0,
              digest: `sha256:${"a".repeat(64)}`,
              media_type: null,
              declared_size: null,
              archive_path: "layer/layer.tar",
            },
          ],
        },
      ],
      gaps: ["rootfs-filesystem-not-projected"],
      diagnostics: [
        {
          code: "command-secret-redacted",
          location: "config.Cmd[1]",
          message: "a recognised secret-shaped command value was redacted",
        },
      ],
      limits_hit: ["max_runtime_items"],
      warnings: [],
      stop_reason: "sensitive-command-redaction",
    };

    render(<ContainerProfile summary={summary} />);

    expect(screen.getByText("example/demo:1.0")).toBeInTheDocument();
    expect(screen.getByText(/layers were not mounted or executed/i)).toBeInTheDocument();
    expect(screen.getByText(/protect the raw artifact/i)).toBeInTheDocument();
    expect(screen.getByText(/API_TOKEN PATH/)).toBeInTheDocument();
    expect(screen.getByText("/data")).toBeInTheDocument();
    expect(screen.getByText("docker-save")).toBeInTheDocument();
    expect(screen.getByText(/sensitive-command-redaction/)).toBeInTheDocument();
    expect(screen.getByText(/command secret redacted/)).toBeInTheDocument();
    expect(screen.getByText(/descriptor\/config digests are not proof/i)).toBeInTheDocument();
  });

  it("shows recovered mobile structure, security limits, and truncation", () => {
    const summary: MobileSummary = {
      selected: true,
      status: "partial",
      platform: "ios",
      packaging: "ipa",
      counts: { frameworks: 1, native_libraries: 0, dex_files: 0 },
      application: {
        bundle_id: "dev.example.demo",
        name: "Demo",
        version: "2.1.0",
        build_version: "42",
        minimum_os: "17.0",
        executable: "DemoBin",
        url_schemes: ["demo"],
        permission_keys: ["NSCameraUsageDescription"],
        ats_status: "declared",
        background_modes: [],
      },
      security: {
        signing_status: "evidence-present",
        signing_validation: "not-performed",
        main_executable_encryption: "unknown",
      },
      frameworks: ["Payload/Demo.app/Frameworks/Telemetry.framework"],
      native_libraries: [],
      dex_files: [],
      extensions: [],
      gaps: ["signing-identity-not-validated"],
      limits_hit: ["reported-path-limit"],
      skipped_records_omitted: 3,
      warnings: [],
      stop_reason: "reported-path-limit",
    };

    render(<MobileProfile summary={summary} />);

    expect(screen.getByText("dev.example.demo")).toBeInTheDocument();
    expect(screen.getByText("NSCameraUsageDescription")).toBeInTheDocument();
    expect(screen.getAllByText(/reported-path-limit/)).toHaveLength(2);
    expect(screen.getByText(/3 skipped records omitted/)).toBeInTheDocument();
    expect(screen.getByText(/No app code was launched/i)).toBeInTheDocument();
  });
});
