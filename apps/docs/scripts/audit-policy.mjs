import { spawnSync } from "node:child_process";
import {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const APP_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const INPUT_ROOTS = ["docs", "src", "static", "public"];
const OPTIONAL_INPUT_ROOTS = new Set(["public"]);
const ALLOWED_ADVISORY_URLS = new Set([
  "https://github.com/advisories/GHSA-w3rx-r6r6-pgpr",
  "https://github.com/advisories/GHSA-5p2g-fcmc-qvqq",
]);
const SEVERE = new Set(["high", "critical"]);
const HEIF_BRANDS = new Set([
  "heic",
  "heix",
  "hevc",
  "hevx",
  "heim",
  "heis",
  "mif1",
  "msf1",
]);
const INITIAL_IMAGE_BYTES = 24;
const MAX_FTYP_BOX_BYTES = 64 * 1024;

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isApprovedAdvisory(advisory) {
  return (
    advisory.dependency === "image-size" &&
    advisory.severity === "high" &&
    typeof advisory.url === "string" &&
    ALLOWED_ADVISORY_URLS.has(advisory.url)
  );
}

function rootAdvisories(startName, vulnerabilities) {
  const visited = new Set();
  const pending = [startName];
  const rootsByNode = new Map();
  const edges = [];
  const errors = [];

  while (pending.length > 0) {
    const name = pending.pop();
    if (visited.has(name)) {
      continue;
    }
    visited.add(name);

    const vulnerability = vulnerabilities[name];
    if (!isRecord(vulnerability) || !Array.isArray(vulnerability.via)) {
      errors.push(`unresolved transitive advisory branch: ${name}`);
      continue;
    }

    const directRoots = [];
    rootsByNode.set(name, directRoots);
    for (const [index, entry] of vulnerability.via.entries()) {
      if (typeof entry === "string") {
        edges.push({ source: name, target: entry });
        pending.push(entry);
      } else if (isRecord(entry)) {
        directRoots.push(entry);
      } else {
        errors.push(`invalid advisory branch ${name}.via[${index}]`);
      }
    }
  }

  const reachesApprovedAdvisory = new Set();
  for (const [name, roots] of rootsByNode.entries()) {
    if (roots.some(isApprovedAdvisory)) {
      reachesApprovedAdvisory.add(name);
    }
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const edge of edges) {
      if (
        !reachesApprovedAdvisory.has(edge.source) &&
        reachesApprovedAdvisory.has(edge.target)
      ) {
        reachesApprovedAdvisory.add(edge.source);
        changed = true;
      }
    }
  }

  for (const edge of edges) {
    if (!rootsByNode.has(edge.target)) {
      continue;
    }
    if (!reachesApprovedAdvisory.has(edge.target)) {
      errors.push(
        `advisory branch ${edge.source} -> ${edge.target} cannot reach an approved root advisory`,
      );
    }
  }

  const roots = [];
  for (const directRoots of rootsByNode.values()) {
    roots.push(...directRoots);
  }
  return { roots, errors };
}

export function evaluateAuditReport(report, imageSizeVersion) {
  const errors = [];
  if (!isRecord(report) || report.auditReportVersion !== 2) {
    return { ok: false, waived: false, errors: ["unsupported npm audit report"] };
  }
  if (!isRecord(report.vulnerabilities)) {
    return { ok: false, waived: false, errors: ["missing vulnerability map"] };
  }

  const severeEntries = Object.entries(report.vulnerabilities).filter(
    ([, vulnerability]) =>
      isRecord(vulnerability) && SEVERE.has(vulnerability.severity),
  );
  if (severeEntries.length === 0) {
    return { ok: true, waived: false, errors: [], packages: [] };
  }

  const acceptedUrls = new Set();
  for (const [name] of severeEntries) {
    const resolved = rootAdvisories(name, report.vulnerabilities);
    const roots = resolved.roots;
    for (const branchError of resolved.errors) {
      errors.push(`${name}: ${branchError}`);
    }
    if (roots.length === 0) {
      errors.push(`${name}: no root advisory could be resolved`);
      continue;
    }
    for (const advisory of roots) {
      if (!isApprovedAdvisory(advisory)) {
        errors.push(`${name}: unapproved advisory ${String(advisory.url)}`);
      } else {
        acceptedUrls.add(advisory.url);
      }
    }
  }

  const imageSize = report.vulnerabilities["image-size"];
  if (
    !isRecord(imageSize) ||
    imageSize.isDirect !== false ||
    imageSize.fixAvailable !== false ||
    imageSizeVersion !== "2.0.2"
  ) {
    errors.push("image-size exception no longer matches the reviewed dependency");
  }

  return {
    ok: errors.length === 0,
    waived: errors.length === 0,
    errors,
    packages: severeEntries.map(([name]) => name).sort(),
    advisoryUrls: [...acceptedUrls].sort(),
  };
}

function* walkFiles(root, stat = lstatSync(root)) {
  if (stat.isSymbolicLink()) {
    throw new Error(`documentation input cannot be a symbolic link: ${root}`);
  }
  if (stat.isFile()) {
    yield root;
    return;
  }
  if (!stat.isDirectory()) {
    throw new Error(`documentation input has unsupported type: ${root}`);
  }
  for (const name of readdirSync(root).sort()) {
    yield* walkFiles(join(root, name));
  }
}

function readBounded(descriptor, length, position = 0) {
  const buffer = Buffer.alloc(length);
  let total = 0;
  while (total < length) {
    const count = readSync(
      descriptor,
      buffer,
      total,
      length - total,
      position + total,
    );
    if (count === 0) {
      break;
    }
    total += count;
  }
  return buffer.subarray(0, total);
}

function ftypBoxSize(header, fileSize) {
  if (header.length < 8 || header.subarray(4, 8).toString("ascii") !== "ftyp") {
    return null;
  }
  const size32 = header.readUInt32BE(0);
  if (size32 === 0) {
    return { boxSize: fileSize, brandOffset: 8 };
  }
  if (size32 !== 1) {
    return { boxSize: size32, brandOffset: 8 };
  }
  if (header.length < 16) {
    return { error: "malformed ISO BMFF ftyp" };
  }
  const extendedSize = header.readBigUInt64BE(8);
  if (extendedSize > BigInt(MAX_FTYP_BOX_BYTES)) {
    return { error: "oversized ISO BMFF ftyp" };
  }
  return { boxSize: Number(extendedSize), brandOffset: 16 };
}

function inspectFtyp(descriptor, header, fileSize) {
  const parsed = ftypBoxSize(header, fileSize);
  if (parsed === null) {
    return null;
  }
  if (parsed.error !== undefined) {
    return parsed.error;
  }
  const { boxSize, brandOffset } = parsed;
  const minimumSize = brandOffset + 8;
  if (
    !Number.isSafeInteger(boxSize) ||
    boxSize < minimumSize ||
    (boxSize - minimumSize) % 4 !== 0
  ) {
    return "malformed ISO BMFF ftyp";
  }
  if (boxSize > MAX_FTYP_BOX_BYTES) {
    return "oversized ISO BMFF ftyp";
  }
  const box = readBounded(descriptor, boxSize);
  if (box.length !== boxSize) {
    return "truncated ISO BMFF ftyp";
  }
  const majorBrand = box.subarray(brandOffset, brandOffset + 4).toString("ascii");
  if (HEIF_BRANDS.has(majorBrand)) {
    return "HEIF";
  }
  for (let offset = brandOffset + 8; offset < box.length; offset += 4) {
    const brand = box.subarray(offset, offset + 4).toString("ascii");
    if (HEIF_BRANDS.has(brand)) {
      return "HEIF";
    }
  }
  return null;
}

function riskyImageFormat(descriptor, fileSize) {
  const header = readBounded(descriptor, INITIAL_IMAGE_BYTES);
  if (header.subarray(0, 4).toString("ascii") === "icns") {
    return "ICNS";
  }
  if (header[0] === 0xff && header[1] === 0x0a) {
    return "raw JPEG XL";
  }
  const jxlContainer = Buffer.from([
    0x00, 0x00, 0x00, 0x0c, 0x4a, 0x58, 0x4c, 0x20, 0x0d, 0x0a, 0x87, 0x0a,
  ]);
  if (header.subarray(0, jxlContainer.length).equals(jxlContainer)) {
    return "JPEG XL container";
  }
  return inspectFtyp(descriptor, header, fileSize);
}

export function findRiskyDocumentationImages(appRoot = APP_ROOT) {
  const risky = [];
  for (const relativeRoot of INPUT_ROOTS) {
    const root = join(appRoot, relativeRoot);
    const stat = lstatSync(root, { throwIfNoEntry: false });
    if (stat === undefined) {
      if (OPTIONAL_INPUT_ROOTS.has(relativeRoot)) {
        continue;
      }
      throw new Error(`required documentation input is missing: ${root}`);
    }
    for (const path of walkFiles(root, stat)) {
      const descriptor = openSync(path, "r");
      let format;
      try {
        const stat = fstatSync(descriptor);
        if (!stat.isFile()) {
          throw new Error(
            `documentation input changed type while reading: ${path}`,
          );
        }
        format = riskyImageFormat(descriptor, stat.size);
      } finally {
        closeSync(descriptor);
      }
      if (format !== null) {
        risky.push(`${path}: ${format}`);
      }
    }
  }
  return risky;
}

function run() {
  const riskyImages = findRiskyDocumentationImages();
  if (riskyImages.length > 0) {
    throw new Error(
      `refusing image-size advisory exception for risky input:\n${riskyImages.join("\n")}`,
    );
  }

  const audit = spawnSync("npm", ["audit", "--json"], {
    cwd: APP_ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  if (audit.error !== undefined || ![0, 1].includes(audit.status)) {
    let auditFailure = audit.stderr;
    if (audit.error !== undefined) {
      auditFailure = String(audit.error);
    }
    throw new Error(`npm audit failed to produce a report: ${auditFailure}`);
  }
  let report;
  try {
    report = JSON.parse(audit.stdout);
  } catch (error) {
    throw new Error(`npm audit returned invalid JSON: ${error}`, { cause: error });
  }
  const imageSizePackage = JSON.parse(
    readFileSync(join(APP_ROOT, "node_modules/image-size/package.json"), "utf8"),
  );
  const decision = evaluateAuditReport(report, imageSizePackage.version);
  if (!decision.ok) {
    throw new Error(`npm audit policy failed:\n${decision.errors.join("\n")}`);
  }
  if (decision.waived) {
    console.warn(
      "Accepted only the reviewed image-size 2.0.2 build-time advisories; " +
        "Docusaurus has no patched release and risky ICNS/JXL/HEIF inputs are refused.",
    );
  } else {
    console.log("npm audit found no high or critical vulnerabilities");
  }
}

let invokedPath = null;
if (process.argv[1] !== undefined) {
  invokedPath = pathToFileURL(resolve(process.argv[1])).href;
}
if (invokedPath === import.meta.url) {
  try {
    run();
  } catch (error) {
    let message = String(error);
    if (error instanceof Error) {
      message = error.message;
    }
    console.error(message);
    process.exitCode = 1;
  }
}
