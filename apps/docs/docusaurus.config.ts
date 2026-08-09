import type { Config } from "@docusaurus/types";
import type { Options, ThemeConfig } from "@docusaurus/preset-classic";

const baseUrl = process.env.RESURGAM_DOCS_BASE ?? "/";
const siteUrl = process.env.RESURGAM_DOCS_URL ?? "https://resurgam.invalid";
const [organizationName, projectName] = (
  process.env.GITHUB_REPOSITORY ?? "resurgam/resurgam"
).split("/");

if (!baseUrl.startsWith("/") || !baseUrl.endsWith("/")) {
  throw new Error("RESURGAM_DOCS_BASE must start and end with '/'");
}

const config: Config = {
  title: "Resurgam",
  tagline: "Automated reverse engineering and technical reconnaissance",
  favicon: "img/mark.svg",
  url: siteUrl,
  baseUrl,
  organizationName,
  projectName,
  onBrokenLinks: "throw",
  trailingSlash: false,
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: "throw",
    },
  },
  i18n: {
    defaultLocale: "en",
    locales: ["en"],
  },
  presets: [
    [
      "classic",
      {
        docs: {
          path: "docs",
          routeBasePath: "docs",
          sidebarPath: "./sidebars.ts",
        },
        blog: false,
        theme: {
          customCss: "./src/css/custom.css",
        },
        sitemap: {},
      } satisfies Options,
    ],
  ],
  themeConfig: {
    image: "img/logo.png",
    colorMode: {
      defaultMode: "dark",
      disableSwitch: false,
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: "Resurgam",
      logo: {
        alt: "Resurgam mark",
        src: "img/mark.svg",
      },
      items: [
        { to: "/demo", label: "Case replays", position: "left" },
        {
          to: "/docs/getting-started",
          label: "Run locally",
          position: "left",
        },
        { to: "/docs/artifact-analysis", label: "Workflows", position: "left" },
        { to: "/docs/capabilities", label: "Capabilities", position: "left" },
        { to: "/docs/reference/cli", label: "CLI", position: "left" },
      ],
    },
    footer: {
      style: "dark",
      links: [
        {
          title: "Start",
          items: [
            { label: "Interactive investigation replays", to: "/demo" },
            {
              label: "Run the public investigation tutorial",
              to: "/docs/getting-started",
            },
            { label: "Capabilities", to: "/docs/capabilities" },
          ],
        },
        {
          title: "Workflows",
          items: [
            { label: "Artifact analysis", to: "/docs/artifact-analysis" },
            {
              label: "Release comparison",
              to: "/docs/release-comparison",
            },
            { label: "SBOM interchange", to: "/docs/sbom" },
            { label: "Investigation coordinator", to: "/docs/investigation" },
            { label: "Technical OSINT", to: "/docs/technical-osint" },
            { label: "Reconstruction", to: "/docs/reconstruction" },
          ],
        },
        {
          title: "Reference",
          items: [
            { label: "Safety model", to: "/docs/safety" },
            { label: "Docs deployment", to: "/docs/maintainers/docs-site" },
          ],
        },
      ],
      copyright:
        "Resurgam is alpha software. Authorised technical investigation only; verify evidence before acting.",
    },
    metadata: [
      {
        name: "description",
        content:
          "Automated reverse engineering and technical reconnaissance for authorised software investigations.",
      },
      { name: "theme-color", content: "#081014" },
    ],
  } satisfies ThemeConfig,
};

export default config;
