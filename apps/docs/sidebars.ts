import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

const sidebars: SidebarsConfig = {
  tutorialSidebar: [
    {
      type: "category",
      label: "Start here",
      collapsed: false,
      items: [
        "index",
        {
          type: "link",
          label: "Interactive release + OSINT replays",
          href: "/demo",
        },
        "getting-started",
        "capabilities",
      ],
    },
    {
      type: "category",
      label: "Workflows",
      collapsed: false,
      items: [
        "artifact-analysis",
        "release-comparison",
        "technical-osint",
        "reconstruction",
        "dashboard",
      ],
    },
    {
      type: "category",
      label: "Reference",
      collapsed: false,
      items: ["safety", "reference/cli", "maintainers/docs-site"],
    },
  ],
};

export default sidebars;
