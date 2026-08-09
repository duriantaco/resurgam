---
title: Documentation site and GitHub Pages
description: Preview, validate, and publish the separate static React documentation site safely.
---

# Documentation site and GitHub Pages

The public site is a separate Docusaurus/React application under `apps/docs`. It is
not the authenticated case dashboard and must never contain case databases,
artifact bytes, raw responses, launch tokens, or proprietary screenshots.

## Local preview

From the repository root:

```bash
npm --prefix apps/docs ci
npm --prefix apps/docs run dev
```

Open the printed loopback URL. For a production build and preview:

```bash
npm --prefix apps/docs run build
npm --prefix apps/docs run preview
```

The output is `apps/docs/build` and is ignored by Git. Do not copy it
into the Python package; the Pages workflow builds it from the locked source.

## Test the repository subpath locally

GitHub project Pages sites are normally served below a repository path. Check
that asset and navigation URLs work there:

```bash
RESURGAM_DOCS_BASE=/resurgam/ npm --prefix apps/docs run build
RESURGAM_DOCS_BASE=/resurgam/ npm --prefix apps/docs run preview
```

The deployment workflow receives the actual base path from GitHub's
`configure-pages` action, so owner sites and custom domains can use `/` while
project sites use their repository path.

## Publish

The checked-in `.github/workflows/pages.yml` builds only on the repository's
default branch or a manual dispatch, uploads only the Docusaurus output, and
deploys it with the `github-pages` environment. Pull requests are build-tested
by the normal CI workflow but never deployed.

For the first deployment, a repository administrator may need to choose
**Settings → Pages → Build and deployment → Source → GitHub Actions**. After the
workflow succeeds, its deployment summary contains the public URL.

The workflow pins every third-party action to a full commit SHA, grants the
build job read-only repository access, and grants Pages/OIDC write permissions
only to the deployment job.

## Dependency audit policy

`npm run audit` still fails on every new high or critical advisory. The only
exception is the two named `image-size` 2.0.2 denial-of-service advisories
inherited through Docusaurus's build-time MDX loader, for which npm currently
reports no fix. The policy script resolves every transitive audit path back to
those exact advisory URLs, verifies the reviewed version and no-fix state, and
rejects ICNS, JPEG XL, or HEIF magic in all documentation input roots before
allowing the exception. A new advisory, dependency version, direct runtime use,
or changed fix state fails while the exception is active and requires this
decision to be reviewed. A clean upstream resolution passes without applying
the exception.

The exception applies only to a source-controlled static-site build on an
ephemeral CI worker. It is not permission to process uploaded or otherwise
untrusted images, and it must be removed when Docusaurus ships a patched
dependency path.

## Content rules

- Keep the purpose statement short and current.
- Put the no-Docker tutorial first.
- Separate implemented, partial, planned, and unsupported claims.
- Keep commands runnable from the repository root.
- State what the user should see and how to interpret it.
- Prefer owned fixtures, built artifacts, and redacted deterministic examples.
- Keep internal roadmaps, audit workpapers, case data, and private research out
  of the public site.
