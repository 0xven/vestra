# Third-Party Notices

Vestra is original open-source software licensed under the Apache License,
Version 2.0 (see `LICENSE`). It uses the third-party open-source packages,
fonts, and standards references listed below.

## Python Runtime Dependencies

### psycopg and psycopg-binary

- **Upstream:** <https://github.com/psycopg/psycopg>
- **License:** GNU Lesser General Public License v3.0 (`LGPL-3.0-only`)
- **Notice:** Vestra imports `psycopg` dynamically as its PostgreSQL client
  library without modifying `psycopg` source code. When Vestra is distributed
  as a container image (via `Dockerfile`) that includes `psycopg-binary`,
  recipients may replace or relink the `psycopg` Python package inside the
  container environment in accordance with LGPL-3.0. `psycopg-binary` also
  bundles `libpq` (PostgreSQL License) and supporting system libraries as
  documented by the upstream `psycopg` project.

## Self-Hosted Fonts

Vestra self-hosts open-source fonts through pinned Fontsource packages in
`frontend/package-lock.json` and `site/package-lock.json`. Full license texts
are redistributed in `frontend/public/licenses/` and `site/public/licenses/`.

### Figtree Variable

- **Copyright:** Copyright 2022 The Figtree Project Authors
- **Upstream:** <https://github.com/erikdkennedy/figtree>
- **License:** SIL Open Font License 1.1 (`OFL-1.1`)
- **Bundled text:** `frontend/public/licenses/OFL-Figtree.txt` and
  `site/public/licenses/OFL-Figtree.txt`

### IBM Plex Mono

- **Copyright:** Copyright 2017 IBM Corp.
- **Upstream:** <https://github.com/IBM/plex>
- **License:** SIL Open Font License 1.1 (`OFL-1.1`)
- **Bundled text:** `site/public/licenses/OFL-IBMPlexMono.txt`

No proprietary third-party fonts are included, redistributed, or hotlinked.

## Frontend and Public Site Dependencies

Direct and build-time packages for the console (`frontend/`) and public site
(`site/`) are pinned in their respective `package-lock.json` files and are
predominantly MIT, ISC, BSD, and Apache-2.0 licensed, including:

- React, React DOM, React Router, TanStack Query, Base UI, Motion, Zod,
  Tailwind CSS, Vite, Vitest, clsx, Astro (`MIT`)
- Lucide React (`ISC`)
- TypeScript, Playwright (`Apache-2.0`)
- Wrangler (`MIT OR Apache-2.0`)
- LightningCSS (build-time CSS processor via Tailwind CSS / Vite, `MPL-2.0`)
- `@img/sharp-libvips` (build-time image/OG generation dependency in `site/`,
  `LGPL-3.0-or-later`; not shipped in the production console runtime image)

## Compliance Standards Notices

The JSON catalogs in `catalogs/` contain requirement numbering and original
short paraphrases written strictly for navigation inside Vestra. They do **not**
reproduce copyrighted standards text.

- **PCI DSS v4.0.1:** Copyright PCI Security Standards Council, LLC. Refer to
  the official PCI SSC document library
  (<https://www.pcisecuritystandards.org/standards/pci-dss/>) before audit
  reliance.
- **SOC 2 Trust Services Criteria (2017, revised points of focus 2022):**
  Copyright American Institute of Certified Public Accountants (AICPA). Refer to
  the official AICPA publication before audit reliance.
