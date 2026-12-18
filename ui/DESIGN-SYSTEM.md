# WebDecoy design system in BotRange

The viewer follows the dashboard profile at WebDecoy/app revision `12c30feafa3cd42cfe6ac4a520f4d47e862bb5f3`. Reference files were `DESIGN.md` and `frontend/src/styles/_colors.scss`, `_theme.scss`, `_fonts.scss`, `_typography.scss` and `_spacing.scss`. The current profile uses pink for actions, cyan for data, a dark surface ladder, a 16rem sidebar, a 4rem header and a mobile drawer at 48rem. Shared tokens and Material overrides live in `projects/webdecoy-design/_theme.scss`.

The workbench uses the existing BotRange asset at `docs/assets/webdecoy-logo.png`. The build stages the Latin IBM Plex Sans variable font and Lucide icons locally. Notices are available from the sidebar and the dependency inventory is in `docs/sbom/workbench.cdx.json`. Retain the trademark and redistribution review before public distribution.

The app has no tenant, billing, account or assistant integration. The optional Local models view lists model metadata through the authenticated workbench session. Only the Go process requests the two fixed loopback catalogs. Selection stays in memory and never runs a model. There are no external font or icon requests. Playwright tests exercise the local-only request boundary, keyboard controls and accessibility at 360, 768 and 1440 CSS pixels. Automated checks do not establish full accessibility conformance.
