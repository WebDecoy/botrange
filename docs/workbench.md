# Review saved BotRange reports

The Angular workbench runs locally and reads saved results. Start with the bundled synthetic assessments and a run matrix that includes all seven non-observed result states. No Docker service, model or cloud account is needed for review.

## Build and start

From the repository root, use Go 1.27 and Node 24.15 or newer in the 24.x series with npm. The viewer was also tested locally on Node 26.5. The build downloads pinned dependencies. The viewer embeds its assets in the resulting binary.

```sh
make ui
bin/botrange ui --read-only
```

If an older Node version is on your path, you can run `npm exec --yes --package=node@24.16.0 --call="make ui"` for this build without replacing the system installation.

Open the private one-time link from the terminal within five minutes. Only one browser session can redeem it. Reloading that tab keeps the original library. Stop the process with Ctrl+C. It also stops after eight hours. Run the command again for a fresh session.

A plain Go build in a clean checkout has a smaller CLI without the Angular assets. Rebuild with `make ui` to enable the viewer. The standard Action requires no UI build.

## Follow the example

1. Open **Findings** in the sample commerce assessment and select **Place a synthetic order**. Check the recorded outcome, recommended fix, retest condition and two linked evidence summaries.
2. Open **Compare**. Select the other commerce report and choose **Compare reports**. One issue is new. The untested catalog workflow still lacks evidence. Select the scheduling example to see why an unrelated report is incomparable.
3. Use **Run library** to open the matrix sample. Choose **Cell matrix**, search for `missing`, then open its source record. Unknown, missing and failed outcomes remain distinct.
4. Select **Export JSON** to download the original input bytes. Copy the report digest in **Report details** to check the export independently.

## Open saved results

Extract a GitHub artifact locally and import its `assessment.json`. Full runs use `report.json`. Select more than one JSON file to populate the library. Browser imports last only until reload. To preload specific reports instead of the examples, pass one or more explicit paths.

```sh
bin/botrange ui --report current/assessment.json --report prior/assessment.json
```

Only import reports appropriate for local review. The viewer sends selected JSON to the local process for schema checks and comparisons. It does not upload to a hosted service, persist imports or load linked files from the filesystem. The limits are 16 MiB per file, 20 reports and 48 MiB total. Integrity errors and unverified evidence remain review concerns. A digest identifies the exact bytes. It cannot authenticate their origin.

The comparison uses the CLI's workflow rules. Revision changes require an explicit selection. For full run comparisons use the CLI with the corresponding manifests. A matrix covers the cells present in a saved report and checks their count against the declared plan. An interrupted workspace without a report, manifest signature verification, raw evidence review and run control are outside this preview.

## Development

`make ui-test` builds the viewer and runs Go and Playwright checks. The default browser is installed Google Chrome. Set `BROWSER_CHANNEL=chromium` for a matching Playwright Chromium installation. See [design and asset provenance](../ui/DESIGN-SYSTEM.md).
