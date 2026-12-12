# BotRange in five minutes

Run two saved, synthetic examples in a private GitHub repository. The assessment reads local JSON and YAML. It requires no target URL, model, Docker service, or secrets. Allow extra time on the first run to install Go and build the CLI.

1. Copy the contents of this folder, including `.github`, into a new private repository with Actions enabled. Keep `fixtures` at its root. The source template pins a private Action and requires access to WebDecoy/botrange. The packaged ZIP includes the Action under `botrange-action/` and works without cross-repository access.
2. Push to your default branch. Open **Actions > BotRange quickstart**. The scheduling fixture should pass with one of one workflows assessed and zero confirmed issues.
3. Download the report from the run summary. Extract the entire archive and open `index.html`. Follow an evidence link and compare its contents with `assessment.json`.
4. Choose **Run workflow**, enable the regression checkbox and run again. Expect a red job with code 2, one medium issue and 50% coverage. The report is still downloadable. One commerce workflow was never measured.
5. To see coverage alone fail, set `fail-severity` to `high` and repeat the regression. The result becomes code 3. Set `minimum-coverage` to `'50'` as well and it passes with the issue still visible. Restore the strict settings before adopting the workflow.

These fixtures show how the gate works. To assess your own build, replace the example files with evidence generated for that build and the matching workflow expectations. Keep thresholds, controls and baseline digests under trusted review. Review sensitive evidence before enabling artifact sharing.
