# BotRange

Test bot defenses and compare recorded workflow outcomes. This development preview includes the Go CLI and an Angular workbench with synthetic sample reports for macOS and Linux on Apple Silicon, ARM64 and x64.

## Start with the sample reports

```sh
npx --yes botrange@VERSION ui --read-only
```

Open the one-time local link printed in the terminal. Select a finding, follow its evidence, then compare two reports. Press Ctrl+C to close the workbench.

## Install the CLI

```sh
npm install --global botrange@VERSION
botrange --help
botrange compatibility show
```

Node.js 18+ is required for the launcher. Native binaries ship in this package. The local reference application and container workers require additional setup from the [source repository](https://github.com/WebDecoy/botrange#quickstart).

This preview provides a command-line application. Version 0.0.1 provided a separate IP-range checker. Applications using that JavaScript API should keep their existing version pinned.

[Workbench guide](https://github.com/WebDecoy/botrange/blob/main/docs/workbench.md) · [Acceptable use](https://github.com/WebDecoy/botrange/blob/main/ACCEPTABLE_USE.md) · [License](https://github.com/WebDecoy/botrange/blob/main/LICENSE)
