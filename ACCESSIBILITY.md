# Accessibility

BotRange should be usable by people who rely on a screen reader, a keyboard, magnification, high contrast or reduced motion. This page says what is tested, what is not, and how to report a barrier.

## Command-line output

- `botrange check` prints plain text. It uses no color, no cursor movement and no animation, so its output reads the same through a screen reader, in a log file or piped to another tool.
- Every verdict and answer is a word or phrase (`allowed`, `challenged`, `blocked`, `Protected`, `Partly protected`), never a color or symbol alone.
- Progress lines are ordinary lines of text, one per page checked, with no spinner.
- `--json` gives the same result as structured data for anyone who would rather read it in another tool or format it themselves.

## HTML and Markdown reports

`--output report.html` writes a single page with a declared language, headings for each page checked, and data tables with header cells for the visitor results. It follows the system's light or dark preference and does not depend on color to convey a verdict; each verdict is also written out in words. `--output report.md` gives the same content as Markdown for tools that render it their own way.

## Workbench

The Angular workbench (`botrange ui`) is checked with [axe-core](https://github.com/dequelabs/axe-core) in the Playwright suite at 1440, 768 and 360 pixel widths. The suite fails on any axe violation, confirms the layout does not scroll horizontally at those widths, and operates the navigation with the keyboard. See [docs/workbench.md](docs/workbench.md) for how to run it.

## What is not covered

Automated checks find a subset of barriers. BotRange has not had an independent accessibility review or testing with disabled people using their own devices and assistive technology, and it makes no claim of WCAG conformance. The terminal recording in the README has no captions; everything it shows is also written as text in the README.

## Contributor expectations

- Keep terminal output plain text. Do not add color, symbols or animation that carry meaning on their own.
- In reports and the workbench, keep headings, table headers, accessible names and keyboard operation intact, and run the workbench suite with `make ui-test` for interface changes.
- Give images, diagrams and recordings in documentation a text alternative.

## Reporting a barrier

[Open an issue](https://github.com/WebDecoy/botrange/issues/new?template=bug.yml) describing the task you were trying to do, what happened, the BotRange version, and, if you are comfortable sharing it, your operating system, terminal or browser and assistive technology. Personal or medical information is never required. Report security issues privately as described in [SECURITY.md](SECURITY.md).
