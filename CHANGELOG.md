# Changelog

This file lists what each patch release of FosterStack Cache fixes. A patch release fixes bugs and security flaws and
adds no features ([more about patch releases](docs/patch-releases.md)).

Each patch release has its own section here, headed by its version number (vX.Y.Z). The same text is that release's
notes on this repository's GitHub Releases page.

For each fix, the section gives:

- the CVE id, the public identifier of the vulnerability
- the package that had it, with its old and new version
- the severity
- which of our images it affects

The section also lists each VEX statement we added or changed. A VEX statement is our published note on whether a
vulnerability your scanner reports affects our images ([how to use them](docs/using-our-vex.md)). Last, it says that
nothing else behaves differently from the release before it.
