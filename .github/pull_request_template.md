<!-- What this changes and why. Link the issue it fixes, if there is one. -->

The rules every change follows are in
[CONTRIBUTING.md](https://github.com/veiledproject/nethertun/blob/main/CONTRIBUTING.md).

- [ ] `cargo xtask ci` passes.
- [ ] The suite passes on each system whose code the change touches, by the
      commands in CONTRIBUTING.md, or this says which it could not run on.
- [ ] The change behaves the same on every system, or is a `Capability`
      that `supported` answers for, with its row in the README's table.
- [ ] What the system or the caller supplies is checked and bounded
      before it is used, and every `unsafe` block says why it is sound.
- [ ] The documentation and the examples match the change, and a change
      that a user of the last release would notice has a line in
      `CHANGELOG.md`.
