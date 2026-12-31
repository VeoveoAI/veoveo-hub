# Agent Instructions

These rules apply to veoveo-hub.

- Apply the [platform feature review](https://github.com/VeoveoAI/veoveo-docs/blob/main/AGENTS.md#feature-review)
  before design changes.
- The Hub's design is in [crates/veoveo-hub/DESIGN.md](crates/veoveo-hub/DESIGN.md) and
  the `DESIGN.md` beside each module it covers; the platform's is in the
  [architecture](https://github.com/VeoveoAI/veoveo-docs/blob/main/ARCHITECTURE.md). Change the design in the same change as the code.
- Use upstream runtimes such as PostgreSQL and Keycloak unmodified. Adapt through
  supported configuration.
- Every name, identifier, format, wire field and protocol element follows a published
  standard or core's [conventions](https://github.com/VeoveoAI/veoveo-core/blob/main/docs/CONVENTIONS.md).
- The Hub names no server; crate rules are in
  [crates/veoveo-hub/AGENTS.md](crates/veoveo-hub/AGENTS.md).
- Pin every `veoveo-core` crate to one revision of core's `main`, and every
  `veoveo-hub-sdk` crate to one revision of the SDK's `main`.
- Prefer strong types: typed structs, enums and domain identifiers over raw strings and
  JSON wherever the shape is known.
- Keep test logic in Rust and tool behavior in each tool's own configuration. Do not add
  a task runner or shell scripts that hold test logic.
- `Cargo.toml` states the oldest compatible version of each dependency, such as
  `serde_json = "1.0.157"`, and the committed `Cargo.lock` holds the exact version every
  build uses, so a dependency moves only when its lockfile entry is updated. Libraries
  and programs alike state minimums, so a repository takes a dependency's fix by updating
  its own lockfile, whatever the libraries it uses require. Pin image digests. When raising a
  minimum or updating a lockfile entry, verify the latest stable release at its source.
- Docker can run the component checks with `docker build --target check .`. Choose checks
  and platforms to suit the task. The `check`
  and `build` stages keep Cargo's registry, its Git checkouts and the workspace `target/`
  in BuildKit cache mounts, so consecutive checks reuse compiled crates. These caches
  live only in the build host's BuildKit, are built by the operator from our own
  repositories, and are never used by factory builds, which share no writable cache.
- Commit small, coherent changes. Commits carry no AI or tool attribution.
