# Contributing

Issues and pull requests are welcome. For anything that changes a claim, an
invariant or the design, open an issue first: those are decided by the
project's owners, SerenIT ApS and Prompted EV. By Apache-2.0 §5, a
contribution is licensed under the same licence as the project.

## Build and test

```sh
cargo build --workspace
cargo test  --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The MSRV is `rust-version` in the root `Cargo.toml`, measured from the
locked dependency graph. A change to the dependencies re-derives it. The
host shell, `ui/shell`, is its own Cargo workspace with its own, higher
`rust-version` (Tauri).

**On Ubuntu** (`aws-lc-sys` compiles C):

```sh
sudo apt install -y build-essential cmake pkg-config libclang-dev cifs-utils rustup
```

**Windows binaries and the MSI come from CI.** Development happens on Linux;
the Windows jobs build, test and package, then install the MSI on the
runner, run the acceptance script against a fixture with real NTFS
permissions, and uninstall it. Some behaviour exists only on Windows
(junctions, UNC paths, ACLs, case-folding): its tests are `#[cfg(windows)]`
and run only there. **A green Linux run proves nothing about it.**

## Releases

CI builds, installs and tests the MSI on every push to `main`, and keeps
the result as the run's deliverable: `Sluse.msi`, `SHA256SUMS` and
`VERSION.txt`. A release is that deliverable, published as it is: the
**Release** workflow, run by hand, takes a green run, tags its commit with
the version read from the artifact, and publishes the MSI with the run's
`CHANGELOG.md` section as its notes. Nothing is rebuilt for a release.

The version lives in the root `Cargo.toml`; the shell's `Cargo.toml` and
the two `package.json` files must say the same, or the package build
fails. Every push to `main` signs the five programs and the MSI in CI
(`sign` in `ci.yml`, Azure Artifact Signing, no secret: GitHub's OIDC
token for the environment `signing`, which admits `main` only); pull
requests build unsigned. A release publishes the signed MSI its run
tested. `SHA256SUMS` stays beside it.

## Layout

| Path | What | Runs |
|---|---|---|
| `crates/sluse-proto` | The shared contract: config schema, capability request and response, journal record, errors | both sides |
| `crates/sluse-gate-core` | Gate Core: scope enforcement (`scope.rs`), the person's tokens, sources read as the person, publishing, the Event Log; starts and serves its Gate Front (`front.rs`) | host, SYSTEM |
| `crates/sluse-gate-front` | Gate Front, one per box: the box's mTLS listener, request parsing, the egress proxy; no tokens | host, LocalService |
| `crates/sluse-endpoint` | The MCP server the agent talks to, the journal, the envelope, enrolment, the console's calls | the box |
| `crates/sluse-console` | The console in the box: Rust, drawn with iced, no web stack, no port | the box |
| `crates/sluse-lifecycle` | `sluse check / start / stop / status`, the lifecycle service, the box's image build | host, SYSTEM |
| `crates/sluse-admin` | Setup: the Entra registration, sources and egress, the deployment package, Intune | the admin's PC |
| `ui/shell` | The host shell and Sluse Admin (`--admin`): Tauri 2 and noVNC | host, as the person |
| `ui/look` | The design kit: tokens, components, icons, logo. The shell and Sluse Admin draw with it; the console's colours and icons are tested against it | |
| `packaging/` | The MSI (WiX), the install and acceptance scripts; `packaging/box/` holds the box's side | host, the box |
| `config/` | The config schema, generated from `sluse-proto`; a test fails if it is stale | |
| `tools/` | The fixture generator, run scorers, and the console's icon table (`console-icons.mjs`) | |

## Conventions

- **Write the claim and its limit together.** Sluse claims authorised
  inputs with recorded provenance; never describe it as validating data or
  preventing exfiltration. A known gap is written down as a gap. The claims
  and channels are in [SECURITY.md](SECURITY.md).
- **The invariants are assertions.** A change that breaks one is wrong,
  however convenient ([SECURITY.md](SECURITY.md#invariants)).
- **Numbers are measured, not carried.** A timing, count or threshold quoted
  in a doc or a message comes from a run, not from an older paragraph.
- **`D-NNN`, `Q-N`, `S-N` and `R-NN` in comments** cite the
  project's internal decision log, open questions, spikes and review
  findings. They explain why code is the way it is. Those records are not
  published, nor are the internal docs comments point to (`docs/audit.md`,
  `docs/config.md` and others); of `docs/`, only
  [docs/architecture.md](docs/architecture.md) is here.
