# Contributing

Thanks for helping out. Bug reports and pull requests are welcome.

## Requirements

- Go 1.26
- [golangci-lint](https://golangci-lint.run/) v2.13.2 for linting

## Checks

Run these before opening a pull request. CI runs the same ones.

```sh
go test ./... -race
golangci-lint run
```

Plugins under `plugins/` are separate Go modules. Each requires a released
version of the core module (`github.com/krakenkey/connector`), and `go.work`
lists them so local builds use the SDK in this checkout instead. CI builds
each plugin with `GOWORK=off`, against the version in its `go.mod`, so a
plugin change that needs an unreleased core change has to wait for a core
release and a `go.mod` bump. Run the same checks inside each plugin
directory you change, with `GOWORK=off`. The core module must not import cloud SDKs;
those belong in the plugin modules.

## Commit messages

Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/):
`type(scope): summary`, for example `feat(target): add a rollback check`.
Pull requests are squash-merged, so the title becomes the commit on `main`.

## Releasing

1. Merge a pull request that moves the `Unreleased` entries in `CHANGELOG.md`
   to a `## [vX.Y.Z]` section, and wait for `ci.yaml` to pass on `main`.
2. Run **Actions > Cut release > Run workflow** on `main` with the version,
   for example `v1.2.3`.

The workflow refuses to run if the tag already exists, the changelog has no
section for the version, or `ci.yaml` has not passed on the commit. Otherwise
it tags the commit and starts `.github/workflows/release.yaml` on the tag. If
the tag exists but its release never started, run **Release** with that tag
selected instead of a branch. Starting it on the tag also keeps the signing
identity that the verification commands in the README expect.

Pushing a `v*` tag by hand still starts the release too. Do that for
prereleases such as `v1.2.3-rc.1`, which **Cut release** does not accept.

## Plugin protocol

The gRPC services that plugins implement are defined in
[`proto/krakenkey/connector/plugin/v1/plugin.proto`](proto/krakenkey/connector/plugin/v1/plugin.proto).
The generated Go code next to it is committed, so building the connector or a
plugin does not need any protobuf tooling.

After changing the `.proto` file, regenerate and commit the result:

```sh
make proto
```

This runs [`scripts/protogen.sh`](scripts/protogen.sh), which installs pinned
versions of `buf`, `protoc-gen-go` and `protoc-gen-go-grpc` into `.bin/`
(ignored by git), lints the proto file with `buf lint`, and runs
`buf generate`. CI fails if the committed code differs from what the script
produces.

Within `v1`, only make backward compatible changes: add fields and RPCs, never
renumber, rename or remove them. A change that breaks existing plugins needs a
new package version (`v2`) and a new `ProtocolVersion` in `pkg/plugin`.
