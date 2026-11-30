[Docs](README.md) › Development

# Development

## Build steps

```sh
zig build test                          # unit, property and fuzz-corpus tests, zig fmt --check, lint, complexity and zigdep
zig build test --seed=0x1234            # the same, with other pseudo-random inputs
zig build test-unit                     # the tests alone, compiling nothing else
zig build test-release                  # the unit tests, the library built ReleaseSafe and ReleaseFast
zig build test -Dfuzz-runner --fuzz     # coverage-guided fuzzing, LLVM backend
zig build test -Dtest-filter=fuzz       # only the fuzz properties
zig build fmt                           # format the Zig
zig build docs                          # the API reference, into zig-out/docs
zig build lint                          # zigvet: code that compiles but is wrong
zig build complexity                    # gnarl --check: complexity against complexity.baseline
zig build zigdep                        # zigdep: a use of a name this Zig has deprecated or removed
zig build security                      # the security suite, and its catalog checked against it
zig build test-tls                      # TLS against openssl s_server: needs openssl, and a port to listen on
zig build doc-examples                  # the docs' examples against examples/, and their links (-- --fix rewrites the copies)
zig build provenance                    # what each ported file's source changed since its commit
zig build zig-tls                       # write deps/zig-tls from this Zig's std (`test` checks the copies)
```

`lint`, `complexity` and `zigdep` run programs from the PATH
(CONTRIBUTING.md says how to install them). Each prints nothing on a clean
tree. zigdep reads the std of the zig running the build, so what it calls
deprecated moves with `minimum_zig_version`; it has no Windows release
yet, so `test` leaves it out on a Windows host. gnarl reads
`complexity.zon`, which names its classes and the gnarl release the code
is judged by, and `complexity.baseline`, which holds the functions over a
critical limit today at their numbers: two in `tools/test_runner.zig`,
std's runner carried unchanged. A ported file joins `complexity.zon`'s hot
list in the change that ports it, and a baselined function it brings comes
with its gcp.zig numbers.

`zig build test-unit` also compiles each file in `test/compile_fail`, each
a cloud hook that breaks one of the rules `Engine` checks at compile
time, and passes when it fails with the message build.zig names (the
tail of the line: `contains` matches a line that ends with it). A new
rule gets a file there and a line in that list.

## Continuous integration

`.github/workflows/ci.yml` runs, on every push to main and every pull
request: `zig fmt --check` and the API docs; `zig build test` on Linux,
macOS and Windows, which runs zigvet, gnarl, zigdep (not on Windows), the
security catalog and the docs check too; `zig build test-tls` on Linux,
the TLS tests against `openssl s_server`, in Debug and in ReleaseFast; and
`zig build test-release` on Linux, macOS and Windows. zigvet, gnarl and
zigdep come from `.github/actions/vet-tools`, each binary checked against
a digest written there: zigvet's and zigdep's releases are pinned in the
action, gnarl's is `complexity.zon`'s `.gnarl`. To move to a new release, change the version,
add its digests from that release's `SHA256SUMS`, and for gnarl run
`gnarl --update-baseline .` with it. `zig build provenance` does not run in
CI, since it needs the sibling checkouts.

`.github/workflows/fuzz.yml` fuzzes every `fuzz ...` property nightly,
and by hand (with an iteration count of your own), one job per source
file, each `zig build test-unit -Dfuzz-runner --fuzz=N` restoring its
corpus from the last run's artifact and keeping what it found. It is
short on purpose, a few minutes a job: it keeps every property fuzzed
and its corpus fresh, and longer campaigns are not run here. A property
that fails fails its job, its input kept as an artifact. A new fuzz
property joins its file's job there, or a new job. It is not a required
check.

## The security catalog

[test/security/CATALOG.md](../test/security/CATALOG.md) lists every known
attack on an HTTP and REST client, with its source, the defence, the test
that proves it and a status. `zig build test` runs
`tools/security_catalog.zig` over it: a covered row whose test is gone or
never runs (commented out, or in a file that is no suite's root and that
nothing beside it imports), or a test named `security: ...` under test/
that no row names, fails the build. A change that adds a defence turns its row covered with the
test; one that finds a defence missing adds a `gap` row.

Every test build runs under `tools/test_runner.zig`: Zig 0.17's test
runner with `std.debug` waiting uncancelably, carried from gcp.zig, whose
docs/zig-std-workarounds.md says why.

## Where the code came from

Most of this library is gcp.zig's `src/core`, moved here. Since gcp.zig's
5aa9ba8 (2026-11-07), gcp.zig builds on rest-core and its own copies are
gone, so this is their upstream now: each such file's first line still
names the gcp.zig file and commit it came from ("Ported from"), as the
table below does, and nothing is checked against gcp.zig any more.

Two tools came from yaml.zig and still track it: their first line,
`// From yaml.zig <path> at <commit>`, lets a fix made in either be
carried to the other. `zig build provenance` reads those lines and asks
git, in the checkouts beside this one (yaml.zig at `../yaml.zig`, ekur
at `../ekur`; `zig build provenance -- --checkout yaml.zig=DIR` names
another), what
changed in each source file since its recorded commit. It exits 0 when
nothing did, 1 when something did, listing the commits, and 2 when a
checkout or a commit is missing. To carry a fix: read the listed commits,
make the same change here (or say in the commit why not), and move the
file's first line, and its row below, to the source's new commit.

| File here | Ported from gcp.zig | At |
| --- | --- | --- |
| tools/test_runner.zig | tools/test_runner.zig | eae944c |
| src/owned.zig | src/core/owned.zig | eae944c |
| src/WipingAllocator.zig | src/core/WipingAllocator.zig | eae944c |
| src/change.zig | src/core/change.zig | eae944c |
| src/base64.zig | src/core/base64.zig | eae944c |
| src/CountingWriter.zig | src/core/CountingWriter.zig | eae944c |
| src/query.zig | src/core/query.zig | eae944c |
| src/logging.zig | src/core/logging.zig | eae944c |
| src/testing.zig | src/core/testing.zig (less FakeSigner and retryInfoBody) | eae944c |
| src/timestamp.zig | src/core/timestamp.zig | eae944c |
| src/http_date.zig | src/core/retry_after.zig (its HTTP-date parser and tests) | eae944c |
| src/transport.zig | src/core/transport.zig | eae944c |
| src/TokenProvider.zig | src/core/TokenProvider.zig | eae944c |
| src/StaticToken.zig | src/core/StaticToken.zig | eae944c |
| src/retry.zig | src/core/retry.zig | eae944c |
| src/retry_after.zig | src/core/retry_after.zig (its header readers and tests) | eae944c |
| src/loop.zig, src/loop_test.zig | src/core/rpc.zig | eae944c |
| src/Diagnostics.zig | src/core/errors.zig (its Diagnostics and truncateUtf8) | eae944c |
| src/PreparedRequest.zig | src/core/PreparedRequest.zig | eae944c |
| src/rsa.zig | src/core/rsa.zig | eae944c |

Changed on the way: base64's and logging's headers no longer assume
Google; query.zig gained `isDotSegment`, `hasDotSegment` and the checked
writers, which refuse a dot-segment from input; testing.zig holds only
ByteGen, `repeat`, `fuzzBytes`, FakeClock, WipeChecker and RefuseOver, the
fakes arriving with the transport and the token seam. timestamp.zig's
`parse` refuses a well-formed instant outside 0001 to 9999 in UTC, which
gcp.zig's returns and its `format` then asserts on. http_date.zig is
retry_after.zig's HTTP-date parser in a file of its own, with `parse` and
`format` added. transport.zig uses `std.compress.flate` directly (gcp.zig's
flate.zig was a re-export); a time limit the `Io` cannot run is
`error.ConcurrencyUnavailable` rather than an untimed request; and
`checkUrl`, `checkRequestHeaders` and `checkFraming` refuse a URL std would
send other than as written, a header the transport owns, and a response
framed two ways (docs/zig-std-workarounds.md). Its tests' CRC-32C became
std's CRC-32, and testing.zig gained `ScriptedServer`, whose body hash
changed the same way. TokenProvider.zig drops `quotaProject` (gcp.zig's
`x-goog-user-project` goes through the request loop's hook instead) and
renames two errors, `RefreshTokenInvalid` to `ReauthenticationRequired`
and `MetadataUnavailable` to `CredentialSourceUnavailable`; its
`isValidToken` is the transport's `isValidBearerToken`, which the
transport now holds every bearer token to. testing.zig gained
`FakeTokenProvider`, without `quota_project`, and then `FakeTransport` and
`FaultTransport`, whose `body_crc32c` became `body_crc32`, std's CRC-32.
retry.zig's `isRetryable` covers the transport's failures only; the
statuses gcp.zig retries (RESOURCE_EXHAUSTED, INTERNAL, UNAVAILABLE,
DEADLINE_EXCEEDED) are its hook's. retry_after.zig reads only headers,
`x-ms-retry-after-ms` added: `serverDelayMs` takes no body or arena but
the header type, so retry_after.zig no longer imports transport.zig, the
`google.rpc.RetryInfo` delay and its `durationMs` stay Google's, and
`Asked` lost its `retry_info` form. loop.zig is rpc.zig's engine made
generic over a cloud's hook (`Engine(log_scope, Cloud)`): Google's error
body, RetryInfo and the gRPC statuses it retries are gcp.zig's hook's, the
quota project became the engine's `headers`, a 401 is known by its status
rather than by Google's error name, and the per-call `decode_error` and
engine `classify_refusal` became one engine `refusal`. Its tests run under
two hooks written in the tests, Google's shape and Azure ARM's. It also
refuses a path that does not start with `/`, bounds the body a hook reads,
and adds `pathOnOrigin`. Diagnostics.zig is errors.zig's with `status`
named `code`, a request id and a correlation id, and `format`, which
escapes control bytes.

tools/security_catalog.zig came from yaml.zig (7cd3941), not gcp.zig, and
tools/doc_examples.zig from yaml.zig too (7cd3941), with a check of the
documents' relative links added.

The TLS checks came from ekur (t78; its t380, t382, t383) and track it
the same way: src/tls_chain.zig and src/tls_cert.zig, tools/zig_tls.zig
(less ekur's TLS 1.2 ECDSA suites, with std's HTTP client added), and
test/security/tls_client_test.zig, with ekur's test certificates in
src/testdata/tls_chain (tools/tls_chain_certs.sh makes them, and its
README says what each chain is). tools/zig_tls.zig writes deps/zig-tls,
std's TLS and HTTP clients with the patches that call those checks;
`zig build test` fails when a copy is not exactly std's file from the
installed Zig plus the patches, and on a Zig upgrade `zig build zig-tls`
writes them again, or names the patch whose line std moved.
deps/zig-tls/VENDORED.md says what each patch is for and when it can go.
gnarl, zigvet and zigdep leave deps/ alone: it is std's code.
