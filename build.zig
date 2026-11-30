const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // The module a consumer imports: `b.dependency("rest_core", .{})
    // .module("rest_core")`. Its transport's HTTP client is std's, carried
    // in deps/zig-tls with a patched TLS client beneath it (t78).
    const tls = zigTls(b, target, optimize);
    const mod = b.addModule("rest_core", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "http_client", .module = tls.http_client }},
    });

    const test_filters = b.option(
        []const []const u8,
        "test-filter",
        "Skip tests whose names do not match any filter",
    ) orelse &.{};
    // Fuzzing needs the LLVM backend. The self-hosted x86_64 backend, the
    // Debug default there, emits no coverage instrumentation, so the fuzzer
    // would run blind. `zig build test -Dfuzz-runner --fuzz` fuzzes the
    // properties; `-Dtest-filter=fuzz` skips the tests that are not one.
    const fuzz_runner = b.option(
        bool,
        "fuzz-runner",
        "Build the tests for `zig build test --fuzz`: LLVM backend",
    ) orelse false;
    // Every test build runs under std's test runner with one fix, which
    // keeps std.debug from swallowing a task's cancel (see the top of
    // tools/test_runner.zig).
    const test_runner: std.Build.Step.Compile.TestRunner = .{ .path = b.path("tools/test_runner.zig"), .mode = .server };

    const test_step = b.step("test", "Run the unit, property and fuzz-corpus tests, zig fmt --check, zigvet, gnarl and zigdep");
    // The same tests and nothing else beside them, for CI's optimized jobs.
    const unit_step = b.step("test-unit", "Run the unit, property and fuzz-corpus tests, and nothing else");
    test_step.dependOn(unit_step);
    unit_step.dependOn(&b.addRunArtifact(b.addTest(.{
        .root_module = mod,
        .filters = test_filters,
        .test_runner = test_runner,
        .use_llvm = if (fuzz_runner) true else null,
    })).step);
    // src/tls_chain.zig is a module of its own, which the TLS client in
    // deps/zig-tls imports by name, so rest_core's tests do not reach its.
    unit_step.dependOn(&b.addRunArtifact(b.addTest(.{
        .name = "tls-chain",
        .root_module = tls.tls_chain,
        .filters = test_filters,
        .test_runner = test_runner,
    })).step);
    addZigTlsCheck(b, test_step, test_runner);
    // test/security/std_tls_probe.zig: std's TLS client handed a hostile
    // server's first flight, a case a run, for std_tls_test.zig. std panics
    // on each, so each runs in a process of its own, built Debug in every
    // mode the suite is: in ReleaseFast the same bytes go out of bounds
    // unseen.
    const std_tls_probe = b.addExecutable(.{ .name = "std-tls-probe", .root_module = b.createModule(.{
        .root_source_file = b.path("test/security/std_tls_probe.zig"),
        .target = target,
        .optimize = .debug,
    }) });
    const probe_bin = b.addOptions();
    probe_bin.addOptionPath("path", std_tls_probe.getEmittedBin());
    const probe_mod = probe_bin.createModule();

    // The security suite (test/security): a test per known attack, through
    // the public API only. Each is a row of test/security/CATALOG.md.
    const security_tests = b.addTest(.{
        .name = "security",
        .root_module = securityModule(b, target, optimize, mod, tls, probe_mod),
        .filters = test_filters,
        .test_runner = test_runner,
        .use_llvm = if (fuzz_runner) true else null,
    });
    unit_step.dependOn(&b.addRunArtifact(security_tests).step);
    // The examples README.md shows, each a test, so none can rot.
    unit_step.dependOn(&b.addRunArtifact(b.addTest(.{
        .name = "examples",
        .root_module = examplesModule(b, target, optimize, mod),
        .filters = test_filters,
        .test_runner = test_runner,
    })).step);
    // `Engine` holds a cloud's hook to its contract at compile time. Each
    // file in test/compile_fail breaks one rule, and must fail to compile
    // with the message that names it. (`contains` matches a line that ends
    // with the text, so each is a message's tail.)
    for ([_]struct { []const u8, []const u8 }{
        .{ "missing_decl", "has no pub bodyDelayMs: a Cloud hook declares RefusalError, refusal, retryable and bodyDelayMs, each pub (see loop.zig's doc)" },
        .{ "anyerror", ".RefusalError is anyerror, which would make every consumer's error set anyerror: name the refusals" },
        .{ "shared_name", ".RefusalError has TimedOut, which the transport or the token provider returns too, so the loop would take the refusal for that failure: give it a name of its own, as gcp.zig's ServerCancelled" },
    }) |case| {
        const refused = b.addObject(.{ .name = case[0], .root_module = b.createModule(.{
            .root_source_file = b.path(b.fmt("test/compile_fail/{s}.zig", .{case[0]})),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "rest_core", .module = mod }},
        }) });
        refused.expect_errors = .{ .contains = case[1] };
        unit_step.dependOn(&refused.step);
    }

    // The same tests with the library built ReleaseSafe and ReleaseFast. A
    // consumer builds this library in the mode it ships, and in ReleaseFast
    // `unreachable`, overflow and a cast out of range are undefined rather
    // than a panic. `zig build test test-release` runs all three.
    const release_step = b.step("test-release", "Run the unit tests with the library built ReleaseSafe and ReleaseFast");
    for ([_]std.lang.Optimize{ .safe, .fast }) |mode| {
        const release_tls = zigTls(b, target, mode);
        const release_mod = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = mode,
            .imports = &.{.{ .name = "http_client", .module = release_tls.http_client }},
        });
        release_step.dependOn(&b.addRunArtifact(b.addTest(.{
            .name = @tagName(mode),
            .root_module = release_mod,
            .filters = test_filters,
            .test_runner = test_runner,
        })).step);
        release_step.dependOn(&b.addRunArtifact(b.addTest(.{
            .name = b.fmt("tls-chain-{t}", .{mode}),
            .root_module = release_tls.tls_chain,
            .filters = test_filters,
            .test_runner = test_runner,
        })).step);
        release_step.dependOn(&b.addRunArtifact(b.addTest(.{
            .name = b.fmt("security-{t}", .{mode}),
            .root_module = securityModule(b, target, mode, release_mod, release_tls, probe_mod),
            .filters = test_filters,
            .test_runner = test_runner,
        })).step);
    }

    // tools/security_catalog.zig holds the catalog to the tests: a covered
    // row whose test is gone, or a `security: ...` test no row names, fails
    // `zig build test`. It reads files the build does not track, so it
    // always runs (it takes milliseconds).
    const catalog_tool = b.addExecutable(.{ .name = "security-catalog", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/security_catalog.zig"),
        .target = b.graph.host,
        .optimize = .safe,
    }) });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = catalog_tool.root_module, .test_runner = test_runner })).step);
    const check_catalog = b.addRunArtifact(catalog_tool);
    check_catalog.setCwd(b.path("."));
    // All of test/: the TLS tests in test/tls are security tests too.
    check_catalog.addArgs(&.{ "test/security/CATALOG.md", "test" });
    check_catalog.has_side_effects = true;
    test_step.dependOn(&check_catalog.step);
    // tools/provenance.zig: what gcp.zig (or yaml.zig) changed, since the
    // recorded commit, in each file ported from it. It reads the sibling
    // checkouts with git, so it is a step of its own, not part of `test`;
    // its own tests are.
    const provenance_tool = b.addExecutable(.{ .name = "provenance", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/provenance.zig"),
        .target = b.graph.host,
        .optimize = .safe,
    }) });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = provenance_tool.root_module, .test_runner = test_runner })).step);
    const run_provenance = b.addRunArtifact(provenance_tool);
    run_provenance.setCwd(b.path("."));
    run_provenance.has_side_effects = true;
    run_provenance.addPassthruArgs();
    b.step("provenance", "List what each ported file's source changed since its recorded commit (needs the sibling checkouts)").dependOn(&run_provenance.step);

    // tools/doc_examples.zig: each example README.md and docs/ show equals
    // its file in examples/, every example is shown and run, and every
    // relative link resolves. It reads files the build does not track, so
    // it always runs. `zig build doc-examples -- --fix` rewrites the
    // documents' copies from the files.
    const doc_examples = b.addExecutable(.{ .name = "doc-examples", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/doc_examples.zig"),
        .target = b.graph.host,
        .optimize = .safe,
    }) });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = doc_examples.root_module, .test_runner = test_runner })).step);
    const check_docs = b.addRunArtifact(doc_examples);
    check_docs.setCwd(b.path("."));
    check_docs.has_side_effects = true;
    test_step.dependOn(&check_docs.step);
    const fix_docs = b.addRunArtifact(doc_examples);
    fix_docs.setCwd(b.path("."));
    fix_docs.has_side_effects = true;
    fix_docs.addPassthruArgs();
    b.step("doc-examples", "Check the examples and links in README.md and docs/ (-- --fix: rewrite the examples from their files)").dependOn(&fix_docs.step);

    // TLS against `openssl s_server` (test/tls): certificate refusals and a
    // head line longer than a TLS record. It listens on a port and needs
    // openssl, so CI runs it as a job of its own; `test` only compiles it,
    // so it cannot rot.
    const tls_tests = b.addTest(.{
        .name = "tls",
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/tls/tls_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "rest_core", .module = mod },
                // The transport's TLS client, for a handshake driven
                // directly, as `mod`'s HTTP client has it.
                .{ .name = "zig_tls", .module = tls.tls_client },
            },
        }),
        .filters = test_filters,
        .test_runner = test_runner,
    });
    test_step.dependOn(&tls_tests.step);
    const run_tls = b.addRunArtifact(tls_tests);
    run_tls.has_side_effects = true;
    b.step("test-tls", "Run the TLS tests against openssl s_server (needs openssl, and a port to listen on)").dependOn(&run_tls.step);

    const security_step = b.step("security", "Run the security suite and check its catalog (test/security)");
    security_step.dependOn(&b.addRunArtifact(security_tests).step);
    security_step.dependOn(&check_catalog.step);

    // zigvet (github.com/kmoneil/zigvet) reports code the compiler accepts
    // that is almost certainly wrong. A program on the PATH, not a package;
    // `zig build test` runs it, so no change is tested without it. It skips
    // zig-pkg and hidden directories by itself.
    const lint = b.addSystemCommand(&.{ "zigvet", "build.zig", "src", "test", "tools", "examples" });
    lint.setCwd(b.path("."));
    b.step("lint", "Report code that compiles but is wrong (zigvet, from the PATH)").dependOn(&lint.step);
    test_step.dependOn(&lint.step);

    // gnarl (github.com/kmoneil/gnarl) holds each function to the complexity
    // limits of its class in complexity.zon, which also names the gnarl
    // release the code is judged by; complexity.baseline holds what is over
    // a limit today, so `--check` fails only what is new or worse. A pass
    // prints nothing. Always run: the build does not know what gnarl reads,
    // and a cached step would pass a regression unseen.
    const complexity = b.addSystemCommand(&.{ "gnarl", "--check", "." });
    complexity.setCwd(b.path("."));
    complexity.has_side_effects = true;
    b.step("complexity", "Fail a function newly over its complexity limit (gnarl, from the PATH)").dependOn(&complexity.step);
    test_step.dependOn(&complexity.step);

    // zigdep (github.com/kmoneil/zigdep), also on the PATH: a use of a name
    // the Zig building this has deprecated or removed fails the build, and
    // says what to write instead. --zig-exe reads the std of the zig running
    // the build, the one that compiles the code. Always run, as gnarl is:
    // what zigdep reads is not among the step's inputs. It leaves out
    // deps/zig-tls, std's own files, as zigvet does. zigdep has no Windows
    // release yet (zigdep/t39), so test leaves it out there; the other
    // runners catch what it would.
    const zigdep = b.addSystemCommand(&.{ "zigdep", "build.zig", "src", "test", "tools", "examples", "--zig-exe", b.graph.zig_exe });
    zigdep.setCwd(b.path("."));
    zigdep.has_side_effects = true;
    b.step("zigdep", "Fail on a use of a name Zig has deprecated or removed (zigdep, from the PATH; test runs it too, but on Windows)").dependOn(&zigdep.step);
    if (b.graph.host.result.os.tag != .windows) test_step.dependOn(&zigdep.step);

    const fmt_paths: []const std.Build.LazyPath = &.{ b.path("build.zig"), b.path("build.zig.zon"), b.path("src"), b.path("test"), b.path("tools"), b.path("examples") };
    test_step.dependOn(&b.addFmt(.{ .paths = fmt_paths, .check = true }).step);
    b.step("fmt", "Format the Zig in build.zig, build.zig.zon, src/, test/, tools/ and examples/").dependOn(&b.addFmt(.{ .paths = fmt_paths }).step);

    // `zig build bench`: what two per-response costs in the transport come
    // to, built ReleaseFast and run here (tools/bench.zig, t70). Not part of
    // `test`: its figures are read, not checked.
    const bench = b.addExecutable(.{ .name = "bench", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/bench.zig"),
        .target = target,
        .optimize = .fast,
        .imports = &.{.{ .name = "Crc32", .module = b.createModule(.{ .root_source_file = b.path("src/Crc32.zig") }) }},
    }) });
    b.step("bench", "Measure two per-response costs in the transport, ReleaseFast").dependOn(&b.addRunArtifact(bench).step);

    // The API reference, from the doc comments: zig-out/docs/index.html.
    const lib = b.addLibrary(.{ .name = "rest_core", .root_module = mod });
    const docs = b.addInstallDirectory(.{ .source_dir = lib.getEmittedDocs(), .install_dir = .prefix, .install_subdir = "docs" });
    b.step("docs", "Build the API reference into zig-out/docs").dependOn(&docs.step);
}

/// The security suite's module, over `rest_core` built as `mod` is.
fn securityModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, mod: *std.Build.Module, tls: ZigTls, probe: *std.Build.Module) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("test/security/security_test.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "rest_core", .module = mod },
            // The transport's TLS client, which tls_client_test.zig drives
            // over canned flights, as `mod`'s HTTP client has it, and the
            // certificates it sends (src/testdata/tls_chain).
            .{ .name = "zig_tls", .module = tls.tls_client },
            .{ .name = "tls_chain_certs", .module = b.createModule(.{ .root_source_file = b.path("src/testdata/tls_chain/certs.zig") }) },
            // std_tls_probe.zig's program, which std_tls_test.zig runs.
            .{ .name = "std_tls_probe_bin", .module = probe },
        },
    });
}

/// deps/zig-tls: std's TLS client, patched (t78: each signer in a
/// server's chain checked to be a CA, each certificate held to the limits
/// it states and checked before std parses it, an RSA signature held to
/// its key's length), and std's HTTP client over it, which the transport
/// uses. `tls_chain` is src/tls_chain.zig, the checks the patches call.
const ZigTls = struct {
    tls_chain: *std.Build.Module,
    tls_client: *std.Build.Module,
    http_client: *std.Build.Module,
};

fn zigTls(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) ZigTls {
    const tls_chain = b.createModule(.{ .root_source_file = b.path("src/tls_chain.zig"), .target = target, .optimize = optimize });
    const tls_client = b.createModule(.{
        .root_source_file = b.path("deps/zig-tls/Client.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "tls_chain", .module = tls_chain }},
    });
    const http_client = b.createModule(.{
        .root_source_file = b.path("deps/zig-tls/HttpClient.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zig_tls", .module = tls_client }},
    });
    return .{ .tls_chain = tls_chain, .tls_client = tls_client, .http_client = http_client };
}

/// tools/zig_tls.zig writes deps/zig-tls from std's two files in the Zig
/// that builds rest-core (`zig build zig-tls`), and `zig build test`
/// fails when the copies are not exactly that, so a Zig upgrade, or an
/// edit by hand, cannot leave an old copy behind.
fn addZigTlsCheck(b: *std.Build, test_step: *std.Build.Step, test_runner: std.Build.Step.Compile.TestRunner) void {
    const tool = b.addExecutable(.{ .name = "zig-tls", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/zig_tls.zig"),
        .target = b.graph.host,
        .optimize = .safe,
    }) });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = tool.root_module, .test_runner = test_runner })).step);
    inline for (.{ "--write", "--check" }) |mode| {
        const run = b.addRunArtifact(tool);
        run.setCwd(b.path("."));
        run.addArg(mode);
        run.addFileArg(std.Build.LazyPath.zig_lib.path(b, "std/crypto/tls/Client.zig"));
        run.addFileArg(std.Build.LazyPath.zig_lib.path(b, "std/http/Client.zig"));
        run.addArg("deps/zig-tls");
        run.has_side_effects = true;
        if (comptime std.mem.eql(u8, mode, "--write"))
            b.step("zig-tls", "Write deps/zig-tls from this Zig's std: its TLS and HTTP clients, patched (t78)").dependOn(&run.step)
        else
            test_step.dependOn(&run.step);
    }
}

/// The examples' module, over `rest_core` built as `mod` is.
fn examplesModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, mod: *std.Build.Module) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("examples/all.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "rest_core", .module = mod }},
    });
}
