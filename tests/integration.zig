const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;

const binary_path = switch (builtin.os.tag) {
    .windows => "zig-out\\bin\\zlodev.exe",
    else => "zig-out/bin/zlodev",
};

const hostname_max = if (builtin.os.tag == .windows) 256 else std.posix.HOST_NAME_MAX;

test "DNS-only startup rejects proxy options from the CLI and config file" {
    const binary = try std.Io.Dir.cwd().realPathFileAlloc(testing.io, binary_path, testing.allocator);
    defer testing.allocator.free(binary);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const cases = [_]struct { name: []const u8, value: []const u8 = "" }{
        .{ .name = "port", .value = "=3000" },
        .{ .name = "bind", .value = "=0.0.0.0" },
        .{ .name = "no-tui" },
        .{ .name = "max-body", .value = "=10M" },
        .{ .name = "timeout", .value = "=30" },
        .{ .name = "share" },
        .{ .name = "command", .value = "=true" },
    };
    for (cases) |case| {
        var flag_buf: [64]u8 = undefined;
        var msg_buf: [128]u8 = undefined;
        const flag = try std.fmt.bufPrint(&flag_buf, "--{s}{s}", .{ case.name, case.value });

        try tmp.dir.writeFile(testing.io, .{ .sub_path = ".zlodev", .data = "" });
        const cli_msg = try std.fmt.bufPrint(&msg_buf, "--dns cannot be combined with --{s}\n", .{case.name});
        try expectDnsOnlyConflict(tmp.dir, &.{ binary, "start", "--dns", flag }, cli_msg);

        try tmp.dir.writeFile(testing.io, .{ .sub_path = ".zlodev", .data = flag[2..] });
        const config_msg = try std.fmt.bufPrint(&msg_buf, "--dns cannot be combined with '{s}' from .zlodev\n", .{case.name});
        try expectDnsOnlyConflict(tmp.dir, &.{ binary, "start", "--dns" }, config_msg);
    }
}

fn expectDnsOnlyConflict(cwd: std.Io.Dir, argv: []const []const u8, message: []const u8) !void {
    const result = try std.process.run(testing.allocator, testing.io, .{
        .argv = argv,
        .cwd = .{ .dir = cwd },
        .timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } },
    });
    defer testing.allocator.free(result.stdout);
    defer testing.allocator.free(result.stderr);
    try testing.expectEqual(std.process.Child.Term{ .exited = 1 }, result.term);
    try testing.expectEqualStrings(message, result.stderr);
}

fn runCmd(argv: []const []const u8) !std.process.Child.Term {
    var child = try std.process.spawn(testing.io, .{ .argv = argv, .stdin = .ignore });
    return child.wait(testing.io);
}

fn runCmdExpectSuccess(argv: []const []const u8) !void {
    const term = try runCmd(argv);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
}

/// Background processes get their own process group (POSIX), so killProcess can
/// stop children they fork too, like gunicorn's workers.
fn startBackground(argv: []const []const u8) !std.process.Child {
    return std.process.spawn(testing.io, .{
        .argv = argv,
        .stdin = .ignore,
        .pgid = if (builtin.os.tag == .windows) null else 0,
    });
}

/// SIGTERM the whole group and reap the leader, then SIGKILL anything left. Killing
/// only gunicorn's master left its workers running; on Linux CI the runner then had
/// to clean them up as orphans when the job ended.
fn killProcess(child: *std.process.Child) void {
    if (builtin.os.tag == .windows) return child.kill(testing.io);
    const pgid: std.posix.pid_t = @intCast(child.id.?);
    std.posix.kill(-pgid, .TERM) catch {};
    _ = child.wait(testing.io) catch {};
    std.posix.kill(-pgid, .KILL) catch {};
}

fn getHostname(buf: *[hostname_max]u8) []const u8 {
    if (builtin.os.tag == .windows) {
        const name = testing.environ.getAlloc(testing.allocator, "COMPUTERNAME") catch return "localhost";
        defer testing.allocator.free(name);
        const len = @min(name.len, buf.len);
        @memcpy(buf[0..len], name[0..len]);
        return buf[0..len];
    }
    const hostname = std.posix.gethostname(buf) catch return "unknown";
    if (std.mem.endsWith(u8, hostname, ".local")) {
        return hostname[0 .. hostname.len - 6];
    }
    return hostname;
}

const null_dev = if (builtin.os.tag == .windows) "NUL" else "/dev/null";

/// Poll a URL until it returns HTTP 200, or timeout.
/// Set insecure=true for HTTPS polling before trust store may be visible.
fn pollUrl(url: []const u8, timeout_ms: u64, insecure: bool) !void {
    const start = std.Io.Timestamp.now(testing.io, .real).toMilliseconds();
    while (true) {
        const term = if (insecure)
            runCmd(&.{ "curl", "-sf", "--insecure", "--max-time", "2", "-o", null_dev, url })
        else
            runCmd(&.{ "curl", "-sf", "--max-time", "2", "-o", null_dev, url });
        if (term) |t| {
            if (std.meta.eql(t, std.process.Child.Term{ .exited = 0 })) return;
        } else |_| {}
        const elapsed: u64 = @intCast(std.Io.Timestamp.now(testing.io, .real).toMilliseconds() - start);
        if (elapsed > timeout_ms) return error.PollTimeout;
        testing.io.sleep(.fromMilliseconds(200), .awake) catch {};
    }
}

// --- Windows: minimal health check test ---

test "windows: health endpoint" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;

    // Install (force to handle leftover state from previous runs)
    try runCmdExpectSuccess(&.{ binary_path, "install", "-f" });
    defer {
        _ = runCmd(&.{ binary_path, "uninstall" }) catch {};
    }

    // Start proxy (no upstream needed for the health check)
    var proxy = try startBackground(&.{ binary_path, "start", "--no-tui" });
    defer killProcess(&proxy);

    // Poll for readiness
    try pollUrl("https://dev.lo/.zlodev/health", 30_000, true);

    // Test HTTPS health check (--ssl-no-revoke: Schannel can't check CRL for local CA)
    try runCmdExpectSuccess(&.{ "curl", "-sf", "--ssl-no-revoke", "https://dev.lo/.zlodev/health" });

    // Test HTTP health check
    try runCmdExpectSuccess(&.{ "curl", "-sf", "http://dev.lo/.zlodev/health" });
}

// --- Local mode (mDNS) smoke test ---

test "local mode: mDNS smoke test" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    // Start httpbin on port 9000
    var httpbin = try startBackground(&.{ "gunicorn", "httpbin:app", "-b", "0.0.0.0:9000" });
    defer killProcess(&httpbin);
    try pollUrl("http://localhost:9000/get", 60_000, false);

    // Install --local (force to handle leftover state from previous runs)
    try runCmdExpectSuccess(&.{ binary_path, "install", "-l", "-f" });
    defer {
        _ = runCmd(&.{ binary_path, "uninstall", "-l" }) catch {};
    }

    // Start proxy
    var proxy = try startBackground(&.{ binary_path, "start", "--local", "--no-tui", "--port=9000" });
    defer killProcess(&proxy);

    // Build URL: hostname.local
    var hostname_buf: [hostname_max]u8 = undefined;
    const hostname = getHostname(&hostname_buf);
    var url_buf: [512]u8 = undefined;
    const health_url = std.fmt.bufPrint(&url_buf, "https://{s}.local/.zlodev/health", .{hostname}) catch return error.SkipZigTest;

    // Poll — if mDNS doesn't work (Linux CI), skip gracefully
    pollUrl(health_url, 30_000, true) catch |e| {
        if (e == error.PollTimeout) {
            // Only a missing name is a reason to skip, not a zlodev that didn't start.
            try pollUrl("https://127.0.0.1/.zlodev/health", 2_000, true);
            std.debug.print("mDNS not available, skipping local mode test\n", .{});
            return error.SkipZigTest;
        }
        return e;
    };

    // Smoke test
    var get_url_buf: [512]u8 = undefined;
    const get_url = std.fmt.bufPrint(&get_url_buf, "https://{s}.local/get", .{hostname}) catch return error.SkipZigTest;
    try runCmdExpectSuccess(&.{ "curl", "-sf", get_url });
}

// --- Default mode (dev.lo) full integration ---

test "dev.lo: full integration" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    // Start httpbin instances
    var httpbin1 = try startBackground(&.{ "gunicorn", "httpbin:app", "-b", "0.0.0.0:9000" });
    defer killProcess(&httpbin1);

    // Use sh -c to set SCRIPT_NAME while inheriting the full environment
    var httpbin2 = try startBackground(&.{ "sh", "-c", "SCRIPT_NAME=/api gunicorn httpbin:app -b 0.0.0.0:9001" });
    defer killProcess(&httpbin2);

    var httpbin3 = try startBackground(&.{ "gunicorn", "httpbin:app", "-b", "0.0.0.0:9002" });
    defer killProcess(&httpbin3);

    // Wait for all httpbin instances
    try pollUrl("http://localhost:9000/get", 60_000, false);
    try pollUrl("http://localhost:9001/api/get", 60_000, false);
    try pollUrl("http://localhost:9002/get", 60_000, false);

    // Install (force to handle leftover state from previous runs)
    try runCmdExpectSuccess(&.{ binary_path, "install", "-f" });
    defer {
        _ = runCmd(&.{ binary_path, "uninstall" }) catch {};
    }

    // Start proxy with routes
    var proxy = try startBackground(&.{
        binary_path,         "start",
        "--no-tui",          "--port=9000",
        "--route=/api=9001", "--route=api=9002",
        "--route=remote=httpbin.org:443",
    });
    defer killProcess(&proxy);

    // Poll for proxy readiness
    try pollUrl("https://dev.lo/.zlodev/health", 30_000, true);

    // Run hurl test files (macOS only — Linux system trust store may be stale)
    if (builtin.os.tag == .macos) {
        try runCmdExpectSuccess(&.{ "hurl", "--test", "tests/hurl/proxy.hurl" });
        try runCmdExpectSuccess(&.{ "hurl", "--test", "tests/hurl/redirect.hurl" });
        try runCmdExpectSuccess(&.{ "hurl", "--test", "tests/hurl/path-routing.hurl" });
        try runCmdExpectSuccess(&.{ "hurl", "--test", "tests/hurl/subdomain-routing.hurl" });

        // Remote test — allowed to fail (httpbin.org may be down)
        const remote_term = try runCmd(&.{ "hurl", "--test", "tests/hurl/remote.hurl" });
        if (!std.meta.eql(remote_term, std.process.Child.Term{ .exited = 0 })) {
            std.debug.print("WARNING: remote.hurl failed (httpbin.org may be unreachable), continuing\n", .{});
        }
    }

    // Curl DNS verification — no --resolve, no --cacert
    try runCmdExpectSuccess(&.{ "curl", "-sf", "https://dev.lo/get" });
}
