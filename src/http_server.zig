const std = @import("std");
const posix = std.posix;
const log = @import("log.zig");
const shutdown = @import("shutdown.zig");
const compat = @import("compat.zig");
const http_wire = @import("http_wire.zig");
const rt = @import("rt.zig");
const builtin = @import("builtin");
const win32 = @import("win32.zig");

/// Bind the HTTP listener on port 80. Separate from `serve` so startup can
/// fail before the TUI opens when the port is taken.
pub fn listen(bind_addr: []const u8) !compat.socket_t {
    const address = std.Io.net.IpAddress.parse(bind_addr, 80) catch |e| {
        log.err("component=http op=addr_parse error={any}", .{e});
        return e;
    };
    return compat.tcpListen(address) catch |e| {
        log.err("component=http op=bind port=80 error={any}", .{e});
        return e;
    };
}

var http_workers: std.atomic.Value(u32) = .init(0);
const max_http_workers = 8;

/// Serve on a listener from `listen` until shutdown. Takes ownership of `listener`.
pub fn serve(listener: compat.socket_t, bind_addr: []const u8, loopback_only: bool, domain: []const u8, ca_pem_path: []const u8, ca_der_path: []const u8) void {
    defer compat.closeSocket(listener);

    var group: std.Io.Group = .init;
    defer group.cancel(rt.io());

    log.info("component=http op=listening ip={s} port=80 host={s}", .{ bind_addr, domain });

    var consecutive_failures: u32 = 0;
    while (shutdown.isRunning()) {
        // Poll with 1-second timeout before accept
        var fds = [1]compat.pollfd{
            .{ .fd = listener, .events = compat.POLL.IN, .revents = 0 },
        };
        const ready = compat.poll(&fds, 1000) catch |e| {
            log.err("component=http op=poll error={any}", .{e});
            continue;
        };
        if (ready == 0) continue; // timeout, re-check shutdown

        const conn = compat.accept(listener) catch |e| {
            log.err("component=http op=accept error={any}", .{e});
            consecutive_failures += 1;
            const backoff_ms: u64 = @min(5000, @as(u64, 100) << @intCast(@min(consecutive_failures, 6)));
            rt.sleepMs(backoff_ms);
            continue;
        };
        consecutive_failures = 0;
        // Default mode: only this machine may connect (see ProxyConfig.loopback_only).
        if (loopback_only and !compat.isLoopback(conn.addr)) {
            log.info("component=http op=reject_remote", .{});
            compat.closeSocket(conn.sock);
            continue;
        }

        // Set receive timeout to prevent slow clients from exhausting the workers
        setRecvTimeout(conn.sock, 5);

        const stream = compat.SocketStream{ .handle = conn.sock };
        // All workers busy: hold this connection until one frees up (further
        // clients wait in the listen backlog), like the old queued thread pool.
        if (!rt.acquireWorkerSlot(&http_workers, max_http_workers, shutdown.isRunning)) {
            stream.close();
            break;
        }
        rt.spawnWorker(rt.io(), &group, handleRequest, .{ stream, domain, ca_pem_path, ca_der_path }, rejectRequest, .{stream});
    }
}

fn rejectRequest(stream: compat.SocketStream) void {
    _ = http_workers.fetchSub(1, .acq_rel);
    log.err("component=http op=pool_spawn error=ConcurrencyUnavailable", .{});
    stream.close();
}

fn setRecvTimeout(sock: compat.socket_t, seconds: u32) void {
    if (builtin.os.tag == .windows) {
        // Windows SO_RCVTIMEO takes DWORD milliseconds
        const bytes = std.mem.toBytes(@as(u32, seconds * 1000));
        _ = win32.setsockopt(sock, 0xffff, 0x1006, &bytes, bytes.len); // SOL_SOCKET, SO_RCVTIMEO
    } else {
        const timeout = posix.timeval{ .sec = @intCast(seconds), .usec = 0 };
        posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&timeout)) catch {};
    }
}

const Platform = enum { ios, android, desktop };

fn detectPlatform(headers: []const u8) Platform {
    // Scan User-Agent header
    var iter = std.mem.splitSequence(u8, headers, "\r\n");
    while (iter.next()) |line| {
        if (std.ascii.startsWithIgnoreCase(line, "user-agent:")) {
            const ua = line["user-agent:".len..];
            if (std.mem.indexOf(u8, ua, "iPhone") != null or
                std.mem.indexOf(u8, ua, "iPad") != null or
                std.mem.indexOf(u8, ua, "iPod") != null)
                return .ios;
            if (std.mem.indexOf(u8, ua, "Android") != null)
                return .android;
            return .desktop;
        }
    }
    return .desktop;
}

fn handleRequest(stream: compat.SocketStream, domain: []const u8, ca_pem_path: []const u8, ca_der_path: []const u8) void {
    defer _ = http_workers.fetchSub(1, .acq_rel);
    defer stream.close();

    // Read request
    var buf: [16384]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = stream.read(buf[total..]) catch |e| {
            // On Windows, connection reset/aborted by client surfaces as
            // error.Unexpected — treat it like a closed connection.
            if (e == error.Unexpected or e == error.ConnectionResetByPeer) return;
            log.err("component=http op=read error={any}", .{e});
            return;
        };
        if (n == 0) return;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n") != null) break;
    }
    if (total == 0) return;

    // Parse request line to get path
    const first_line_end = std.mem.indexOf(u8, buf[0..total], "\r\n") orelse {
        sendError(stream, "414 URI Too Long");
        return;
    };
    const request_line = buf[0..first_line_end];

    // Extract method and path
    var parts = std.mem.splitScalar(u8, request_line, ' ');
    const method = parts.next() orelse return;
    const path = parts.next() orelse return;
    const head_end = std.mem.indexOf(u8, buf[0..total], "\r\n\r\n") orelse total;
    const req_headers = if (first_line_end + 2 <= head_end) buf[first_line_end + 2 .. head_end] else buf[0..0];

    log.info("component=http method={s} uri={s}", .{ method, path });

    if (std.mem.eql(u8, path, "/ca")) {
        const platform = detectPlatform(buf[0..total]);
        serveCaPage(stream, domain, platform);
    } else if (std.mem.eql(u8, path, "/ca.cer")) {
        serveFile(stream, ca_der_path, "application/x-x509-ca-cert", "zlodevCA.cer") catch {
            serveFile(stream, ca_pem_path, "application/x-pem-file", "zlodevCA.pem") catch {
                sendError(stream, "500 Internal Server Error");
            };
        };
    } else if (std.mem.eql(u8, path, "/ca.pem")) {
        serveFile(stream, ca_pem_path, "application/x-pem-file", "zlodevCA.pem") catch {
            sendError(stream, "500 Internal Server Error");
        };
    } else if (http_wire.isHealthCheck(path)) {
        const health_response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        stream.writeAll(health_response) catch return;
    } else {
        // Reject paths with CRLF to prevent header injection
        for (path) |ch| {
            if (ch == '\r' or ch == '\n') {
                const bad_response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request";
                stream.writeAll(bad_response) catch return;
                return;
            }
        }
        // Redirect to HTTPS
        // Written in parts: OAuth callback URLs run to several KB.
        const host = redirectHost(http_wire.getHeaderValue(req_headers, "host:"), domain);
        for ([_][]const u8{
            "HTTP/1.1 302 Found\r\nContent-Type: text/plain; charset=utf-8\r\nLocation: https://",
            host,
            path,
            "\r\nContent-Length: 0\r\n\r\n",
        }) |part| stream.writeAll(part) catch return;
    }
}

fn serveCaPage(stream: compat.SocketStream, domain: []const u8, platform: Platform) void {
    const page = caPage(domain, platform);
    var header_buf: [256]u8 = undefined;
    const header = std.fmt.bufPrint(&header_buf,
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: text/html; charset=utf-8\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Cache-Control: no-cache\r\n" ++
            "\r\n", .{page.len}) catch return;
    stream.writeAll(header) catch return;
    stream.writeAll(page) catch return;
}

fn caPage(domain: []const u8, platform: Platform) []const u8 {
    _ = domain;
    return switch (platform) {
        .ios => ca_page_ios,
        .android => ca_page_android,
        .desktop => ca_page_desktop,
    };
}

const ca_page_style =
    \\<!DOCTYPE html>
    \\<html lang="en"><head><meta charset="utf-8">
    \\<meta name="viewport" content="width=device-width, initial-scale=1">
    \\<title>zlodev - Install CA Certificate</title>
    \\<style>
    \\*{box-sizing:border-box;margin:0;padding:0}
    \\body{font-family:-apple-system,system-ui,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    \\background:#0f1117;color:#e1e4e8;min-height:100vh;display:flex;justify-content:center;padding:2rem 1rem}
    \\.wrap{max-width:540px;width:100%}
    \\h1{font-size:1.5rem;margin-bottom:.25rem;color:#fff}
    \\.sub{color:#8b949e;margin-bottom:2rem;font-size:.95rem}
    \\.badge{display:inline-block;background:#1f6feb33;color:#58a6ff;padding:.15rem .6rem;
    \\border-radius:1rem;font-size:.8rem;margin-bottom:1.5rem;border:1px solid #1f6feb55}
    \\.card{background:#161b22;border:1px solid #30363d;border-radius:.75rem;padding:1.5rem;margin-bottom:1.25rem}
    \\.card h2{font-size:1.05rem;margin-bottom:1rem;color:#fff}
    \\.step{display:flex;gap:.75rem;margin-bottom:1rem}
    \\.step:last-child{margin-bottom:0}
    \\.num{flex-shrink:0;width:1.6rem;height:1.6rem;background:#1f6feb;color:#fff;
    \\border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:.8rem;font-weight:600;margin-top:.1rem}
    \\.step p{font-size:.9rem;line-height:1.5}
    \\.step code{background:#1f6feb22;color:#58a6ff;padding:.1rem .35rem;border-radius:.25rem;font-size:.8rem}
    \\.btn{display:block;width:100%;padding:.85rem;background:#1f6feb;color:#fff;border:none;
    \\border-radius:.5rem;font-size:1rem;font-weight:600;cursor:pointer;text-align:center;text-decoration:none;margin-top:1.5rem}
    \\.btn:hover{background:#388bfd}
    \\.btn-alt{background:transparent;border:1px solid #30363d;color:#8b949e;font-size:.85rem;margin-top:.75rem}
    \\.btn-alt:hover{border-color:#58a6ff;color:#58a6ff}
    \\.note{color:#8b949e;font-size:.8rem;margin-top:1rem;line-height:1.5}
    \\</style></head><body><div class="wrap">
    \\<h1>zlodev</h1>
    \\<p class="sub">Local development CA certificate</p>
    \\
;

const ca_page_ios = ca_page_style ++
    \\<span class="badge">iOS</span>
    \\<div class="card"><h2>Install Certificate Profile</h2>
    \\<div class="step"><div class="num">1</div>
    \\<p>Tap the download button below. Safari will show <strong>"This website is trying to download a configuration profile"</strong> &mdash; tap <strong>Allow</strong>.</p></div>
    \\<div class="step"><div class="num">2</div>
    \\<p>Open <strong>Settings</strong> &rarr; <strong>General</strong> &rarr; <strong>VPN &amp; Device Management</strong>. Tap the <strong>zlodev</strong> profile and tap <strong>Install</strong>.</p></div>
    \\<div class="step"><div class="num">3</div>
    \\<p>Go to <strong>Settings</strong> &rarr; <strong>General</strong> &rarr; <strong>About</strong> &rarr; <strong>Certificate Trust Settings</strong>. Enable full trust for the <strong>zlodev</strong> root certificate.</p></div>
    \\</div>
    \\<a class="btn" href="/ca.cer">Download Certificate</a>
    \\<a class="btn btn-alt" href="/ca.pem">Download PEM format</a>
    \\<p class="note">The certificate is only valid for local development domains. It is unique to your machine and was generated locally.</p>
    \\</div></body></html>
;

const ca_page_android = ca_page_style ++
    \\<span class="badge">Android</span>
    \\<div class="card"><h2>Install CA Certificate</h2>
    \\<div class="step"><div class="num">1</div>
    \\<p>Tap the download button below to save the certificate file.</p></div>
    \\<div class="step"><div class="num">2</div>
    \\<p>Open <strong>Settings</strong> &rarr; <strong>Security</strong> (or <strong>Biometrics &amp; Security</strong>) &rarr; <strong>Encryption &amp; Credentials</strong> &rarr; <strong>Install a certificate</strong> &rarr; <strong>CA certificate</strong>.</p></div>
    \\<div class="step"><div class="num">3</div>
    \\<p>Tap <strong>Install anyway</strong> when warned, then select the downloaded <code>zlodevCA.cer</code> file.</p></div>
    \\<div class="step"><div class="num">4</div>
    \\<p>Verify installation: go to <strong>Encryption &amp; Credentials</strong> &rarr; <strong>Trusted credentials</strong> &rarr; <strong>User</strong> tab. You should see the zlodev certificate.</p></div>
    \\</div>
    \\<a class="btn" href="/ca.cer">Download Certificate</a>
    \\<a class="btn btn-alt" href="/ca.pem">Download PEM format</a>
    \\<p class="note">On some Android versions the path may differ. Look for "Install certificates" or "Credential storage" in Settings search. The certificate is only valid for local development domains.</p>
    \\</div></body></html>
;

const ca_page_desktop = ca_page_style ++
    \\<span class="badge">Desktop</span>
    \\<div class="card"><h2>Certificate Already Trusted</h2>
    \\<div class="step"><div class="num">&#10003;</div>
    \\<p>The CA certificate was added to your system trust store during <code>zlodev install</code>. Your desktop browser should already trust it.</p></div>
    \\</div>
    \\<div class="card"><h2>Installing on a Mobile Device?</h2>
    \\<div class="step"><div class="num">1</div>
    \\<p>Make sure your phone is on the same network as this machine.</p></div>
    \\<div class="step"><div class="num">2</div>
    \\<p>Open this page on your phone's browser. The page will show platform-specific instructions.</p></div>
    \\</div>
    \\<a class="btn" href="/ca.cer">Download Certificate (DER)</a>
    \\<a class="btn btn-alt" href="/ca.pem">Download Certificate (PEM)</a>
    \\<p class="note">The certificate is unique to your machine and was generated locally. It is only valid for local development domains.</p>
    \\</div></body></html>
;

fn serveFile(stream: compat.SocketStream, file_path: []const u8, content_type: []const u8, filename: []const u8) !void {
    const content = try std.Io.Dir.cwd().readFileAlloc(rt.io(), file_path, std.heap.page_allocator, .limited(1024 * 1024));
    defer std.heap.page_allocator.free(content);

    var resp_buf: [512]u8 = undefined;
    const header = try std.fmt.bufPrint(&resp_buf,
        "HTTP/1.1 200 OK\r\n" ++
            "Content-Type: {s}\r\n" ++
            "Content-Disposition: attachment; filename=\"{s}\"\r\n" ++
            "Content-Length: {d}\r\n" ++
            "\r\n", .{ content_type, filename, content.len });

    try stream.writeAll(header);
    try stream.writeAll(content);
}

fn sendError(stream: compat.SocketStream, status: []const u8) void {
    var buf: [256]u8 = undefined;
    const response = std.fmt.bufPrint(&buf,
        "HTTP/1.1 {s}\r\nContent-Length: 0\r\n\r\n", .{status}) catch return;
    stream.writeAll(response) catch {};
}

/// Host for the HTTPS redirect: the request's Host (without port) when it is the
/// zlodev domain or a subdomain of it, else the domain. Never an outside site.
fn redirectHost(host_header: ?[]const u8, domain: []const u8) []const u8 {
    const raw = host_header orelse return domain;
    const host = if (std.mem.indexOfScalar(u8, raw, ':')) |c| raw[0..c] else raw;
    return if (http_wire.sameSiteHost(host, domain)) host else domain;
}

test "http_server compiles on every target" {
    std.testing.refAllDecls(@This());
}

test "redirectHost keeps a subdomain and strips the port" {
    try std.testing.expectEqualStrings("api.dev.lo", redirectHost("api.dev.lo", "dev.lo"));
    try std.testing.expectEqualStrings("API.DEV.LO", redirectHost("API.DEV.LO:80", "dev.lo"));
    try std.testing.expectEqualStrings("dev.lo", redirectHost("dev.lo:80", "dev.lo"));
}

test "redirectHost falls back to the domain for other or missing hosts" {
    try std.testing.expectEqualStrings("dev.lo", redirectHost("evil.com", "dev.lo"));
    try std.testing.expectEqualStrings("dev.lo", redirectHost("dev.lo.evil.com", "dev.lo"));
    try std.testing.expectEqualStrings("dev.lo", redirectHost(null, "dev.lo"));
    try std.testing.expectEqualStrings("dev.lo", redirectHost("", "dev.lo"));
}

test "a redirect carries a URL of several KB" {
    const listener = try compat.tcpListen(try std.Io.net.IpAddress.parseIp4("127.0.0.1", 18921));
    defer compat.closeSocket(listener);
    const client = compat.SocketStream{ .handle = try compat.tcpConnect(try std.Io.net.IpAddress.parseIp4("127.0.0.1", 18921)) };
    defer client.close();
    const conn = try compat.accept(listener);

    var path: [6000]u8 = @splat('a');
    path[0] = '/';
    try client.writeAll("GET ");
    try client.writeAll(&path);
    try client.writeAll(" HTTP/1.1\r\nHost: dev.lo\r\n\r\n");
    _ = http_workers.fetchAdd(1, .acq_rel); // handleRequest releases it
    handleRequest(.{ .handle = conn.sock }, "dev.lo", "", "");

    var buf: [8192]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.startsWith(u8, buf[0..total], "HTTP/1.1 302 Found\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "Location: https://dev.lo/aaa") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], path[1..] ++ "\r\n") != null);
}
