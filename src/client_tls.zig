const std = @import("std");
const builtin = @import("builtin");
const compat = @import("compat.zig");
const win32 = @import("win32.zig");
const ssl_c = @import("ssl_c");

pub const Verification = enum { system_roots, disabled };

pub const Context = struct {
    ctx: *ssl_c.SSL_CTX,
    missing_system_roots: bool,
};

/// The caller owns the context and decides how to handle a missing trust store.
pub fn createContext(verification: Verification) ?Context {
    const ctx = ssl_c.SSL_CTX_new(ssl_c.TLS_client_method()) orelse return null;
    if (verification == .disabled) {
        ssl_c.SSL_CTX_set_verify(ctx, ssl_c.SSL_VERIFY_NONE, null);
        return .{ .ctx = ctx, .missing_system_roots = false };
    }
    ssl_c.SSL_CTX_set_verify(ctx, ssl_c.SSL_VERIFY_PEER, null);
    return .{ .ctx = ctx, .missing_system_roots = !loadSystemRoots(ctx) };
}

/// Attach TLS to a connected socket and configure the expected peer identity.
/// BoringSSL borrows the socket. The caller drives the handshake and frees the SSL object.
pub fn createSession(ctx: *ssl_c.SSL_CTX, sock: compat.socket_t, host: []const u8) error{ AllocationFailed, PeerSetupFailed }!*ssl_c.SSL {
    const ssl = ssl_c.SSL_new(ctx) orelse return error.AllocationFailed;
    errdefer ssl_c.SSL_free(ssl);
    _ = ssl_c.SSL_set_fd(ssl, compat.socketToFd(sock));

    var host_buf: [256]u8 = undefined;
    const host_z = std.fmt.bufPrintSentinel(&host_buf, "{s}", .{host}, 0) catch return error.PeerSetupFailed;
    if (std.Io.net.IpAddress.parse(host, 0)) |_| {
        // Use the certificate's IP SAN. SNI only carries DNS names.
        if (ssl_c.X509_VERIFY_PARAM_set1_ip_asc(ssl_c.SSL_get0_param(ssl), host_z.ptr) != 1) return error.PeerSetupFailed;
    } else |_| {
        _ = ssl_c.SSL_set_tlsext_host_name(ssl, host_z.ptr);
        if (ssl_c.SSL_set1_host(ssl, host_z.ptr) != 1) return error.PeerSetupFailed;
    }
    return ssl;
}

/// Root bundles tried after BoringSSL's defaults (`/etc/ssl/cert.pem`, `/etc/ssl/certs`,
/// `SSL_CERT_FILE`/`SSL_CERT_DIR`). The first that loads wins.
const root_bundles = [_][:0]const u8{
    "/etc/ssl/cert.pem", // macOS, Alpine, Arch
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt", // Fedora, RHEL
    "/etc/ssl/ca-bundle.pem", // openSUSE
};

/// Load the OS trust store into `ctx` for verifying peers. BoringSSL
/// built from source doesn't know the platform stores, so macOS and Linux load a
/// PEM bundle and Windows copies the system ROOT store. False if nothing loaded.
fn loadSystemRoots(ctx: *ssl_c.SSL_CTX) bool {
    defer ssl_c.ERR_clear_error();
    if (builtin.os.tag == .windows) return loadWindowsRoots(ctx) > 0;
    _ = ssl_c.SSL_CTX_set_default_verify_paths(ctx);
    if (compat.getenv("SSL_CERT_FILE") != null or compat.getenv("SSL_CERT_DIR") != null) return true;
    for (root_bundles) |path| {
        if (ssl_c.SSL_CTX_load_verify_locations(ctx, path.ptr, null) == 1) return true;
    }
    return false;
}

fn loadWindowsRoots(ctx: *ssl_c.SSL_CTX) usize {
    const store = ssl_c.SSL_CTX_get_cert_store(ctx);
    const sys_store = win32.CertOpenSystemStoreW(0, std.unicode.utf8ToUtf16LeStringLiteral("ROOT")) orelse return 0;
    defer _ = win32.CertCloseStore(sys_store, 0);
    var added: usize = 0;
    // CertEnumCertificatesInStore frees the previous context on each call.
    var prev: ?*const win32.CERT_CONTEXT = null;
    while (win32.CertEnumCertificatesInStore(sys_store, prev)) |cc| : (prev = cc) {
        var der: [*c]const u8 = cc.pbCertEncoded;
        const x509 = ssl_c.d2i_X509(null, &der, @intCast(cc.cbCertEncoded)) orelse continue;
        defer ssl_c.X509_free(x509);
        if (ssl_c.X509_STORE_add_cert(store, x509) == 1) added += 1;
    }
    return added;
}

test "client TLS context finds the OS trust store" {
    const client = createContext(.system_roots) orelse return error.SslCtx;
    defer ssl_c.SSL_CTX_free(client.ctx);
    try std.testing.expect(!client.missing_system_roots);
}
