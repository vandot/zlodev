const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const version = b.option([]const u8, "version", "Version string") orelse "dev";
    const max_entries = b.option(u32, "max-entries", "Max request entries in ring buffer [default 500]") orelse 500;

    const options = b.addOptions();
    options.addOption([]const u8, "version", version);
    options.addOption(u32, "max_entries", max_entries);

    const boringssl = b.dependency("boringssl", .{});

    // Build BoringSSL crypto and ssl static libraries
    const crypto_lib = buildCrypto(b, boringssl, target, optimize);
    const ssl_lib = buildSSL(b, boringssl, target, optimize);

    // CI keeps the finished libraries between runs: Zig's own cache misses after every
    // fresh checkout, and compiling them takes minutes.
    const boringssl_step = b.step("boringssl", "Build only the BoringSSL libraries, for -Dboringssl-lib-dir");
    boringssl_step.dependOn(&b.addInstallArtifact(crypto_lib, .{}).step);
    boringssl_step.dependOn(&b.addInstallArtifact(ssl_lib, .{}).step);
    const boringssl_lib_dir = b.option([]const u8, "boringssl-lib-dir", "Link BoringSSL libraries built by the `boringssl` step instead of compiling them");

    const strip = b.option(bool, "strip", "Strip debug info from the binary") orelse (optimize != .debug);

    const exe = b.addExecutable(.{
        .name = "zlodev",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .strip = strip,
        }),
    });

    const vaxis = b.dependency("vaxis", .{
        .target = target,
        .optimize = optimize,
    });
    const deps: Deps = .{
        .options = options,
        .boringssl = boringssl,
        .crypto_lib = crypto_lib,
        .ssl_lib = ssl_lib,
        .boringssl_lib_dir = boringssl_lib_dir,
        .vaxis = vaxis,
    };
    configureModule(b, exe.root_module, deps, target, optimize, true);

    // proxy.zig, cert.zig and share_probe.zig import translate-c modules, so their tests
    // need the build graph. The filters keep imported modules' tests out;
    // client_tls.zig has no target of its own.
    const test_step = b.step("test-c", "Run tests for modules that import BoringSSL headers");
    for ([_]struct { []const u8, []const []const u8 }{
        .{ "src/proxy.zig", &.{ "proxy.test.", "client_tls.test." } },
        .{ "src/cert.zig", &.{"cert.test."} },
        .{ "src/share_probe.zig", &.{"share_probe: "} },
    }) |entry| {
        const path, const filters = entry;
        const t = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(path),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            }),
            .filters = filters,
        });
        configureModule(b, t.root_module, deps, target, optimize, false);
        test_step.dependOn(&b.addRunArtifact(t).step);
    }

    // tui.zig imports vaxis and proxy.zig; the filter keeps imported modules' tests out.
    const tui_test = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tui.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
        .filters = &.{"tui: "},
    });
    configureModule(b, tui_test.root_module, deps, target, optimize, true);
    const tui_test_step = b.step("test-tui", "Run TUI draw and key tests");
    tui_test_step.dependOn(&b.addRunArtifact(tui_test).step);

    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run zlodev");
    run_step.dependOn(&run_cmd.step);
}

const Deps = struct {
    options: *std.Build.Step.Options,
    boringssl: *std.Build.Dependency,
    crypto_lib: *std.Build.Step.Compile,
    ssl_lib: *std.Build.Step.Compile,
    boringssl_lib_dir: ?[]const u8,
    vaxis: *std.Build.Dependency,
};

/// Shared import/link setup for the exe and the test steps.
fn configureModule(
    b: *std.Build,
    mod: *std.Build.Module,
    deps: Deps,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    with_vaxis: bool,
) void {
    mod.addOptions("build_options", deps.options);
    // Zig 0.17 removed @cImport; translate BoringSSL headers in the build graph.
    addBoringSslHeaders(b, mod, deps.boringssl, target, optimize);
    if (with_vaxis) mod.addImport("vaxis", deps.vaxis.module("vaxis"));
    for ([_]*std.Build.Step.Compile{ deps.crypto_lib, deps.ssl_lib }) |lib| {
        if (deps.boringssl_lib_dir) |dir| {
            mod.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ dir, lib.out_filename }) });
        } else mod.linkLibrary(lib);
    }
    if (deps.boringssl_lib_dir != null) mod.link_libcpp = true;
    mod.addIncludePath(deps.boringssl.path("include"));
    if (target.result.os.tag == .windows) {
        mod.linkSystemLibrary("ws2_32", .{});
        mod.linkSystemLibrary("crypt32", .{});
    }
}

fn addBoringSslHeaders(
    b: *std.Build,
    mod: *std.Build.Module,
    boringssl: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) void {
    for ([_][2][]const u8{ .{ "ssl_c", "src/c/ssl.h" }, .{ "cert_c", "src/c/cert.h" } }) |h| {
        const tc = b.addTranslateC(.{ .root_source_file = b.path(h[1]), .target = target, .optimize = optimize });
        tc.addIncludePath(boringssl.path("include"));
        mod.addImport(h[0], tc.createModule());
    }
}

fn getCommonFlags(target: std.Build.ResolvedTarget) []const []const u8 {
    const common = [_][]const u8{
        "-std=c++17",
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-strict-aliasing",
        "-DOPENSSL_NO_ASM",
        "-DBORINGSSL_IMPLEMENTATION",
        "-DOPENSSL_SMALL",
    };
    if (target.result.os.tag == .windows) {
        return &(common ++ [_][]const u8{
            "-D_HAS_EXCEPTIONS=0",
            "-DWIN32_LEAN_AND_MEAN",
            "-DNOMINMAX",
        });
    }
    return &common;
}

fn buildCrypto(
    b: *std.Build,
    boringssl: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .link_libcpp = true,
    });

    mod.addIncludePath(boringssl.path("include"));

    mod.addCSourceFiles(.{
        .root = boringssl.path(""),
        .files = crypto_sources,
        .flags = getCommonFlags(target),
    });

    return b.addLibrary(.{
        .name = "crypto",
        .root_module = mod,
    });
}

fn buildSSL(
    b: *std.Build,
    boringssl: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .link_libcpp = true,
    });

    mod.addIncludePath(boringssl.path("include"));

    mod.addCSourceFiles(.{
        .root = boringssl.path(""),
        .files = ssl_sources,
        .flags = getCommonFlags(target),
    });

    return b.addLibrary(.{
        .name = "ssl",
        .root_module = mod,
    });
}

// Source lists copied from BoringSSL's gen/sources.json (crypto, bcm, ssl `srcs`);
// refresh them when the pinned commit in build.zig.zon changes.
const crypto_sources: []const []const u8 = &.{
    "crypto/aes/aes.cc",
    "crypto/asn1/a_bitstr.cc",
    "crypto/asn1/a_bool.cc",
    "crypto/asn1/a_d2i_fp.cc",
    "crypto/asn1/a_dup.cc",
    "crypto/asn1/a_gentm.cc",
    "crypto/asn1/a_i2d_fp.cc",
    "crypto/asn1/a_int.cc",
    "crypto/asn1/a_mbstr.cc",
    "crypto/asn1/a_object.cc",
    "crypto/asn1/a_octet.cc",
    "crypto/asn1/a_strex.cc",
    "crypto/asn1/a_strnid.cc",
    "crypto/asn1/a_time.cc",
    "crypto/asn1/a_type.cc",
    "crypto/asn1/a_utctm.cc",
    "crypto/asn1/asn1_lib.cc",
    "crypto/asn1/asn1_par.cc",
    "crypto/asn1/asn_pack.cc",
    "crypto/asn1/f_int.cc",
    "crypto/asn1/f_string.cc",
    "crypto/asn1/posix_time.cc",
    "crypto/asn1/tasn_dec.cc",
    "crypto/asn1/tasn_enc.cc",
    "crypto/asn1/tasn_fre.cc",
    "crypto/asn1/tasn_new.cc",
    "crypto/asn1/tasn_typ.cc",
    "crypto/asn1/tasn_utl.cc",
    "crypto/base64/base64.cc",
    "crypto/bio/bio.cc",
    "crypto/bio/bio_mem.cc",
    "crypto/bio/connect.cc",
    "crypto/bio/errno.cc",
    "crypto/bio/fd.cc",
    "crypto/bio/file.cc",
    "crypto/bio/hexdump.cc",
    "crypto/bio/pair.cc",
    "crypto/bio/printf.cc",
    "crypto/bio/socket.cc",
    "crypto/bio/socket_helper.cc",
    "crypto/blake2/blake2.cc",
    "crypto/bn/bn_asn1.cc",
    "crypto/bn/convert.cc",
    "crypto/bn/div.cc",
    "crypto/bn/exponentiation.cc",
    "crypto/bn/sqrt.cc",
    "crypto/buf/buf.cc",
    "crypto/bytestring/asn1_compat.cc",
    "crypto/bytestring/ber.cc",
    "crypto/bytestring/cbb.cc",
    "crypto/bytestring/cbs.cc",
    "crypto/bytestring/unicode.cc",
    "crypto/chacha/chacha.cc",
    "crypto/cipher/derive_key.cc",
    "crypto/cipher/e_aesctrhmac.cc",
    "crypto/cipher/e_aeseax.cc",
    "crypto/cipher/e_aesgcmsiv.cc",
    "crypto/cipher/e_chacha20poly1305.cc",
    "crypto/cipher/e_des.cc",
    "crypto/cipher/e_null.cc",
    "crypto/cipher/e_rc2.cc",
    "crypto/cipher/e_rc4.cc",
    "crypto/cipher/e_tls.cc",
    "crypto/cipher/get_cipher.cc",
    "crypto/cipher/tls_cbc.cc",
    "crypto/cms/cms.cc",
    "crypto/conf/conf.cc",
    "crypto/cpu_aarch64_apple.cc",
    "crypto/cpu_aarch64_fuchsia.cc",
    "crypto/cpu_aarch64_linux.cc",
    "crypto/cpu_aarch64_openbsd.cc",
    "crypto/cpu_aarch64_sysreg.cc",
    "crypto/cpu_aarch64_win.cc",
    "crypto/cpu_arm_freebsd.cc",
    "crypto/cpu_arm_linux.cc",
    "crypto/cpu_intel.cc",
    "crypto/crypto.cc",
    "crypto/curve25519/cpace.cc",
    "crypto/curve25519/curve25519.cc",
    "crypto/curve25519/curve25519_64_adx.cc",
    "crypto/curve25519/spake25519.cc",
    "crypto/des/des.cc",
    "crypto/dh/dh_asn1.cc",
    "crypto/dh/params.cc",
    "crypto/digest/digest_extra.cc",
    "crypto/dsa/dsa.cc",
    "crypto/dsa/dsa_asn1.cc",
    "crypto/ec/ec_asn1.cc",
    "crypto/ec/ec_derive.cc",
    "crypto/ec/hash_to_curve.cc",
    "crypto/ecdh/ecdh.cc",
    "crypto/ecdsa/ecdsa_asn1.cc",
    "crypto/ecdsa/ecdsa_p1363.cc",
    "crypto/engine/engine.cc",
    "crypto/err/err.cc",
    "crypto/evp/evp.cc",
    "crypto/evp/evp_asn1.cc",
    "crypto/evp/evp_ctx.cc",
    "crypto/evp/evp_kem.cc",
    "crypto/evp/p_dh.cc",
    "crypto/evp/p_dsa.cc",
    "crypto/evp/p_ec.cc",
    "crypto/evp/p_ed25519.cc",
    "crypto/evp/p_hkdf.cc",
    "crypto/evp/p_keccak.cc",
    "crypto/evp/p_mldsa.cc",
    "crypto/evp/p_mlkem.cc",
    "crypto/evp/p_rsa.cc",
    "crypto/evp/p_slhdsa.cc",
    "crypto/evp/p_x25519.cc",
    "crypto/evp/p_xwing.cc",
    "crypto/evp/pbkdf.cc",
    "crypto/evp/print.cc",
    "crypto/evp/scrypt.cc",
    "crypto/evp/sign.cc",
    "crypto/ex_data.cc",
    "crypto/fipsmodule/fips_shared_support.cc",
    "crypto/fuzzer_mode.cc",
    "crypto/hpke/hpke.cc",
    "crypto/hrss/hrss.cc",
    "crypto/lhash/lhash.cc",
    "crypto/md4/md4.cc",
    "crypto/md5/md5.cc",
    "crypto/mem.cc",
    "crypto/mldsa/mldsa.cc",
    "crypto/mlkem/mlkem.cc",
    "crypto/obj/obj.cc",
    "crypto/obj/obj_xref.cc",
    "crypto/pem/pem_all.cc",
    "crypto/pem/pem_info.cc",
    "crypto/pem/pem_lib.cc",
    "crypto/pem/pem_oth.cc",
    "crypto/pem/pem_pk8.cc",
    "crypto/pem/pem_pkey.cc",
    "crypto/pem/pem_x509.cc",
    "crypto/pem/pem_xaux.cc",
    "crypto/pkcs7/pkcs7.cc",
    "crypto/pkcs7/pkcs7_x509.cc",
    "crypto/pkcs8/p5_pbev2.cc",
    "crypto/pkcs8/pkcs8.cc",
    "crypto/pkcs8/pkcs8_x509.cc",
    "crypto/poly1305/poly1305.cc",
    "crypto/poly1305/poly1305_arm.cc",
    "crypto/poly1305/poly1305_vec.cc",
    "crypto/pool/pool.cc",
    "crypto/rand/deterministic.cc",
    "crypto/rand/fork_detect.cc",
    "crypto/rand/forkunsafe.cc",
    "crypto/rand/getentropy.cc",
    "crypto/rand/ios.cc",
    "crypto/rand/rand.cc",
    "crypto/rand/trusty.cc",
    "crypto/rand/urandom.cc",
    "crypto/rand/windows.cc",
    "crypto/rc4/rc4.cc",
    "crypto/refcount.cc",
    "crypto/rsa/rsa_asn1.cc",
    "crypto/rsa/rsa_crypt.cc",
    "crypto/rsa/rsa_extra.cc",
    "crypto/rsa/rsa_print.cc",
    "crypto/sha/sha1.cc",
    "crypto/sha/sha256.cc",
    "crypto/sha/sha512.cc",
    "crypto/siphash/siphash.cc",
    "crypto/slhdsa/slhdsa.cc",
    "crypto/spake2plus/spake2plus.cc",
    "crypto/stack/stack.cc",
    "crypto/thread.cc",
    "crypto/thread_none.cc",
    "crypto/thread_pthread.cc",
    "crypto/thread_win.cc",
    "crypto/trust_token/pmbtoken.cc",
    "crypto/trust_token/trust_token.cc",
    "crypto/trust_token/voprf.cc",
    "crypto/x509/a_digest.cc",
    "crypto/x509/a_sign.cc",
    "crypto/x509/a_verify.cc",
    "crypto/x509/algorithm.cc",
    "crypto/x509/asn1_gen.cc",
    "crypto/x509/by_dir.cc",
    "crypto/x509/by_file.cc",
    "crypto/x509/i2d_pr.cc",
    "crypto/x509/name_print.cc",
    "crypto/x509/policy.cc",
    "crypto/x509/rsa_pss.cc",
    "crypto/x509/t_crl.cc",
    "crypto/x509/t_req.cc",
    "crypto/x509/t_x509.cc",
    "crypto/x509/t_x509a.cc",
    "crypto/x509/v3_akey.cc",
    "crypto/x509/v3_akeya.cc",
    "crypto/x509/v3_alt.cc",
    "crypto/x509/v3_bcons.cc",
    "crypto/x509/v3_bitst.cc",
    "crypto/x509/v3_conf.cc",
    "crypto/x509/v3_cpols.cc",
    "crypto/x509/v3_crld.cc",
    "crypto/x509/v3_enum.cc",
    "crypto/x509/v3_extku.cc",
    "crypto/x509/v3_genn.cc",
    "crypto/x509/v3_ia5.cc",
    "crypto/x509/v3_info.cc",
    "crypto/x509/v3_int.cc",
    "crypto/x509/v3_lib.cc",
    "crypto/x509/v3_ncons.cc",
    "crypto/x509/v3_ocsp.cc",
    "crypto/x509/v3_pcons.cc",
    "crypto/x509/v3_pmaps.cc",
    "crypto/x509/v3_prn.cc",
    "crypto/x509/v3_purp.cc",
    "crypto/x509/v3_skey.cc",
    "crypto/x509/v3_utl.cc",
    "crypto/x509/x509.cc",
    "crypto/x509/x509_att.cc",
    "crypto/x509/x509_cmp.cc",
    "crypto/x509/x509_d2.cc",
    "crypto/x509/x509_def.cc",
    "crypto/x509/x509_ext.cc",
    "crypto/x509/x509_lu.cc",
    "crypto/x509/x509_mtc.cc",
    "crypto/x509/x509_obj.cc",
    "crypto/x509/x509_req.cc",
    "crypto/x509/x509_set.cc",
    "crypto/x509/x509_trs.cc",
    "crypto/x509/x509_txt.cc",
    "crypto/x509/x509_v3.cc",
    "crypto/x509/x509_vfy.cc",
    "crypto/x509/x509_vpm.cc",
    "crypto/x509/x509cset.cc",
    "crypto/x509/x509name.cc",
    "crypto/x509/x509rset.cc",
    "crypto/x509/x509spki.cc",
    "crypto/x509/x_algor.cc",
    "crypto/x509/x_all.cc",
    "crypto/x509/x_attrib.cc",
    "crypto/x509/x_crl.cc",
    "crypto/x509/x_exten.cc",
    "crypto/x509/x_name.cc",
    "crypto/x509/x_pubkey.cc",
    "crypto/x509/x_req.cc",
    "crypto/x509/x_sig.cc",
    "crypto/x509/x_spki.cc",
    "crypto/x509/x_x509.cc",
    "crypto/x509/x_x509a.cc",
    "crypto/xwing/xwing.cc",
    "gen/crypto/err_data.cc",
    "crypto/fipsmodule/bcm.cc",
};

const ssl_sources: []const []const u8 = &.{
    "ssl/bio_ssl.cc",
    "ssl/d1_both.cc",
    "ssl/d1_lib.cc",
    "ssl/d1_pkt.cc",
    "ssl/d1_srtp.cc",
    "ssl/dtls_method.cc",
    "ssl/dtls_record.cc",
    "ssl/encrypted_client_hello.cc",
    "ssl/extensions.cc",
    "ssl/handoff.cc",
    "ssl/handshake.cc",
    "ssl/handshake_client.cc",
    "ssl/handshake_server.cc",
    "ssl/s3_both.cc",
    "ssl/s3_lib.cc",
    "ssl/s3_pkt.cc",
    "ssl/ssl_aead_ctx.cc",
    "ssl/ssl_asn1.cc",
    "ssl/ssl_buffer.cc",
    "ssl/ssl_cert.cc",
    "ssl/ssl_cipher.cc",
    "ssl/ssl_credential.cc",
    "ssl/ssl_file.cc",
    "ssl/ssl_key_share.cc",
    "ssl/ssl_lib.cc",
    "ssl/ssl_privkey.cc",
    "ssl/ssl_session.cc",
    "ssl/ssl_stat.cc",
    "ssl/ssl_transcript.cc",
    "ssl/ssl_versions.cc",
    "ssl/ssl_x509.cc",
    "ssl/t1_enc.cc",
    "ssl/tls13_both.cc",
    "ssl/tls13_client.cc",
    "ssl/tls13_enc.cc",
    "ssl/tls13_server.cc",
    "ssl/tls_method.cc",
    "ssl/tls_record.cc",
};
