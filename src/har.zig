const std = @import("std");
const rt = @import("rt.zig");
const requests = @import("requests.zig");

/// Capture export membership once and resolve each Entry by its stable ID.
const RingSource = struct {
    remaining: []const requests.Summary,

    fn init(buf: []requests.Summary) RingSource {
        return .{ .remaining = buf[0..requests.getSummaries(buf)] };
    }

    fn next(self: *RingSource, dest: *requests.Entry) !bool {
        if (self.remaining.len == 0) return false;
        if (!requests.copyById(self.remaining[0].id, dest)) return error.EntryExpired;
        self.remaining = self.remaining[1..];
        return true;
    }
};

/// Export captured requests as a HAR file in the current dir. `redact` hides
/// cookie and auth header values. Writes the filename to fname_out.
pub fn exportHar(version: []const u8, domain: []const u8, redact: bool, fname_out: *[64]u8) ?usize {
    const allocator = std.heap.page_allocator;
    const summaries = allocator.alloc(requests.Summary, requests.max_entries) catch return null;
    defer allocator.free(summaries);
    var src = RingSource.init(summaries);
    return exportHarFrom(&src, version, domain, redact, fname_out);
}

/// Write the entries `src.next(*Entry) !bool` yields as a HAR file. Returns the
/// filename length in fname_out, or null on failure.
pub fn exportHarFrom(src: anytype, version: []const u8, domain: []const u8, redact: bool, fname_out: *[64]u8) ?usize {
    // Generate filename with timestamp
    const now_ms = rt.milliTimestamp();
    const now_s: u64 = if (now_ms > 0) @intCast(@divTrunc(now_ms, 1000)) else 0;
    const epoch_secs = std.time.epoch.EpochSeconds{ .secs = now_s };
    const epoch_day = epoch_secs.getEpochDay();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_secs = epoch_secs.getDaySeconds();

    const fname = std.fmt.bufPrint(fname_out, "zlodev_{d:0>4}{d:0>2}{d:0>2}_{d:0>2}{d:0>2}{d:0>2}.har", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_secs.getHoursIntoDay(),
        day_secs.getMinutesIntoHour(),
        day_secs.getSecondsIntoMinute(),
    }) catch return null;

    exportHarTo(.cwd(), fname, src, version, domain, redact) catch return null;
    return fname.len;
}

fn exportHarTo(dir: std.Io.Dir, name: []const u8, src: anytype, version: []const u8, domain: []const u8, redact: bool) !void {
    var output = try dir.createFileAtomic(rt.io(), name, .{ .replace = true });
    defer output.deinit(rt.io());
    try writeHar(output.file, src, version, domain, redact);
    try output.replace(rt.io());
}

fn writeHar(file: std.Io.File, src: anytype, version: []const u8, domain: []const u8, redact: bool) !void {
    const wr = struct {
        fn writeAll(f: std.Io.File, data: []const u8) !void {
            try f.writeStreamingAll(rt.io(), data);
        }
        fn writeByte(f: std.Io.File, byte: u8) !void {
            try f.writeStreamingAll(rt.io(), &.{byte});
        }
    };

    try wr.writeAll(file, "{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"zlodev\",\"version\":\"");
    try writeJsonEscapedFile(file, version);
    try wr.writeAll(file, "\"},\"entries\":[");

    const entry = try std.heap.page_allocator.create(requests.Entry);
    defer std.heap.page_allocator.destroy(entry);

    var fi: usize = 0;
    while (try src.next(entry)) : (fi += 1) {
        if (fi > 0) try wr.writeByte(file, ',');

        // startedDateTime
        const ts_s: u64 = if (entry.timestamp > 0) @intCast(@divTrunc(entry.timestamp, 1000)) else 0;
        const ts_ms: u64 = if (entry.timestamp > 0) @intCast(@mod(entry.timestamp, 1000)) else 0;
        const es = std.time.epoch.EpochSeconds{ .secs = ts_s };
        const ed = es.getEpochDay();
        const yd = ed.calculateYearDay();
        const md = yd.calculateMonthDay();
        const ds = es.getDaySeconds();

        var dt_buf: [32]u8 = undefined;
        const dt = std.fmt.bufPrint(&dt_buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
            yd.year,              md.month.numeric(),      md.day_index + 1,
            ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
            ts_ms,
        }) catch "1970-01-01T00:00:00.000Z";

        try wr.writeAll(file, "{\"startedDateTime\":\"");
        try wr.writeAll(file, dt);
        try wr.writeAll(file, "\",\"time\":");
        var time_buf: [20]u8 = undefined;
        try wr.writeAll(file, std.fmt.bufPrint(&time_buf, "{d}", .{entry.duration_ms}) catch "0");

        // Request
        try wr.writeAll(file, ",\"request\":{\"method\":\"");
        try wr.writeAll(file, entry.getMethod());
        try wr.writeAll(file, "\",\"url\":\"https://");
        try writeJsonEscapedFile(file, domain);
        try writeJsonEscapedFile(file, entry.getPath());
        try wr.writeAll(file, "\",\"httpVersion\":\"HTTP/1.1\",\"cookies\":[],\"queryString\":[],\"headersSize\":-1,\"bodySize\":");
        var bs_buf: [20]u8 = undefined;
        try wr.writeAll(file, std.fmt.bufPrint(&bs_buf, "{d}", .{@max(entry.req_body_total, entry.req_body_len)}) catch "0");

        // Request headers
        try wr.writeAll(file, ",\"headers\":[");
        try writeHeadersJsonFile(file, entry.getReqHeaders(), redact);
        try wr.writeByte(file, ']');

        // Request body (postData)
        const req_body = entry.getReqBody();
        if (req_body.len > 0) {
            try wr.writeAll(file, ",\"postData\":{\"mimeType\":\"\",\"text\":\"");
            try writeJsonEscapedFile(file, req_body);
            try wr.writeAll(file, "\"}");
        }
        try wr.writeByte(file, '}');

        // Response
        try wr.writeAll(file, ",\"response\":{\"status\":");
        var st_buf: [6]u8 = undefined;
        try wr.writeAll(file, std.fmt.bufPrint(&st_buf, "{d}", .{entry.status}) catch "0");
        try wr.writeAll(file, ",\"statusText\":\"\",\"httpVersion\":\"HTTP/1.1\",\"cookies\":[],\"redirectURL\":\"\",\"headersSize\":-1,\"bodySize\":");
        var rbs_buf: [20]u8 = undefined;
        try wr.writeAll(file, std.fmt.bufPrint(&rbs_buf, "{d}", .{@max(entry.resp_body_total, entry.resp_body_len)}) catch "0");

        // Response headers
        try wr.writeAll(file, ",\"headers\":[");
        try writeHeadersJsonFile(file, entry.getRespHeaders(), redact);
        try wr.writeByte(file, ']');

        // Response content
        const resp_body = entry.getRespBody();
        try wr.writeAll(file, ",\"content\":{\"size\":");
        try wr.writeAll(file, std.fmt.bufPrint(&rbs_buf, "{d}", .{resp_body.len}) catch "0");
        try wr.writeAll(file, ",\"mimeType\":\"\",\"text\":\"");
        if (std.unicode.utf8ValidateSlice(resp_body)) {
            try writeJsonEscapedFile(file, resp_body);
            try wr.writeByte(file, '"');
        } else {
            var buf: [4096]u8 = undefined;
            var writer = file.writerStreaming(rt.io(), &buf);
            try std.base64.standard.Encoder.encodeWriter(&writer.interface, resp_body);
            try writer.interface.flush();
            try wr.writeAll(file, "\",\"encoding\":\"base64\"");
        }
        try wr.writeAll(file, "}}");

        const cut = entry.requestTruncated() or entry.resp_body_truncated or entry.resp_headers_truncated;
        if (entry.error_len > 0 or cut) {
            try wr.writeAll(file, ",\"comment\":\"zlodev: ");
            if (entry.error_len > 0) try writeJsonEscapedFile(file, entry.getError());
            if (entry.error_len > 0 and cut) try wr.writeAll(file, "; ");
            if (cut) try wr.writeAll(file, "captured copy truncated");
            try wr.writeByte(file, '"');
        }

        // Timings + cache
        try wr.writeAll(file, ",\"cache\":{},\"timings\":{\"send\":-1,\"wait\":-1,\"receive\":-1}}");
    }

    try wr.writeAll(file, "]}}");
}

fn writeJsonEscapedFile(f: std.Io.File, data: []const u8) !void {
    for (data) |ch| {
        switch (ch) {
            '"' => try f.writeStreamingAll(rt.io(), "\\\""),
            '\\' => try f.writeStreamingAll(rt.io(), "\\\\"),
            '\n' => try f.writeStreamingAll(rt.io(), "\\n"),
            '\r' => try f.writeStreamingAll(rt.io(), "\\r"),
            '\t' => try f.writeStreamingAll(rt.io(), "\\t"),
            else => {
                if (ch < 0x20) {
                    var esc_buf: [6]u8 = undefined;
                    const esc = std.fmt.bufPrint(&esc_buf, "\\u{x:0>4}", .{ch}) catch continue;
                    try f.writeStreamingAll(rt.io(), esc);
                } else {
                    try f.writeStreamingAll(rt.io(), &.{ch});
                }
            },
        }
    }
}

const redacted_headers = [_][]const u8{ "cookie", "set-cookie", "authorization", "proxy-authorization" };

fn isSecretHeader(name: []const u8) bool {
    for (redacted_headers) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

/// `redact` writes `[redacted]` as the value of cookie and auth headers.
fn writeHeadersJsonFile(f: std.Io.File, raw_headers: []const u8, redact: bool) !void {
    var iter = std.mem.splitSequence(u8, raw_headers, "\r\n");
    var first = true;
    while (iter.next()) |header| {
        if (header.len == 0) continue;
        if (!first) try f.writeStreamingAll(rt.io(), ",");
        first = false;
        // The space after the colon is optional (RFC 9112 5.1), so split on ':' alone.
        if (std.mem.indexOfScalar(u8, header, ':')) |sep| {
            const name = header[0..sep];
            try f.writeStreamingAll(rt.io(), "{\"name\":\"");
            try writeJsonEscapedFile(f, name);
            try f.writeStreamingAll(rt.io(), "\",\"value\":\"");
            if (redact and isSecretHeader(name)) {
                try f.writeStreamingAll(rt.io(), "[redacted]");
            } else {
                try writeJsonEscapedFile(f, std.mem.trim(u8, header[sep + 1 ..], " \t"));
            }
            try f.writeStreamingAll(rt.io(), "\"}");
        } else {
            try f.writeStreamingAll(rt.io(), "{\"name\":\"");
            try writeJsonEscapedFile(f, header);
            try f.writeStreamingAll(rt.io(), "\",\"value\":\"\"}");
        }
    }
}

// --- Unit Tests ---

const testing = std.testing;

/// Helper: write JSON-escaped text to a buffer via a temp file, return the result.
fn escapeToString(input: []const u8, buf: []u8) ![]const u8 {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const f = try tmp.dir.createFile(rt.io(), "esc_test", .{});
        defer f.close(rt.io());
        try writeJsonEscapedFile(f, input);
    }
    return tmp.dir.readFile(rt.io(), "esc_test", buf);
}

/// Helper: write headers JSON to a buffer via a temp file, return the result.
fn headersToString(input: []const u8, buf: []u8) ![]const u8 {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const f = try tmp.dir.createFile(rt.io(), "hdr_test", .{});
        defer f.close(rt.io());
        try writeHeadersJsonFile(f, input, false);
    }
    return tmp.dir.readFile(rt.io(), "hdr_test", buf);
}

const SliceSource = struct {
    entries: []const requests.Entry,
    i: usize = 0,
    fn next(self: *SliceSource, dest: *requests.Entry) !bool {
        if (self.i >= self.entries.len) return false;
        dest.* = self.entries[self.i];
        self.i += 1;
        return true;
    }
};

test "writeJsonEscapedFile plain text" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("hello world", &buf);
    try testing.expectEqualStrings("hello world", result);
}

test "writeJsonEscapedFile escapes quotes and backslashes" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("say \"hello\" and \\path", &buf);
    try testing.expectEqualStrings("say \\\"hello\\\" and \\\\path", result);
}

test "writeJsonEscapedFile escapes control characters" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("line1\nline2\r\tend", &buf);
    try testing.expectEqualStrings("line1\\nline2\\r\\tend", result);
}

test "writeJsonEscapedFile escapes low control chars" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString(&.{0x01}, &buf);
    // Should produce \u0001
    try testing.expectEqualStrings("\\u0001", result);
}

test "writeJsonEscapedFile empty input" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("", &buf);
    try testing.expectEqualStrings("", result);
}

test "writeHeadersJsonFile single header" {
    var buf: [512]u8 = undefined;
    const result = try headersToString("Content-Type: text/html", &buf);
    try testing.expectEqualStrings("{\"name\":\"Content-Type\",\"value\":\"text/html\"}", result);
}

test "writeHeadersJsonFile multiple headers" {
    var buf: [1024]u8 = undefined;
    const result = try headersToString("Host: dev.lo\r\nAccept: */*", &buf);
    try testing.expectEqualStrings(
        "{\"name\":\"Host\",\"value\":\"dev.lo\"},{\"name\":\"Accept\",\"value\":\"*/*\"}",
        result,
    );
}

test "writeHeadersJsonFile header without value separator" {
    var buf: [512]u8 = undefined;
    const result = try headersToString("MalformedHeader", &buf);
    try testing.expectEqualStrings("{\"name\":\"MalformedHeader\",\"value\":\"\"}", result);
}

test "writeHeadersJsonFile empty input" {
    var buf: [256]u8 = undefined;
    const result = try headersToString("", &buf);
    try testing.expectEqualStrings("", result);
}

test "writeHeadersJsonFile skips empty lines" {
    var buf: [1024]u8 = undefined;
    const result = try headersToString("Host: dev.lo\r\n\r\nAccept: */*", &buf);
    try testing.expectEqualStrings(
        "{\"name\":\"Host\",\"value\":\"dev.lo\"},{\"name\":\"Accept\",\"value\":\"*/*\"}",
        result,
    );
}

test "exportHar produces valid JSON structure" {
    var e1 = requests.Entry{};
    const m = "GET";
    @memcpy(e1.method[0..m.len], m);
    e1.method_len = m.len;
    const p = "/test";
    @memcpy(e1.path[0..p.len], p);
    e1.path_len = p.len;
    e1.status = 200;
    e1.duration_ms = 15;
    e1.timestamp = 1700000000000; // 2023-11-14T22:13:20Z

    const rh = "Content-Type: application/json";
    @memcpy(e1.resp_headers[0..rh.len], rh);
    e1.resp_headers_len = @intCast(rh.len);
    const rb = "{\"ok\":true}";
    @memcpy(e1.resp_body[0..rb.len], rb);
    e1.resp_body_len = @intCast(rb.len);

    var src = SliceSource{ .entries = &.{e1} };

    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", false, &fname_buf) orelse {
        return error.TestUnexpectedResult;
    };
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};

    const content = std.Io.Dir.cwd().readFileAlloc(rt.io(), fname, testing.allocator, .limited(1024 * 1024)) catch return error.TestUnexpectedResult;
    defer testing.allocator.free(content);

    // Verify it starts and ends correctly
    try testing.expect(std.mem.startsWith(u8, content, "{\"log\":{\"version\":\"1.2\""));
    try testing.expect(std.mem.endsWith(u8, content, "]}}"));

    // Verify key fields are present
    try testing.expect(std.mem.indexOf(u8, content, "\"method\":\"GET\"") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"url\":\"https://dev.lo/test\"") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"status\":200") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"time\":15") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"name\":\"Content-Type\"") != null);
    try testing.expect(std.mem.indexOf(u8, content, "{\\\"ok\\\":true}") != null);
}

test "HAR encodes non-UTF-8 response bytes and keeps UTF-8 responses as text" {
    const png_signature = "\x89PNG\r\n\x1a\n";
    const utf8_text = "žluťoučký";
    var entries = [_]requests.Entry{ .{}, .{} };
    @memcpy(entries[0].resp_body[0..png_signature.len], png_signature);
    entries[0].resp_body_len = png_signature.len;
    @memcpy(entries[1].resp_body[0..utf8_text.len], utf8_text);
    entries[1].resp_body_len = utf8_text.len;
    var src = SliceSource{ .entries = &entries };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try exportHarTo(tmp.dir, "capture.har", &src, "test", "dev.lo", true);
    const data = try tmp.dir.readFileAlloc(rt.io(), "capture.har", testing.allocator, .limited(4096));
    defer testing.allocator.free(data);
    try testing.expect(std.unicode.utf8ValidateSlice(data));

    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, data, .{});
    defer parsed.deinit();
    const captures = parsed.value.object.get("log").?.object.get("entries").?.array.items;
    const image = captures[0].object.get("response").?.object.get("content").?.object;
    try testing.expectEqualStrings("base64", image.get("encoding").?.string);
    try testing.expectEqual(@as(i64, png_signature.len), image.get("size").?.integer);
    var decoded: [png_signature.len]u8 = undefined;
    try std.base64.standard.Decoder.decode(&decoded, image.get("text").?.string);
    try testing.expectEqualSlices(u8, png_signature, &decoded);

    const text = captures[1].object.get("response").?.object.get("content").?.object;
    try testing.expect(text.get("encoding") == null);
    try testing.expectEqualStrings(utf8_text, text.get("text").?.string);
}

test "exportHar with empty entries" {
    var src = SliceSource{ .entries = &.{} };

    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", false, &fname_buf) orelse {
        return error.TestUnexpectedResult;
    };
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};

    const content = std.Io.Dir.cwd().readFileAlloc(rt.io(), fname, testing.allocator, .limited(1024 * 1024)) catch return error.TestUnexpectedResult;
    defer testing.allocator.free(content);

    try testing.expectEqualStrings("{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"zlodev\",\"version\":\"9.9.9-test\"},\"entries\":[]}}", content);
}

test "exportHar filename format" {
    var e = requests.Entry{};
    e.method_len = 0;
    var src = SliceSource{ .entries = &.{e} };

    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", false, &fname_buf) orelse {
        return error.TestUnexpectedResult;
    };
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};

    // Filename should match pattern: zlodev_YYYYMMDD_HHMMSS.har
    try testing.expect(std.mem.startsWith(u8, fname, "zlodev_"));
    try testing.expect(std.mem.endsWith(u8, fname, ".har"));
    try testing.expectEqual(@as(usize, 26), fname.len);
}

test "exportHar reports full body sizes and notes truncated captures" {
    var e1 = requests.Entry{ .req_body_truncated = true, .req_body_total = 100000, .resp_body_total = 7, .timestamp = 1700000000000 };
    const m = "POST";
    @memcpy(e1.method[0..m.len], m);
    e1.method_len = m.len;
    var src = SliceSource{ .entries = &.{e1} };
    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", false, &fname_buf) orelse return error.TestUnexpectedResult;
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};
    const content = std.Io.Dir.cwd().readFileAlloc(rt.io(), fname, testing.allocator, .limited(1024 * 1024)) catch return error.TestUnexpectedResult;
    defer testing.allocator.free(content);
    try testing.expect(std.mem.indexOf(u8, content, "\"bodySize\":100000") != null);
    try testing.expect(std.mem.indexOf(u8, content, "\"comment\":\"zlodev: captured copy truncated\"") != null);
}

test "exportHar notes why zlodev answered a failed request" {
    var e1 = requests.Entry{ .status = 502, .timestamp = 1700000000000 };
    const m = "GET";
    @memcpy(e1.method[0..m.len], m);
    e1.method_len = m.len;
    e1.setError("connection refused 127.0.0.1:3000");
    var src = SliceSource{ .entries = &.{e1} };
    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", false, &fname_buf) orelse return error.TestUnexpectedResult;
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};
    const content = std.Io.Dir.cwd().readFileAlloc(rt.io(), fname, testing.allocator, .limited(1024 * 1024)) catch return error.TestUnexpectedResult;
    defer testing.allocator.free(content);
    try testing.expect(std.mem.indexOf(u8, content, "\"comment\":\"zlodev: connection refused 127.0.0.1:3000\"") != null);
}

test "writeHeadersJsonFile redacts secrets case-insensitively" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile(rt.io(), "h.json", .{});
    try writeHeadersJsonFile(f, "cookie: a=1\r\nAUTHORIZATION: Bearer x\r\nSet-Cookie: s=2\r\nProxy-Authorization: Basic y\r\nAccept: */*", true);
    f.close(rt.io());
    const out = try tmp.dir.readFileAlloc(rt.io(), "h.json", testing.allocator, .unlimited);
    defer testing.allocator.free(out);
    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, out, "\"value\":\"[redacted]\""));
    try testing.expect(std.mem.indexOf(u8, out, "Bearer") == null);
    try testing.expect(std.mem.indexOf(u8, out, "\"name\":\"cookie\"") != null);
    try testing.expect(std.mem.indexOf(u8, out, "\"value\":\"*/*\"") != null);
}

test "exportHarFrom keeps secrets when not redacting" {
    var e1 = requests.Entry{ .timestamp = 1700000000000 };
    const rh = "Cookie: session=abc";
    @memcpy(e1.req_headers[0..rh.len], rh);
    e1.req_headers_len = rh.len;
    var src = SliceSource{ .entries = &.{e1} };
    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", false, &fname_buf) orelse return error.TestUnexpectedResult;
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};
    const content = try std.Io.Dir.cwd().readFileAlloc(rt.io(), fname, testing.allocator, .limited(1024 * 1024));
    defer testing.allocator.free(content);
    try testing.expect(std.mem.indexOf(u8, content, "session=abc") != null);
}

test "exportHarFrom stops when the source runs out" {
    var src = SliceSource{ .entries = &.{ requests.Entry{ .timestamp = 1 }, requests.Entry{ .timestamp = 2 } } };
    var fname_buf: [64]u8 = undefined;
    const fname_len = exportHarFrom(&src, "9.9.9-test", "dev.lo", true, &fname_buf) orelse return error.TestUnexpectedResult;
    const fname = fname_buf[0..fname_len];
    defer std.Io.Dir.cwd().deleteFile(rt.io(), fname) catch {};
    const content = try std.Io.Dir.cwd().readFileAlloc(rt.io(), fname, testing.allocator, .limited(1024 * 1024));
    defer testing.allocator.free(content);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, content, "\"startedDateTime\""));
}

test "HAR export excludes Entries that arrive after the snapshot" {
    requests.clearAll();
    defer requests.clearAll();
    requests.push(.{ .status = 200 });
    var summaries: [requests.max_entries]requests.Summary = undefined;
    var src = RingSource.init(&summaries);
    requests.push(.{ .status = 201 });

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try exportHarTo(tmp.dir, "capture.har", &src, "test", "dev.lo", true);
    const data = try tmp.dir.readFileAlloc(rt.io(), "capture.har", testing.allocator, .limited(4096));
    defer testing.allocator.free(data);
    try testing.expect(std.mem.indexOf(u8, data, "\"status\":200") != null);
    try testing.expect(std.mem.indexOf(u8, data, "\"status\":201") == null);
}

test "ring wrap during HAR export preserves the previous file and discards the partial write" {
    const WrappingSource = struct {
        src: RingSource,
        wrote_first: bool = false,

        fn next(self: *@This(), dest: *requests.Entry) !bool {
            if (self.wrote_first) {
                for (0..requests.max_entries) |_| requests.push(.{ .status = 201 });
            }
            const found = try self.src.next(dest);
            self.wrote_first = found;
            return found;
        }
    };

    requests.clearAll();
    defer requests.clearAll();
    requests.push(.{ .status = 200 });
    requests.push(.{ .status = 202 });
    var summaries: [requests.max_entries]requests.Summary = undefined;
    var src = WrappingSource{ .src = RingSource.init(&summaries) };

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const previous = "{\"log\":{\"version\":\"1.2\",\"entries\":[]}}";
    try tmp.dir.writeFile(rt.io(), .{ .sub_path = "capture.har", .data = previous });
    try testing.expectError(error.EntryExpired, exportHarTo(tmp.dir, "capture.har", &src, "test", "dev.lo", true));
    try testing.expect(src.wrote_first);

    var buf: [128]u8 = undefined;
    const data = try tmp.dir.readFile(rt.io(), "capture.har", &buf);
    try testing.expectEqualStrings(previous, data);
    var iter = tmp.dir.iterate();
    try testing.expectEqualStrings("capture.har", (try iter.next(rt.io())).?.name);
    try testing.expect((try iter.next(rt.io())) == null);
}

test "writeHeadersJsonFile redacts secrets written without a space after the colon" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile(rt.io(), "h.json", .{});
    try writeHeadersJsonFile(f, "cookie:session=abc\r\nAuthorization:\tBearer x\r\nAccept:*/*", true);
    f.close(rt.io());
    const out = try tmp.dir.readFileAlloc(rt.io(), "h.json", testing.allocator, .unlimited);
    defer testing.allocator.free(out);
    try testing.expect(std.mem.indexOf(u8, out, "session") == null);
    try testing.expect(std.mem.indexOf(u8, out, "Bearer") == null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, out, "\"value\":\"[redacted]\""));
    try testing.expect(std.mem.indexOf(u8, out, "{\"name\":\"Accept\",\"value\":\"*/*\"}") != null);
}
