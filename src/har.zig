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
    // Buffered: bodies are escaped byte by byte.
    var out_buf: [16384]u8 = undefined;
    var file_writer = file.writerStreaming(rt.io(), &out_buf);
    const w = &file_writer.interface;

    try w.writeAll("{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"zlodev\",\"version\":\"");
    try writeJsonEscaped(w, version);
    try w.writeAll("\"},\"entries\":[");

    const entry = try std.heap.page_allocator.create(requests.Entry);
    defer std.heap.page_allocator.destroy(entry);

    var fi: usize = 0;
    while (try src.next(entry)) : (fi += 1) {
        if (fi > 0) try w.writeByte(',');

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

        try w.writeAll("{\"startedDateTime\":\"");
        try w.writeAll(dt);
        try w.writeAll("\",\"time\":");
        var time_buf: [20]u8 = undefined;
        try w.writeAll(std.fmt.bufPrint(&time_buf, "{d}", .{entry.duration_ms}) catch "0");

        // Request
        try w.writeAll(",\"request\":{\"method\":\"");
        try writeJsonEscaped(w, entry.getMethod());
        try w.writeAll("\",\"url\":\"https://");
        try writeJsonEscaped(w, domain);
        try writeJsonEscaped(w, entry.getPath());
        try w.writeAll("\",\"httpVersion\":\"HTTP/1.1\",\"cookies\":[],\"queryString\":[],\"headersSize\":-1,\"bodySize\":");
        var bs_buf: [20]u8 = undefined;
        try w.writeAll(std.fmt.bufPrint(&bs_buf, "{d}", .{@max(entry.req_body_total, entry.req_body_len)}) catch "0");

        // Request headers
        try w.writeAll(",\"headers\":[");
        try writeHeadersJson(w, entry.getReqHeaders(), redact);
        try w.writeByte(']');

        // Request body (postData)
        const req_body = entry.getReqBody();
        if (req_body.len > 0) {
            try w.writeAll(",\"postData\":{\"mimeType\":\"\",\"text\":\"");
            if (std.unicode.utf8ValidateSlice(req_body)) {
                try writeJsonEscaped(w, req_body);
                try w.writeAll("\"}");
            } else {
                // HAR 1.2 has no encoding for postData; custom fields start with `_`.
                try std.base64.standard.Encoder.encodeWriter(w, req_body);
                try w.writeAll("\",\"_encoding\":\"base64\"}");
            }
        }
        try w.writeByte('}');

        // Response
        try w.writeAll(",\"response\":{\"status\":");
        var st_buf: [6]u8 = undefined;
        try w.writeAll(std.fmt.bufPrint(&st_buf, "{d}", .{entry.status}) catch "0");
        try w.writeAll(",\"statusText\":\"\",\"httpVersion\":\"HTTP/1.1\",\"cookies\":[],\"redirectURL\":\"\",\"headersSize\":-1,\"bodySize\":");
        var rbs_buf: [20]u8 = undefined;
        try w.writeAll(std.fmt.bufPrint(&rbs_buf, "{d}", .{@max(entry.resp_body_total, entry.resp_body_len)}) catch "0");

        // Response headers
        try w.writeAll(",\"headers\":[");
        try writeHeadersJson(w, entry.getRespHeaders(), redact);
        try w.writeByte(']');

        // Response content
        const resp_body = entry.getRespBody();
        try w.writeAll(",\"content\":{\"size\":");
        try w.writeAll(std.fmt.bufPrint(&rbs_buf, "{d}", .{resp_body.len}) catch "0");
        try w.writeAll(",\"mimeType\":\"\",\"text\":\"");
        if (std.unicode.utf8ValidateSlice(resp_body)) {
            try writeJsonEscaped(w, resp_body);
            try w.writeByte('"');
        } else {
            try std.base64.standard.Encoder.encodeWriter(w, resp_body);
            try w.writeAll("\",\"encoding\":\"base64\"");
        }
        try w.writeAll("}}");

        const cut = entry.requestTruncated() or entry.resp_body_truncated or entry.resp_headers_truncated;
        if (entry.error_len > 0 or cut) {
            try w.writeAll(",\"comment\":\"zlodev: ");
            if (entry.error_len > 0) try writeJsonEscaped(w, entry.getError());
            if (entry.error_len > 0 and cut) try w.writeAll("; ");
            if (cut) try w.writeAll("captured copy truncated");
            try w.writeByte('"');
        }

        // Timings + cache
        try w.writeAll(",\"cache\":{},\"timings\":{\"send\":-1,\"wait\":-1,\"receive\":-1}}");
    }

    try w.writeAll("]}}");
    try w.flush();
}

/// Escape `data` for a JSON string. Bytes that aren't valid UTF-8 (raw Latin-1 in a
/// header or path) are written as the code point of the same value.
fn writeJsonEscaped(w: *std.Io.Writer, data: []const u8) !void {
    var i: usize = 0;
    while (i < data.len) {
        const ch = data[i];
        switch (ch) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0x20...0x21, 0x23...0x5b, 0x5d...0x7f => try w.writeByte(ch),
            0x80...0xff => {
                const len = std.unicode.utf8ByteSequenceLength(ch) catch 0;
                if (len > 0 and i + len <= data.len and std.unicode.utf8ValidateSlice(data[i..][0..len])) {
                    try w.writeAll(data[i..][0..len]);
                    i += len;
                    continue;
                }
                try w.print("\\u{x:0>4}", .{ch});
            },
            else => try w.print("\\u{x:0>4}", .{ch}),
        }
        i += 1;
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
fn writeHeadersJson(w: *std.Io.Writer, raw_headers: []const u8, redact: bool) !void {
    var iter = std.mem.splitSequence(u8, raw_headers, "\r\n");
    var first = true;
    while (iter.next()) |header| {
        if (header.len == 0) continue;
        if (!first) try w.writeAll(",");
        first = false;
        // The space after the colon is optional (RFC 9112 5.1), so split on ':' alone.
        if (std.mem.indexOfScalar(u8, header, ':')) |sep| {
            const name = header[0..sep];
            try w.writeAll("{\"name\":\"");
            try writeJsonEscaped(w, name);
            try w.writeAll("\",\"value\":\"");
            if (redact and isSecretHeader(name)) {
                try w.writeAll("[redacted]");
            } else {
                try writeJsonEscaped(w, std.mem.trim(u8, header[sep + 1 ..], " \t"));
            }
            try w.writeAll("\"}");
        } else {
            try w.writeAll("{\"name\":\"");
            try writeJsonEscaped(w, header);
            try w.writeAll("\",\"value\":\"\"}");
        }
    }
}

// --- Unit Tests ---

const testing = std.testing;

/// Helper: JSON-escaped text in `buf`.
fn escapeToString(input: []const u8, buf: []u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try writeJsonEscaped(&w, input);
    return w.buffered();
}

/// Helper: headers JSON in `buf`.
fn headersToString(input: []const u8, redact: bool, buf: []u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try writeHeadersJson(&w, input, redact);
    return w.buffered();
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

test "writeJsonEscaped plain text" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("hello world", &buf);
    try testing.expectEqualStrings("hello world", result);
}

test "writeJsonEscaped escapes quotes and backslashes" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("say \"hello\" and \\path", &buf);
    try testing.expectEqualStrings("say \\\"hello\\\" and \\\\path", result);
}

test "writeJsonEscaped escapes control characters" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("line1\nline2\r\tend", &buf);
    try testing.expectEqualStrings("line1\\nline2\\r\\tend", result);
}

test "writeJsonEscaped escapes low control chars" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString(&.{0x01}, &buf);
    // Should produce \u0001
    try testing.expectEqualStrings("\\u0001", result);
}

test "writeJsonEscaped empty input" {
    var buf: [256]u8 = undefined;
    const result = try escapeToString("", &buf);
    try testing.expectEqualStrings("", result);
}

test "writeHeadersJson single header" {
    var buf: [512]u8 = undefined;
    const result = try headersToString("Content-Type: text/html", false, &buf);
    try testing.expectEqualStrings("{\"name\":\"Content-Type\",\"value\":\"text/html\"}", result);
}

test "writeHeadersJson multiple headers" {
    var buf: [1024]u8 = undefined;
    const result = try headersToString("Host: dev.lo\r\nAccept: */*", false, &buf);
    try testing.expectEqualStrings(
        "{\"name\":\"Host\",\"value\":\"dev.lo\"},{\"name\":\"Accept\",\"value\":\"*/*\"}",
        result,
    );
}

test "writeHeadersJson header without value separator" {
    var buf: [512]u8 = undefined;
    const result = try headersToString("MalformedHeader", false, &buf);
    try testing.expectEqualStrings("{\"name\":\"MalformedHeader\",\"value\":\"\"}", result);
}

test "writeHeadersJson empty input" {
    var buf: [256]u8 = undefined;
    const result = try headersToString("", false, &buf);
    try testing.expectEqualStrings("", result);
}

test "writeHeadersJson skips empty lines" {
    var buf: [1024]u8 = undefined;
    const result = try headersToString("Host: dev.lo\r\n\r\nAccept: */*", false, &buf);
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

test "writeHeadersJson redacts secrets case-insensitively" {
    var buf: [1024]u8 = undefined;
    const out = try headersToString("cookie: a=1\r\nAUTHORIZATION: Bearer x\r\nSet-Cookie: s=2\r\nProxy-Authorization: Basic y\r\nAccept: */*", true, &buf);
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

test "writeHeadersJson redacts secrets written without a space after the colon" {
    var buf: [1024]u8 = undefined;
    const out = try headersToString("cookie:session=abc\r\nAuthorization:\tBearer x\r\nAccept:*/*", true, &buf);
    try testing.expect(std.mem.indexOf(u8, out, "session") == null);
    try testing.expect(std.mem.indexOf(u8, out, "Bearer") == null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, out, "\"value\":\"[redacted]\""));
    try testing.expect(std.mem.indexOf(u8, out, "{\"name\":\"Accept\",\"value\":\"*/*\"}") != null);
}

test "HAR stays valid JSON for binary request bodies and raw bytes in paths and headers" {
    const body = "\xff\xd8\xff\xe0";
    const path = "/caf\xe9/ž";
    const headers = "X-Name: Jos\xe9";
    var e = requests.Entry{};
    e.method[0] = '"';
    e.method_len = 1;
    @memcpy(e.path[0..path.len], path);
    e.path_len = path.len;
    @memcpy(e.req_headers[0..headers.len], headers);
    e.req_headers_len = headers.len;
    @memcpy(e.req_body[0..body.len], body);
    e.req_body_len = body.len;
    var src = SliceSource{ .entries = &.{e} };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try exportHarTo(tmp.dir, "capture.har", &src, "test", "dev.lo", true);
    const data = try tmp.dir.readFileAlloc(rt.io(), "capture.har", testing.allocator, .limited(4096));
    defer testing.allocator.free(data);

    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, data, .{});
    defer parsed.deinit();
    const captures = parsed.value.object.get("log").?.object.get("entries").?.array.items;
    const request = captures[0].object.get("request").?.object;
    try testing.expectEqualStrings("\"", request.get("method").?.string);
    try testing.expectEqualStrings("https://dev.lo/café/ž", request.get("url").?.string);
    try testing.expectEqualStrings("José", request.get("headers").?.array.items[0].object.get("value").?.string);
    const post = request.get("postData").?.object;
    try testing.expectEqualStrings("base64", post.get("_encoding").?.string);
    try testing.expectEqualStrings("/9j/4A==", post.get("text").?.string);
}

test "fuzz: a HAR export is valid JSON whatever was captured" {
    const fuzz = @import("fuzz.zig");
    var f = fuzz.Fuzzer.init();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    for (0..100) |_| {
        var entries: [5]requests.Entry = @splat(.{});
        for (&entries) |*e| {
            e.method_len = @intCast(f.upTo(e.method.len));
            f.bytes(e.method[0..e.method_len]);
            e.path_len = @intCast(f.upTo(e.path.len));
            f.bytes(e.path[0..e.path_len]);
            e.req_headers_len = @intCast(f.upTo(300));
            f.bytes(e.req_headers[0..e.req_headers_len]);
            e.resp_headers_len = @intCast(f.upTo(300));
            f.bytes(e.resp_headers[0..e.resp_headers_len]);
            e.req_body_len = @intCast(f.upTo(300));
            f.bytes(e.req_body[0..e.req_body_len]);
            e.resp_body_len = @intCast(f.upTo(300));
            f.bytes(e.resp_body[0..e.resp_body_len]);
            e.req_body_truncated = f.chance(2);
            e.resp_body_truncated = f.chance(2);
        }
        var src = SliceSource{ .entries = &entries };
        try exportHarTo(tmp.dir, "f.har", &src, "test", "dev.lo", f.chance(2));
        const data = try tmp.dir.readFileAlloc(rt.io(), "f.har", testing.allocator, .limited(1024 * 1024));
        defer testing.allocator.free(data);
        const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, data, .{});
        parsed.deinit();
    }
}
