const std = @import("std");
const rt = @import("rt.zig");
const root = @import("root");
const intercept = @import("intercept.zig");

pub const max_entries: usize = if (@hasDecl(root, "build_options"))
    root.build_options.max_entries
else if (@import("builtin").is_test)
    10
else
    500;
pub const max_header_len = 2048;
pub const max_body_len = 32768;

pub const EntryState = enum(u8) {
    normal = 0,
    intercepted = 1,
    accepted = 2,
    dropped = 3,
    deleted = 4,
};

/// Classification of an entry by intercept phase + hold state. Derived from the
/// (state, resp_intercepted) pair so callers don't re-derive it inline. See phaseOf.
pub const Phase = enum {
    request, // request capture, not held
    request_held, // held at the request phase, awaiting a decision
    response_held, // held at the response phase, awaiting a decision
    response_done, // settled response capture (read-only)
};

/// Identity of one publication in the capture ring, valid until it is removed.
pub const EntryId = struct {
    slot: usize = 0,
    generation: u64 = 0,
};

pub const Entry = struct {
    method: [16]u8 = @splat(0),
    method_len: u8 = 0,
    path: [512]u8 = @splat(0),
    path_len: u16 = 0,
    status: u16 = 0,
    duration_ms: u64 = 0,
    timestamp: i64 = 0,
    req_headers: [max_header_len]u8 = @splat(0),
    req_headers_len: u16 = 0,
    resp_headers: [max_header_len]u8 = @splat(0),
    resp_headers_len: u16 = 0,
    req_body: [max_body_len]u8 = @splat(0),
    req_body_len: u32 = 0,
    resp_body: [max_body_len]u8 = @splat(0),
    resp_body_len: u32 = 0,
    req_body_truncated: bool = false,
    resp_body_truncated: bool = false,
    path_truncated: bool = false,
    req_headers_truncated: bool = false,
    resp_headers_truncated: bool = false,
    /// Intercept matched but the message didn't fit the capture, so it was relayed unheld.
    too_large_to_intercept: bool = false,
    /// Full decoded body sizes as relayed (the capture holds at most max_body_len).
    req_body_total: u64 = 0,
    resp_body_total: u64 = 0,
    /// Set only when zlodev itself wrote the response (502/504/413/431/400).
    error_msg: [160]u8 = @splat(0),
    error_len: u8 = 0,
    state: EntryState = .normal,
    pinned: bool = false, // worker owns this slot independently of starring
    starred: bool = false,
    shared: bool = false, // true when the request arrived through the public share tunnel
    route_index: u8 = 0xff, // 0xff = no route match, otherwise index into routes
    resp_intercepted: bool = false, // true when intercepted at response phase (vs request phase)

    pub fn getMethod(self: *const Entry) []const u8 {
        return self.method[0..self.method_len];
    }

    pub fn getPath(self: *const Entry) []const u8 {
        return self.path[0..self.path_len];
    }

    pub fn getReqHeaders(self: *const Entry) []const u8 {
        return self.req_headers[0..self.req_headers_len];
    }

    pub fn getRespHeaders(self: *const Entry) []const u8 {
        return self.resp_headers[0..self.resp_headers_len];
    }

    pub fn getReqBody(self: *const Entry) []const u8 {
        return self.req_body[0..self.req_body_len];
    }

    pub fn getRespBody(self: *const Entry) []const u8 {
        return self.resp_body[0..self.resp_body_len];
    }

    /// The captured request differs from what was sent, so replaying or copying it
    /// would send something else.
    pub fn requestTruncated(self: *const Entry) bool {
        return self.path_truncated or self.req_headers_truncated or self.req_body_truncated;
    }

    pub fn getError(self: *const Entry) []const u8 {
        return self.error_msg[0..self.error_len];
    }

    pub fn setError(self: *Entry, msg: []const u8) void {
        const n = @min(msg.len, self.error_msg.len);
        @memcpy(self.error_msg[0..n], msg[0..n]);
        self.error_len = @intCast(n);
    }
};

/// The fields the request list and search read, copied out under the lock so the
/// TUI never reads a ring slot a worker is overwriting (~600 bytes vs ~69 KB).
pub const Summary = struct {
    id: EntryId = .{},
    method: [16]u8 = @splat(0),
    method_len: u8 = 0,
    path: [512]u8 = @splat(0),
    path_len: u16 = 0,
    status: u16 = 0,
    duration_ms: u64 = 0,
    timestamp: i64 = 0,
    state: EntryState = .normal,
    starred: bool = false,
    shared: bool = false,
    resp_intercepted: bool = false,
    too_large_to_intercept: bool = false,
    error_len: u8 = 0,
    route_index: u8 = 0xff,
    resp_body_total: u64 = 0,
    resp_body_len: u32 = 0,
    request_truncated: bool = false,

    pub fn getMethod(self: *const Summary) []const u8 {
        return self.method[0..self.method_len];
    }

    pub fn getPath(self: *const Summary) []const u8 {
        return self.path[0..self.path_len];
    }

    pub fn of(e: *const Entry) Summary {
        return .{
            .method = e.method,
            .method_len = e.method_len,
            .path = e.path,
            .path_len = e.path_len,
            .status = e.status,
            .duration_ms = e.duration_ms,
            .timestamp = e.timestamp,
            .state = e.state,
            .starred = e.starred,
            .shared = e.shared,
            .resp_intercepted = e.resp_intercepted,
            .too_large_to_intercept = e.too_large_to_intercept,
            .error_len = e.error_len,
            .route_index = e.route_index,
            .resp_body_total = e.resp_body_total,
            .resp_body_len = e.resp_body_len,
            .request_truncated = e.requestTruncated(),
        };
    }
};

var mutex: std.Io.Mutex = .init;
// All-zero so the ring (~34 MB) lands in .bss. Push overwrites the whole slot.
var entries_backing: [max_entries]Entry = @splat(Entry{ .route_index = 0 });
var generations: [max_entries]u64 = @splat(0);
var last_generation: u64 = 0;
var count: usize = 0;
var live_count: usize = 0;
var write_pos: usize = 0;

pub fn push(entry: Entry) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    _ = pushLocked(entry, false);
}

/// Publish a capture with a worker pin, independent of any operator star.
pub fn pushAndPin(entry: Entry) ?EntryId {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    return pushLocked(entry, true);
}

/// The slot the next push will overwrite, or null when every slot is pinned or starred.
fn nextSlotLocked() ?usize {
    for (0..max_entries) |i| {
        const slot = (write_pos + i) % max_entries;
        const current = &entries_backing[slot];
        if (!current.pinned and !current.starred) return slot;
    }
    return null;
}

fn pushLocked(entry: Entry, pinned: bool) ?EntryId {
    return publishLocked(nextSlotLocked() orelse return null, entry, pinned);
}

fn publishLocked(slot: usize, entry: Entry, pinned: bool) EntryId {
    const current = &entries_backing[slot];
    write_pos = (slot + 1) % max_entries;
    if (count < max_entries) {
        count += 1;
    } else if (current.state != .deleted) {
        live_count -= 1;
    }
    current.* = entry;
    current.pinned = pinned;
    live_count += 1;
    last_generation += 1;
    generations[slot] = last_generation;
    return .{ .slot = slot, .generation = last_generation };
}

/// Publish and register the Hold together so Clear History cannot miss it. The
/// intercept slot comes first: without one, nothing is published or evicted, and
/// the caller records the capture itself.
pub fn registerHold(entry: Entry) ?struct { id: EntryId, slot: *intercept.PendingEntry } {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const ring_slot = nextSlotLocked() orelse return null;
    const slot = intercept.acquire(ring_slot) orelse return null;
    return .{ .id = publishLocked(ring_slot, entry, true), .slot = slot };
}

fn getByBackingIndex(id: EntryId) *Entry {
    return &entries_backing[id.slot];
}

fn findLocked(id: EntryId) ?*Entry {
    if (id.generation == 0 or generations[id.slot] != id.generation) return null;
    return getByBackingIndex(id);
}

fn findVisibleLocked(id: EntryId) ?*Entry {
    const entry = findLocked(id) orelse return null;
    return if (entry.state == .deleted) null else entry;
}

/// `finishEntry` from the worker's own copy, with what the bytes alone don't say:
/// full body size and truncation.
pub fn finishFrom(id: EntryId, entry: *const Entry, duration_ms: u64) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    e.resp_headers_truncated = entry.resp_headers_truncated;
    e.resp_body_truncated = entry.resp_body_truncated;
    e.resp_body_total = entry.resp_body_total;
    if (entry.too_large_to_intercept) e.too_large_to_intercept = true;
    finishLocked(e, entry.status, duration_ms, entry.getRespHeaders(), entry.getRespBody());
}

/// Update a pinned entry in-place (thread-safe) and unpin it.
/// req_body is not updated here — it's already set during pushAndPin (and may have been edited).
pub fn finishEntry(id: EntryId, status: u16, duration_ms: u64, resp_headers: []const u8, resp_body: []const u8) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    finishLocked(e, status, duration_ms, resp_headers, resp_body);
}

fn finishLocked(e: *Entry, status: u16, duration_ms: u64, resp_headers: []const u8, resp_body: []const u8) void {
    e.status = status;
    e.duration_ms = duration_ms;
    const rh_len = @min(resp_headers.len, max_header_len);
    @memcpy(e.resp_headers[0..rh_len], resp_headers[0..rh_len]);
    e.resp_headers_len = @intCast(rh_len);
    const rsb_len = @min(resp_body.len, max_body_len);
    @memcpy(e.resp_body[0..rsb_len], resp_body[0..rsb_len]);
    e.resp_body_len = @intCast(rsb_len);
    e.pinned = false;
}

/// Finish a response-intercepted entry. Response data is already in the entry (and may have been edited).
/// Just updates duration and unpins.
pub fn finishResponseIntercept(id: EntryId, duration_ms: u64) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    e.duration_ms = duration_ms;
    e.pinned = false;
}

/// Clear the pinned flag on an entry.
pub fn unpin(id: EntryId) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    e.pinned = false;
}

fn phaseOfEntry(e: *const Entry) Phase {
    if (e.resp_intercepted) {
        return if (e.state == .intercepted) .response_held else .response_done;
    }
    return if (e.state == .intercepted) .request_held else .request;
}

/// A worker can still read its pinned capture after Clear History hides it.
pub fn snapshotPinned(id: EntryId, dest: *Entry) bool {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return false;
    if (!e.pinned) return false;
    dest.* = e.*;
    return true;
}

pub fn markAccepted(id: EntryId) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findVisibleLocked(id) orelse return;
    e.state = .accepted;
}

pub fn markDropped(id: EntryId, duration_ms: u64) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    if (e.state != .deleted) {
        e.state = .dropped;
        e.duration_ms = duration_ms;
    }
    e.pinned = false;
}

/// Finish an entry that was accepted but left dangling on an error exit:
/// only acts if the worker still owns the pin.
pub fn finishIfDangling(id: EntryId, status: u16, duration_ms: u64) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    if (e.pinned and (e.state == .accepted or e.state == .deleted)) {
        e.status = status;
        e.duration_ms = duration_ms;
        e.resp_headers_len = 0;
        e.resp_body_len = 0;
        e.pinned = false;
    }
}

/// Finish a held entry whose request failed before a response: status, reason, no
/// response data, and release the worker pin.
pub fn finishFailed(id: EntryId, status: u16, duration_ms: u64, reason: []const u8) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findLocked(id) orelse return;
    e.status = status;
    e.duration_ms = duration_ms;
    e.resp_headers_len = 0;
    e.resp_body_len = 0;
    e.setError(reason);
    e.pinned = false;
}

/// A phase and identity captured together when opening the editor.
pub const EditableHold = struct {
    id: EntryId,
    phase: Phase,

    /// Apply edited request fields, but only if the entry is still held at the
    /// request phase. Slices are clamped. Returns false if the hold was resolved
    /// since it was opened (in which case nothing is written).
    pub fn commitRequest(self: EditableHold, method: []const u8, path: []const u8, headers: []const u8, body: []const u8) bool {
        mutex.lockUncancelable(rt.io());
        defer mutex.unlock(rt.io());
        const e = findVisibleLocked(self.id) orelse return false;
        if (e.state != .intercepted or e.resp_intercepted) return false;
        const m = @min(method.len, e.method.len);
        @memcpy(e.method[0..m], method[0..m]);
        e.method_len = @intCast(m);
        const p = @min(path.len, e.path.len);
        @memcpy(e.path[0..p], path[0..p]);
        e.path_len = @intCast(p);
        const h = @min(headers.len, max_header_len);
        @memcpy(e.req_headers[0..h], headers[0..h]);
        e.req_headers_len = @intCast(h);
        const b = @min(body.len, max_body_len);
        @memcpy(e.req_body[0..b], body[0..b]);
        e.req_body_len = @intCast(b);
        return true;
    }

    /// Apply edited response fields, but only if the entry is still held at the
    /// response phase. Slices are clamped. Returns false if the hold was resolved.
    pub fn commitResponse(self: EditableHold, status: ?u16, headers: []const u8, body: []const u8) bool {
        mutex.lockUncancelable(rt.io());
        defer mutex.unlock(rt.io());
        const e = findVisibleLocked(self.id) orelse return false;
        if (e.state != .intercepted or !e.resp_intercepted) return false;
        if (status) |value| e.status = value;
        const h = @min(headers.len, max_header_len);
        @memcpy(e.resp_headers[0..h], headers[0..h]);
        e.resp_headers_len = @intCast(h);
        const b = @min(body.len, max_body_len);
        @memcpy(e.resp_body[0..b], body[0..b]);
        e.resp_body_len = @intCast(b);
        e.resp_body_truncated = false;
        return true;
    }

    pub fn accept(self: EditableHold) void {
        acceptEntry(self.id);
    }
};

/// Classify and snapshot the same Entry under one lock.
pub fn editHeld(id: EntryId, dest: *Entry) ?EditableHold {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findVisibleLocked(id) orelse return null;
    const phase = phaseOfEntry(e);
    if (phase == .response_done) return null;
    dest.* = e.*;
    return .{ .id = id, .phase = phase };
}

pub fn toggleStar(id: EntryId) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findVisibleLocked(id) orelse return;
    e.starred = !e.starred;
}

pub fn acceptEntry(id: EntryId) void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findVisibleLocked(id) orelse return;
    if (e.state == .intercepted) intercept.resolve(id.slot, .accept);
}

/// Drop a held Entry, or delete a settled one. Returns true only when it was deleted.
pub fn dropOrDeleteEntry(id: EntryId) bool {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findVisibleLocked(id) orelse return false;
    if (e.state == .intercepted) {
        intercept.resolve(id.slot, .drop);
        return false;
    }
    e.state = .deleted;
    e.starred = false;
    live_count -= 1;
    return true;
}

/// Hide history immediately. A worker retains its capture until releasing its pin.
pub fn clearAll() void {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    intercept.dropAll();

    var has_worker_pins = false;
    for (&entries_backing) |*e| {
        e.state = .deleted;
        e.starred = false;
        e.resp_intercepted = false;
        has_worker_pins = has_worker_pins or e.pinned;
    }
    live_count = 0;
    if (!has_worker_pins) {
        count = 0;
        write_pos = 0;
    }
}

pub fn copyById(id: EntryId, dest: *Entry) bool {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const e = findVisibleLocked(id) orelse return false;
    dest.* = e.*;
    return true;
}

fn idAt(logical: usize) ?EntryId {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    const ring_start = if (count >= max_entries) write_pos else 0;
    var seen: usize = 0;
    for (0..count) |i| {
        const slot = (ring_start + i) % max_entries;
        if (entries_backing[slot].state == .deleted) continue;
        if (seen == logical) return .{ .slot = slot, .generation = generations[slot] };
        seen += 1;
    }
    return null;
}

/// Copy summaries of the non-deleted entries, oldest first, under the mutex.
/// Returns how many were written (at most `buf.len`).
pub fn getSummaries(buf: []Summary) usize {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    if (count == 0) return 0;
    const ring_start = if (count >= max_entries) write_pos else 0;
    var written: usize = 0;
    for (0..count) |i| {
        if (written >= buf.len) break;
        const idx = (ring_start + i) % max_entries;
        if (entries_backing[idx].state == .deleted) continue;
        buf[written] = Summary.of(&entries_backing[idx]);
        buf[written].id = .{ .slot = idx, .generation = generations[idx] };
        written += 1;
    }
    return written;
}

/// Copy an entry by logical index into caller-provided storage, under the mutex.
/// Returns true if the entry was found and copied, false otherwise.
pub fn copyEntry(logical: usize, dest: *Entry) bool {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    if (count == 0) return false;
    const ring_start = if (count >= max_entries) write_pos else 0;
    var seen: usize = 0;
    for (0..count) |i| {
        const idx = (ring_start + i) % max_entries;
        if (entries_backing[idx].state == .deleted) continue;
        if (seen == logical) {
            dest.* = entries_backing[idx];
            return true;
        }
        seen += 1;
    }
    return false;
}

pub fn getCount() usize {
    mutex.lockUncancelable(rt.io());
    defer mutex.unlock(rt.io());
    return live_count;
}

// --- Unit Tests ---

fn resetForTest() void {
    for (&entries_backing) |*e| e.pinned = false;
    clearAll();
}

/// Test helper: a copy of the entry at `logical`, or null.
fn testEntry(logical: usize) ?Entry {
    var e: Entry = undefined;
    return if (copyEntry(logical, &e)) e else null;
}

test "getSummaries stops at the buffer size" {
    resetForTest();
    push(makeEntry("GET", "/a", 200));
    push(makeEntry("GET", "/b", 200));
    var buf: [1]Summary = undefined;
    try testing.expectEqual(@as(usize, 1), getSummaries(&buf));
    try testing.expectEqualStrings("/a", buf[0].getPath());
}

test "Summary.of flags truncated requests and copies list fields" {
    var e = makeEntry("POST", "/up", 413);
    e.req_body_truncated = true;
    e.starred = true;
    e.resp_body_total = 99;
    e.setError("body over --max-body");
    const s = Summary.of(&e);
    try testing.expect(s.request_truncated);
    try testing.expect(s.starred);
    try testing.expectEqual(@as(u64, 99), s.resp_body_total);
    try testing.expect(s.error_len > 0);
    try testing.expectEqualStrings("POST", s.getMethod());
    try testing.expectEqual(@as(u16, 413), s.status);
}

const testing = std.testing;

fn makeEntry(method: []const u8, path: []const u8, status: u16) Entry {
    var e = Entry{};
    const m_len: u8 = @intCast(@min(method.len, e.method.len));
    @memcpy(e.method[0..m_len], method[0..m_len]);
    e.method_len = m_len;
    const p_len: u16 = @intCast(@min(path.len, e.path.len));
    @memcpy(e.path[0..p_len], path[0..p_len]);
    e.path_len = p_len;
    e.status = status;
    return e;
}

test "Entry getters" {
    var e = makeEntry("GET", "/hello", 200);
    e.timestamp = 1000;
    e.duration_ms = 42;

    try testing.expectEqualStrings("GET", e.getMethod());
    try testing.expectEqualStrings("/hello", e.getPath());
    try testing.expectEqual(@as(u16, 200), e.status);

    // Headers and body default empty
    try testing.expectEqual(@as(usize, 0), e.getReqHeaders().len);
    try testing.expectEqual(@as(usize, 0), e.getRespHeaders().len);
    try testing.expectEqual(@as(usize, 0), e.getReqBody().len);
    try testing.expectEqual(@as(usize, 0), e.getRespBody().len);
}

test "Entry with headers and body" {
    var e = Entry{};
    const hdrs = "Content-Type: text/plain\r\nHost: dev.lo";
    @memcpy(e.req_headers[0..hdrs.len], hdrs);
    e.req_headers_len = @intCast(hdrs.len);
    const body = "hello world";
    @memcpy(e.req_body[0..body.len], body);
    e.req_body_len = @intCast(body.len);

    try testing.expectEqualStrings(hdrs, e.getReqHeaders());
    try testing.expectEqualStrings(body, e.getReqBody());
}

test "push and getCount" {
    clearAll();
    try testing.expectEqual(@as(usize, 0), getCount());

    push(makeEntry("GET", "/a", 200));
    try testing.expectEqual(@as(usize, 1), getCount());

    push(makeEntry("POST", "/b", 201));
    try testing.expectEqual(@as(usize, 2), getCount());
}

test "copyEntry returns entries in order" {
    resetForTest();
    push(makeEntry("GET", "/first", 200));
    push(makeEntry("POST", "/second", 201));

    const first = testEntry(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("GET", first.getMethod());
    try testing.expectEqualStrings("/first", first.getPath());

    const second = testEntry(1) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("POST", second.getMethod());
    try testing.expectEqualStrings("/second", second.getPath());

    // Out of bounds
    try testing.expect(testEntry(2) == null);
}

test "getSummaries basic" {
    resetForTest();
    push(makeEntry("GET", "/a", 200));
    push(makeEntry("POST", "/b", 201));
    push(makeEntry("PUT", "/c", 204));

    var buf: [10]Summary = undefined;
    const n = getSummaries(&buf);
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqualStrings("/a", buf[0].getPath());
    try testing.expectEqualStrings("/b", buf[1].getPath());
    try testing.expectEqualStrings("/c", buf[2].getPath());
}

test "summary carries shared flag" {
    resetForTest();
    var e = makeEntry("GET", "/shared", 200);
    e.shared = true;
    push(e);

    var buf: [1]Summary = undefined;
    try testing.expectEqual(@as(usize, 1), getSummaries(&buf));
    try testing.expect(buf[0].shared);
}

test "remove marks entry as deleted" {
    resetForTest();
    push(makeEntry("GET", "/a", 200));
    push(makeEntry("POST", "/b", 201));
    try testing.expectEqual(@as(usize, 2), getCount());

    // Remove first entry (backing index via idAt)
    const idx = idAt(0) orelse return error.TestUnexpectedResult;
    _ = dropOrDeleteEntry(idx);

    try testing.expectEqual(@as(usize, 1), getCount());
    // testEntry(0) should now be /b (skips deleted)
    const first = testEntry(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("/b", first.getPath());
}

test "clearAll resets everything" {
    resetForTest();
    push(makeEntry("GET", "/a", 200));
    push(makeEntry("POST", "/b", 201));
    try testing.expectEqual(@as(usize, 2), getCount());

    clearAll();
    try testing.expectEqual(@as(usize, 0), getCount());
    try testing.expect(testEntry(0) == null);
}

test "pushAndPin and unpin" {
    resetForTest();
    const idx = pushAndPin(makeEntry("GET", "/pinned", 200)) orelse return error.TestUnexpectedResult;

    try testing.expectEqual(@as(usize, 1), getCount());
    const e = getByBackingIndex(idx);
    try testing.expect(e.pinned);
    try testing.expectEqualStrings("/pinned", e.getPath());

    unpin(idx);
    try testing.expect(!getByBackingIndex(idx).pinned);
}

test "finishEntry updates fields and unpins" {
    resetForTest();
    const idx = pushAndPin(makeEntry("POST", "/api", 0)) orelse return error.TestUnexpectedResult;

    const resp_hdrs = "Content-Type: application/json";
    const resp_body = "{\"ok\":true}";
    finishEntry(idx, 200, 55, resp_hdrs, resp_body);

    const e = getByBackingIndex(idx);
    try testing.expectEqual(@as(u16, 200), e.status);
    try testing.expectEqual(@as(u64, 55), e.duration_ms);
    try testing.expectEqualStrings(resp_hdrs, e.getRespHeaders());
    try testing.expectEqualStrings(resp_body, e.getRespBody());
    try testing.expect(!e.pinned);
}

test "ring buffer wraps and overwrites oldest" {
    resetForTest();
    // Fill the buffer
    for (0..max_entries) |i| {
        var path_buf: [16]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buf, "/{d}", .{i}) catch unreachable;
        var e = makeEntry("GET", path, 200);
        e.timestamp = @intCast(i);
        push(e);
    }
    try testing.expectEqual(@as(usize, max_entries), getCount());

    // Oldest should be /0
    const oldest = testEntry(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(i64, 0), oldest.timestamp);

    // Push one more — should overwrite /0
    var new = makeEntry("GET", "/new", 201);
    new.timestamp = 9999;
    push(new);

    // Count stays at max_entries
    try testing.expectEqual(@as(usize, max_entries), getCount());
    // Oldest is now /1
    const new_oldest = testEntry(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(i64, 1), new_oldest.timestamp);
    // Newest is /new
    const newest = testEntry(max_entries - 1) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(i64, 9999), newest.timestamp);
}

test "push skips pinned entries" {
    resetForTest();
    // Pin the first slot
    const idx = pushAndPin(makeEntry("GET", "/pinned", 200)) orelse return error.TestUnexpectedResult;
    _ = idx;

    // Fill remaining slots
    for (1..max_entries) |i| {
        var e = makeEntry("GET", "/filler", 200);
        e.timestamp = @intCast(i);
        push(e);
    }

    // Push one more — should skip the pinned slot and overwrite the next unpinned one
    var overflow = makeEntry("GET", "/overflow", 200);
    overflow.timestamp = 8888;
    push(overflow);

    // Pinned entry should still be there
    const pinned = &entries_backing[0];
    try testing.expect(pinned.pinned);
    try testing.expectEqualStrings("/pinned", pinned.getPath());
}

test "pushAndPin returns null when all slots pinned" {
    resetForTest();
    // Pin all slots
    for (0..max_entries) |_| {
        _ = pushAndPin(makeEntry("GET", "/p", 200));
    }
    // Next pushAndPin should return null
    try testing.expect(pushAndPin(makeEntry("GET", "/fail", 200)) == null);
}

test "idAt skips deleted" {
    resetForTest();
    push(makeEntry("GET", "/a", 200));
    push(makeEntry("POST", "/b", 201));
    push(makeEntry("PUT", "/c", 204));

    // Delete /b (logical index 1)
    const b_idx = idAt(1) orelse return error.TestUnexpectedResult;
    _ = dropOrDeleteEntry(b_idx);

    // Logical 0 = /a, logical 1 = /c (skipped deleted /b)
    const idx0 = idAt(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("/a", getByBackingIndex(idx0).getPath());
    const idx1 = idAt(1) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("/c", getByBackingIndex(idx1).getPath());

    // Logical 2 should be null
    try testing.expect(idAt(2) == null);
}

test "getSummaries skips deleted entries" {
    resetForTest();
    push(makeEntry("GET", "/a", 200));
    push(makeEntry("POST", "/b", 201));
    push(makeEntry("PUT", "/c", 204));

    // Delete /b
    const idx = idAt(1) orelse return error.TestUnexpectedResult;
    _ = dropOrDeleteEntry(idx);

    var buf: [10]Summary = undefined;
    const n = getSummaries(&buf);
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqualStrings("/a", buf[0].getPath());
    try testing.expectEqualStrings("/c", buf[1].getPath());
}

test "idAt empty" {
    resetForTest();
    try testing.expect(idAt(0) == null);
}

test "truncation flags default false" {
    const e = Entry{};
    try testing.expect(!e.req_body_truncated);
    try testing.expect(!e.resp_body_truncated);
}

test "truncation flags preserved through push" {
    resetForTest();
    var e = makeEntry("POST", "/upload", 200);
    e.req_body_truncated = true;
    push(e);

    const stored = testEntry(0) orelse return error.TestUnexpectedResult;
    try testing.expect(stored.req_body_truncated);
    try testing.expect(!stored.resp_body_truncated);
}

test "truncation flags preserved through pushAndPin" {
    resetForTest();
    var e = makeEntry("POST", "/data", 200);
    e.resp_body_truncated = true;
    const idx = pushAndPin(e) orelse return error.TestUnexpectedResult;

    const stored = getByBackingIndex(idx);
    try testing.expect(stored.resp_body_truncated);
    try testing.expect(!stored.req_body_truncated);
    unpin(idx);
}

test "toggleStar does not change worker ownership" {
    resetForTest();
    push(makeEntry("GET", "/star-test", 200));
    const backing_idx = idAt(0) orelse return error.TestUnexpectedResult;
    const e = getByBackingIndex(backing_idx);

    try testing.expect(!e.starred);
    try testing.expect(!e.pinned);

    toggleStar(backing_idx);
    try testing.expect(e.starred);
    try testing.expect(!e.pinned);

    toggleStar(backing_idx);
    try testing.expect(!e.starred);
    try testing.expect(!e.pinned);
}

test "toggleStar unstar keeps pinned if intercepted" {
    resetForTest();
    const idx = pushAndPin(makeEntry("GET", "/intercept-star", 200)) orelse return error.TestUnexpectedResult;
    const e = getByBackingIndex(idx);
    e.state = .intercepted;

    toggleStar(idx);
    try testing.expect(e.starred);
    try testing.expect(e.pinned);

    // Unstar — should stay pinned because intercepted
    toggleStar(idx);
    try testing.expect(!e.starred);
    try testing.expect(e.pinned);

    unpin(idx);
}

test "finishEntry preserves pin when starred" {
    resetForTest();
    const idx = pushAndPin(makeEntry("POST", "/api", 0)) orelse return error.TestUnexpectedResult;
    const e = getByBackingIndex(idx);

    // Star the entry while intercepted
    toggleStar(idx);
    try testing.expect(e.starred);
    try testing.expect(e.pinned);

    // Finish releases only the worker pin.
    finishEntry(idx, 200, 50, "Content-Type: text/plain", "ok");
    try testing.expect(!e.pinned);
    try testing.expect(e.starred);
    try testing.expectEqual(@as(u16, 200), e.status);
}

test "finishEntry unpins when not starred" {
    resetForTest();
    const idx = pushAndPin(makeEntry("POST", "/api", 0)) orelse return error.TestUnexpectedResult;
    const e = getByBackingIndex(idx);
    try testing.expect(!e.starred);
    try testing.expect(e.pinned);

    finishEntry(idx, 200, 50, "", "");
    try testing.expect(!e.pinned);
}

test "finishResponseIntercept updates duration and unpins" {
    resetForTest();
    const idx = pushAndPin(makeEntry("GET", "/resp", 200)) orelse return error.TestUnexpectedResult;
    const e = getByBackingIndex(idx);
    e.resp_intercepted = true;

    // Set some response data that should be preserved
    const resp_body = "response body";
    @memcpy(e.resp_body[0..resp_body.len], resp_body);
    e.resp_body_len = @intCast(resp_body.len);

    finishResponseIntercept(idx, 123);
    try testing.expectEqual(@as(u64, 123), e.duration_ms);
    try testing.expect(!e.pinned);
    // Response data preserved
    try testing.expectEqualStrings(resp_body, e.getRespBody());
}

test "finishResponseIntercept preserves pin when starred" {
    resetForTest();
    const idx = pushAndPin(makeEntry("GET", "/resp-star", 200)) orelse return error.TestUnexpectedResult;
    const e = getByBackingIndex(idx);
    e.resp_intercepted = true;

    toggleStar(idx);
    try testing.expect(e.starred);

    finishResponseIntercept(idx, 99);
    try testing.expect(!e.pinned);
    try testing.expect(e.starred);
    try testing.expectEqual(@as(u64, 99), e.duration_ms);
}

test "resp_intercepted flag" {
    resetForTest();
    var e = makeEntry("GET", "/test", 200);
    try testing.expect(!e.resp_intercepted);

    e.resp_intercepted = true;
    push(e);

    const stored = testEntry(0) orelse return error.TestUnexpectedResult;
    try testing.expect(stored.resp_intercepted);
}

test "clearAll resets resp_intercepted and starred" {
    resetForTest();
    var e = makeEntry("GET", "/test", 200);
    e.resp_intercepted = true;
    e.starred = true;
    push(e);

    clearAll();
    // After clearAll, backing entries should have flags reset
    const backing = &entries_backing[0];
    try testing.expect(!backing.resp_intercepted);
    try testing.expect(!backing.starred);
}

test "starred entry survives ring buffer overflow" {
    resetForTest();
    // Push and star first entry
    push(makeEntry("GET", "/starred", 200));
    const star_idx = idAt(0) orelse return error.TestUnexpectedResult;
    toggleStar(star_idx);

    // Fill remaining slots and overflow
    for (0..max_entries + 5) |i| {
        var e = makeEntry("GET", "/filler", 200);
        e.timestamp = @intCast(i + 100);
        push(e);
    }

    // Starred entry should still exist
    const starred = getByBackingIndex(star_idx);
    try testing.expect(starred.starred);
    try testing.expect(!starred.pinned);
    try testing.expectEqualStrings("/starred", starred.getPath());
}

test "unpin releases worker ownership while preserving the star" {
    resetForTest();
    // Push and pin an entry
    const e = Entry{ .timestamp = 1 };
    const idx = pushAndPin(e).?;

    // Star the entry
    toggleStar(idx);
    const entry = getByBackingIndex(idx);
    try testing.expect(entry.starred);
    try testing.expect(entry.pinned);

    unpin(idx);
    try testing.expect(!entry.pinned);
    try testing.expect(entry.starred);

    // Unstar, then unpin should clear pinned
    toggleStar(idx);
    try testing.expect(!entry.pinned);
}

test "phaseOf classifies the (state, resp_intercepted) pair" {
    const cases = [_]struct { state: EntryState, resp: bool, want: Phase }{
        .{ .state = .normal, .resp = false, .want = .request },
        .{ .state = .accepted, .resp = false, .want = .request },
        .{ .state = .dropped, .resp = false, .want = .request },
        .{ .state = .intercepted, .resp = false, .want = .request_held },
        .{ .state = .intercepted, .resp = true, .want = .response_held },
        .{ .state = .normal, .resp = true, .want = .response_done },
        .{ .state = .accepted, .resp = true, .want = .response_done },
    };
    for (cases) |c| {
        var e = Entry{};
        e.state = c.state;
        e.resp_intercepted = c.resp;
        try testing.expectEqual(c.want, phaseOfEntry(&e));
    }
}

test "transition ops set the consistent pair" {
    resetForTest();
    const idx = pushAndPin(Entry{ .timestamp = 1 }).?;

    markAccepted(idx);
    try testing.expectEqual(EntryState.accepted, getByBackingIndex(idx).state);

    markDropped(idx, 42);
    try testing.expectEqual(EntryState.dropped, getByBackingIndex(idx).state);
    try testing.expectEqual(@as(u64, 42), getByBackingIndex(idx).duration_ms);
}

test "finishIfDangling finishes an accepted worker pin" {
    resetForTest();
    const idx = pushAndPin(Entry{ .timestamp = 1 }).?;

    // Not accepted yet → no-op, still pinned.
    finishIfDangling(idx, 502, 1);
    try testing.expect(getByBackingIndex(idx).pinned);

    // Accepted + pinned → finishes (status set, unpinned).
    markAccepted(idx);
    finishIfDangling(idx, 502, 1);
    try testing.expectEqual(@as(u16, 502), getByBackingIndex(idx).status);
    try testing.expect(!getByBackingIndex(idx).pinned);
}

test "EditableHold.commitRequest applies while held, no-ops once resolved" {
    resetForTest();
    var e = Entry{ .timestamp = 1, .state = .intercepted };
    @memcpy(e.method[0..3], "GET");
    e.method_len = 3;
    const idx = pushAndPin(e).?;
    const hold = EditableHold{ .id = idx, .phase = .request_held };

    try testing.expect(hold.commitRequest("POST", "/x", "H: 1\r\n", "body"));
    var snap: Entry = undefined;
    try testing.expect(copyById(idx, &snap));
    try testing.expectEqualStrings("POST", snap.getMethod());
    try testing.expectEqualStrings("/x", snap.getPath());
    try testing.expectEqualStrings("body", snap.getReqBody());

    // Once the hold is resolved (no longer .intercepted), commits must not write.
    markAccepted(idx);
    try testing.expect(!hold.commitRequest("PUT", "/y", "", ""));
    try testing.expect(copyById(idx, &snap));
    try testing.expectEqualStrings("POST", snap.getMethod()); // unchanged
}

test "EditableHold commits are gated by request vs response phase" {
    resetForTest();
    const rq_idx = pushAndPin(Entry{ .timestamp = 1, .state = .intercepted, .resp_intercepted = false }).?;
    const rq_hold = EditableHold{ .id = rq_idx, .phase = .request_held };
    try testing.expect(rq_hold.commitRequest("POST", "/x", "", ""));
    try testing.expect(!rq_hold.commitResponse(200, "", "")); // wrong phase, rejected

    const rs_idx = pushAndPin(Entry{ .timestamp = 2, .state = .intercepted, .resp_intercepted = true }).?;
    const rs_hold = EditableHold{ .id = rs_idx, .phase = .response_held };
    try testing.expect(rs_hold.commitResponse(404, "X: y\r\n", "nope"));
    try testing.expect(!rs_hold.commitRequest("GET", "/", "", "")); // wrong phase, rejected
}

test "a stale Entry ID and editor cannot act on a reused slot" {
    resetForTest();
    const old = pushAndPin(Entry{ .state = .intercepted }).?;
    var snap: Entry = undefined;
    const editor = editHeld(old, &snap).?;
    markAccepted(old);
    finishEntry(old, 200, 1, "", "");
    clearAll();

    const replacement = registerHold(Entry{ .state = .intercepted }).?;
    defer {
        intercept.resolve(replacement.id.slot, .drop);
        _ = intercept.awaitAndRelease(replacement.slot);
        markDropped(replacement.id, 0);
    }
    try testing.expectEqual(old.slot, replacement.id.slot);
    try testing.expect(!copyById(old, &snap));
    try testing.expect(!editor.commitRequest("PUT", "/stale", "", ""));
    toggleStar(old);
    _ = dropOrDeleteEntry(old);
    finishEntry(old, 502, 0, "", "");
    try testing.expect(copyById(replacement.id, &snap));
    try testing.expectEqualStrings("", snap.getPath());
    try testing.expectEqual(@as(u16, 0), snap.status);
    try testing.expect(!snap.starred);
    try testing.expect(snap.pinned);
}

test "requestTruncated covers path, headers and body, not the response" {
    var e = Entry{};
    try testing.expect(!e.requestTruncated());
    e.resp_body_truncated = true;
    e.resp_headers_truncated = true;
    try testing.expect(!e.requestTruncated());
    e.path_truncated = true;
    try testing.expect(e.requestTruncated());
    e = Entry{ .req_headers_truncated = true };
    try testing.expect(e.requestTruncated());
    e = Entry{ .req_body_truncated = true };
    try testing.expect(e.requestTruncated());
}

test "method field holds long WebDAV and CalDAV methods" {
    var e = Entry{};
    const m = "MKCALENDAR";
    @memcpy(e.method[0..m.len], m);
    e.method_len = m.len;
    try testing.expectEqualStrings("MKCALENDAR", e.getMethod());
}

test "setError keeps the reason and truncates past error_msg" {
    var e = Entry{};
    e.setError("connection refused 127.0.0.1:3000");
    try testing.expectEqualStrings("connection refused 127.0.0.1:3000", e.getError());
    const big: [300]u8 = @splat('a');
    e.setError(&big);
    try testing.expectEqual(e.error_msg.len, e.getError().len);
}

test "finishFailed records status and reason and unpins a held entry" {
    resetForTest();
    const idx = pushAndPin(Entry{ .timestamp = 1 }).?;
    finishFailed(idx, 504, 1000, "no response within 1s");
    const out = getByBackingIndex(idx);
    try testing.expectEqual(@as(u16, 504), out.status);
    try testing.expectEqual(@as(u64, 1000), out.duration_ms);
    try testing.expectEqualStrings("no response within 1s", out.getError());
    try testing.expect(!out.pinned);
}

test "finishFrom keeps the full size and truncation of the response" {
    clearAll();
    defer clearAll();
    const id = pushAndPin(.{}).?;
    var done: Entry = .{ .status = 200, .resp_body_truncated = true, .resp_body_total = 100_000, .resp_headers_truncated = true };
    done.resp_body_len = max_body_len;
    finishFrom(id, &done, 5);
    var got: Entry = undefined;
    try testing.expect(copyById(id, &got));
    try testing.expect(got.resp_body_truncated and got.resp_headers_truncated and !got.pinned);
    try testing.expectEqual(@as(u64, 100_000), got.resp_body_total);
}
