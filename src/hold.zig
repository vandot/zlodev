const std = @import("std");
const rt = @import("rt.zig");
const requests = @import("requests.zig");
const intercept = @import("intercept.zig");

/// Owns one captured Entry through the operator decision and forwarding.
/// Awaiting the decision releases the intercept slot. A drop releases the
/// worker pin immediately. An accept retains the pin until forwarding finishes.
pub const Hold = struct {
    id: requests.EntryId,
    slot: *intercept.PendingEntry,
    started: i64,

    /// Block until the operator decides. Resets + releases the slot internally.
    pub fn awaitDecision(self: *const Hold) intercept.Decision {
        return intercept.awaitAndRelease(self.slot);
    }

    /// Mark the Entry accepted and retain the worker pin for forwarding.
    pub fn accept(self: *const Hold) void {
        requests.markAccepted(self.id);
    }

    /// Drop: record how long the entry was held, mark it dropped, and unpin.
    pub fn drop(self: *const Hold) void {
        requests.markDropped(self.id, elapsedSince(self.started));
    }

    /// Read the accepted capture, including any operator edits.
    pub fn snapshot(self: Hold, dest: *requests.Entry) bool {
        return requests.snapshotPinned(self.id, dest);
    }

    pub fn finishRequest(self: Hold, entry: *const requests.Entry, duration_ms: u64) void {
        requests.finishEntry(self.id, entry.status, duration_ms, entry.getRespHeaders(), entry.getRespBody());
    }

    pub fn finishResponse(self: Hold, duration_ms: u64) void {
        requests.finishResponseIntercept(self.id, duration_ms);
    }

    pub fn finishFailed(self: Hold, status: u16, duration_ms: u64, reason: []const u8) void {
        requests.finishFailed(self.id, status, duration_ms, reason);
    }

    /// Finalize an accepted request whose forwarding exited early.
    pub fn finishIfDangling(self: Hold) void {
        requests.finishIfDangling(self.id, 502, elapsedSince(self.started));
    }
};

/// Begin a hold on an already state-tagged entry: pin it into the ring and acquire
/// an intercept slot. Returns null if the ring is full of pins or every slot is
/// busy. Nothing is published then, so the caller forwards the message untouched
/// and records it as a normal capture.
pub fn begin(entry: *const requests.Entry, started: i64) ?Hold {
    const registered = requests.registerHold(entry.*) orelse return null;
    return .{ .id = registered.id, .slot = registered.slot, .started = started };
}

fn elapsedSince(t: i64) u64 {
    const e = rt.milliTimestamp() - t;
    return if (e > 0) @intCast(e) else 0;
}

// --- Unit Tests ---

const testing = std.testing;

test "begin pins and registers; resolve round-trips through awaitDecision" {
    requests.clearAll();
    const e = requests.Entry{ .timestamp = 1, .state = .intercepted };
    const h = begin(&e, rt.milliTimestamp()).?;

    // Resolve before awaiting: the event is already set, so awaitDecision returns at once.
    requests.acceptEntry(h.id);
    try testing.expectEqual(intercept.Decision.accept, h.awaitDecision());
    h.accept();
    requests.finishEntry(h.id, 200, 0, "", "");
    try testing.expectEqual(@as(usize, 0), intercept.getPendingCount());
}

test "drop decision finalizes the ring entry" {
    requests.clearAll();
    const e = requests.Entry{ .timestamp = 1, .state = .intercepted, .resp_intercepted = true };
    const h = begin(&e, rt.milliTimestamp() - 5).?;

    _ = requests.dropOrDeleteEntry(h.id);
    try testing.expectEqual(intercept.Decision.drop, h.awaitDecision());
    h.drop();
    try testing.expectEqual(@as(usize, 0), intercept.getPendingCount());
}

test "clear hides accepted history and preserves the worker's edited capture" {
    requests.clearAll();
    defer requests.clearAll();
    const h = begin(&.{ .state = .intercepted }, 0).?;
    var snapshot: requests.Entry = undefined;
    const editor = requests.editHeld(h.id, &snapshot).?;
    try testing.expect(editor.commitRequest("GET", "/edited", "", ""));
    editor.accept();
    try testing.expectEqual(intercept.Decision.accept, h.awaitDecision());
    h.accept();
    defer requests.finishIfDangling(h.id, 502, 0);

    requests.clearAll();
    for (0..requests.max_entries) |_| requests.push(.{});
    try testing.expect(!requests.copyById(h.id, &snapshot));
    try testing.expect(requests.snapshotPinned(h.id, &snapshot));
    try testing.expectEqualStrings("/edited", snapshot.getPath());
    try testing.expectEqual(requests.max_entries - 1, requests.getCount());

    requests.finishEntry(h.id, 200, 1, "", "");
    try testing.expect(!requests.snapshotPinned(h.id, &snapshot));
    try testing.expectEqual(requests.max_entries - 1, requests.getCount());
}

test "clear drops a registered Hold and its worker releases the pin" {
    requests.clearAll();
    const h = begin(&.{ .state = .intercepted }, 0).?;
    requests.clearAll();
    try testing.expectEqual(intercept.Decision.drop, h.awaitDecision());
    h.drop();
    var snapshot: requests.Entry = undefined;
    try testing.expect(!requests.snapshotPinned(h.id, &snapshot));
    try testing.expectEqual(@as(usize, 0), requests.getCount());
}

test "begin publishes nothing and evicts nothing when every intercept slot is busy" {
    requests.clearAll();
    defer requests.clearAll();
    for (0..requests.max_entries) |i| requests.push(.{ .timestamp = @intCast(i) });

    var busy: [intercept.max_pending]*intercept.PendingEntry = undefined;
    for (&busy) |*slot| slot.* = intercept.acquire(requests.max_entries).?;
    defer for (busy) |slot| intercept.release(slot);

    for ([_]bool{ false, true }) |is_response| {
        const e = requests.Entry{ .timestamp = 99, .state = .intercepted, .resp_intercepted = is_response };
        try testing.expect(begin(&e, 0) == null);
    }
    var summaries: [requests.max_entries]requests.Summary = undefined;
    try testing.expectEqual(requests.max_entries, requests.getSummaries(&summaries));
    for (summaries, 0..) |s, i| try testing.expectEqual(@as(i64, @intCast(i)), s.timestamp);
}
