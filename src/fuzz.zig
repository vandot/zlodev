//! Seeded random input for the parser, proxy and TUI tests. Runs as part of the plain
//! test suite with a new seed each time; a failure is replayed with the `--seed` the
//! test runner prints.
const std = @import("std");

pub const Fuzzer = struct {
    prng: std.Random.DefaultPrng,

    pub fn init() Fuzzer {
        return .{ .prng = .init(std.testing.random_seed) };
    }

    /// 0..max inclusive.
    pub fn upTo(self: *Fuzzer, max: usize) usize {
        return self.prng.random().uintAtMost(usize, max);
    }

    pub fn chance(self: *Fuzzer, one_in: usize) bool {
        return self.upTo(one_in - 1) == 0;
    }

    pub fn pick(self: *Fuzzer, comptime T: type, items: []const T) T {
        return items[self.upTo(items.len - 1)];
    }

    /// Fill `buf` with a mix of raw bytes, text and bytes that matter to parsers.
    pub fn bytes(self: *Fuzzer, buf: []u8) void {
        const special = "\r\n\x00\x1b'\"\\$`:;, \t{}[]\xc2\x9b\xff";
        for (buf) |*b| b.* = switch (self.upTo(3)) {
            0 => self.prng.random().int(u8),
            1 => self.pick(u8, special),
            else => 'a' + @as(u8, @intCast(self.upTo(25))),
        };
    }

    /// A corpus item with up to four random edits: cut, delete, repeat, overwrite, or
    /// insert one of `inserts`. Returns a slice of `buf`.
    pub fn mutate(self: *Fuzzer, corpus: []const []const u8, inserts: []const []const u8, buf: []u8) []u8 {
        const base = self.pick([]const u8, corpus);
        var len = @min(base.len, buf.len);
        @memcpy(buf[0..len], base[0..len]);
        for (0..self.upTo(4)) |_| {
            const at = self.upTo(len);
            const span = self.upTo(@min(len - at, 40));
            switch (self.upTo(4)) {
                0 => len = at,
                1 => {
                    std.mem.copyForwards(u8, buf[at .. len - span], buf[at + span .. len]);
                    len -= span;
                },
                2 => len = insert(buf, len, at, buf[at..][0..span]),
                3 => if (at < len) {
                    self.bytes(buf[at..][0..1]);
                },
                else => len = insert(buf, len, at, self.pick([]const u8, inserts)),
            }
        }
        return buf[0..len];
    }

    fn insert(buf: []u8, len: usize, at: usize, data: []const u8) usize {
        var tmp: [256]u8 = undefined;
        const n = @min(data.len, tmp.len, buf.len - len);
        @memcpy(tmp[0..n], data[0..n]);
        std.mem.copyBackwards(u8, buf[at + n .. len + n], buf[at..len]);
        @memcpy(buf[at..][0..n], tmp[0..n]);
        return len + n;
    }
};

/// Whole HTTP messages to mutate.
pub const requests = [_][]const u8{
    "GET / HTTP/1.1\r\nHost: dev.lo\r\n\r\n",
    "GET / HTTP/1.0\r\n\r\n",
    "POST /a?b=c HTTP/1.1\r\nHost: api.dev.lo:443\r\nContent-Length: 5\r\nCookie: a=1; b=2\r\n\r\nhello",
    "POST /up HTTP/1.1\r\nHost: dev.lo\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n5;x=y\r\nhello\r\n0\r\nT: 1\r\n\r\n",
    "GET /ws HTTP/1.1\r\nHost: dev.lo\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
};
pub const responses = [_][]const u8{
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 401 Unauthorized\r\n\r\n",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n",
    "HTTP/1.1 302 Found\r\nLocation: https://dev.lo/x\r\nSet-Cookie: a=b; Domain=.dev.lo; Path=/\r\nConnection: close\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi",
};
pub const tokens = [_][]const u8{
    "\r\n",                                     "\r\n\r\n",               ":",                   " ",                              "\n",                       "\r",
    "\x00",                                     "0\r\n\r\n",              ";",                   ",",                              "HTTP/1.1",                 "ffffffffffffffff\r\n",
    "Content-Length: 99999999999999999999\r\n", "Content-Length: -1\r\n", "Content-Length:\r\n", "Transfer-Encoding: chunked\r\n", "Set-Cookie: ;Domain=\r\n", "Location: https://\r\n",
    "Host:\r\n",
};

test "mutate stays inside the buffer" {
    var f = Fuzzer.init();
    var buf: [300]u8 = undefined;
    for (0..20_000) |_| try std.testing.expect(f.mutate(&requests, &tokens, &buf).len <= buf.len);
}
