const std = @import("std");
const u = std.os.uefi;
const GOP = u.protocol.GraphicsOutput;

fn say(msg: []const u8) void {
    const out = u.system_table.con_out orelse return;
    var buf: [256:0]u16 = undefined;
    if (msg.len >= buf.len) return;
    for (msg, 0..) |c, i| buf[i] = c;
    buf[msg.len] = 0;
    _ = out.outputString(&buf);
}

fn display() u.Status {
    const bs = u.system_table.boot_services orelse return .Unsupported;
    var ptr: ?*anyopaque = null;
    const s = bs.locateProtocol(&GOP.guid, null, &ptr);
    if (s != .Success) {
        say("GOP unavailable\r\n");
        return s;
    }
    const g: *GOP = @ptrCast(@alignCast(ptr orelse return .NotFound));
    const m = g.mode;
    if (m.size_of_info < @sizeOf(GOP.Mode.Info)) return .LoadError;
    const i = m.info;
    var b: [240]u8 = undefined;
    say(std.fmt.bufPrint(&b, "mode {d}/{d} {d}x{d} pitch_px={d} format={d}\r\nbase=0x{x} bytes={d}\r\n", .{ m.mode, m.max_mode, i.horizontal_resolution, i.vertical_resolution, i.pixels_per_scan_line, @intFromEnum(i.pixel_format), m.frame_buffer_base, m.frame_buffer_size }) catch return .LoadError);
    return .Success;
}

// Dedicated image storage avoids changing the map during collection.
var storage: [65536]u8 align(8) = undefined;

fn memory() u.Status {
    const bs = u.system_table.boot_services orelse return .Unsupported;
    var size: usize = storage.len;
    var key: usize = 0;
    var stride: usize = 0;
    var version: u32 = 0;
    const status = bs.getMemoryMap(&size, @ptrCast(&storage), &key, &stride, &version);
    var buf: [240]u8 = undefined;
    if (status != .Success) {
        say(std.fmt.bufPrint(&buf, "MAP error=0x{x} bytes={d}\r\n", .{ @intFromEnum(status), size }) catch return .LoadError);
        return status;
    }
    const Desc = u.tables.MemoryDescriptor;
    if (version != 1 or stride < @sizeOf(Desc) or stride % 8 != 0 or size == 0 or size > storage.len or size % stride != 0) {
        say("MAP invalid header\r\n");
        return .CompromisedData;
    }
    say(std.fmt.bufPrint(&buf, "MAP v1 count={d} stride={d}\r\n", .{ size / stride, stride }) catch return .LoadError);
    var conventional: u64 = 0;
    var largest: u64 = 0;
    for (0..size / stride) |idx| {
        const d: *const Desc = @ptrCast(@alignCast(&storage[idx * stride]));
        const start = d.physical_start;
        const pages = d.number_of_pages;
        if (start % 4096 != 0 or pages == 0 or pages > (std.math.maxInt(u64) - start) / 4096) {
            say("MAP invalid descriptor\r\n");
            return .CompromisedData;
        }
        if (d.type == .ConventionalMemory and !d.attribute.memory_runtime) {
            conventional = std.math.add(u64, conventional, pages) catch return .CompromisedData;
            largest = @max(largest, pages);
        }
        say(std.fmt.bufPrint(&buf, "MEM {d} {x} {x} {x}\r\n", .{ @intFromEnum(d.type), start, start + pages * 4096, @as(u64, @bitCast(d.attribute)) }) catch return .LoadError);
    }
    say(std.fmt.bufPrint(&buf, "END pages={d} largest={d}\r\n", .{ conventional, largest }) catch return .LoadError);
    return .Success;
}

pub fn main() u.Status {
    if (u.system_table.con_out == null) return .Unsupported;
    say("c2q / memory + GOP 0.3\r\n");
    const status = memory();
    deviceTree();
    const gop = display();
    return if (status != .Success) status else gop;
}

extern fn banks(fdt: [*]const u8, available: usize, emit: ?*const fn (u64, u64) callconv(.C) void) callconv(.C) c_int;

fn bank(base: u64, size: u64) callconv(.C) void {
    var buf: [80]u8 = undefined;
    say(std.fmt.bufPrint(&buf, "BANK {x} {x}\r\n", .{ base, size }) catch return);
}

fn deviceTree() void {
    const guid = u.Guid{ .time_low = 0xb1b621d5, .time_mid = 0xf19c, .time_high_and_version = 0x41a5, .clock_seq_high_and_reserved = 0x83, .clock_seq_low = 0xb, .node = .{ 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0 } };
    const st = u.system_table;
    if (st.number_of_table_entries != 0) {
        for (st.configuration_table[0..st.number_of_table_entries]) |item| {
            if (!std.meta.eql(item.vendor_guid, guid)) continue;
            const ptr: [*]const u8 = @ptrCast(item.vendor_table);
            const count = banks(ptr, 8 * 1024 * 1024, null);
            if (count <= 0) {
                say("FDT memory unavailable\r\n");
                return;
            }
            _ = banks(ptr, 8 * 1024 * 1024, bank);
            say("FDT END\r\n");
            return;
        }
    }
    say("FDT not supplied\r\n");
}
