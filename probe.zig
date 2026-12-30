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

pub fn main() u.Status {
    const bs = u.system_table.boot_services orelse return .Unsupported;
    say("c2q / GOP survey 0.1\r\n");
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
