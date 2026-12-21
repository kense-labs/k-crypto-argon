namespace crypto_argon;
import std;
import .internal.digest_blake2;
import base64;
struct Params { memory: i64, passes: i64, lanes: i64, variant: i64 = 2 }
struct Limits { kib: i64, blocks: i64 }
inline fn argon_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid parameters"; } if rc == 2 { return "resource limit"; } if rc == 3 { return "tag mismatch"; } return "invalid PHC encoding"; }
inline fn le(out: u8[>..]&, v: i64) {
    let b: u8[4] = [(v & 255) as! u8, ((v >> 8) & 255) as! u8, ((v >> 16) & 255) as! u8, ((v >> 24) & 255) as! u8];
    out.append(b[..]);
}
inline fn field(out: u8[>..]&, s: const u8[:]) { le(out, s.len); out.append(s); }
fn expand(s: const u8[:], size: i64, out: u8[>..]&) {
    var seed = str(""); le(seed, size); seed.append(s);
    if size <= 64 { digest_blake2::keyed_hash("BLAKE2b", "", seed, size, out); return; }
    var v = str(""); digest_blake2::keyed_hash("BLAKE2b", "", seed, 64, v); var left = size;
    while left > 64 {
        out.append(v[0..32]); left -= 32;
        if left > 64 { seed.clear(); seed.append(v); v.clear(); digest_blake2::keyed_hash("BLAKE2b", "", seed, 64, v); }
    }
    digest_blake2::keyed_hash("BLAKE2b", "", v, left, out);
}
inline fn fblamka(a: u64, b: u64) -> u64 { return a + b + 2 * (a & 0xffffffff) * (b & 0xffffffff); }
inline fn permute16(
    x0: u64&, x1: u64&, x2: u64&, x3: u64&, x4: u64&, x5: u64&, x6: u64&, x7: u64&,
    x8: u64&, x9: u64&, x10: u64&, x11: u64&, x12: u64&, x13: u64&, x14: u64&, x15: u64&,
) {
    x0 = fblamka(x0, x4); x12 = rotr(x12 ^ x0, 32); x8 = fblamka(x8, x12); x4 = rotr(x4 ^ x8, 24);
    x0 = fblamka(x0, x4); x12 = rotr(x12 ^ x0, 16); x8 = fblamka(x8, x12); x4 = rotr(x4 ^ x8, 63);
    x1 = fblamka(x1, x5); x13 = rotr(x13 ^ x1, 32); x9 = fblamka(x9, x13); x5 = rotr(x5 ^ x9, 24);
    x1 = fblamka(x1, x5); x13 = rotr(x13 ^ x1, 16); x9 = fblamka(x9, x13); x5 = rotr(x5 ^ x9, 63);
    x2 = fblamka(x2, x6); x14 = rotr(x14 ^ x2, 32); x10 = fblamka(x10, x14); x6 = rotr(x6 ^ x10, 24);
    x2 = fblamka(x2, x6); x14 = rotr(x14 ^ x2, 16); x10 = fblamka(x10, x14); x6 = rotr(x6 ^ x10, 63);
    x3 = fblamka(x3, x7); x15 = rotr(x15 ^ x3, 32); x11 = fblamka(x11, x15); x7 = rotr(x7 ^ x11, 24);
    x3 = fblamka(x3, x7); x15 = rotr(x15 ^ x3, 16); x11 = fblamka(x11, x15); x7 = rotr(x7 ^ x11, 63);

    x0 = fblamka(x0, x5); x15 = rotr(x15 ^ x0, 32); x10 = fblamka(x10, x15); x5 = rotr(x5 ^ x10, 24);
    x0 = fblamka(x0, x5); x15 = rotr(x15 ^ x0, 16); x10 = fblamka(x10, x15); x5 = rotr(x5 ^ x10, 63);
    x1 = fblamka(x1, x6); x12 = rotr(x12 ^ x1, 32); x11 = fblamka(x11, x12); x6 = rotr(x6 ^ x11, 24);
    x1 = fblamka(x1, x6); x12 = rotr(x12 ^ x1, 16); x11 = fblamka(x11, x12); x6 = rotr(x6 ^ x11, 63);
    x2 = fblamka(x2, x7); x13 = rotr(x13 ^ x2, 32); x8 = fblamka(x8, x13); x7 = rotr(x7 ^ x8, 24);
    x2 = fblamka(x2, x7); x13 = rotr(x13 ^ x2, 16); x8 = fblamka(x8, x13); x7 = rotr(x7 ^ x8, 63);
    x3 = fblamka(x3, x4); x14 = rotr(x14 ^ x3, 32); x9 = fblamka(x9, x14); x4 = rotr(x4 ^ x9, 24);
    x3 = fblamka(x3, x4); x14 = rotr(x14 ^ x3, 16); x9 = fblamka(x9, x14); x4 = rotr(x4 ^ x9, 63);
}
fn compress(v: u64[128]&) {
    var t: u64[128] = v;
    for i in 8 {
        let o = i * 16;
        permute16(t[o], t[o + 1], t[o + 2], t[o + 3], t[o + 4], t[o + 5], t[o + 6], t[o + 7],
                  t[o + 8], t[o + 9], t[o + 10], t[o + 11], t[o + 12], t[o + 13], t[o + 14], t[o + 15]);
    }
    for i in 8 {
        let c = i * 2;
        permute16(t[c], t[c + 1], t[16 + c], t[17 + c], t[32 + c], t[33 + c], t[48 + c], t[49 + c],
                  t[64 + c], t[65 + c], t[80 + c], t[81 + c], t[96 + c], t[97 + c], t[112 + c], t[113 + c]);
    }
    for i in 128 { v[i] ^= t[i]; }
}
fn segment(mem: u64[:], cfg: Params, pass: i64, slice: i64, lane: i64, length: i64) {
    let width = length * 4; let independent = cfg.variant == 1 || (cfg.variant == 2 && pass == 0 && slice < 2);
    var address: u64[128] = [0; 128]; let first = if pass == 0 && slice == 0 { 2 } else { 0 };
    let mlen = mem.len;
    for i in first..length {
        let pos = slice * length + i; let prev = 128 * (lane * width + (pos + width - 1) % width);
        var j: u64 = 0; if prev >= 0 && prev < mlen { j = mem[prev]; }
        if independent {
            if i == first || (i & 127) == 0 {
                address = [0; 128]; address[0] = pass as u64; address[1] = lane as u64; address[2] = slice as u64; address[3] = (mlen >> 7) as u64;
                address[4] = cfg.passes as u64; address[5] = cfg.variant as u64; address[6] = (1 + (i >> 7)) as u64;
                compress(address); compress(address);
            }
            j = address[i & 127];
        }
        let other = if pass == 0 && slice == 0 { lane } else { ((j >> 32) as i64) % cfg.lanes };
        var area = if pass == 0 { slice * length } else { 3 * length };
        if lane == other { area += i - 1; } else if i == 0 { area -= 1; }
        let low = j & 0xffffffff; let x = (low * low) >> 32; let y = ((area as u64) * x) >> 32;
        let start = if pass == 0 { 0 } else { (slice + 1) * length };
        let ref_index = (start + area - 1 - (y as i64)) % width;
        let ref_pos = 128 * (other * width + ref_index); let dest = 128 * (lane * width + pos);
        var tmp: u64[128] = [0; 128];
        if prev >= 0 && prev + 128 <= mlen && ref_pos >= 0 && ref_pos + 128 <= mlen {
            let sp = mem[prev..prev + 128]; let sr = mem[ref_pos..ref_pos + 128];
            for k in 128 { tmp[k] = sp[k] ^ sr[k]; }
        }
        compress(tmp);
        if dest >= 0 && dest + 128 <= mlen {
            let sd = mem[dest..dest + 128];
            for k in 128 { sd[k] ^= tmp[k]; }
        }
    }
}
fn verify_password(password: const u8[:], salt: const u8[:], secret: const u8[:], ad: const u8[:], cfg: Params, expected: const u8[:], limits: Limits) -> i64 {
    if cfg.lanes < 1 || cfg.lanes > 16777215 || cfg.memory < 8 * cfg.lanes || cfg.memory > 4294967295 || cfg.passes < 1 || cfg.passes > 4294967295 || cfg.variant < 0 || cfg.variant > 2 { return 1; }
    if salt.len < 8 || expected.len < 4 || expected.len > 1024 || password.len > 4294967295 || salt.len > 4294967295 || secret.len > 4294967295 || ad.len > 4294967295 { return 1; }
    if limits.kib < cfg.memory || limits.blocks / cfg.passes < cfg.memory { return 2; }
    let length = cfg.memory / (4 * cfg.lanes); let width = 4 * length;
    var buf = str(""); le(buf, cfg.lanes); le(buf, expected.len); le(buf, cfg.memory); le(buf, cfg.passes); le(buf, 19); le(buf, cfg.variant);
    field(buf, password); field(buf, salt); field(buf, secret); field(buf, ad);
    var seed = str(""); digest_blake2::keyed_hash("BLAKE2b", "", buf, 64, seed);
    for i in buf.len { buf[i] = 0; } buf.clear();
    var mem: u64[>..] = []; mem.resize(cfg.lanes * width * 128, 0);
    for lane in cfg.lanes { for j in 2 {
        seed.resize(64); le(seed, j); le(seed, lane); buf.clear(); expand(seed, 1024, buf);
        let start = 128 * (lane * width + j);
        if start >= 0 && start + 128 <= mem.len && buf.len >= 1024 {
            let dst = mem[start..start + 128]; let src = buf[0..1024];
            for k in 128 {
                let o = k * 8;
                dst[k] = (src[o] as u64) | ((src[o + 1] as u64) << 8) | ((src[o + 2] as u64) << 16) | ((src[o + 3] as u64) << 24)
                       | ((src[o + 4] as u64) << 32) | ((src[o + 5] as u64) << 40) | ((src[o + 6] as u64) << 48) | ((src[o + 7] as u64) << 56);
            }
        }
    } }
    for pass in cfg.passes { for slice in 4 { for lane in cfg.lanes { segment(mem[..], cfg, pass, slice, lane, length); } } }
    buf.clear();
    var out1024: u8[1024] = [0; 1024];
    for i in 128 {
        var v: u64 = 0;
        for lane in cfg.lanes {
            let idx = ((lane + 1) * width - 1) * 128 + i;
            if idx >= 0 && idx < mem.len { v ^= mem[idx]; }
        }
        let o = i * 8;
        out1024[o] = (v & 255) as! u8; out1024[o + 1] = ((v >> 8) & 255) as! u8;
        out1024[o + 2] = ((v >> 16) & 255) as! u8; out1024[o + 3] = ((v >> 24) & 255) as! u8;
        out1024[o + 4] = ((v >> 32) & 255) as! u8; out1024[o + 5] = ((v >> 40) & 255) as! u8;
        out1024[o + 6] = ((v >> 48) & 255) as! u8; out1024[o + 7] = (v >> 56) as! u8;
    }
    buf.append(out1024[..]);
    for i in mem.len { mem[i] = 0; }
    var tag = str(""); expand(buf, expected.len, tag); var diff: u8 = 0;
    for i in expected.len { if i < tag.len { diff |= tag[i] ^ expected[i]; tag[i] = 0; } }
    return if diff == 0 { 0 } else { 3 };
}
fn parameter(s: const u8[:], key: const u8[:]) -> i64 {
    if !starts_with(s, key) || s.len <= key.len || s.len > key.len + 10 || s[key.len] == 48 { return 0; }
    var result = 0; for c in s[key.len..] { if !ascii::is_digit(c) { return 0; } result = result * 10 + (c as i64) - 48; } return result;
}
fn decode(s: const u8[:], out: u8[>..]&) -> bool {
    if s.len == 0 || (s.len & 3) == 1 || contains(s, 61) { return false; }
    var text = str(s); while (text.len & 3) != 0 { text.push(61); } if !base64::decode(out, text) { return false; }
    var canonical = str(""); base64::encode(canonical, out); return canonical[..] == text[..];
}
fn verify_phc(password: const u8[:], record: const u8[:], limits: Limits) -> i64 {
    if record.len > 65536 || record.len < 2 || record[0] != 36 { return 4; }
    let name, rest, a = split_once(record[1..], "$"); let ver, more, b = split_once(rest, "$");
    let args, values, c = split_once(more, "$"); let salt, tag, d = split_once(values, "$");
    if !a || !b || !c || !d || ver != "v=19" { return 4; }
    let kind = if name == "argon2id" { 2 } else if name == "argon2i" { 1 } else if name == "argon2d" { 0 } else { -1 }; if kind < 0 { return 4; }
    let m, params, e = split_once(args, ","); let t, p, f = split_once(params, ","); if !e || !f { return 4; }
    let cfg = Params { memory: parameter(m, "m="), passes: parameter(t, "t="), lanes: parameter(p, "p="), variant: kind };
    var raw = str(""); var expected = str(""); if !decode(salt, raw) || !decode(tag, expected) { return 4; }
    return verify_password(password, raw, "", "", cfg, expected, limits);
}
