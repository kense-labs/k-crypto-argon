namespace crypto_argon;
import std;
import .internal.digest_blake2;
import base64;
struct Params { memory: i64, passes: i64, lanes: i64, variant: i64 = 2 }
struct Limits { kib: i64, blocks: i64 }
fn argon_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid parameters"; } if rc == 2 { return "resource limit"; } if rc == 3 { return "tag mismatch"; } return "invalid PHC encoding"; }
fn le(out: u8[>..]&, v: i64) { for i in 4 { out.push((v >> (8 * i)) as! u8); } }
fn field(out: u8[>..]&, s: const u8[:]) { le(out, s.len); out.append(s); }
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
fn add(a: u64, b: u64) -> u64 { return a + b + 2 * (a & 0xffffffff) * (b & 0xffffffff); }
fn g(x: u64[:], a: i64, b: i64, c: i64, d: i64) {
    x[a] = add(x[a], x[b]); x[d] = rotr(x[d] ^ x[a], 32); x[c] = add(x[c], x[d]); x[b] = rotr(x[b] ^ x[c], 24);
    x[a] = add(x[a], x[b]); x[d] = rotr(x[d] ^ x[a], 16); x[c] = add(x[c], x[d]); x[b] = rotr(x[b] ^ x[c], 63);
}
fn permute(x: u64[:]) {
    for i in 4 { g(x, i, i + 4, i + 8, i + 12); }
    for i in 4 { g(x, i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4); }
}
fn compress(v: u64[:]) {
    var t: u64[128] = [0; 128]; for i in 128 { t[i] = v[i]; }
    for i in 8 { permute(t[i * 16..i * 16 + 16]); }
    for i in 8 {
        var col: u64[16] = [0; 16]; for j in 16 { col[j] = t[(j / 2) * 16 + 2 * i + j % 2]; }
        permute(col[..]); for j in 16 { t[(j / 2) * 16 + 2 * i + j % 2] = col[j]; }
    }
    for i in 128 { v[i] ^= t[i]; }
}
fn segment(mem: u64[:], cfg: Params, pass: i64, slice: i64, lane: i64, length: i64) {
    let width = length * 4; let independent = cfg.variant == 1 || (cfg.variant == 2 && pass == 0 && slice < 2);
    var address: u64[128] = [0; 128]; let first = if pass == 0 && slice == 0 { 2 } else { 0 };
    for i in first..length {
        let pos = slice * length + i; let prev = 128 * (lane * width + (pos + width - 1) % width); var j = mem[prev];
        if independent {
            if i == first || i % 128 == 0 {
                address = [0; 128]; address[0] = pass as u64; address[1] = lane as u64; address[2] = slice as u64; address[3] = (mem.len / 128) as u64;
                address[4] = cfg.passes as u64; address[5] = cfg.variant as u64; address[6] = (1 + i / 128) as u64;
                compress(address[..]); compress(address[..]);
            }
            j = address[i % 128];
        }
        let other = if pass == 0 && slice == 0 { lane } else { ((j >> 32) as i64) % cfg.lanes };
        var area = if pass == 0 { slice * length } else { 3 * length };
        if lane == other { area += i - 1; } else if i == 0 { area -= 1; }
        let low = j & 0xffffffff; let x = (low * low) >> 32; let y = ((area as u64) * x) >> 32;
        let start = if pass == 0 { 0 } else { (slice + 1) * length };
        let ref_index = (start + area - 1 - (y as i64)) % width;
        let ref_pos = 128 * (other * width + ref_index); let dest = 128 * (lane * width + pos);
        var tmp: u64[128] = [0; 128]; for k in 128 { tmp[k] = mem[prev + k] ^ mem[ref_pos + k]; }
        compress(tmp[..]); for k in 128 { mem[dest + k] ^= tmp[k]; }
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
        let start = 128 * (lane * width + j); for i in 1024 { mem[start + i / 8] |= (buf[i] as u64) << (8 * (i % 8)); }
    } }
    for pass in cfg.passes { for slice in 4 { for lane in cfg.lanes { segment(mem[..], cfg, pass, slice, lane, length); } } }
    buf.clear(); for i in 128 {
        var v: u64 = 0; for lane in cfg.lanes { v ^= mem[((lane + 1) * width - 1) * 128 + i]; }
        for j in 8 { buf.push((v >> (8 * j)) as! u8); }
    }
    for i in mem.len { mem[i] = 0; }
    var tag = str(""); expand(buf, expected.len, tag); var diff: u8 = 0;
    for c, i in expected { diff |= tag[i] ^ c; tag[i] = 0; }
    return if diff == 0 { 0 } else { 3 };
}
fn parameter(s: const u8[:], key: const u8[:]) -> i64 {
    if !starts_with(s, key) || s.len <= key.len || s.len > key.len + 10 || s[key.len] == 48 { return 0; }
    var result = 0; for c in s[key.len..] { if !ascii::is_digit(c) { return 0; } result = result * 10 + c - 48; } return result;
}
fn decode(s: const u8[:], out: u8[>..]&) -> bool {
    if s.len == 0 || s.len % 4 == 1 || contains(s, 61) { return false; }
    var text = str(s); while text.len % 4 != 0 { text.push(61); } if !base64::decode(out, text) { return false; }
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
