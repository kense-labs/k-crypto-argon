namespace digest_blake2;
import std;
let IV:    u64[8]   = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];
let SIGMA: i64[160] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3, 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4, 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8, 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13, 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9, 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11, 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10, 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5, 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0];
struct State { h: u64[8] = [0; 8], buf: u8[128] = [0; 128], total: u64 = 0, used: i64 = 0, width: i64 = 0, size: i64 = 0 }
fn blake2_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "unsupported algorithm"; } if rc == 2 { return "invalid digest or key length"; } return "inactive context or counter overflow"; }
fn rotate(x: u64, n: i64, small: bool) -> u64 {
    if small { return rotr(x as! u32, n) as u64; } return rotr(x, n);
}
fn mix(v: u64[:], a: i64, b: i64, c: i64, d: i64, x: u64, y: u64, small: bool) {
    let mask: u64 = if small { 4294967295 } else { 0xffffffffffffffff };
    v[a] = (v[a] + v[b] + x) & mask; v[d] = rotate(v[d] ^ v[a], if small { 16 } else { 32 }, small);
    v[c] = (v[c] + v[d]) & mask; v[b] = rotate(v[b] ^ v[c], if small { 12 } else { 24 }, small);
    v[a] = (v[a] + v[b] + y) & mask; v[d] = rotate(v[d] ^ v[a], if small { 8 } else { 16 }, small);
    v[c] = (v[c] + v[d]) & mask; v[b] = rotate(v[b] ^ v[c], if small { 7 } else { 63 }, small);
}
fn compress(st: State&, last: bool) {
    let small = st.width == 4; var v: u64[16]; var m: u64[16] = [0; 16];
    for j in 8 { v[j] = st.h[j]; v[8 + j] = if small { IV[j] >> 32 } else { IV[j] }; }
    for i in 16 { for j in st.width { m[i] |= (st.buf[i * st.width + j] as u64) << (8 * j); } }
    if small { v[12] ^= st.total & 0xffffffff; v[13] ^= st.total >> 32; } else { v[12] ^= st.total; }
    if last { if small { v[14] ^= 0xffffffff; } else { v[14] = ~v[14]; } }
    let rounds = if small { 10 } else { 12 };
    for i in rounds {
        let base = (i % 10) * 16;
        for j in 4 { let k = base + 2 * j; mix(v[..], j, 4 + j, 8 + j, 12 + j, m[SIGMA[k]], m[SIGMA[k + 1]], small); }
        for j in 4 { let k = base + 8 + 2 * j; mix(v[..], j, 4 + (j + 1) % 4, 8 + (j + 2) % 4, 12 + (j + 3) % 4, m[SIGMA[k]], m[SIGMA[k + 1]], small); }
    }
    for i in 8 { st.h[i] ^= v[i] ^ v[i + 8]; }
}
fn init(st: State&, algorithm: const u8[:], key: const u8[:], size: i64) -> i64 {
    let width = if algorithm == "BLAKE2s" { 4 } else if algorithm == "BLAKE2b" { 8 } else { 0 };
    if width == 0 { return 1; } if size < 1 || size > width * 8 || key.len > width * 8 { return 2; }
    st = State { width: width, size: size, .. };
    for i in 8 { st.h[i] = if width == 4 { IV[i] >> 32 } else { IV[i] }; }
    st.h[0] ^= 0x01010000 | ((key.len as u64) << 8) | (size as u64);
    if key.len > 0 { for c, j in key { st.buf[j] = c; } st.used = width * 16; st.total = st.used as u64; }
    return 0;
}
fn update(st: State&, s: const u8[:]) -> i64 {
    if st.width == 0 || (s.len as u64) > 0xffffffffffffffff - st.total { return 3; }
    for c in s {
        if st.used == st.width * 16 { compress(st, false); st.used = 0; }
        st.buf[st.used] = c; st.used += 1; st.total += 1;
    }
    return 0;
}
fn finish(st: State&, out: u8[>..]&) -> i64 {
    if st.width == 0 { return 3; } for i in st.used..st.width * 16 { st.buf[i] = 0; } compress(st, true);
    for i in st.size { out.push((st.h[i / st.width] >> (8 * (i % st.width))) as! u8); }
    st = State { .. }; return 0;
}
fn keyed_hash(algorithm: const u8[:], key: const u8[:], src: const u8[:], size: i64, out: u8[>..]&) -> i64 {
    var st = State { .. }; let rc = init(st, algorithm, key, size); if rc != 0 { return rc; } let err = update(st, src); if err != 0 { return err; } return finish(st, out);
}
