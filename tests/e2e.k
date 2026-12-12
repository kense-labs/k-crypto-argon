import std;
import crypto_argon from "..";
fn main() {
    let password: u8[32] = [1; 32]; let salt: u8[16] = [2; 16]; let secret: u8[8] = [3; 8]; let ad: u8[12] = [4; 12];
    let tag = "\x0d\x64\x0d\xf5\x8d\x78\x76\x6c\x08\xc0\x37\xa3\x4a\x8b\x53\xc9\xd0\x1e\xf0\x45\x2d\x75\xb6\x5e\xb5\x25\x20\xe9\x6b\x01\xe6\x59";
    let cfg = crypto_argon::Params { memory: 32, passes: 3, lanes: 4, .. }; let cap = crypto_argon::Limits { kib: 32, blocks: 96 };
    assert(crypto_argon::verify_password(password, salt, secret, ad, cfg, tag, cap) == 0);
    var bad = str(tag); bad[0] ^= 1;
    assert(crypto_argon::argon_diagnostic(crypto_argon::verify_password(password, salt, secret, ad, cfg, bad, cap)) == "tag mismatch");
    assert(crypto_argon::verify_phc("test", "$argon2id$v=19$m=1024,t=2,p=1$dGVzdHNhbHQ$cm/yLR8Ar6BPZmqc/54yhZ1U1GrRHi/kqnS2dI2I2Frd7ptc0IPZGAaUWVKRj0TT0wmSx239eMucpZX5m6xF001kThnN/Evlu8XFgro89gvZNBBjIUP4HBy/TQuvLGV/", crypto_argon::Limits { kib: 1024, blocks: 2048 }) == 0);
    let phc = "$argon2id$v=19$m=32,t=2,p=2$YWJjZGVmZ2g$wVX7RogRrgB9YjU0I5HMswKl6i+LmI2EsZEXOamh4No";
    assert(crypto_argon::verify_phc("pass", phc, cap) == 0 && crypto_argon::verify_phc("pasS", phc, cap) == 3);
    assert(crypto_argon::verify_phc("pass", "$argon2id$v=16$m=32,t=1,p=2$bad$bad", cap) == 4);
    assert(crypto_argon::verify_password(password, salt, secret, ad, cfg, tag, cap) == 0); print("E2E OK");
}
