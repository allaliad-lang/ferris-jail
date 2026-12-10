//! Embeds `assets/ferris-with-his-jail.svg` into the crate documentation as a
//! `data:` URI.
//!
//! Rustdoc does not copy arbitrary files into the generated `target/doc`
//! directory, and docs.rs cannot reach files in a private repository. Inlining
//! the SVG keeps the crate docs self-contained: the image renders locally, on
//! docs.rs, and offline.
//! 
//! Yes. I really want ferris to be in docs.rs. With his cute jail.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/ferris-with-his-jail.svg");

    let svg = fs::read("assets/ferris-with-his-jail.svg")
        .expect("assets/ferris-with-his-jail.svg must be readable");

    let encoded = base64(&svg);

    let html = format!(
        "<div align=\"center\">\
         <img src=\"data:image/svg+xml;base64,{encoded}\" \
         alt=\"Ferris with his jail\" width=\"500\">\
         </div>"
    );

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    fs::write(out_dir.join("logo.html"), html).expect("cannot write logo.html");
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let bits = (a << 16) | (b << 8) | c;

        out.push(ALPHABET[((bits >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((bits >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((bits >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(bits & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}
