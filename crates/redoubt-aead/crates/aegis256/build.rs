// Copyright (c) 2025-2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: GPL-3.0-only
// See LICENSE in the repository root for full license text.

//! The assembly for the target, where there is one.
//!
//! Windows is left out: the assembly is SysV and AAPCS, and Windows passes its
//! arguments in other registers.
//!
//! The flags say the assembler may emit AES instructions. They do not ask
//! whether the machine that runs the result has them, and nothing here does.

/// Where the file for each architecture is, relative to the manifest.
const X86_64: &str = "src/asm/aegis256_x86_64.S";
const AARCH64: &str = "src/asm/aegis256_aarch64.S";

/// What the crate compiles under when one of them was built.
const HAS_ASM: &str = "aegis256_asm";

fn main() {
    println!("cargo::rustc-check-cfg=cfg({HAS_ASM})");

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH")
        .expect("CARGO_CFG_TARGET_ARCH should be set by cargo for every build script");
    let os = std::env::var("CARGO_CFG_TARGET_OS")
        .expect("CARGO_CFG_TARGET_OS should be set by cargo for every build script");

    let Some((file, flag)) = for_target(&os, &arch) else {
        return;
    };

    cc::Build::new()
        .file(file)
        .flag(flag)
        .compile("aegis256_asm");

    println!("cargo::rerun-if-changed={file}");
    println!("cargo::rustc-cfg={HAS_ASM}");
}

/// The file to compile and the flag that lets AES through, or nothing for a
/// target that has neither.
fn for_target(os: &str, arch: &str) -> Option<(&'static str, &'static str)> {
    if os == "windows" {
        return None;
    }

    match arch {
        "x86_64" => Some((X86_64, "-maes")),
        "aarch64" => Some((AARCH64, "-march=armv8-a+crypto")),
        _ => None,
    }
}
