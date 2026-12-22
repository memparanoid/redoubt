<picture>
    <p align="center">
    <source media="(prefers-color-scheme: dark)" width="320" srcset="https://raw.githubusercontent.com/memparanoid/redoubt/main/logo_light.png">
    <source media="(prefers-color-scheme: light)" width="320" srcset="https://raw.githubusercontent.com/memparanoid/redoubt/main/logo_light.png">
    <img alt="Redoubt" width="320" src="https://raw.githubusercontent.com/memparanoid/redoubt/main/logo_light.png">
    </p>
</picture>

<p align="center"><em>Systematic encryption-at-rest for in-memory sensitive data in Rust.</em></p>

<p align="center">
    <a href="https://github.com/memparanoid/redoubt/actions/workflows/ci.yml"><img src="https://github.com/memparanoid/redoubt/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="https://crates.io/crates/redoubt"><img src="https://img.shields.io/crates/v/redoubt.svg" alt="crates.io"></a>
    <a href="https://docs.rs/redoubt"><img src="https://docs.rs/redoubt/badge.svg" alt="docs.rs"></a>
    <a href="#"><img src="https://img.shields.io/badge/coverage-99.64%25-13e500" alt="coverage"></a>
    <a href="#"><img src="https://img.shields.io/badge/vulnerabilities-0-brightgreen" alt="security"></a>
    <a href="#license"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue" alt="license"></a>
</p>

---

Redoubt is a Rust library for storing secrets in memory. Encrypted at rest, zeroized on drop, accessible only when you need them.

## Features

- **Zero boilerplate** — One macro, full protection
- **Ephemeral decryption** — Secrets live encrypted, exist in plaintext only for the duration of access
- **Automatic zeroization** — Memory is wiped when secrets go out of scope
- **Amazingly fast** — Powered by AEGIS-128L encryption, bit-level encoding, and decrypt-only-what-you-need
- **Page-level protection** — The master key every CipherBox is sealed with lives in its own mapping, mlocked and excluded from core dumps
- **Field-level access** — Decrypt only the field you need, not the entire struct
- **`no_std` compatible** — Builds without the standard library, on the operating systems below

## Installation
```bash
cargo add redoubt
```

Written by hand, in `Cargo.toml`:
```toml
[dependencies]
redoubt = "0.1.0-rc.29"
```

## Quick Start

```rust
use redoubt::alloc::{RedoubtArray, RedoubtString};
use redoubt::codec::RedoubtCodec;
use redoubt::secret::RedoubtSecret;
use redoubt::vault::cipherbox;
use redoubt::zero::RedoubtZero;

#[cipherbox(Wallet)]
#[derive(Default, RedoubtCodec, RedoubtZero)]
struct WalletData {
    seed: RedoubtArray<u8, 32>,
    mnemonic: RedoubtString,
    counter: RedoubtSecret<u64>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut wallet = Wallet::new();

    // Open the box and modify secrets
    wallet.open_mut(|w| {
        w.seed.replace_from_mut_array(&mut [0u8; 32]);

        let mut mnemonic = String::from("abandon abandon ...");
        w.mnemonic.replace_from_mut_string(&mut mnemonic);

        w.counter.replace(&mut 0u64);

        Ok(())
    })?;
    // Box is re-encrypted here

    // Read-only access
    wallet.open(|w| {
        let _ = w.counter.as_ref();
        Ok(())
    })?;

    // Field-level access (decrypts only that field)
    wallet.open_counter_mut(|counter| {
        let mut next = *counter.as_ref() + 1;
        counter.replace(&mut next);

        Ok(())
    })?;

    // Leak to use outside closure scope
    {
        let seed = wallet.leak_seed()?;
        // use seed...
    } // seed is zeroized on drop

    Ok(())
}
```

## API

### `open` / `open_mut`

Access the entire decrypted struct. Re-encrypts when the closure returns:

```rust
wallet.open(|w| {
    // read-only access to all fields
    Ok(())
})?;

wallet.open_mut(|w| {
    // read-write access to all fields
    Ok(())
})?;
```

### `open_<field>` / `open_<field>_mut`

Access individual fields without decrypting the entire struct:

```rust
wallet.open_seed(|seed| {
    // read-only access to seed
    Ok(())
})?;

wallet.open_seed_mut(|seed| {
    // read-write access to seed
    Ok(())
})?;
```

### `leak_<field>`

Get a field value outside the closure. Returns a `ZeroizingGuard` that wipes memory on drop:

```rust
let seed = wallet.leak_seed()?;
// use seed...
// seed is zeroized when dropped
```

### Returning values

Closures can return values. The return value is wrapped in a `ZeroizingGuard` that wipes memory on drop:

```rust
let counter = wallet.open_counter_mut(|c| {
    let mut next = *c.as_ref() + 1;
    c.replace(&mut next);

    Ok(next)
})?; // Returns Result<ZeroizingGuard<u64>, CipherBoxError>
// counter is zeroized when dropped
```


## Types

Redoubt provides secure containers for different use cases:

```rust
use redoubt::alloc::{RedoubtArray, RedoubtString, RedoubtVec};
use redoubt::secret::RedoubtSecret;

// Fixed-size arrays (automatically zeroized on drop)
let mut api_key = RedoubtArray::<u8, 32>::new();
let mut signing_key = RedoubtArray::<u8, 64>::new();

// Dynamic collections (zeroized on realloc and drop)
let mut tokens = RedoubtVec::<u8>::new();
let mut password = RedoubtString::new();

// Primitives wrapped in Secret
let mut counter = RedoubtSecret::from(&mut 0u64);
let mut timestamp = RedoubtSecret::from(&mut 0i64);
```

### When to use each type

- **`RedoubtArray<T, N>`**: Fixed-size sensitive data (keys, hashes, seeds). Size known at compile time.
- **`RedoubtVec<T>`**: Variable-length byte arrays that may grow (encrypted tokens, variable-size keys).
- **`RedoubtString`**: Variable-length UTF-8 strings (passwords, mnemonics, API keys).
- **`RedoubtSecret<T>`**: Primitive types (u64, i32, bool) that need protection. Prevents accidental copies via controlled access.

### Critical: CipherBox fields MUST come from these types

**All sensitive data in `#[cipherbox]` structs MUST ultimately come from: `RedoubtArray`, `RedoubtVec`, `RedoubtString`, or `RedoubtSecret`.**

Every one of these types, and every CipherBox, carries its own forensic tests. They read the process's mappings from `/proc/<pid>/maps`, sweep the memory behind them with `process_vm_readv`, and capture the registers and the stack frames each operation released. You can compose them into nested structures, but the leaf values containing sensitive data must be these types. Using standard types (`Vec<u8>`, `String`, `[u8; 32]`, `u64`) would leave unzeroized copies during encoding/decoding, defeating the security guarantees.

### How they prevent traces

**`RedoubtVec` / `RedoubtString`**: Pre-zeroize old allocation before reallocation
- When capacity is exceeded, performs a safe 3-step reallocation:
  1. Copy data to temporary buffer
  2. Zeroize old allocation completely
  3. Allocate new buffer with 2x capacity and copy from temp (zeroizing temp)
- Safe methods: `extend_from_mut_slice`, `extend_from_mut_string` (zeroize source)
- **~40% performance penalty** for guaranteed security (double allocation during growth)
- Without this, standard `Vec`/`String` leave copies in abandoned allocations

**`RedoubtArray`**: Prevents copies during assignment
- Simply redeclaring arrays (`let arr2 = arr1;`) can leave copies on stack
- `replace_from_mut_array` copies through an assembly routine that leaves nothing in a register, with no intermediate copies
- Zeroizes the source after the copy, ensuring no plaintext remains

**`RedoubtSecret`**: Prevents accidental dereferencing of Copy types
- Forces explicit `as_ref()`/`as_mut()` calls to access the inner value
- Critical for primitives like `u64` which implement `Copy` and could silently duplicate if accessed directly

### Protections

- All types implement `Debug` with **REDACTED** output (no accidental leaks in logs)
- **No `Copy` or `Clone`** traits (prevents unintended copies of sensitive data)
- Automatic zeroization on drop

## Security

- **Encryption at rest**: Sensitive data uses AEAD encryption (AEGIS-128L)
- **Guaranteed zeroization**: Memory is wiped by an assembly routine the optimizer cannot remove or shorten, and where there is no assembly by a write an `asm!` barrier keeps alive
- **Page-level protections**: the master key lives in its own mapping, `mlock`ed so it never reaches swap, kept at `PROT_NONE` between uses, and excluded from core dumps with `madvise(MADV_DONTDUMP)`
- **Nothing process-wide**: no `prctl`, no `setrlimit`. Blocking debuggers and core dumps for the whole process is the application's decision, not a library's
- **Field-level encryption**: Decrypt only what you need, minimizing exposure time

## Testing

CipherBox generates failure injection methods for testing error handling:

```rust
#[cipherbox(WalletBox, testing_feature = "test-utils")]
struct Wallet { /* ... */ }

// In tests:
let wallet = WalletBox::new();
wallet.set_failure_mode(WalletBoxFailureMode::FailOnNthOperation(2));

assert!(wallet.open(|_| Ok(())).is_ok());  // 1st succeeds
assert!(wallet.open(|_| Ok(())).is_err()); // 2nd fails
```

The methods exist only where `testing_feature` names a feature, and that feature has to be on while the tests compile. Two lines in the consuming crate's `Cargo.toml` do it:

```toml
[features]
test-utils = ["redoubt/test-utils"]

[dev-dependencies]
my-crate = { path = ".", features = ["test-utils"] }
```

The first because `CipherBoxError::IntentionalCipherBoxError`, which the injection returns, lives behind `redoubt/test-utils`. The second because a feature named in `testing_feature` is read against the crate the macro expands in, and a test target takes its features from the build root rather than from any dependency edge — so nothing else turns it on without a flag on every run.

A binary-only crate has no lib target to depend on and so cannot write the second line. Give it a lib and keep the box there, which is what [examples/wallet](examples/wallet) does.

See [examples/wallet/tests](examples/wallet/tests) for a complete example.

## Platform support

| Platform | Protection | Verified by |
|----------|------------|-------------|
| Linux | `mlock`, `mprotect`, `madvise(MADV_DONTDUMP)` | assembly probes and the forensics sweep |
| macOS | `mlock`, `mprotect` | assembly probes |
| Windows | encryption only | nothing: no assembly is built |

The assembly probes check every routine leaves its registers and its frame empty, and run wherever the assembly is built. The forensics sweep searches the whole process for what an operation left behind; it reads `/proc/self`, so it runs on Linux only.

## Project Insights

For detailed information about testing methodology and other interesting technical details, see [INSIGHTS.md](INSIGHTS.md).

## Benchmarks

To run benchmarks:

```bash
cargo bench -p benchmarks --bench aead
cargo bench -p benchmarks --bench aegis128l
cargo bench -p benchmarks --bench alloc
cargo bench -p benchmarks --bench cipherbox
cargo bench -p benchmarks --bench codec
```

## License

The `redoubt` crate and the rest of this workspace use the
[GNU General Public License v3.0-only](LICENSE) with two exceptions.
The standalone crates [redoubt-memcheck](crates/redoubt-memcheck/README.md)
and [redoubt-metron](crates/redoubt-metron/README.md) are each available
under the MIT License or the Apache License, Version 2.0, at your option.
