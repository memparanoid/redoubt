<picture>
    <p align="center">
    <source media="(prefers-color-scheme: dark)" width="320" srcset="/logo_light.png">
    <source media="(prefers-color-scheme: light)" width="320" srcset="/logo_light.png">
    <img alt="Redoubt" width="320" src="/logo_light.png">
    </p>
</picture>

<h1 align="center">Project Insights</h1>

<p align="center"><em>Generated on 2026-12-21 13:16</em></p>

---

## Test Coverage

| Metric | Coverage | Covered | Total |
|--------|----------|---------|-------|
| **Function** | **99.78%** | 918 | 920 |
| **Line** | **99.64%** | 6,672 | 6,696 |
| **Region** | **99.39%** | 9,680 | 9,739 |
| **Branch** | **97.57%** | 522 | 535 |

## Security Audit

**No vulnerabilities found** — scanned 201 crates against 1667 advisories

## Code Statistics

| Metric | Production | Tests | Total |
|--------|------------|-------|-------|
| **Code Lines** | 12,343 | 70,746 | 83,089 |
| **Total Lines** | 17,113 | 95,307 | 112,420 |
| **Files** | 209 | 406 | 615 |
| **Comments** | 1,598 | - | 9,977 |

> **Test/Code Ratio:** `5.73x` — 70,746 test lines / 12,343 production lines

## Tests

| Metric | Count |
|--------|-------|
| **Total Tests** | 3,952 |
| **Total Assertions** | 3,376 |
| **Assertions/Test** | 0.9 |
| **Lines/Test** | 3.1 |

<details>
<summary>Assertion Breakdown</summary>

| Macro | Count |
|-------|-------|
| `assert!` | 1,831 |
| `assert_eq!` | 1,537 |
| `debug_assert!` | 5 |
| `debug_assert_eq!` | 3 |

</details>

## Per-Crate Breakdown

| Crate | Production Code | Tests |
|-------|-----------------|-------|
| `redoubt` | 37 | 0 |
| `redoubt-aead` | 884 | 300 |
| `redoubt-aead/aegis128l` | 181 | 127 |
| `redoubt-aead/aegis256` | 181 | 125 |
| `redoubt-aead/chacha` | 453 | 147 |
| `redoubt-aead/core` | 111 | 13 |
| `redoubt-aead/poly1305` | 350 | 72 |
| `redoubt-aead/xchachapoly1305` | 143 | 72 |
| `redoubt-alloc` | 795 | 472 |
| `redoubt-asm` | 12 | 1 |
| `redoubt-buffer` | 340 | 142 |
| `redoubt-codec` | 3 | 0 |
| `redoubt-codec/core` | 1,787 | 424 |
| `redoubt-codec/derive` | 299 | 99 |
| `redoubt-eq` | 84 | 33 |
| `redoubt-forensics` | 10 | 0 |
| `redoubt-forensics/allocator` | 295 | 20 |
| `redoubt-forensics/core` | 1,683 | 548 |
| `redoubt-forensics/macros` | 92 | 22 |
| `redoubt-hex` | 169 | 77 |
| `redoubt-hkdf` | 831 | 192 |
| `redoubt-mem` | 7 | 0 |
| `redoubt-mem/core` | 247 | 168 |
| `redoubt-mem/forensics` | 1 | 66 |
| `redoubt-memcheck` | 38 | 4 |
| `redoubt-metron` | 267 | 48 |
| `redoubt-rand` | 362 | 75 |
| `redoubt-secret` | 84 | 22 |
| `redoubt-test-utils` | 179 | 33 |
| `redoubt-util` | 32 | 41 |
| `redoubt-vault` | 3 | 71 |
| `redoubt-vault/core` | 885 | 244 |
| `redoubt-vault/derive` | 489 | 53 |
| `redoubt-zero` | 6 | 0 |
| `redoubt-zero/core` | 610 | 160 |
| `redoubt-zero/derive` | 393 | 73 |
| **Total** | **12,343** | **3944** |

---

<p align="center"><sub>Generated with <code>python scripts/insights.py</code></sub></p>