<picture>
    <p align="center">
    <source media="(prefers-color-scheme: dark)" width="320" srcset="/logo_light.png">
    <source media="(prefers-color-scheme: light)" width="320" srcset="/logo_light.png">
    <img alt="Redoubt" width="320" src="/logo_light.png">
    </p>
</picture>

<h1 align="center">Project Insights</h1>

<p align="center"><em>Generated on 2026-12-09 00:38</em></p>

---

## Test Coverage

| Metric | Coverage | Covered | Total |
|--------|----------|---------|-------|
| **Function** | **99.89%** | 914 | 915 |
| **Line** | **99.68%** | 6,627 | 6,648 |
| **Region** | **99.43%** | 9,598 | 9,653 |
| **Branch** | **97.54%** | 516 | 529 |

## Security Audit

**No vulnerabilities found** — scanned 201 crates against 1629 advisories

## Code Statistics

| Metric | Production | Tests | Total |
|--------|------------|-------|-------|
| **Code Lines** | 12,268 | 69,112 | 81,380 |
| **Total Lines** | 17,013 | 93,071 | 110,084 |
| **Files** | 208 | 395 | 603 |
| **Comments** | 1,593 | - | 9,838 |

> **Test/Code Ratio:** `5.63x` — 69,112 test lines / 12,268 production lines

## Tests

| Metric | Count |
|--------|-------|
| **Total Tests** | 3,874 |
| **Total Assertions** | 3,295 |
| **Assertions/Test** | 0.9 |
| **Lines/Test** | 3.2 |

<details>
<summary>Assertion Breakdown</summary>

| Macro | Count |
|-------|-------|
| `assert!` | 1,769 |
| `assert_eq!` | 1,518 |
| `debug_assert!` | 5 |
| `debug_assert_eq!` | 3 |

</details>

## Per-Crate Breakdown

| Crate | Production Code | Tests |
|-------|-----------------|-------|
| `redoubt` | 37 | 0 |
| `redoubt-aead` | 884 | 300 |
| `redoubt-aead/aegis128l` | 181 | 122 |
| `redoubt-aead/aegis256` | 181 | 120 |
| `redoubt-aead/chacha` | 453 | 140 |
| `redoubt-aead/core` | 111 | 13 |
| `redoubt-aead/poly1305` | 350 | 68 |
| `redoubt-aead/xchachapoly1305` | 143 | 67 |
| `redoubt-alloc` | 795 | 472 |
| `redoubt-asm` | 12 | 1 |
| `redoubt-buffer` | 340 | 142 |
| `redoubt-codec` | 3 | 0 |
| `redoubt-codec/core` | 1,783 | 424 |
| `redoubt-codec/derive` | 288 | 92 |
| `redoubt-eq` | 84 | 29 |
| `redoubt-forensics` | 10 | 0 |
| `redoubt-forensics/allocator` | 295 | 20 |
| `redoubt-forensics/core` | 1,636 | 538 |
| `redoubt-forensics/macros` | 92 | 22 |
| `redoubt-hex` | 169 | 73 |
| `redoubt-hkdf` | 831 | 186 |
| `redoubt-mem` | 7 | 0 |
| `redoubt-mem/core` | 247 | 152 |
| `redoubt-mem/forensics` | 1 | 66 |
| `redoubt-memcheck` | 38 | 4 |
| `redoubt-metron` | 267 | 48 |
| `redoubt-rand` | 362 | 73 |
| `redoubt-secret` | 84 | 22 |
| `redoubt-test-utils` | 166 | 31 |
| `redoubt-util` | 32 | 41 |
| `redoubt-vault` | 3 | 71 |
| `redoubt-vault/core` | 885 | 244 |
| `redoubt-vault/derive` | 489 | 52 |
| `redoubt-zero` | 6 | 0 |
| `redoubt-zero/core` | 610 | 160 |
| `redoubt-zero/derive` | 393 | 73 |
| **Total** | **12,268** | **3866** |

---

<p align="center"><sub>Generated with <code>python scripts/insights.py</code></sub></p>