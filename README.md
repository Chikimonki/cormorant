# Cormorant

Rust rebuild of the Gullwing Protocol binary analysis engine — 9-layer convergent binary inspection, local and air-gapped.

**Status:** early rebuild, layer by layer. Each layer is differential-tested against the frozen LuaJIT reference — same input, same output.

| # | Layer | Status |
| :--- | :--- | :--- |
| 1 | identity, structure, entropy (goblin + sha2) | ✅ differential vs LuaJIT OK |
| 2 | semantics — DT_NEEDED libraries, toolchain strings | ✅ differential vs LuaJIT OK |
| 3 | readers — ELF + ZIP | next |
| 4 | convergence + evidence JSON | |
| 5 | ML — k-NN | |
| 6 | sbom + delta | |
| 7 | runtime + memory | |
| 8 | HTTP + CLI | |
| 9 | watch + quarantine + attest | |

**Reference implementation (frozen oracle):** [Chikimonki/Gullwing-Protocol](https://github.com/Chikimonki/Gullwing-Protocol)

**License:** MIT
