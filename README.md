# AES Taint Tracker
This master thesis was created at the Radboud University, Faculty of Science during the
study period of the summer semester 2025./2026., within the international student
exchange programme – Erasmus+.

A dynamic taint analysis framework for ARM Cortex-M binaries, built on top of the [Qiling](https://github.com/qilingframework/qiling) emulation framework. It tracks how secret data (keys, plaintexts) propagates byte-by-byte or bit-by-bit through an executing binary, and records the complete taint state at every instruction.

The primary targets are the highly-optimized AES-128 implementations for the ARM Cortex-M3/M4 described in:

> Peter Schwabe and Ko Stoffelen, *"All the AES You Need on Cortex-M3 and M4"*, SAC 2016. ([`docs/sac2016-aesarm.pdf`](docs/sac2016-aesarm.pdf))

Three implementation strategies are covered: T-table-based AES-ECB, T-table-based AES-CTR, and a constant-time bitsliced AES-CTR.

---

Two tracking granularities are available:

| Mode | Register state | Memory state | Use case |
|------|---------------|--------------|----------|
| **Bytewise** | 4 taints per register (one per byte) | 1 taint per address | Data-flow analysis, key-schedule tracing |
| **Bitwise** | 32 taints per register (one per bit) | 8 taints per address | Bitsliced implementations, precise diffusion analysis |

---

## Project Structure

```
aes-track/
├── core/
│   ├── taint.py                  # Taint data structure
│   ├── arm_tracer.py             # Bytewise tracer base class
│   ├── arm_tracer_bitwise.py     # Bitwise tracer base class
│   └── utils.py                  # Register helpers, logging utilities
├── algorithm_tracers/
│   ├── aes_tracer.py             # AES-128-ECB (T-table, bytewise)
│   ├── aes_tracer_bitwise.py     # AES-128-ECB (T-table, bitwise)
│   ├── aes_ctr_tracer.py         # AES-128-CTR (T-table, bytewise)
│   ├── aes_ctr_tracer_bitwise.py # AES-128-CTR (T-table, bitwise)
│   ├── aes_ctrbs_tracer_bitwise.py # AES-128-CTR bitsliced (bitwise)
│   └── my_algorithm_tracer.py    # Template for custom tracers
├── config.py                     # Qiling instance setup
├── run.py                        # Entry point / CLI
└── docs/
    └── sac2016-aesarm.pdf
```

---

## Core Framework

### `Taint` (`core/taint.py`)

The atomic unit of tracking. Each taint carries a set of named source labels (e.g., `"key[3]"`, `"pt[0]"`, `"n[1]"`).

```python
class Taint:
    sources: set[str]

    def merge(self, other: Taint) -> Taint   # union of sources
    def to_dict(self) -> dict
```

### `ARMTracer` (`core/arm_tracer.py`)

Base class for bytewise taint tracking. Maintains:

- `tainted_regs`: `dict[str, list[Taint | None]]` — one `Taint` entry per byte of each register (4 entries for 32-bit registers). For example, after loading a 16-byte key into `r0`–`r3`:
  ```
  r0: [Taint({"key[0]"}), Taint({"key[1]"}), Taint({"key[2]"}), Taint({"key[3]"})]
  ```
- `tainted_mem`: `dict[int, Taint]` — one `Taint` entry per byte address. For example:
  ```
  {0x20001000: Taint({"key[0]"}), 0x20001001: Taint({"key[1]"}), ...}
  ```

Instruction handlers cover the full Thumb-2 subset used by the traced implementations:

| Category | Instructions |
|----------|-------------|
| Load/Store | `ldr`, `ldrb`, `str`, `strb`, `ldm`, `stm`, `push`, `pop` |
| Data move | `mov`, `movt`, `uxtb` |
| Bitwise | `eor`, `and`, `bic`, `bfi` |
| Arithmetic | `add`, `sub` |
| Shifts/Rotate | handled via Capstone shift operands |
| Branches | `b`, `bl`, `bx`, `beq`, … (no taint effect) |

**Taint propagation rules:**

- **`eor`/bitwise ops**: Each output byte is the merge of the corresponding input bytes.
- **`add`/`sub`**: Conservative carry propagation: if any input bit is tainted, all output bits receive the union of all input sources.
- **`and`/`bic` with immediate mask**: Bytes zeroed by the mask are cleared; remaining bytes follow the register taint.
- **`uxtb`**: Only the lowest byte of the source is retained; upper bytes are cleared.

Subclasses implement two abstract methods:

```python
def initialize_taints(self, ql):   # mark secret inputs as tainted
def setup_hooks(self, ql):         # register Qiling address hooks
```

The constructor accepts a `verbose` flag:

```python
tracer = AESTracer(verbose=True)   # enables per-instruction taint logging
```

### `ARMTracerBitwise` (`core/arm_tracer_bitwise.py`)

Extends the base model to bit granularity:

- `tainted_regs`: `dict[str, list[Taint | None]]` — 32 entries per register (one per bit). For example:
  ```
  r0: [Taint({"key{0}"}), Taint({"key{1}"}), ..., Taint({"key{31}"})]
  ```
- `tainted_mem`: `dict[int, list[Taint | None]]` — 8 entries per byte address (one per bit). For example:
  ```
  {0x20001000: [Taint({"key{0}"}), Taint({"key{1}"}), ..., Taint({"key{7}"})]}
  ```

Additional handlers not present in the bytewise tracer:

- **`ubfx`** (unsigned bit-field extract): Extracts a contiguous bit range from a register.
- **`rev`** (byte-reverse): Reorders the 4 bytes while preserving individual bit taints.

All shift and rotate operations (`LSL`, `LSR`, `ROR`, `ASR`) are applied at bit granularity, sliding taint entries within the 32-element list.

---

## Algorithm Tracers

Each tracer inherits from `ARMTracer` or `ARMTracerBitwise`, implements `initialize_taints` and `setup_hooks`, and adds hooks at algorithm-specific addresses within the target ELF.

### `AESTracer` / `AESTracerBitwise`

**Target:** AES-128-ECB, T-table implementation (`aes_m4.elf`).

**Taint sources labeled:**
- Bytewise: `pt[0..15]` (plaintext bytes), `key[0..15]` (key bytes), `rk_N[0..15]` (round key bytes, N = 0–10)
- Bitwise: same label scheme; each memory byte is expanded to 8 individual bit taints

**T-table tracking:** The `handle_ldr` override detects loads whose address falls within the T-table region (`TE0`). When the load index is tainted (i.e., it depends on a secret), the index taint is propagated to all bits of the loaded word, modeling the address-dependent cache access.

### `AESCTRTracer` / `AESCTRTracerBitwise`

**Target:** AES-128-CTR, T-table implementation (`aes_128_ctr_m4.elf`).

**Taint sources labeled:**
- `ctr[0..3]` (4 counter bytes)
- `n[0..11]` (12 nonce bytes)
- `rk_N[0..15]` (round key bytes, N = 0–10)

Parameters are extracted from the in-memory argument struct at the function entry hook. Algorithm variables (struct address, round-key locations) are logged to `logs/aes_ctr_variables.log`.

**T-table tracking:** Same override as in `AESCTRTracerBitwise.handle_ldr` — index taint is propagated to all output bits for any load from the `TE0` region.

### `AESCTRBSTracerBitwise`

**Target:** AES-128-CTR bitsliced implementation (`aes_128_ctr_bs_m4.elf`).

**Taint sources labeled at encrypt time:** `ctr{0..15}`, `n{0..95}` (nonce), `pt{0..LEN-1}` (plaintext).

**Round-key taint:** Labeled at bitslice time. Each bit of each round key is tagged individually as `rk_N{b}` where `N` is the round index (0–10) and `b` is the bit position within the 128-bit round key (0–127). The key itself (round key 0) is marked as `rk_0{0..119}` bytes before bitslicing begins.

This tracer inserts a mid-keyschedule hook at the point when round keys have been expanded but not yet bitsliced. At that hook it marks each bit of each round key with its canonical label, then traces the bitslicing transformation so that the final in-memory bitsliced layout carries correct per-bit taint labels.

Because this implementation contains no T-table lookups, there is no address-dependent memory access to track — the bitslicing inherently prevents data-dependent memory patterns.

---

## Dependencies

- Python 3.8+
- [Qiling](https://github.com/qilingframework/qiling) — binary emulation framework
- [Capstone](https://www.capstone-engine.org/) — disassembly engine (`capstone`, `capstone.arm`)

Install dependencies:

```bash
pip install qiling capstone
```

Qiling also requires rootfs files for the target architecture. Follow the [Qiling setup guide](https://docs.qiling.io/en/latest/install/) for details.

---

## Usage

Configure the target binary paths in [`run.py`](run.py) (the `ELF_*` constants at the top) and the Qiling instance in [`config.py`](config.py), then run:

```bash
python run.py -t <tracer> [-v]
```

**Options:**

| Flag | Values | Default | Description |
|------|--------|---------|-------------|
| `-t`, `--tracer` | `aes`, `aes_bitwise`, `aes_ctr`, `aes_ctr_bitwise`, `aes_ctrbs_bitwise` | `aes` | Algorithm tracer to run |
| `-v`, `--verbose` | — | off | Enable per-instruction taint logging to `logs/taint_state_per_instruction.log` |

**Examples:**

```bash
# Bytewise ECB trace (default)
python run.py

# Bitwise CTR trace
python run.py -t aes_ctr_bitwise

# Bitsliced CTR with per-instruction logging
python run.py -t aes_ctrbs_bitwise -v
```

Output log files are written to the `logs/` directory:

| File | Contents |
|------|----------|
| `logs/exit_taint_state.log` | Final taint state for all registers and memory at algorithm exit |
| `logs/exit_taint_events.log` | Numbered JSON records of every taint propagation event |
| `logs/taint_state_per_instruction.log` | Per-instruction JSON snapshot of register and memory taints (only with `-v`) |
| `logs/aes_ctr_variables.log` | CTR parameter struct layout (addresses of ctr, nonce, round keys) |
| `logs/aes_ctrbs_variables.log` | Same for the bitsliced CTR variant |

### Log format examples

**Bytewise register:**
```
r0: B0:key[0] | B1:key[1] | B2:key[2] | B3:key[3]
```

**Bitwise register (compressed ranges):**
```
r0: b[0-7]:key[0] | b[8-15]:key[1] | b[16-23]:key[2] | b[24-31]:key[3]
```

**Bytewise memory entry:**
```
0x20001000: {"sources": ["key[0]"]}
```

**Bitwise memory entry:**
```
0x20001000: b0:key{0} | b1:key{1} | ... | b7:key{7}
```

**Taint event (JSON):**
```
[0042] {"pc": "0x8000a08", "type": "ldr", "instruction": "ldr r0, [r1]", "dst": "r0", ...}
```

---

## Adding a Custom Tracer

1. Choose a base class: `ARMTracer` (bytewise) or `ARMTracerBitwise` (bitwise).
2. Implement `initialize_taints` to label your secret inputs.
3. Implement `setup_hooks` to register entry and exit hooks at the relevant addresses.

A minimal template is provided in [`algorithm_tracers/my_algorithm_tracer.py`](algorithm_tracers/my_algorithm_tracer.py):

```python
from core.arm_tracer import ARMTracer

class MyAlgorithmTracer(ARMTracer):
    ALGORITHM_START_ADDR = 0x0800ABCD
    ALGORITHM_END_ADDR   = 0x0800CDEF

    def initialize_taints(self, ql):
        input_addr = ql.mem.read_ptr(ql.arch.regs.r0)
        key_addr   = ql.mem.read_ptr(ql.arch.regs.r1)
        self.mark_memory_tainted(input_addr, 16, "input")
        self.mark_memory_tainted(key_addr,   16, "key")

    def setup_hooks(self, ql):
        ql.hook_address(self._entry_hook, self.ALGORITHM_START_ADDR)

    def _entry_hook(self, ql):
        self.initialize_taints(ql)
        self.setup_tracing(ql, self.ALGORITHM_START_ADDR, self.ALGORITHM_END_ADDR)
```

To register a new tracer with the CLI, add an entry to the `TRACERS` dict in [`run.py`](run.py):

```python
TRACERS = {
    ...
    "my_algo": (ELF_MY_ALGO, MyAlgorithmTracer),
}
```

To extend taint propagation for an instruction not handled by the base class, override `handle_instruction` and dispatch to a custom handler before falling back to `super()`.

