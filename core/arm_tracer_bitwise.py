import json

from capstone.arm import *
from capstone import CS_AC_READ, CS_AC_WRITE, CS_GRP_JUMP, CS_GRP_CALL

from config import *
from core.taint import *
from core.utils import *

# number of bits tracked per register / per memory byte
REG_BITS  = 32
MEM_BITS  = 8   # memory is still byte-addressed; each byte gets 8 bit-taints



class ARMTracerBitwise:
    """
    arm taint tracer with bit-level granularity.

    state layout
    ────────────
    tainted_regs : dict[str, list[taint|none]]
        reg_name → 32-element list, index 0 = lsb, index 31 = msb

    tainted_mem  : dict[int, list[taint|none]]
        byte_addr → 8-element list, index 0 = lsb of that byte

    """

    def __init__(self, verbose=True):
        self.tainted_mem  = {}   # addr -> [t_bit0 .. t_bit7]
        self.tainted_regs = {}   # reg  -> [t_bit0 .. t_bit31]
        self.trace_handle = None
        self.verbose = verbose
        self.events_log_path = "logs/exit_taint_events.log"
        self._event_count = 0
        open(self.events_log_path, "w").close()

    # ------------------------------------------------------------------ #
    #  internal helpers                                                    #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _clean_reg():
        return [None] * REG_BITS

    @staticmethod
    def _clean_mem():
        return [None] * MEM_BITS

    def _get_reg_bits(self, reg):
        """return 32-bit taint list for reg, defaulting to all-clean."""
        return self.tainted_regs.get(reg, self._clean_reg())

    def _set_reg_bits(self, reg, bits):
        """store bit taints for reg; remove entry if fully clean."""
        if any(b is not None for b in bits):
            self.tainted_regs[reg] = bits
        else:
            self.tainted_regs.pop(reg, None)

    def _get_mem_bits(self, addr):
        """return 8-bit taint list for a byte address."""
        return self.tainted_mem.get(addr, self._clean_mem())

    def _set_mem_bits(self, addr, bits):
        if any(b is not None for b in bits):
            self.tainted_mem[addr] = bits
        else:
            self.tainted_mem.pop(addr, None)

    # ── reg to mem conversion ──────────────────────────────────────────── #

    def _load_reg_bits_from_mem(self, base_addr):
        """
        read 4 consecutive memory bytes and assemble a 32-bit taint list.
        byte 0 → bits  0..7, byte 1 → bits 8..15, etc.  (little-endian)
        """
        bits = []
        for byte_idx in range(4):
            bits.extend(self._get_mem_bits(base_addr + byte_idx))
        return bits  # 32 elements

    def _store_reg_bits_to_mem(self, base_addr, reg_bits):
        """
        write a 32-bit taint list into 4 consecutive memory bytes.
        """
        for byte_idx in range(4):
            self._set_mem_bits(base_addr + byte_idx, reg_bits[byte_idx * 8 : byte_idx * 8 + 8])

    # ── shift helpers ─────────────────────────────────────────────────── #

    @staticmethod
    def _ror_bits(bits, amount):
        """rotate-right a 32-element bit-taint list by `amount` bit positions."""
        n = amount % 32
        if n == 0:
            return list(bits)
        return bits[n:] + bits[:n]

    @staticmethod
    def _lsl_bits(bits, amount):
        """logical-shift-left: low bits become none (untainted zero fill)."""
        n = amount % 32
        return [None] * n + bits[:-n] if n else list(bits)

    @staticmethod
    def _lsr_bits(bits, amount):
        """logical-shift-right: high bits become none."""
        n = amount % 32
        return bits[n:] + [None] * n if n else list(bits)

    def _apply_shift_to_bits(self, bits, shift_type, shift_val):
        if shift_type == ARM_SFT_ROR or shift_type == ARM_SFT_RRX:
            return self._ror_bits(bits, shift_val)
        elif shift_type == ARM_SFT_LSL:
            return self._lsl_bits(bits, shift_val)
        elif shift_type == ARM_SFT_LSR or shift_type == ARM_SFT_ASR:
            return self._lsr_bits(bits, shift_val)
        return list(bits)

    # ── operand resolution ────────────────────────────────────────────── #

    def _get_op_bits(self, ql, op, insn):
        if op.type == ARM_OP_IMM:
            return self._clean_reg()
        if op.type == ARM_OP_REG:
            reg  = get_reg_name(ql, insn.reg_name(op.reg))
            bits = list(self._get_reg_bits(reg))
            if op.shift.type != 0:
                bits = self._apply_shift_to_bits(bits, op.shift.type, op.shift.value)
            return bits
        return self._clean_reg()

    # ── taint flattening (for arithmetic) ────────────────────────────── #

    def _flatten_bits(self, bit_lists):
        """
        for add/sub where carry can cross all bits: if *any* bit across all
        operands is tainted, every result bit carries the union of all sources.
        returns a 32-element list.
        """
        merged = None
        for bits in bit_lists:
            for t in bits:
                if t is None:
                    continue
                merged = t if merged is None else merged.merge(t)

        if merged is None:
            return self._clean_reg()

        return [Taint(sources=merged.sources.copy())] * REG_BITS

    # ── logging helper ────────────────────────────────────────────────── #

    def _collect_sources(self, bits):
        sources = set()
        for t in bits:
            if t:
                sources |= t.sources
        return sources

    def _fmt_taint(self, taint_list):
        return [list(sorted(t.sources)) if t else None for t in taint_list]

    def _log(self, event_type, pc, instruction, **kwargs):
        event = {"pc": hex(pc), "type": event_type, "instruction": instruction, **kwargs}
        with open(self.events_log_path, "a") as f:
            f.write(f"[{self._event_count:04d}] {json.dumps(event)}\n")
        self._event_count += 1

    # ------------------------------------------------------------------ #
    #  tracing infrastructure                                            #
    # ------------------------------------------------------------------ #

    def handle_instruction(self, ql, insn):
        mn = insn.mnemonic.split('.')[0]

        if mn.startswith("ldr") and '{' not in insn.op_str:
            self.handle_ldr(ql, insn)
        elif mn.startswith("str") and '{' not in insn.op_str:
            self.handle_str(ql, insn)
        elif mn.startswith("ldm"):
            self.handle_ldm(ql, insn)
        elif mn.startswith("stm"):
            self.handle_stm(ql, insn)
        elif mn == "pop":
            self.handle_pop(ql, insn)
        elif mn == "push":
            self.handle_push(ql, insn)
        elif mn == "mov":
            self.handle_mov(ql, insn)
        elif mn == "eor":
            self.handle_eor(ql, insn)
        elif mn == "uxtb":
            self.handle_uxtb(ql, insn)
        elif mn == "bfi":
            self.handle_bfi(ql, insn)
        elif mn.startswith("sub"):
            self.handle_sub(ql, insn)
        elif mn.startswith("add"):
            self.handle_add(ql, insn)
        elif mn.startswith("and"):
            self.handle_and(ql, insn)
        elif mn.startswith("bic"):
            self.handle_bic(ql, insn)
        elif mn.startswith("ubfx"):
            self.handle_ubfx(ql, insn)
        elif mn.startswith("rev"):
            self.handle_rev(ql, insn)
        elif CS_GRP_JUMP in insn.groups or CS_GRP_CALL in insn.groups:
            self.handle_branch(ql, insn)
        else:
            # no taint-propagation handler for this mnemonic; still log it so the
            # events trace contains every executed instruction, taint or not.
            self._log("other", insn.address, f"{insn.mnemonic} {insn.op_str}")

    def __trace_instructions(self, ql, address, size):
        code = ql.mem.read(address, size)
        for insn in md.disasm(code, address):
            self.handle_instruction(ql, insn)
            if self.verbose:
                print(f"{insn.address:#010x}: {insn.mnemonic} {insn.op_str}")
                log_system_taint_state(
                    ql, insn, self.tainted_mem, self.tainted_regs,
                    reg_formatter=format_reg_taint_bitwise
                )

    def setup_tracing(self, ql, start_addr, end_addr=None):
        print("\nTracing...\n")
        self.trace_handle = ql.hook_code(self.__trace_instructions, begin=start_addr)
        if end_addr:
            def cleanup_hook(ql):
                print(f"\n=== TRACING EXIT AT {hex(end_addr)} ===")
                ql.hook_del(self.trace_handle)
                self.finalize_trace(ql)

            ql.hook_address(cleanup_hook, end_addr)

    def finalize_trace(self, ql):
        print_regs(ql)
        exit_and_log(
            self.tainted_mem, self.tainted_regs,
            reg_formatter=format_reg_taint_bitwise,
            mem_formatter=format_mem_taint_bitwise
        )

    def mark_memory_tainted(self, address, num_bytes, name):
        """
        mark `num_bytes` bytes of memory as tainted at bit precision.
        each bit of the memory gets one taint per bit.
        """
        for bit_idx in range(num_bytes * MEM_BITS):
            byte_addr = address + (bit_idx // MEM_BITS)
            bit_in_byte = bit_idx % MEM_BITS
            mem_bits = self._get_mem_bits(byte_addr)
            mem_bits[bit_in_byte] = Taint(sources={f"{name}{{{bit_idx}}}"})
            self._set_mem_bits(byte_addr, mem_bits)

    def mark_register_tainted(self, reg_name, name, start=0):
        """mark all 32 bits of a register as tainted, one taint per bit.
        `start` offsets the index, useful when a variable spans multiple registers."""
        self.tainted_regs[reg_name] = [Taint(sources={f"{name}{{{start + i}}}"}) for i in range(REG_BITS)]


    def initialize_taints(self, ql):
        raise NotImplementedError

    def setup_hooks(self, ql):
        raise NotImplementedError

    # ------------------------------------------------------------------ #
    #  handlers                                                            #
    # ------------------------------------------------------------------ #

    def handle_ldr(self, ql, insn):
        """load 4 bytes from memory into a register - bit precise."""
        dst_reg = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        addr    = compute_mem_addr(ql, insn, insn.operands[1].mem, insn.operands[1])

        bits = self._load_reg_bits_from_mem(addr)
        self._set_reg_bits(dst_reg, bits)

        taint_kw = {"dst_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
        self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src_addr=hex(addr), **taint_kw)

    def handle_str(self, ql, insn):
        """store register to memory - bit precise."""
        src_reg = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        addr    = compute_mem_addr(ql, insn, insn.operands[1].mem, insn.operands[1])

        bits = self._get_reg_bits(src_reg)
        self._store_reg_bits_to_mem(addr, bits)

        taint_kw = {"src_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
        self._log("str", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  src=src_reg, dst_addr=hex(addr), **taint_kw)

    def handle_mov(self, ql, insn):
        """mov reg / mov imm - copies all 32 bits."""
        #printing out values of r4, r5, r6, r7:
        #print("value of r4: ", hex(get_reg_value(ql, "r4")))
        #print("value of r5: ", hex(get_reg_value(ql, "r5")))
        #print("value of r6: ", hex(get_reg_value(ql, "r6")))
        #print("value of r7: ", hex(get_reg_value(ql, "r7")))
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        op  = insn.operands[1]

        if op.type == ARM_OP_REG:
            src  = get_reg_name(ql, insn.reg_name(op.reg))
            bits = list(self._get_reg_bits(src))
        else:
            # immediate kills all taint
            bits = self._clean_reg()

        self._set_reg_bits(dst, bits)

        taint_kw = {"dst_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
        self._log("mov", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, **taint_kw)

    def handle_eor(self, ql, insn):
        """
        eor dst, src1, src2{, shift}

        default: union semantics (sound over-approximation).
        override in algorithm-specific tracers when symmetric difference is
        needed (e.g. for purely linear operations such as swapmove).
        """
        dst  = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src1 = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))
        op2  = insn.operands[2]

        src1_bits = self._get_reg_bits(src1)
        src2_bits = self._get_op_bits(ql, op2, insn)

        result = []
        for i in range(REG_BITS):
            t1 = src1_bits[i]
            t2 = src2_bits[i]
            if t1 and t2:
                result.append(t1.merge(t2))
            elif t1:
                result.append(t1)
            elif t2:
                result.append(t2)
            else:
                result.append(None)

        self._set_reg_bits(dst, result)

        if self._collect_sources(result):
            taint_kw = {"src1_taint": self._fmt_taint(src1_bits),
                        "src2_taint": self._fmt_taint(src2_bits),
                        "dst_taint":  self._fmt_taint(result)}
        else:
            taint_kw = {}
        self._log("eor", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, **taint_kw)

    def handle_uxtb(self, ql, insn):
        """
        uxtb dst, src{, ror #n}

        rotates src by n bits, then zero-extends bits 0..7 into dst.
        bits 8..31 of dst become untainted zero.
        """
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        op  = insn.operands[1]

        src     = get_reg_name(ql, insn.reg_name(op.reg))
        rotated = list(self._get_reg_bits(src))

        if op.shift.type != 0:
            rotated = self._apply_shift_to_bits(rotated, op.shift.type, op.shift.value)

        # keep bits 0..7, zero-extend the rest
        bits = rotated[:8] + [None] * 24
        self._set_reg_bits(dst, bits)

        taint_kw = {"dst_taint": self._fmt_taint(bits)} if self._collect_sources(bits[:8]) else {}
        self._log("uxtb", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, **taint_kw)

    def handle_ldm(self, ql, insn):
        """load multiple registers — bit precise per register."""""       base_reg = insn.reg_name(insn.operands[0].reg)
        addr     = get_reg_value(ql, base_reg)

        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands[1:]
        ]

        # ldmdb (decrement before): loads come from below the current base address
        if "db" in insn.mnemonic:
            addr -= 4 * len(reglist)

        for reg in reglist:
            bits = self._load_reg_bits_from_mem(addr)
            self._set_reg_bits(reg, bits)

            taint_kw = {"dst_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
            self._log("ldm", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=reg, src_addr=hex(addr), **taint_kw)
            addr += 4


        if insn.writeback:
            self.tainted_regs.pop(base_reg, None)

    def handle_stm(self, ql, insn):
        """store multiple registers — bit precise per register."""""       base_reg  = insn.reg_name(insn.operands[0].reg)
        addr      = get_reg_value(ql, base_reg)

        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands[1:]
        ]

        # stmdb (decrement before): stores go below the current base address
        if "db" in insn.mnemonic:
            addr -= 4 * len(reglist)

        for reg in reglist:
            bits = self._get_reg_bits(reg)
            self._store_reg_bits_to_mem(addr, bits)

            taint_kw = {"src_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
            self._log("stm", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      src=reg, dst_addr=hex(addr), **taint_kw)
            addr += 4

        if insn.writeback:
            self.tainted_regs.pop(base_reg, None)

    def handle_pop(self, ql, insn):
        """pop {reglist} - ldmia sp! at bit precision."""
        addr = get_reg_value(ql, "sp")

        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands
        ]

        for reg in reglist:
            bits = self._load_reg_bits_from_mem(addr)
            self._set_reg_bits(reg, bits)

            taint_kw = {"dst_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
            self._log("pop", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=reg, src_addr=hex(addr), **taint_kw)
            addr += 4

        self.tainted_regs.pop("sp", None)

    def handle_push(self, ql, insn):
        """push {reglist} - stmdb sp! at bit precision."""
        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands
        ]

        addr = get_reg_value(ql, "sp") - 4 * len(reglist)

        for reg in reglist:
            bits = self._get_reg_bits(reg)
            self._store_reg_bits_to_mem(addr, bits)

            taint_kw = {"src_taint": self._fmt_taint(bits)} if self._collect_sources(bits) else {}
            self._log("push", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      src=reg, dst_addr=hex(addr), **taint_kw)
            addr += 4

        self.tainted_regs.pop("sp", None)

    def handle_bfi(self, ql, insn):
        """
        bfi rd, rn, #lsb, #width

        copies bits [0 .. width-1] of rn into bits [lsb .. lsb+width-1] of rd.
        all other bits of rd are unchanged.  bit-level precision is exact here.
        """
        dst   = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src   = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))
        lsb   = insn.operands[2].imm
        width = insn.operands[3].imm

        src_bits = self._get_reg_bits(src)
        dst_bits = list(self._get_reg_bits(dst))

        for i in range(width):
            dst_bits[lsb + i] = src_bits[i]

        self._set_reg_bits(dst, dst_bits)

        taint_kw = {"dst_taint": self._fmt_taint(dst_bits)} if self._collect_sources(dst_bits) else {}
        self._log("bfi", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, src=src, lsb=lsb, width=width, **taint_kw)

    def handle_and(self, ql, insn):
        """
        and dst, src, mask{imm or reg}

        immediate mask: bit i of dst carries taint only if bit i of mask is 1.
        register mask (untainted): concrete register value used as immediate mask.
        register mask (tainted): conservative merge of both operands per bit.
        """
        ops = insn.operands
        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg, second_op = dst_reg, ops[1]
        else:
            src_reg, second_op = get_reg_name(ql, insn.reg_name(ops[1].reg)), ops[2]

        src_bits = self._get_reg_bits(src_reg)

        if second_op.type == ARM_OP_IMM:
            mask = second_op.imm & 0xffffffff
            result = [
                src_bits[i] if (mask >> i) & 1 else None
                for i in range(REG_BITS)
            ]

        elif second_op.type == ARM_OP_REG:
            mask_bits = self._get_op_bits(ql, second_op, insn)
            if all(b is None for b in mask_bits):
                # untainted register: use its concrete value as a bit mask.
                # bits where the mask is 0 are zeroed, so their taint is cleared.
                mask_reg = get_reg_name(ql, insn.reg_name(second_op.reg))
                mask = get_reg_value(ql, mask_reg) & 0xffffffff
                result = [
                    src_bits[i] if (mask >> i) & 1 else None
                    for i in range(REG_BITS)
                ]
            else:
                result = []
                for i in range(REG_BITS):
                    t1 = src_bits[i]
                    t2 = mask_bits[i]
                    if t1 and t2:
                        result.append(t1.merge(t2))
                    elif t1:
                        result.append(t1)
                    elif t2:
                        result.append(t2)
                    else:
                        result.append(None)
        else:
            result = list(src_bits)

        self._set_reg_bits(dst_reg, result)

        if self._collect_sources(result):
            taint_kw = {"src_taint": self._fmt_taint(src_bits), "dst_taint": self._fmt_taint(result)}
        else:
            taint_kw = {}
        self._log("and", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

    def handle_bic(self, ql, insn):
        """
        bic dst, src, mask  ===  and dst, src, ~mask

        with an immediate: bit i survives iff bit i of mask is 0.
        """
        ops = insn.operands
        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg, second_op = dst_reg, ops[1]
        else:
            src_reg, second_op = get_reg_name(ql, insn.reg_name(ops[1].reg)), ops[2]

        src_bits = self._get_reg_bits(src_reg)

        if second_op.type == ARM_OP_IMM:
            # invert the mask — bic clears bits where mask=1
            mask = (~second_op.imm) & 0xffffffff
            result = [
                src_bits[i] if (mask >> i) & 1 else None
                for i in range(REG_BITS)
            ]

        elif second_op.type == ARM_OP_REG:
            mask_bits = self._get_op_bits(ql, second_op, insn)
            if all(b is None for b in mask_bits):
                # untainted register — use its runtime value as an inverted immediate mask
                mask_reg = get_reg_name(ql, insn.reg_name(second_op.reg))
                mask = (~get_reg_value(ql, mask_reg)) & 0xffffffff
                result = [
                    src_bits[i] if (mask >> i) & 1 else None
                    for i in range(REG_BITS)
                ]
            else:
                result = []
                for i in range(REG_BITS):
                    t1 = src_bits[i]
                    t2 = mask_bits[i]
                    if t1 and t2:
                        result.append(t1.merge(t2))
                    elif t1:
                        result.append(t1)
                    elif t2:
                        result.append(t2)
                    else:
                        result.append(None)
        else:
            result = list(src_bits)

        self._set_reg_bits(dst_reg, result)

        if self._collect_sources(result):
            taint_kw = {"src_taint": self._fmt_taint(src_bits), "dst_taint": self._fmt_taint(result)}
        else:
            taint_kw = {}
        self._log("bic", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

    def handle_add(self, ql, insn):
        """
        add dst, src, op2

        carry propagation means a tainted low bit can affect all higher bits,
        so we conservatively spread taint across all 32 bits if any bit is tainted.
        sp as destination always clears taint (frame arithmetic).
        """
        ops     = insn.operands
        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg  = dst_reg
            src_bits = self._get_reg_bits(src_reg)
            op2_bits = self._get_op_bits(ql, ops[1], insn)
        else:
            src_reg  = get_reg_name(ql, insn.reg_name(ops[1].reg))
            src_bits = self._get_reg_bits(src_reg)
            op2_bits = self._get_op_bits(ql, ops[2], insn)

        final_bits = self._flatten_bits([src_bits, op2_bits])
        self._set_reg_bits(dst_reg, final_bits)

        if dst_reg == "sp":
            self.tainted_regs.pop("sp", None)
            return

        if self._collect_sources(final_bits):
            taint_kw = {"src_taint": self._fmt_taint(src_bits),
                        "op2_taint": self._fmt_taint(op2_bits),
                        "dst_taint": self._fmt_taint(final_bits)}
        else:
            taint_kw = {}
        self._log("add", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

    def handle_sub(self, ql, insn):
        """
        sub dst, src, op2  - same carry-spread reasoning as add.
        """
        ops     = insn.operands
        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg  = dst_reg
            src_bits = self._get_reg_bits(src_reg)
            op2_bits = self._get_op_bits(ql, ops[1], insn)
        else:
            src_reg  = get_reg_name(ql, insn.reg_name(ops[1].reg))
            src_bits = self._get_reg_bits(src_reg)
            op2_bits = self._get_op_bits(ql, ops[2], insn)

        final_bits = self._flatten_bits([src_bits, op2_bits])
        self._set_reg_bits(dst_reg, final_bits)

        if dst_reg == "sp":
            self.tainted_regs.pop("sp", None)
            return

        if self._collect_sources(final_bits):
            taint_kw = {"src_taint": self._fmt_taint(src_bits),
                        "op2_taint": self._fmt_taint(op2_bits),
                        "dst_taint": self._fmt_taint(final_bits)}
        else:
            taint_kw = {}
        self._log("sub", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

    def handle_ubfx(self, ql, insn):
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))
        lsb   = insn.operands[2].imm
        width = insn.operands[3].imm

        src_bits = self._get_reg_bits(src)
        result = [None] * REG_BITS
        for i in range(width):
            result[i] = src_bits[lsb + i]
        # bits width..31 are zero-fill - no taint
        self._set_reg_bits(dst, result)

        taint_kw = {"dst_taint": self._fmt_taint(result)} if self._collect_sources(result) else {}
        self._log("ubfx", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, src=src, lsb=lsb, width=width, **taint_kw)

    def handle_rev(self, ql, insn):
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))
        print("Value of src reg: ", hex(get_reg_value(ql, src)))
        src_bits = self._get_reg_bits(src)
        result = [None] * REG_BITS
        for byte in range(4):
            for bit in range(8):
                result[(3 - byte) * 8 + bit] = src_bits[byte * 8 + bit]
        self._set_reg_bits(dst, result)

        taint_kw = {"dst_taint": self._fmt_taint(result)} if self._collect_sources(result) else {}
        self._log("rev", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, src=src, **taint_kw)

    def handle_branch(self, ql, insn):
        self._log("branch", insn.address, f"{insn.mnemonic} {insn.op_str}")
