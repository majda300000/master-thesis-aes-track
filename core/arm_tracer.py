import json

from capstone.arm import *
from capstone import CS_AC_READ, CS_AC_WRITE, CS_GRP_JUMP, CS_GRP_CALL

from config import *
from core.taint import *
from core.utils import *

class ARMTracer:
    """
    generic arm instruction tracer with taint propagation support.
    subclasses should implement algorithm-specific hooks and initialization.
    handlers can be overridden in subclasses for custom taint propagation behavior.
    """

    def __init__(self, verbose=True):
        self.verbose = verbose
        self.tainted_mem = {}   # addr -> taint
        self.tainted_regs = {}  # reg_name -> [taint_byte0, taint_byte1, taint_byte2, taint_byte3]
        self.trace_handle = None
        self.events_log_path = "logs/exit_taint_events.log"
        self._event_count = 0
        open(self.events_log_path, "w").close()

    def handle_instruction(self, ql, insn):
        """
        dispatch instruction to appropriate handler based on mnemonic.
        """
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
        elif CS_GRP_JUMP in insn.groups or CS_GRP_CALL in insn.groups:
            self.handle_branch(ql, insn)
        else:
            # no taint-propagation handler for this mnemonic; still log it so the
            # events trace contains every executed instruction, taint or not.
            self._log("other", insn.address, f"{insn.mnemonic} {insn.op_str}")


    # ============ tracing infrastructure ============

    def __trace_instructions(self, ql, address, size):
        """
        disassembles, and handles each instruction.
        """
        code = ql.mem.read(address, size)

        for insn in md.disasm(code, address):
            self.handle_instruction(ql, insn)

            if self.verbose:
                print(f"{insn.address:#010x}: {insn.mnemonic} {insn.op_str}")
                # log taint state after each instruction
                log_system_taint_state(ql, insn, self.tainted_mem, self.tainted_regs)

    def setup_tracing(self, ql, start_addr, end_addr=None):
        """
        set up instruction tracing for a code region.

        args:
            ql: qiling instance
            start_addr: address to start tracing
            end_addr: optional address to stop tracing
        """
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
        exit_and_log(self.tainted_mem, self.tainted_regs)

    def _log_event(self, event):
        """write a single taint event to the events log file."""
        with open(self.events_log_path, "a") as f:
            f.write(f"[{self._event_count:04d}] {json.dumps(event)}\n")
        self._event_count += 1

    def _log(self, event_type, pc, instruction, **kwargs):
        self._log_event({"pc": hex(pc), "type": event_type, "instruction": instruction, **kwargs})

    def _fmt_taint(self, taint_list):
        return [list(sorted(t.sources)) if t else None for t in taint_list]

    def mark_memory_tainted(self, address, num_bytes, name):
        """
        convenience method to mark memory regions as tainted.
        """
        mark_taint_bytewise(self.tainted_mem, address, num_bytes, name)

    def mark_register_tainted(self, reg_name, name, start=0):
        """mark all 4 bytes of a register as tainted, one taint per byte.
        `start` offsets the index, useful when a variable spans multiple registers."""
        self.tainted_regs[reg_name] = [Taint(sources={f"{name}[{start + i}]"}) for i in range(4)]

    # ============ abstract methods ============

    def initialize_taints(self, ql):
        """
        initialize taint sources for the specific algorithm.
        subclasses should override this method.
        """
        raise NotImplementedError("Subclasses must implement initialize_taints()")

    def setup_hooks(self, ql):
        """
        set up algorithm-specific hooks.
        subclasses should override this method.
        """
        raise NotImplementedError("Subclasses must implement setup_hooks()")

    # ============ handler methods ============

    def handle_ldr(self, ql, insn):
        dst = insn.operands[0]
        src = insn.operands[1]

        dst_reg = get_reg_name(ql, insn.reg_name(dst.reg))
        addr = compute_mem_addr(ql, insn, src.mem, src)

        # load byte taints from memory
        byte_taints = []
        for i in range(4):
            t = self.tainted_mem.get(addr + i)
            if t:
                byte_taints.append(Taint(sources=t.sources.copy()))
            else:
                byte_taints.append(None)

        any_taint = any(t is not None for t in byte_taints)

        if any_taint:
            self.tainted_regs[dst_reg] = byte_taints
        else:
            self.tainted_regs.pop(dst_reg, None)

        taint_kw = {"dst_taint": self._fmt_taint(byte_taints)} if any_taint else {}
        self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src_addr=hex(addr), **taint_kw)

    def handle_str(self, ql, insn):
        """store register to memory."""
        src = insn.operands[0]
        dst = insn.operands[1]

        src_reg = get_reg_name(ql, insn.reg_name(src.reg))
        addr = compute_mem_addr(ql, insn, dst.mem, dst)

        byte_taints = self.tainted_regs.get(src_reg)

        if byte_taints:
            for i in range(4):
                t = byte_taints[i]
                if t:
                    self.tainted_mem[addr + i] = Taint(sources=t.sources.copy())
                else:
                    self.tainted_mem.pop(addr + i, None)
        else:
            for i in range(4):
                self.tainted_mem.pop(addr + i, None)

        taint_kw = {"src_taint": self._fmt_taint(byte_taints)} if byte_taints and any(byte_taints) else {}
        self._log("str", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  src=src_reg, dst_addr=hex(addr), **taint_kw)

    def handle_mov(self, ql, insn):
        """move register or immediate to register."""
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        op = insn.operands[1]

        if op.type == ARM_OP_REG:
            src = get_reg_name(ql, insn.reg_name(op.reg))
            src_taint = self.tainted_regs.get(src)

            if src_taint:
                self.tainted_regs[dst] = [
                    Taint(sources=t.sources.copy()) if t else None
                    for t in src_taint
                ]
            else:
                self.tainted_regs.pop(dst, None)

        elif op.type == ARM_OP_IMM:
            self.tainted_regs.pop(dst, None)

        dst_taint = self.tainted_regs.get(dst)
        taint_kw = {"dst_taint": self._fmt_taint(dst_taint)} if dst_taint and any(dst_taint) else {}
        self._log("mov", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, **taint_kw)

    def handle_eor(self, ql, insn):
        """exclusive or - merge taints from both operands."""
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src1 = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))

        op2 = insn.operands[2]

        src1_taint = self.tainted_regs.get(src1, [None]*4)

        # handle operand 2
        if op2.type == ARM_OP_REG:
            src2 = get_reg_name(ql, insn.reg_name(op2.reg))
            src2_taint = self.tainted_regs.get(src2, [None]*4)

            # check for shift (e.g., ror)
            if op2.shift.type != 0:
                shift_type = op2.shift.type
                shift_val = op2.shift.value

                if shift_type == ARM_SFT_ROR:
                    shift_bytes = (shift_val // 8) % 4
                    # src2_taint = src2_taint[-shift_bytes:] + src2_taint[:-shift_bytes]
                    src2_taint = src2_taint[shift_bytes:] + src2_taint[:shift_bytes]

        else:
            # immediate: no taint
            src2_taint = [None]*4

        # xor taint merge
        result = []

        for i in range(4):
            t1 = src1_taint[i]
            t2 = src2_taint[i]

            if t1 and t2:
                merged = t1.merge(t2)
            elif t1:
                merged = Taint(t1.sources.copy())
            elif t2:
                merged = Taint(t2.sources.copy())
            else:
                merged = None

            result.append(merged)

        self.tainted_regs[dst] = result

        if any(result):
            taint_kw = {"src1_taint": self._fmt_taint(src1_taint),
                        "src2_taint": self._fmt_taint(src2_taint),
                        "dst_taint":  self._fmt_taint(result)}
        else:
            taint_kw = {}
        self._log("eor", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, **taint_kw)

    def handle_uxtb(self, ql, insn):
        """unsigned extend byte - extract and zero-extend lowest byte."""
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))

        src_taint = self.tainted_regs.get(src, [None]*4)

        # handle rotation
        op = insn.operands[1]
        rotated = src_taint.copy()

        if op.shift.type != 0:
            shift_type = op.shift.type
            shift_val = op.shift.value

            if shift_type == ARM_SFT_ROR:
                shift_bytes = (shift_val // 8) % 4
                # rotated = rotated[-shift_bytes:] + rotated[:-shift_bytes]
                rotated = rotated[shift_bytes:] + rotated[:shift_bytes]

        # extract lowest byte
        selected = rotated[0]

        new_taint = Taint(sources=selected.sources.copy()) if selected else None

        # zero extend
        self.tainted_regs[dst] = [new_taint, None, None, None]

        taint_kw = {"dst_taint": self._fmt_taint([new_taint, None, None, None])} if new_taint else {}
        self._log("uxtb", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, **taint_kw)

    def handle_ldm(self, ql, insn):
        """load multiple registers from memory."""
        base_reg = insn.reg_name(insn.operands[0].reg)
        addr = get_reg_value(ql, base_reg)

        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands[1:]
        ]

        # ldmdb (decrement before): loads come from below the current base address
        if "db" in insn.mnemonic:
            addr -= 4 * len(reglist)

        for reg in reglist:
            byte_taints = []

            for i in range(4):
                t = self.tainted_mem.get(addr + i)

                byte_taints.append(Taint(sources=t.sources.copy()) if t else None)

            self.tainted_regs[reg] = byte_taints

            taint_kw = {"dst_taint": self._fmt_taint(byte_taints)} if any(byte_taints) else {}
            self._log("ldm", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=reg, src_addr=hex(addr), **taint_kw)

            addr += 4

            # pop register if there was no taint loaded into it
            if not any(t is not None for t in byte_taints):
                self.tainted_regs.pop(reg, None)

        if insn.writeback:
            self.tainted_regs.pop(base_reg, None)

    def handle_stm(self, ql, insn):
        """store multiple registers to memory."""
        base_reg = insn.reg_name(insn.operands[0].reg)
        base_addr = get_reg_value(ql, base_reg)

        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands[1:]
        ]

        # stmdb (decrement before): stores go below the current base address
        addr = base_addr - 4 * len(reglist) if "db" in insn.mnemonic else base_addr

        for reg in reglist:
            byte_taints = self.tainted_regs.get(reg)

            if byte_taints:
                for i in range(4):
                    t = byte_taints[i]

                    if t:
                        self.tainted_mem[addr + i] = Taint(sources=t.sources.copy())
                    else:
                        if addr + i in self.tainted_mem:
                            del self.tainted_mem[addr + i]

            else:
                for i in range(4):
                    if addr + i in self.tainted_mem:
                        del self.tainted_mem[addr + i]

            taint_kw = {"src_taint": self._fmt_taint(byte_taints)} if byte_taints and any(byte_taints) else {}
            self._log("stm", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      src=reg, dst_addr=hex(addr), **taint_kw)

            addr += 4

        if insn.writeback:
            self.tainted_regs.pop(base_reg, None)

    def handle_pop(self, ql, insn):
        """pop registers from stack (ldmia sp! equivalent)."""
        base_reg = "sp"
        addr = get_reg_value(ql, base_reg)

        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands
        ]

        for reg in reglist:
            byte_taints = []

            for i in range(4):
                t = self.tainted_mem.get(addr + i)

                byte_taints.append(Taint(sources=t.sources.copy()) if t else None)

            self.tainted_regs[reg] = byte_taints

            taint_kw = {"dst_taint": self._fmt_taint(byte_taints)} if any(byte_taints) else {}
            self._log("pop", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=reg, src_addr=hex(addr), **taint_kw)

            addr += 4

        # pop always has writeback - clear sp taint
        self.tainted_regs.pop(base_reg, None)

    def handle_push(self, ql, insn):
        """push registers to stack (stmdb sp! equivalent)."""
        base_reg = "sp"

        # push decrements sp before storing, so compute the final sp first
        reglist = [
            get_reg_name(ql, insn.reg_name(op.reg))
            for op in insn.operands
        ]

        # sp is decremented by 4 per register before the first store
        addr = get_reg_value(ql, base_reg) - (4 * len(reglist))

        for reg in reglist:
            byte_taints = self.tainted_regs.get(reg, [None, None, None, None])

            for i in range(4):
                t = byte_taints[i] if i < len(byte_taints) else None
                if t:
                    self.tainted_mem[addr + i] = Taint(sources=t.sources.copy())
                else:
                    # clear any existing taint at this address if reg is untainted
                    self.tainted_mem.pop(addr + i, None)

            taint_kw = {"src_taint": self._fmt_taint(byte_taints)} if any(byte_taints) else {}
            self._log("push", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      src=reg, dst_addr=hex(addr), **taint_kw)

            addr += 4

        # push always has writeback - clear sp taint
        self.tainted_regs.pop(base_reg, None)

    def handle_bfi(self, ql, insn):
        # bfi rd, rn, #lsb, #width
        dst = get_reg_name(ql, insn.reg_name(insn.operands[0].reg))
        src = get_reg_name(ql, insn.reg_name(insn.operands[1].reg))

        lsb   = insn.operands[2].imm
        width = insn.operands[3].imm

        # figure out which bytes of dst are being overwritten
        msb = lsb + width - 1          # e.g. lsb=16, width=8 -> msb=23
        dst_byte_lo = lsb // 8         # first dst byte touched  (e.g. 2)
        dst_byte_hi = msb // 8         # last  dst byte touched  (e.g. 2)

        # figure out which bytes of src are being read
        # bfi always reads from the bottom of rn, so src bytes 0..(width/8 - 1)
        src_byte_lo = 0
        src_byte_hi = (width - 1) // 8

        src_taints = self.tainted_regs.get(src, [None] * 4)
        dst_taints = list(self.tainted_regs.get(dst, [None] * 4))

        # for each destination byte being overwritten, pull taint from
        # the corresponding source byte (offset from the bottom of src)
        for dst_byte in range(dst_byte_lo, dst_byte_hi + 1):
            src_byte = src_byte_lo + (dst_byte - dst_byte_lo)

            if src_byte <= src_byte_hi:
                t = src_taints[src_byte]
                dst_taints[dst_byte] = Taint(sources=t.sources.copy()) if t else None
            else:
                dst_taints[dst_byte] = None

        self.tainted_regs[dst] = dst_taints

        taint_kw = {"dst_taint": self._fmt_taint(dst_taints)} if any(dst_taints) else {}
        self._log("bfi", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst, src=src, lsb=lsb, width=width, **taint_kw)

    def handle_branch(self, ql, insn):
        self._log("branch", insn.address, f"{insn.mnemonic} {insn.op_str}")

    def _flatten_taints(self, taint_lists):
        """
        flatten all byte taints from all operands into a single taint
        by repeatedly calling taint.merge. if any byte is tainted,
        all 4 result bytes carry the merged taint.
        """
        merged = None

        for byte_taints in taint_lists:
            for t in byte_taints:
                if t is None:
                    continue
                if merged is None:
                    merged = t
                else:
                    merged = merged.merge(t)

        if merged is None:
            return [None, None, None, None]

        return [merged] * 4


    def _get_op_taints(self, ql, op, insn):
        """
        resolve an operand to its byte taints.
        immediates and untainted registers return [none]*4.
        """
        from capstone.arm import ARM_OP_REG, ARM_OP_IMM
        if op.type == ARM_OP_REG:
            reg = get_reg_name(ql, insn.reg_name(op.reg))
            return self.tainted_regs.get(reg, [None, None, None, None])
        elif op.type == ARM_OP_IMM:
            # immediates are never tainted
            return [None, None, None, None]
        return [None, None, None, None]


    def handle_add(self, ql, insn):
        """
        add dst, src, op2
        add dst, op2       (dst == src implied)

        handles:
            add r8, sp, #20    -> untainted (sp not tracked)
            add r4, r4, #1     -> preserves r4 taint across all bytes
            add sp, #0x20      -> clears sp taint (writeback)
        """
        from capstone.arm import ARM_OP_REG, ARM_OP_IMM
        ops = insn.operands

        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        # resolve src and second operand depending on operand count
        if len(ops) == 2:
            # e.g. add r4, #1  or  add sp, #0x20
            src_reg = dst_reg
            src_taints = self.tainted_regs.get(src_reg, [None, None, None, None])
            op2_taints = self._get_op_taints(ql, ops[1], insn)
        else:
            # e.g. add r8, sp, #20
            src_reg = get_reg_name(ql, insn.reg_name(ops[1].reg))
            src_taints = self.tainted_regs.get(src_reg, [None, None, None, None])
            op2_taints = self._get_op_taints(ql, ops[2], insn)

        final_taints = self._flatten_taints([src_taints, op2_taints])

        if any(final_taints):
            self.tainted_regs[dst_reg] = final_taints
        else:
            # result is clean — remove any stale taint on dst
            self.tainted_regs.pop(dst_reg, None)

        # sp writeback always clears sp taint regardless of result
        if dst_reg == "sp":
            self.tainted_regs.pop("sp", None)
            return

        if any(final_taints):
            taint_kw = {"src_taint": self._fmt_taint(src_taints),
                        "op2_taint": self._fmt_taint(op2_taints),
                        "dst_taint": self._fmt_taint(final_taints)}
        else:
            taint_kw = {}
        self._log("add", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)


    def handle_sub(self, ql, insn):
        """
        sub dst, src, op2
        sub dst, op2       (dst == src implied)

        handles:
            sub lr, lr, #0x40  -> preserves lr taint across all bytes
            subs r3, #0x10     -> preserves r3 taint, updates flags
        """
        from capstone.arm import ARM_OP_REG, ARM_OP_IMM
        ops = insn.operands

        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg = dst_reg
            src_taints = self.tainted_regs.get(src_reg, [None, None, None, None])
            op2_taints = self._get_op_taints(ql, ops[1], insn)
        else:
            src_reg = get_reg_name(ql, insn.reg_name(ops[1].reg))
            src_taints = self.tainted_regs.get(src_reg, [None, None, None, None])
            op2_taints = self._get_op_taints(ql, ops[2],insn)

        final_taints = self._flatten_taints([src_taints, op2_taints])

        if any(final_taints):
            self.tainted_regs[dst_reg] = final_taints
        else:
            self.tainted_regs.pop(dst_reg, None)

        # sp writeback always clears sp taint
        if dst_reg == "sp":
            self.tainted_regs.pop("sp", None)
            return

        if any(final_taints):
            taint_kw = {"src_taint": self._fmt_taint(src_taints),
                        "op2_taint": self._fmt_taint(op2_taints),
                        "dst_taint": self._fmt_taint(final_taints)}
        else:
            taint_kw = {}
        self._log("sub", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

    def _apply_and_mask_to_taints(self, byte_taints, mask):
        """
        given a list of 4 byte-level taints and a 32-bit mask,
        zero out taint on bytes that are completely masked away.
        """
        result = []
        for i in range(4):
            byte_mask = (mask >> (i * 8)) & 0xff
            if byte_mask == 0:
                # this byte is completely zeroed — taint is gone
                result.append(None)
            else:
                # byte survives (fully or partially) — preserve taint
                result.append(byte_taints[i] if i < len(byte_taints) else None)
        return result


    def handle_and(self, ql, insn):
        """and dst, src, mask byte-level taint masking."""
        ops = insn.operands

        # recover dst and src register names
        # and can be 2-operand (dst==src) or 3-operand
        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg = dst_reg
            second_op = ops[1]
        else:
            src_reg = get_reg_name(ql, insn.reg_name(ops[1].reg))
            second_op = ops[2]

        src_taints = self.tainted_regs.get(src_reg, [None, None, None, None])

        if second_op.type == ARM_OP_IMM:
            mask = second_op.imm & 0xffffffff
            result_taints = self._apply_and_mask_to_taints(src_taints, mask)

        elif second_op.type == ARM_OP_REG:
            mask_reg = get_reg_name(ql, insn.reg_name(second_op.reg))
            mask_taints = self.tainted_regs.get(mask_reg, [None, None, None, None])

            # if either operand byte is tainted, result byte is tainted.
            # use src taint as primary, fall back to mask_reg taint.
            result_taints = []
            for i in range(4):
                st = src_taints[i] if i < len(src_taints) else None
                mt = mask_taints[i] if i < len(mask_taints) else None
                if st:
                    result_taints.append(Taint(sources=st.sources.copy()))
                elif mt:
                    result_taints.append(Taint(sources=mt.sources.copy()))
                else:
                    result_taints.append(None)
        else:
            # fallback: conservatively propagate src taint unchanged
            result_taints = src_taints

        self.tainted_regs[dst_reg] = result_taints

        if any(result_taints):
            taint_kw = {"src_taint": self._fmt_taint(src_taints), "dst_taint": self._fmt_taint(result_taints)}
        else:
            taint_kw = {}
        self._log("and", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

        if dst_reg in self.tainted_regs and not any(result_taints):
            # taint was fully masked away -> clean up
            self.tainted_regs.pop(dst_reg, None)


    def handle_bic(self, ql, insn):
        """bic dst, src, mask === and dst, src, ~mask."""
        ops = insn.operands

        dst_reg = get_reg_name(ql, insn.reg_name(ops[0].reg))

        if len(ops) == 2:
            src_reg = dst_reg
            second_op = ops[1]
        else:
            src_reg = get_reg_name(ql, insn.reg_name(ops[1].reg))
            second_op = ops[2]

        src_taints = self.tainted_regs.get(src_reg, [None, None, None, None])

        if second_op.type == ARM_OP_IMM:
            # bic inverts the mask before anding
            mask = (~second_op.imm) & 0xffffffff
            result_taints = self._apply_and_mask_to_taints(src_taints, mask)

        elif second_op.type == ARM_OP_REG:
            # taint is preserved conservatively if either operand is tainted
            mask_reg = get_reg_name(ql, insn.reg_name(second_op.reg))
            mask_taints = self.tainted_regs.get(mask_reg, [None, None, None, None])
            result_taints = []
            for i in range(4):
                st = src_taints[i] if i < len(src_taints) else None
                mt = mask_taints[i] if i < len(mask_taints) else None
                if st:
                    result_taints.append(Taint(sources=st.sources.copy()))
                elif mt:
                    result_taints.append(Taint(sources=mt.sources.copy()))
                else:
                    result_taints.append(None)
        else:
            result_taints = src_taints

        self.tainted_regs[dst_reg] = result_taints

        if any(result_taints):
            taint_kw = {"src_taint": self._fmt_taint(src_taints), "dst_taint": self._fmt_taint(result_taints)}
        else:
            taint_kw = {}
        self._log("bic", insn.address, f"{insn.mnemonic} {insn.op_str}",
                  dst=dst_reg, src=src_reg, **taint_kw)

        if dst_reg in self.tainted_regs and not any(result_taints):
            self.tainted_regs.pop(dst_reg, None)
