import json
from pathlib import Path

from capstone import *
from capstone.arm import *
from config import *

def print_regs(ql):
    regs = ql.arch.regs
    print(
        f"R0={hex(regs.r0)} "
        f"R1={hex(regs.r1)} \n"
        f"R2={hex(regs.r2)} "
        f"R3={hex(regs.r3)} \n"
        f"R4={hex(regs.r4)} "
        f"R5={hex(regs.r5)}"
    )

    print(
        f"R6={hex(regs.r6)} "
        f"R7={hex(regs.r7)} \n"
        f"R8={hex(regs.r8)} "
        f"R9={hex(regs.r9)} \n"
        f"R10={hex(regs.r10)} "
        f"R11={hex(regs.r11)}"
    )

    print(
        f"R12={hex(regs.r12)} "
        f"SP={hex(regs.sp)} "
        f"LR={hex(regs.lr)} "
        f"PC={hex(regs.pc)}"
    )

# ── internal mem formatters ───────────────────────────────────────────────────

def format_mem_taint_bitwise(taint_list):
    """format an 8-element bit-taint list (bitwise memory entry)."""
    parts = []
    for i, t in enumerate(taint_list):
        if t:
            parts.append(f"b{i}:{','.join(sorted(t.sources))}")
    return " | ".join(parts) if parts else "untainted"

def format_mem_taint_bytewise(taint):
    """format a single taint object (bytewise memory entry)."""
    return json.dumps(taint.to_dict())



def format_reg_taint(taint_list):
    if not taint_list:
        return "untainted"

    result = []
    for i, t in enumerate(taint_list):
        if t:
            result.append(f"B{i}:{','.join(sorted(t.sources))}")
        else:
            result.append(f"B{i}:_")

    return " | ".join(result)

def format_reg_taint_bitwise(taint_list):
    """format a 32-element bit-taint list for logging."""
    if not taint_list or not any(t is not None for t in taint_list):
        return "untainted"

    # compress into tainted bit ranges for readability
    # e.g. "bits[0-7]:input | bits[16-23]:key"
    segments = []
    i = 0
    while i < len(taint_list):
        t = taint_list[i]
        if t is None:
            i += 1
            continue
        # find the run of contiguous bits with the same sources
        j = i
        while j < len(taint_list) and taint_list[j] is not None and taint_list[j].sources == t.sources:
            j += 1
        label = ','.join(sorted(t.sources))
        if j - i == 1:
            segments.append(f"b{i}:{label}")
        else:
            segments.append(f"b[{i}-{j-1}]:{label}")
        i = j

    return " | ".join(segments) if segments else "untainted"

def clear_log_files(log_dir="logs"):
    for log_file in Path(log_dir).glob("*.log"):
        log_file.write_text("")

def mark_taint_bytewise(tainted_mem, address, num_bytes, name):
    """
    mark a range of bytes in memory as tainted.

    args:
        tainted_mem: dictionary mapping memory addresses to taint objects
        address: starting memory address
        num_bytes: number of consecutive bytes to mark as tainted
        name: name/source identifier for the taint (e.g., "pt[0]", "key[5]")
    """
    from core.taint import Taint
    
    for i in range(num_bytes):
        tainted_mem[address + i] = Taint(sources={f"{name}[{i}]"})


def exit_and_log(tainted_mem, tainted_regs,
                 path="logs/exit_taint_state.log",
                 reg_formatter=None,
                 mem_formatter=None):
    """
    write final register and memory taint state to file.
    events are logged continuously during execution via _log_event / _log.
    pass format_reg_taint for bytewise or format_reg_taint_bitwise for bitwise.
    """
    if reg_formatter is None:
        reg_formatter = format_reg_taint

    if mem_formatter is None:
        mem_formatter = format_mem_taint_bytewise

    with open(path, "w") as f:
        f.write("=== AES Taint Trace Log ===\n\n")

        print(f"\nWriting register taint state to {path}...")
        f.write("=== Tainted Registers (final state) ===\n")
        for reg, taint_list in tainted_regs.items():
            f.write(f"  {reg}: {reg_formatter(taint_list)}\n")
        f.write("\n")

        print(f"Writing memory taint state to {path}...")
        f.write("=== Tainted Memory (final state) ===\n")
        for addr, taint in sorted(tainted_mem.items()):
            f.write(f"  {hex(addr)}: {mem_formatter(taint)}\n")

        print("\nDone.")


def log_system_taint_state(ql, insn, tainted_mem, tainted_regs,
                           log_path="logs/taint_state_per_instruction.log",
                           reg_formatter=None, mem_formatter=None, include_mem = False):
    """
    granularity-agnostic per-instruction logger.
    """
    if reg_formatter is None:
        reg_formatter = format_reg_taint  # default: bytewise

    if mem_formatter is None:
        mem_formatter = format_mem_taint_bytewise

    tainted_regs_formatted = {
        reg: reg_formatter(taint_list)
        for reg, taint_list in tainted_regs.items()
    }

    if include_mem:
        mem_formatted = {
            hex(addr): mem_formatter(taint)
            for addr, taint in sorted(tainted_mem.items())
        }
    else:
        mem_formatted = "omitted"

    log_entry = {
        "address": hex(insn.address),
        "instruction": {
            "mnemonic": insn.mnemonic,
            "operands": insn.op_str
        },
        "tainted_registers": tainted_regs_formatted,
        "tainted_memory": mem_formatted
    }

    with open(log_path, "a") as f:
        f.write(json.dumps(log_entry) + "\n")

def log_system_taint_state_simple(ql, tainted_mem, tainted_regs,
                                log_path="logs/taint_state_per_instruction_simple.log",
                                reg_formatter=None, mem_formatter=None, include_mem = False):
    """
    granularity-agnostic per-instruction logger.
    """
    if reg_formatter is None:
        reg_formatter = format_reg_taint  # default: bytewise

    if mem_formatter is None:
        mem_formatter = format_mem_taint_bytewise

    tainted_regs_formatted = {
        reg: {
            "taint": reg_formatter(taint_list),
            "value": hex(get_reg_value(ql, reg))
        }
        for reg, taint_list in tainted_regs.items()
    }

    if include_mem:
        mem_formatted = {
            hex(addr): {
                "taint": mem_formatter(taint),
                "value": hex(ql.mem.read(addr, 1)[0])
            }
            for addr, taint in sorted(tainted_mem.items())
        }
    else:
        mem_formatted = "omitted"

    log_entry = {
        "tainted_registers": tainted_regs_formatted,
        "tainted_memory": mem_formatted
    }

    with open(log_path, "a") as f:
        f.write(json.dumps(log_entry, indent=2) + "\n")

def get_reg_name(ql, reg_name):
    aliases = {
        "ip": "r12",
        "fp": "r11",
        "sl": "r10",
        "sb": "r9",
        "lr": "lr",
        "pc": "pc",
        "sp": "sp"
    }

    reg_name = aliases.get(reg_name, reg_name)
    return reg_name

def get_reg_value(ql, reg_name):

    reg_name = get_reg_name(ql, reg_name)
    return getattr(ql.arch.regs, reg_name)

def compute_mem_addr(ql, insn, mem_op, operand):
    base = 0
    index = 0

    if mem_op.base != 0:
        base_reg = insn.reg_name(mem_op.base)
        base = get_reg_value(ql, base_reg)

    if mem_op.index != 0:
        index_reg = insn.reg_name(mem_op.index)
        index = get_reg_value(ql, index_reg)

        if operand.shift.type != 0:
            index <<= operand.shift.value

    return base + index + mem_op.disp


def print_insn_detail(insn):
    # print address, mnemonic and operands
    print("0x%x:\t%s\t%s" % (insn.address, insn.mnemonic, insn.op_str))

    # "data" instruction generated by skipdata option has no detail
    if insn.id == 0:
        return

    if len(insn.operands) > 0:
        print("\top_count: %u" % len(insn.operands))
        c = 0
        for i in insn.operands:
            if i.type == ARM_OP_REG:
                print("\t\toperands[%u].type: REG = %s" % (c, insn.reg_name(i.reg)))
            # if i.type == arm_op_imm:
            #     print("\t\toperands[%u].type: imm = 0x%s" % (c, to_x_32(i.imm)))
            if i.type == ARM_OP_PIMM:
                print("\t\toperands[%u].type: P-IMM = %u" % (c, i.imm))
            if i.type == ARM_OP_CIMM:
                print("\t\toperands[%u].type: C-IMM = %u" % (c, i.imm))
            if i.type == ARM_OP_FP:
                print("\t\toperands[%u].type: FP = %f" % (c, i.fp))
            if i.type == ARM_OP_SYSREG:
                print("\t\toperands[%u].type: SYSREG = %u" % (c, i.reg))
            if i.type == ARM_OP_SETEND:
                if i.setend == ARM_SETEND_BE:
                    print("\t\toperands[%u].type: SETEND = be" % c)
                else:
                    print("\t\toperands[%u].type: SETEND = le" % c)
            if i.type == ARM_OP_MEM:
                print("\t\toperands[%u].type: MEM" % c)
                if i.mem.base != 0:
                    print("\t\t\toperands[%u].mem.base: REG = %s" \
                        % (c, insn.reg_name(i.mem.base)))
                if i.mem.index != 0:
                    print("\t\t\toperands[%u].mem.index: REG = %s" \
                        % (c, insn.reg_name(i.mem.index)))
                if i.mem.scale != 1:
                    print("\t\t\toperands[%u].mem.scale: %u" \
                        % (c, i.mem.scale))
                if i.mem.disp != 0:
                    print("\t\t\toperands[%u].mem.disp: 0x%s" \
                        % (c, to_x_32(i.mem.disp)))
                if i.mem.lshift != 0:
                    print("\t\t\toperands[%u].mem.lshift: 0x%s" \
                        % (c, to_x_32(i.mem.lshift)))

            if i.neon_lane != -1:
                print("\t\toperands[%u].neon_lane = %u" % (c, i.neon_lane))

            if i.access == CS_AC_READ:
                print("\t\toperands[%u].access: READ\n" % (c))
            elif i.access == CS_AC_WRITE:
                print("\t\toperands[%u].access: WRITE\n" % (c))
            elif i.access == CS_AC_READ | CS_AC_WRITE:
                print("\t\toperands[%u].access: READ | WRITE\n" % (c))

            if i.shift.type != ARM_SFT_INVALID and i.shift.value:
                print("\t\t\tShift: %u = %u" \
                    % (i.shift.type, i.shift.value))
            if i.vector_index != -1:
                print("\t\t\toperands[%u].vector_index = %u" %(c, i.vector_index))
            if i.subtracted:
                print("\t\t\toperands[%u].subtracted = True" %c)

            c += 1

    if insn.update_flags:
        print("\tUpdate-flags: True")
    if insn.writeback:
        print("\tWrite-back: True")
    if not insn.cc in [ARM_CC_AL, ARM_CC_INVALID]:
        print("\tCode condition: %u" % insn.cc)
    if insn.cps_mode:
        print("\tCPSI-mode: %u" %(insn.cps_mode))
    if insn.cps_flag:
        print("\tCPSI-flag: %u" %(insn.cps_flag))
    if insn.vector_data:
        print("\tVector-data: %u" %(insn.vector_data))
    if insn.vector_size:
        print("\tVector-size: %u" %(insn.vector_size))
    if insn.usermode:
        print("\tUser-mode: True")
    if insn.mem_barrier:
        print("\tMemory-barrier: %u" %(insn.mem_barrier))

    (regs_read, regs_write) = insn.regs_access()

    if len(regs_read) > 0:
        print("\tRegisters read:", end="")
        for r in regs_read:
            print(" %s" %(insn.reg_name(r)), end="")
        print("")

    if len(regs_write) > 0:
        print("\tRegisters modified:", end="")
        for r in regs_write:
            print(" %s" %(insn.reg_name(r)), end="")
        print("")
