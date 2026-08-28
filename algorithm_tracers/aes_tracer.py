from capstone.arm import *
from capstone import CS_AC_READ, CS_AC_WRITE
from core.arm_tracer import ARMTracer

from config import *
from core.taint import *
from core.utils import *

MAIN_ADDR = 0x80001ac
LOOP_ADDR = 0x80002f4
AES_ENCRYPT_IN_ADDR = 0x08000a08
AES_ENCRYPT_OUT_ADDR = 0x080011b8
AES_KEYSCHEDULE_IN_ADDR = 0x08000720
AES_KEYSCHEDULE_OUT_ADDR = 0x08000a04
AES_TE0_START = 0x8000320
AES_TE0_SIZE = 0x400
AES_TE0_END = AES_TE0_START + AES_TE0_SIZE

class AESTracer(ARMTracer):
    """
    aes-specific tracer that inherits generic arm tracing capabilities.
    """

    def __init__(self, verbose=True):
        super().__init__(verbose=verbose)

        # aes-specific variables
        self.pt = None
        self.pt_location = None
        self.ct_location = None

        # initial key
        self.key = None
        self.key_location = None

        # round keys
        self.rk = []
        self.rk_location = None

    def log_variables_and_locations(self, path="logs/aes_variables.log"):
        with open(path, "w") as f:
            f.write(f"Key @ {hex(self.key_location)}\n")
            f.write(f"Round keys @ {hex(self.rk_location)}\n")
            f.write(f"Input @ {hex(self.pt_location)}\n")
            f.write(f"Output @ {hex(self.ct_location)}\n")

    def initialize_taints(self, ql):
        """
        initialize aes-specific taint sources.
        called when aes functions are entered.
        """
        # add taints for round keys
        for i in range(11):
            self.mark_memory_tainted(self.rk_location + i*16, 16, f"rk_{i}")

        # add taints for key
        self.mark_memory_tainted(self.key_location, 16, "key")

        # add taints for plaintext
        self.mark_memory_tainted(self.pt_location, 16, "pt")

    def setup_hooks(self, ql):
        """
        set up aes-specific hooks.
        """
        ql.hook_address(self.main_hook, MAIN_ADDR)
        ql.hook_address(self.aes_keyschedule_in_hook, AES_KEYSCHEDULE_IN_ADDR)
        ql.hook_address(self.aes_keyschedule_out_hook, AES_KEYSCHEDULE_OUT_ADDR)
        ql.hook_address(self.aes_encrypt_hook, AES_ENCRYPT_IN_ADDR)


    def main_hook(self, ql):
        print("\n=== MAIN ENTRY ===")
        print_regs(ql)

    def aes_keyschedule_in_hook(self, ql):
        print("\n=== AES KEYSCHEDULE ENTRY ===")

        # from source: aes_128_keyschedule(key, rk+16);
        self.key_location = ql.arch.regs.r0
        self.rk_location = ql.arch.regs.r1 - 16

        self.key = ql.mem.read(self.key_location, 16)
        data = ql.mem.read(self.rk_location + 16, 16 * 10)
        self.rk = [data[i:i+16] for i in range(0, len(data), 16)]

        # print initial key and round keys
        print(f"R0 | key@{hex(self.key_location)} = ")
        print(' '.join('{:02x}'.format(x) for x in self.key))
        print(f"\nR1 | round keys@{hex(self.rk_location)} = ", end='')
        byte_count = 0
        for round_key in self.rk:
            for byte_val in round_key:
                if byte_count % 16 == 0:
                    print(f"\n[{byte_count // 16 + 1}]:  ", end='')
                byte_count += 1
                print('{:02x} '.format(byte_val), end='')
        print("\n")

        print_regs(ql)
    
    def aes_keyschedule_out_hook(self, ql):
        print("\n=== AES KEYSCHEDULE EXIT ===")
        self.key = ql.mem.read(self.key_location, 16)
        data = ql.mem.read(self.rk_location, 16 * 11)
        self.rk = [data[i:i+16] for i in range(0, len(data), 16)]

        # print calculated round keys and key
        print(f"R0 | key@{hex(self.key_location)} = ")
        print(' '.join('{:02x}'.format(x) for x in self.key))
        print(f"\nR1 | round keys@{hex(self.rk_location)} = ", end='')
        byte_count = 0
        for round_key in self.rk:
            for byte_val in round_key:
                if byte_count % 16 == 0:
                    print(f"\n[{byte_count // 16 + 1}]:  ", end='')
                byte_count += 1
                print('{:02x} '.format(byte_val), end='')
        print("\n")

    # source c code: aes_128_encrypt(rk, in, out);
    def aes_encrypt_hook(self, ql):

        # aes_128_encrypt(rk, in, out);
        self.pt_location = ql.arch.regs.r1
        self.ct_location = ql.arch.regs.r2

        print("\n=== AES ENCRYPT ENTRY ===")
        print(f"RK  @ {hex(ql.arch.regs.r0)}")
        print(f"PT  @ {hex(ql.arch.regs.r1)}")
        print(f"OUT @ {hex(ql.arch.regs.r2)}")

        self.pt = ql.mem.read(self.pt_location, 16)
        print("PT =", self.pt.hex())

        # initialize roundkey and plaintext taints for aes encryption
        # now that we have the memory locations
        # and start tracing from the aes encrypt function entry
        self.log_variables_and_locations()
        self.initialize_taints(ql)
        self.setup_tracing(ql, AES_ENCRYPT_IN_ADDR, AES_ENCRYPT_OUT_ADDR)


    # override ldr handler to track t-table lookups and propagate taints accordingly
    def handle_ldr(self, ql, insn):
        print(f"Overriding LDR at {hex(insn.address)}: {insn.mnemonic} {insn.op_str}")
        
        dst = insn.operands[0]
        src = insn.operands[1]

        dst_reg = get_reg_name(ql, insn.reg_name(dst.reg))
        addr = compute_mem_addr(ql, insn, src.mem, src)

        # check if the instruction is loading from the aes t-table region
        table_lookup = True if AES_TE0_START <= addr < AES_TE0_END else False

        # if so, pass on the index taint to the output
        index_taint = None
        if table_lookup and src.mem.index != 0:
            index_reg = get_reg_name(ql, insn.reg_name(src.mem.index))
            index_byte_taints = self.tainted_regs.get(index_reg)
            if index_byte_taints:
                merged_sources = {s for t in index_byte_taints if t for s in t.sources}
                if merged_sources:
                    index_taint = Taint(sources=merged_sources)

        # load byte taints from memory
        byte_taints = []
        for i in range(4):
            t = self.tainted_mem.get(addr + i)
            if t:
                byte_taints.append(Taint(sources=t.sources.copy()))
            elif index_taint:
                byte_taints.append(Taint(sources=index_taint.sources.copy()))
            else:
                byte_taints.append(None)

        any_taint = any(t is not None for t in byte_taints)

        if any_taint:
            self.tainted_regs[dst_reg] = byte_taints
            self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=dst_reg, src_addr=hex(addr),
                      dst_taint=self._fmt_taint(byte_taints),
                      via_index=index_taint is not None and not any(
                          self.tainted_mem.get(addr + i) for i in range(4)
                      ))
        else:
            self.tainted_regs.pop(dst_reg, None)
            self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=dst_reg, src_addr=hex(addr))
