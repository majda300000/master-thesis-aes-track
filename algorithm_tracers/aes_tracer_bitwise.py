from core.arm_tracer_bitwise import ARMTracerBitwise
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

class AESTracerBitwise(ARMTracerBitwise):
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


    # bitwise implementation override
    def handle_ldr(self, ql, insn):
        dst = insn.operands[0]
        src = insn.operands[1]

        dst_reg = get_reg_name(ql, insn.reg_name(dst.reg))
        addr    = compute_mem_addr(ql, insn, src.mem, src)

        # check if loading from aes t-table region
        table_lookup = AES_TE0_START <= addr < AES_TE0_END

        # resolve index taint — collapse all 32 index bits into one merged taint
        index_taint = None
        if table_lookup and src.mem.index != 0:
            index_reg  = get_reg_name(ql, insn.reg_name(src.mem.index))
            index_bits = self.tainted_regs.get(index_reg)
            if index_bits:
                merged = None
                for t in index_bits:
                    if t is None:
                        continue
                    merged = t if merged is None else merged.merge(t)
                if merged:
                    index_taint = Taint(sources=merged.sources.copy())

        # load bit taints from memory, falling back to index taint for t-table lookups.
        # the t-table output is a function of all 32 bits of the loaded word,
        # so if the index was tainted every output bit inherits the index taint.
        bits = []
        any_mem_taint = False

        for byte_idx in range(4):
            mem_bits = self.tainted_mem.get(addr + byte_idx)  # 8-element list or none
            for bit_idx in range(8):
                if mem_bits and mem_bits[bit_idx] is not None:
                    bits.append(Taint(sources=mem_bits[bit_idx].sources.copy()))
                    any_mem_taint = True
                elif index_taint:
                    bits.append(Taint(sources=index_taint.sources.copy()))
                else:
                    bits.append(None)

        if any(b is not None for b in bits):
            self._set_reg_bits(dst_reg, bits)

            sources = self._collect_sources(bits)
            self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=dst_reg, src_addr=hex(addr), sources=list(sources),
                      via_index=index_taint is not None and not any_mem_taint)
        else:
            self.tainted_regs.pop(dst_reg, None)
            self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=dst_reg, src_addr=hex(addr))
