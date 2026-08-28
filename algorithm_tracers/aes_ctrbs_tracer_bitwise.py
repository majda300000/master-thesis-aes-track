from core.arm_tracer import ARMTracer
from core.arm_tracer_bitwise import ARMTracerBitwise, REG_BITS
from config import *
from core.taint import Taint
from core.utils import *


AES_CTRBS_ENCRYPT_IN_ADDR = 0x08001428
AES_CTRBS_ENCRYPT_OUT_ADDR = 0x0800424e
#aes_ctrbs_encrypt_out_addr=0x08001474
AES_CTRBS_KEYSCHEDULE_IN_ADDR = 0x080006b0
AES_CTRBS_KEYSCHEDULE_BITSLICE_IN_ADDR = 0x08000960
AES_CTRBS_KEYSCHEDULE_OUT_ADDR = 0x08001418
#aes_ctrbs_keyschedule_out_addr = 0x08000a74

#    aes_128_keyschedule(key, p.rk);
#    aes_128_encrypt_ctr(&p, in, out, len);

# typedef struct param {
#     uint32_t ctr;
#     uint8_t nonce[12];
#     uint8_t rk[2*11*16];
# } param;

#ctr_offset = 0
CTR_OFFSET = 12
#nonce_offset = 4
NONCE_OFFSET = 0
RK_OFFSET = 16


class AESCTRBSTracerBitwise(ARMTracerBitwise):

    def __init__(self, verbose=True):
        super().__init__(verbose=verbose)

        # algorithm-specific variables
        self.param_location = None
        self.ctr_location = None
        self.nonce_location = None
        self.rk_location = None
        self.key_location = None
        self.pt_location = None

        self.ct_location = None

        self.key = None
        self.rk = []

        self.length = None


    def initialize_taints(self, ql):
        if self.ctr_location:
            self.mark_memory_tainted(self.ctr_location, 4, "ctr")
        if self.nonce_location:
            self.mark_memory_tainted(self.nonce_location, 12, "n") # nonce
        if self.pt_location:
            self.mark_memory_tainted(self.pt_location, self.length, "pt")
        
    def log_variables_and_locations(self, path = "logs/aes_ctrbs_variables.log"):
        with open(path, "w") as f:
            f.write(f"Param struct @ {hex(self.param_location)}\n")
            f.write(f"Input @ {hex(self.pt_location)}\n")
            f.write(f"Output @ {hex(self.ct_location)}\n")
            f.write(f"Length = {self.length}\n")

    def handle_eor(self, ql, insn):
        """
        override with symmetric difference semantics.

        the bitsliced key schedule uses only xor and and (swapmove), which is
        a purely linear operation over gf(2). symmetric difference correctly
        models xor cancellation (s △ s = ∅, just as x ^ x = 0) for this case,
        giving exact single-source labels after the bitslice permutation.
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
                sym = t1.sources.symmetric_difference(t2.sources)
                result.append(Taint(sources=sym) if sym else None)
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

    def setup_hooks(self, ql):
        ql.hook_address(self.aes_ctrbs_keyschedule_hook_in, AES_CTRBS_KEYSCHEDULE_IN_ADDR)
                
        ql.hook_address(self.aes_ctrbs_keyschedule_bitslice_hook_in, AES_CTRBS_KEYSCHEDULE_BITSLICE_IN_ADDR)
        ql.hook_address(self.aes_ctrbs_keyschedule_hook_out, AES_CTRBS_KEYSCHEDULE_OUT_ADDR)
        ql.hook_address(self.aes_ctrbs_encrypt_hook_in, AES_CTRBS_ENCRYPT_IN_ADDR)

    def aes_ctrbs_keyschedule_hook_in(self, ql):
        print("\n=== AES CTR BS KEYSCHEDULE ENTRY ===")

        self.key_location = ql.arch.regs.r0
        self.rk_location  = ql.arch.regs.r1   # r1 = p.rk (no offset, unlike standard aes)

        # mark key location as tainted because the function uses this location to calculate bitsliced rk_0
        self.mark_memory_tainted(self.key_location, 16, "rk_0")

        print(f"Key @ {hex(self.key_location)}")
        print(f"Round keys @ {hex(self.rk_location)}")

    def aes_ctrbs_keyschedule_bitslice_hook_in(self, ql): 
        print("\n=== AES CTR BS KEYSCHEDULE BITSLICE ENTRY ===")
        # this hook is hit after the keyschedule function expanded the round keys
        # and is now going to bitslice them. the round keys are still in their original (non-bitsliced) format in memory at this point
        # and we want to log them. they are located on the stack
        print_regs(ql)

        # the last values on the stack are expanded round keys 
        # pushed to the stack in reverse order
        # we can mark them as tainted bere before the bitslicing
        # so we get an accurate taint map of the keys even after bitslicing
        stack_rk_location = ql.arch.regs.sp
        for i in range(1, 10):
            base = stack_rk_location + (i-1) * 16
            for byte_off in range(16):
                addr = base + byte_off
                mem_bits = self._get_mem_bits(addr)
                for bit in range(8):
                    mem_bits[bit] = Taint(sources={f"rk_{11 - 1 - i}{{{byte_off * 8 + bit}}}"})
                self._set_mem_bits(addr, mem_bits)

        
        # r4-r7 contain the last round key, mark them as tainted
        self.mark_register_tainted('r4', "rk_10", start=0)
        self.mark_register_tainted('r5', "rk_10", start=32)
        self.mark_register_tainted('r6', "rk_10", start=64)
        self.mark_register_tainted('r7', "rk_10", start=96)

        log_system_taint_state_simple(ql, self.tainted_mem, self.tainted_regs, log_path="logs/aes_ctrbs_keyschedule_bitslice_before_bitslice_taint.log", reg_formatter=format_reg_taint_bitwise, mem_formatter=format_mem_taint_bitwise, include_mem=True)
        print("\n Marked pre-bitslice round keys as tainted based on their original bytewise format. Now letting the bitslicing happen and will check the taint after bitslicing in the next hook...\n")
        
        # trace the bit taints of round key through the bitslicing process
        self.setup_tracing(ql, AES_CTRBS_KEYSCHEDULE_BITSLICE_IN_ADDR, AES_CTRBS_KEYSCHEDULE_OUT_ADDR)


    def aes_ctrbs_keyschedule_hook_out(self, ql):
        print("\n=== AES CTR BS KEYSCHEDULE EXIT ===")
        # print calculated round keys and key
        self.key = ql.mem.read(self.key_location, 16)
        data = ql.mem.read(self.rk_location, 32 * 11)
        self.rk = [data[i:i+16] for i in range(0, len(data), 16)]

        print(f"key @ {hex(self.key_location)} = ")
        print(' '.join('{:02x}'.format(x) for x in self.key))
        print(f"\nround keys @ {hex(self.rk_location)} = ", end='')
        byte_count = 0
        for round_key in self.rk:
            for byte_val in round_key:
                if byte_count % 16 == 0:
                    print(f"\n[{byte_count // 16 + 1}]:  ", end='')
                byte_count += 1
                print('{:02x} '.format(byte_val), end='')
        print("\n")
        log_system_taint_state_simple(ql, self.tainted_mem, self.tainted_regs, log_path="logs/aes_ctrbs_keyschedule_bitslice_after_bitslice_taint.log", reg_formatter=format_reg_taint_bitwise, mem_formatter=format_mem_taint_bitwise, include_mem=True)

    
    def aes_ctrbs_encrypt_hook_in(self, ql):
        print("\n=== AES CTR BS ENCRYPT ENTRY ===")

        # extract parameters from registers (example)
        self.param_location = ql.arch.regs.r0
        self.ctr_location = self.param_location + CTR_OFFSET
        self.nonce_location = self.param_location + NONCE_OFFSET
        self.rk_location = self.param_location + RK_OFFSET

        self.pt_location = ql.arch.regs.r1
        self.ct_location = ql.arch.regs.r2
        self.length = ql.arch.regs.r3

        print(f"Param struct @ {hex(self.param_location)}")
        print(f"Input @ {hex(self.pt_location)}")
        print(f"Output @ {hex(self.ct_location)}")
        print(f"Length = {self.length}")

        #print out param struct contents
        ctr = ql.mem.read(self.ctr_location, 4)
        nonce = ql.mem.read(self.nonce_location, 12)
        print(f"CTR @ {hex(self.ctr_location)} = {ctr.hex()}")
        print(f"Nonce @ {hex(self.nonce_location)} = {nonce.hex()}")
        print(f"Round keys @ {hex(self.rk_location)} = ", end='')
        byte_count = 0
        for round_key in self.rk:
            for byte_val in round_key:
                if byte_count % 16 == 0:
                    print(f"\n[{byte_count // 16 + 1}]:  ", end='')
                byte_count += 1
                print('{:02x} '.format(byte_val), end='')
        print("\n")

        self.log_variables_and_locations()
        self.initialize_taints(ql)
        self.setup_tracing(ql, AES_CTRBS_ENCRYPT_IN_ADDR, AES_CTRBS_ENCRYPT_OUT_ADDR)
