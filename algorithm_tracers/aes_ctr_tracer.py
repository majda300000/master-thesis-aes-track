from core.arm_tracer import ARMTracer
from config import *
from core.taint import Taint
from core.utils import *


AES_CTR_ENCRYPT_IN_ADDR = 0x08000958
AES_CTR_ENCRYPT_OUT_ADDR = 0x080011a6
AES_CTR_KEYSCHEDULE_IN_ADDR = 0x08000670
AES_CTR_KEYSCHEDULE_OUT_ADDR = 0x08000954

AES_CTR_TE0_START = 0x08000270
AES_CTR_TE0_SIZE = 0x400
AES_CTR_TE0_END = AES_CTR_TE0_START + AES_CTR_TE0_SIZE

#    aes_128_keyschedule(key, p.rk+16);
#    aes_128_encrypt_ctr(&p, in, out, len);

# typedef struct param {
#     uint32_t ctr;
#     uint8_t nonce[12];
#     uint8_t rk[11*16];
# } param;

CTR_OFFSET = 0
NONCE_OFFSET = 4
RK_OFFSET = 16


class AESCTRTracer(ARMTracer):

    def __init__(self, verbose=True):
        super().__init__(verbose)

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
        if self.pt_location:
            self.mark_memory_tainted(self.pt_location, self.length, "pt")
        if self.key_location:
            self.mark_memory_tainted(self.key_location, 16, "key")
        for i in range(11):
            self.mark_memory_tainted(self.rk_location + i*16, 16, f"rk_{i}")
        if self.ctr_location:
            self.mark_memory_tainted(self.ctr_location, 4, "ctr")
        if self.nonce_location:
            self.mark_memory_tainted(self.nonce_location, 12, "n") # nonce
        
    def log_variables_and_locations(self, path = "logs/aes_ctr_variables.log"):
        with open(path, "w") as f:
            f.write(f"Param struct @ {hex(self.param_location)}\n")
            f.write(f"Input @ {hex(self.pt_location)}\n")
            f.write(f"Output @ {hex(self.ct_location)}\n")
            f.write(f"Length = {self.length}\n")

    def setup_hooks(self, ql):
        ql.hook_address(self.aes_ctr_keyschedule_hook_in, AES_CTR_KEYSCHEDULE_IN_ADDR)
        ql.hook_address(self.aes_ctr_keyschedule_hook_out, AES_CTR_KEYSCHEDULE_OUT_ADDR)
        ql.hook_address(self.aes_ctr_encrypt_hook_in, AES_CTR_ENCRYPT_IN_ADDR)

    def aes_ctr_keyschedule_hook_in(self, ql):
        print("\n=== AES CTR KEYSCHEDULE ENTRY ===")

        self.key_location = ql.arch.regs.r0
        self.rk_location = ql.arch.regs.r1 - 16
        print(f"Key @ {hex(self.key_location)}")
        print(f"Round keys @ {hex(self.rk_location)}")

    def aes_ctr_keyschedule_hook_out(self, ql):
        print("\n=== AES CTR KEYSCHEDULE EXIT ===")
        # print calculated round keys and key
        self.key = ql.mem.read(self.key_location, 16)
        data = ql.mem.read(self.rk_location, 16 * 11)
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
    
    def aes_ctr_encrypt_hook_in(self, ql):
        print("\n=== AES CTR ENCRYPT ENTRY ===")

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
        self.setup_tracing(ql, AES_CTR_ENCRYPT_IN_ADDR, AES_CTR_ENCRYPT_OUT_ADDR)


    #override ldr handler to track t-table lookups and propagate taints accordingly
    def handle_ldr(self, ql, insn):
        #print(f"overriding ldr at {hex(insn.address)}: {insn.mnemonic} {insn.op_str}")
        
        dst = insn.operands[0]
        src = insn.operands[1]

        dst_reg = get_reg_name(ql, insn.reg_name(dst.reg))
        addr = compute_mem_addr(ql, insn, src.mem, src)


        # check if the instruction is loading from the aes t-table region
        table_lookup = True if AES_CTR_TE0_START <= addr < AES_CTR_TE0_END else False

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

            self._log_event({
                "pc": hex(insn.address),
                "type": "ldr",
                "instruction": f"{insn.mnemonic} {insn.op_str}",
                "dst": dst_reg,
                "src_addr": hex(addr),
                "dst_taint": self._fmt_taint(byte_taints),
                "via_index": index_taint is not None and not any(
                    self.tainted_mem.get(addr + i) for i in range(4)
                )
            })
        else:
            self.tainted_regs.pop(dst_reg, None)
            self._log("ldr", insn.address, f"{insn.mnemonic} {insn.op_str}",
                      dst=dst_reg, src_addr=hex(addr))

