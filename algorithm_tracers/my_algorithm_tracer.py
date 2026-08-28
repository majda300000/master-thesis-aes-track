from core.arm_tracer import ARMTracer
from config import *
from core.utils import *

class MyAlgorithmTracer(ARMTracer):
    """
    example tracer for a custom algorithm.
    replace with your specific algorithm's logic.
    """

    def __init__(self):
        super().__init__()

        # algorithm-specific variables
        self.input_data = None
        self.input_location = None
        self.output_location = None
        self.secret_key = None
        self.key_location = None

    def log_variables_and_locations(self, path="logs/my_algorithm_variables.log"):
        with open(path, "w") as f:
            f.write(f"Input @ {hex(self.input_location)}\n")
            f.write(f"Key @ {hex(self.key_location)}\n")
            f.write(f"Output @ {hex(self.output_location)}\n")

    def initialize_taints(self, ql):
        """
        initialize taint sources for your algorithm.
        """
        # example: mark input data and secret key as tainted
        if self.input_location:
            self.mark_memory_tainted(self.input_location, 32, "input")
        if self.key_location:
            self.mark_memory_tainted(self.key_location, 16, "key")

    def setup_hooks(self, ql):
        """
        set up hooks for your algorithm's entry points.
        """
        # example hooks - replace with your algorithm's addresses
        ql.hook_address(self.algorithm_entry_hook, self.algorithm_start_addr)
        ql.hook_address(self.algorithm_exit_hook, self.algorithm_end_addr)

    def algorithm_entry_hook(self, ql):
        """
        hook called when your algorithm starts.
        """
        print("\n=== MY ALGORITHM ENTRY ===")

        # extract parameters from registers (example)
        self.input_location = ql.arch.regs.r0
        self.key_location = ql.arch.regs.r1
        self.output_location = ql.arch.regs.r2

        # initialize taints
        self.initialize_taints(ql)

        # start tracing
        self.setup_tracing(ql, self.algorithm_start_addr, self.algorithm_end_addr)

        print(f"Input @ {hex(self.input_location)}")
        print(f"Key   @ {hex(self.key_location)}")
        print(f"Output@ {hex(self.output_location)}")

    def algorithm_exit_hook(self, ql):
        """
        hook called when your algorithm exits.
        """
        print("\n=== MY ALGORITHM EXIT ===")
        self.finalize_trace(ql)

    # define your algorithm addresses (replace with actual values)
    algorithm_start_addr = 0x0800ABCD  # replace with your algorithm's start address
    algorithm_end_addr = 0x0800EF    # replace with your algorithm's end address</content>
