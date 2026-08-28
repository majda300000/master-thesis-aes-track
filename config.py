from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from qiling.extensions.mcu.stm32f4 import stm32f407
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from qiling.core import Qiling

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True


def create_ql(elf_path):
    return Qiling(
        [elf_path],
        archtype=QL_ARCH.CORTEX_M,
        ostype=QL_OS.MCU,
        env=stm32f407,
        verbose=QL_VERBOSE.OFF,
    )