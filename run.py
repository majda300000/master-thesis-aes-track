import argparse

from algorithm_tracers.aes_tracer import AESTracer
from algorithm_tracers.aes_tracer_bitwise import AESTracerBitwise
from algorithm_tracers.aes_ctr_tracer import AESCTRTracer
from algorithm_tracers.aes_ctr_tracer_bitwise import AESCTRTracerBitwise
from algorithm_tracers.aes_ctrbs_tracer_bitwise import AESCTRBSTracerBitwise
from config import create_ql
from core.utils import clear_log_files

_BASE = "/home/yayo/FER/radboud/master_thesis/aes-armcortexm"
ELF_ECB   = f"{_BASE}/aes128/aes_m4.elf"
ELF_CTR   = f"{_BASE}/aes128ctr/aes_128_ctr_m4.elf"
ELF_CTRBS = f"{_BASE}/aes128ctrbs/aes_128_ctr_bs_m4.elf"

TRACERS = {
    "aes":             (ELF_ECB,   AESTracer),
    "aes_bitwise":     (ELF_ECB,   AESTracerBitwise),
    "aes_ctr":         (ELF_CTR,   AESCTRTracer),
    "aes_ctr_bitwise": (ELF_CTR,   AESCTRTracerBitwise),
    "aes_ctrbs_bitwise": (ELF_CTRBS, AESCTRBSTracerBitwise),
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="AES taint tracker — dynamic taint analysis for AES on ARM Cortex-M"
    )
    parser.add_argument(
        "-t", "--tracer",
        choices=TRACERS.keys(),
        default="aes",
        metavar="TRACER",
        help=(
            "Algorithm tracer to run. Choices: "
            + ", ".join(TRACERS.keys())
            + " (default: aes)"
        ),
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable per-instruction taint logging",
    )
    return parser.parse_args()


def run():
    args = parse_args()
    elf_path, TracerClass = TRACERS[args.tracer]

    tracer = TracerClass(verbose=args.verbose)
    ql = create_ql(elf_path)

    clear_log_files()

    ql.hw.create('usart2')
    ql.hw.create('rcc')
    ql.hw.create('gpioa')

    print(ql.mem.get_formatted_mapinfo())

    tracer.setup_hooks(ql)
    ql.run()


if __name__ == "__main__":
    run()
