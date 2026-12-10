#!/usr/bin/env python3
"""Wave 102A host unit test: MAX8922 conditional 300us TA pulse and LPM WFI default."""
import os, sys, subprocess, json, hashlib
from pathlib import Path
from datetime import datetime

if os.environ.get('I9100_CPU_CAPPED') != '1':
    os.execvpe(
        'taskset',
        ['taskset', '-c', '0-13', 'nice', '-n10', 'ionice', '-c2', '-n7', sys.executable, '-B', __file__],
        dict(os.environ, I9100_CPU_CAPPED='1'),
    )

repo = Path(__file__).resolve().parents[2]
out = repo / 'out' / ('lpm-fastcharge-check-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
out.mkdir(parents=True, exist_ok=True)

source = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* 1. Verify default WFI=1 and fastcharge_version=1 from i9100-lpm.h */
static uint32_t dummy_read32(void *a) { (void)a; return 0; }
static void dummy_write32(uint32_t v, void *a) { (void)v; (void)a; }
unsigned boot_reg_r2;
#define readl(a) dummy_read32(a)
#define writel(v,a) dummy_write32(v,a)
#define LPM_BARRIER() do {} while (0)
#define LPM_MASK_IRQ() do {} while (0)
#define LPM_WAIT() do {} while (0)
#include "i9100-lpm.h"

/* 2. Instrumented GPIO/delay harness for MAX8922 sub_enable & MUIC CHGTYP */
static uint32_t gpio1[1024];
static unsigned delay_log[32];
static unsigned delay_count;
static unsigned pin_log[32];
static unsigned pin_count;
static unsigned fail_delay_us;
static unsigned last_sub_enable_arg;
static uint8_t muic_regs[32];
static uint8_t pmic_regs[256];
static uint64_t mock_now_ns;

static uint32_t hw_rd(void *c, unsigned region, unsigned off) {
    (void)c;
    assert(region == 1 && off < sizeof(gpio1));
    return gpio1[off / 4];
}
static void hw_wr(void *c, unsigned region, unsigned off, uint32_t val) {
    (void)c;
    assert(region == 1 && off < sizeof(gpio1));
    if (off == 0x104U && pin_count < 32U) {
        pin_log[pin_count++] = (val >> 2) & 1U;
    }
    gpio1[off / 4] = val;
}
static void hw_delay(void *c, unsigned us) {
    (void)c;
    if (delay_count < 32U) delay_log[delay_count++] = us;
    (void)fail_delay_us;
}
static void hw_nop(void *c) { (void)c; }

static int mock_pmic_read(void *c, unsigned reg, uint8_t *v) {
    (void)c; *v = pmic_regs[reg & 255U]; return 1;
}
static int mock_pmic_write(void *c, unsigned reg, uint8_t v) {
    (void)c; pmic_regs[reg & 255U] = v; return 1;
}
static int mock_muic_read(void *c, unsigned reg, uint8_t *v) {
    (void)c; *v = muic_regs[reg & 31U]; return 1;
}
static int mock_muic_write(void *c, unsigned reg, uint8_t v) {
    (void)c; muic_regs[reg & 31U] = v; return 1;
}
static int mock_fuel_read(void *c, unsigned reg, uint16_t *v) {
    (void)c;
    if (reg == 0x21U) *v = 0x0003U;
    else if (reg == 0x00U) *v = 0x0000U;
    else if (reg == 0x09U) *v = (uint16_t)((3800U * 8000U) / 625U);
    else if (reg == 0xffU) *v = 50U * 256U;
    else *v = 0;
    return 1;
}
static int mock_adc_read(void *c, unsigned ch, unsigned *v) {
    (void)c; (void)ch; *v = 1100U; return 1;
}
static int mock_sub_read(void *c, unsigned *conn, unsigned *chg) {
    (void)c;
    *conn = 1U;
    *chg = (gpio1[0x104U / 4U] >> 2) & 1U;
    return 1;
}
static int mock_sub_enable(void *c, unsigned en) {
    last_sub_enable_arg = en;
    return i9100_power_sub_enable(c, en);
}
static uint64_t mock_now(void *c) { (void)c; return mock_now_ns; }

static void reset_hw(void) {
    memset(gpio1, 0, sizeof(gpio1));
    memset(delay_log, 0, sizeof(delay_log));
    memset(pin_log, 0, sizeof(pin_log));
    memset(muic_regs, 0, sizeof(muic_regs));
    memset(pmic_regs, 0, sizeof(pmic_regs));
    pmic_regs[0] = 0x77U;
    delay_count = pin_count = 0;
    last_sub_enable_arg = 99U;
    mock_now_ns = 1000000000ULL;
}

int main(void) {
    assert(i9100_lpm_wfi_enabled == 1U);
    assert(i9100_lpm_fastcharge_version == 1U);

    struct i9100_power_hw hw = {0, hw_rd, hw_wr, hw_delay, hw_nop, hw_nop};
    struct i9100_power_io io = {0};
    io.cookie = &hw;
    io.pmic_read = mock_pmic_read;
    io.pmic_write = mock_pmic_write;
    io.muic_read = mock_muic_read;
    io.muic_write = mock_muic_write;
    io.fuel_read = mock_fuel_read;
    io.adc_read = mock_adc_read;
    io.sub_read = mock_sub_read;
    io.sub_enable = mock_sub_enable;
    io.now_ns = mock_now;

    /* Case A: PC USB (MUIC STATUS2=0x41 -> CHGTYP=1): strictly 450mA, NO 300us pulse */
    reset_hw();
    muic_regs[0x05] = 0x41U;
    struct i9100_power_state st;
    assert(i9100_power_init(&st, &io, 14U) == 0);
    delay_count = pin_count = 0;
    assert(i9100_power_poll(&st) == 0);
    assert(st.enabled == 1U && st.charging == 1U && st.cable_type == 1U);
    assert(last_sub_enable_arg == 1U);
    assert(delay_count == 1U && delay_log[0] == 5000U);
    assert(pin_count == 1U && pin_log[0] == 1U);

    /* Case B: Wall TA/DCP (CHGTYP in {3, 4, 5}): 300us pulse -> 650mA mode */
    for (unsigned chgtyp = 3U; chgtyp <= 5U; chgtyp++) {
        reset_hw();
        muic_regs[0x05] = (uint8_t)(0x40U | chgtyp);
        assert(i9100_power_init(&st, &io, 14U) == 0);
        delay_count = pin_count = 0;
        assert(i9100_power_poll(&st) == 0);
        assert(st.enabled == 1U && st.charging == 1U && st.cable_type == chgtyp);
        assert(last_sub_enable_arg == 2U);
        assert(delay_count == 3U && delay_log[0] == 5000U && delay_log[1] == 100U && delay_log[2] == 300U);
        assert(pin_count == 3U && pin_log[0] == 1U && pin_log[1] == 0U && pin_log[2] == 1U);
        assert(((gpio1[0x104U / 4U] >> 2) & 1U) == 1U);
    }

    /* Case C: Unknown CHGTYP (0, 2, 6, 7): safe 450mA, NO 300us pulse */
    const unsigned non_ta[4] = {0U, 2U, 6U, 7U};
    for (unsigned i = 0; i < 4U; i++) {
        reset_hw();
        muic_regs[0x05] = (uint8_t)non_ta[i];
        assert(i9100_power_init(&st, &io, 14U) == 0);
        delay_count = pin_count = 0;
        assert(i9100_power_poll(&st) == 0);
        assert(last_sub_enable_arg == 1U);
        assert(delay_count == 1U && delay_log[0] == 5000U);
        assert(pin_count == 1U && pin_log[0] == 1U);
    }

    /* Case D: Invalid enable=3 rejected; disable=0 pulls LOW */
    assert(i9100_power_sub_enable(&hw, 3U) == 0);
    assert(i9100_power_sub_enable(&hw, 0U) == 1);
    assert(((gpio1[0x104U / 4U] >> 2) & 1U) == 0U);

    puts("PASS Wave 102A LPM fast-charge unit test (WFI=1 default, MAX8922 conditional 300us TA pulse)");
    return 0;
}
'''

(out / 'check.c').write_text(source)
compile_cmd = [
    'clang', '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
    '-Wno-unused-function', '-Wno-int-to-void-pointer-cast', '-Wno-pointer-to-int-cast',
    '-fno-pie', '-no-pie', '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
    '-I' + str(repo / 'board/samsung'), '-I' + str(repo / 'include'),
    str(out / 'check.c'), '-o', str(out / 'check'),
]
r = subprocess.run(compile_cmd, text=True, capture_output=True)
(out / 'compile.log').write_text(r.stdout + r.stderr)
if r.returncode != 0:
    print(r.stdout + r.stderr, file=sys.stderr)
    sys.exit(r.returncode)
r2 = subprocess.run([str(out / 'check')], text=True, capture_output=True)
(out / 'run.log').write_text(r2.stdout + r2.stderr)
if r2.returncode != 0:
    print(r2.stdout + r2.stderr, file=sys.stderr)
    sys.exit(r2.returncode)
print(r2.stdout.strip())
(out / 'result.json').write_text(json.dumps({
    'result': 'PASS',
    'hardware': False,
    'sources': {
        'board/samsung/i9100-lpm.h': hashlib.sha256((repo / 'board/samsung/i9100-lpm.h').read_bytes()).hexdigest(),
        'board/samsung/charge/i9100_power.c': hashlib.sha256((repo / 'board/samsung/charge/i9100_power.c').read_bytes()).hexdigest(),
        'board/samsung/charge/i9100_power_bus.c': hashlib.sha256((repo / 'board/samsung/charge/i9100_power_bus.c').read_bytes()).hexdigest(),
    },
}, indent=2) + '\n')
