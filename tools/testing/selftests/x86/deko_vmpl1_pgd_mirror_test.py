#!/usr/bin/env python3
"""Regression model for the monitored PTI upper-root mirror contract."""

from __future__ import annotations

import unittest
from pathlib import Path


PAGE_PRESENT = 1 << 0
PAGE_USER = 1 << 2
PAGE_ACCESSED = 1 << 5


def old_mirror(kernel_entry: int, vmpl1_entry: int) -> tuple[int, bool]:
    """The failing behavior: copy the kernel entry whenever it differs."""

    if vmpl1_entry == kernel_entry:
        return vmpl1_entry, False
    return kernel_entry, True


def fixed_mirror(
    kernel_entry: int, vmpl1_entry: int, *, monitored_pti_root: bool
) -> tuple[int, bool]:
    expected = kernel_entry
    if monitored_pti_root and expected & PAGE_PRESENT:
        expected = (expected | PAGE_ACCESSED) & ~PAGE_USER
    if vmpl1_entry == expected:
        return vmpl1_entry, False
    if monitored_pti_root and (
        vmpl1_entry ^ expected != PAGE_USER or not vmpl1_entry & PAGE_USER
    ):
        raise PermissionError("unexpected monitored PTI upper-root change")
    return expected, True


class Vmpl1PgdMirrorRegressionTests(unittest.TestCase):
    def test_observed_second_launch_would_rewrite_locked_root_without_fix(self) -> None:
        # diag3 observed VMPL0's canonical locked value 0x...1063 while
        # Linux's source root retained USER as 0x...1067.
        locked_vmpl1 = 0x0008_0000_1580_1063
        linux_kernel = 0x0008_0000_1580_1067

        old_value, old_wrote = old_mirror(linux_kernel, locked_vmpl1)
        self.assertTrue(old_wrote)
        self.assertEqual(old_value, linux_kernel)
        self.assertTrue(old_value & PAGE_USER)

        fixed_value, fixed_wrote = fixed_mirror(
            linux_kernel, locked_vmpl1, monitored_pti_root=True
        )
        self.assertFalse(fixed_wrote)
        self.assertEqual(fixed_value, locked_vmpl1)
        self.assertFalse(fixed_value & PAGE_USER)

    def test_first_launch_can_only_clear_user_from_identical_entry(self) -> None:
        linux_kernel = 0x0008_0000_1580_1067
        value, wrote = fixed_mirror(
            linux_kernel, linux_kernel, monitored_pti_root=True
        )
        self.assertTrue(wrote)
        self.assertEqual(value, linux_kernel & ~PAGE_USER)

    def test_frame_or_permission_change_fails_without_a_store(self) -> None:
        locked_vmpl1 = 0x0008_0000_1580_1063
        different_frame = 0x0008_0000_1680_1067
        with self.assertRaises(PermissionError):
            fixed_mirror(different_frame, locked_vmpl1, monitored_pti_root=True)

    def test_unmonitored_root_keeps_normal_linux_mirroring(self) -> None:
        old = 0x0008_0000_1580_1063
        kernel = 0x0008_0000_1680_1067
        value, wrote = fixed_mirror(kernel, old, monitored_pti_root=False)
        self.assertTrue(wrote)
        self.assertEqual(value, kernel)

    def test_kernel_source_uses_canonical_value_and_propagates_failure(self) -> None:
        root = Path(__file__).resolve().parents[4]
        source = (root / "arch/x86/coco/sev/core.c").read_text()
        mirror_start = source.index("static int mirror_kernel_half_to_vmpl1_pgd(")
        mirror_end = source.index("static int map_vmpl1_percpu_in_pgd(", mirror_start)
        mirror = source[mirror_start:mirror_end]
        self.assertIn(
            "expected = (expected | _PAGE_ACCESSED) & ~_PAGE_USER;", mirror
        )
        self.assertIn("if (pgd_val(old) == expected)", mirror)
        self.assertIn("(pgd_val(old) ^ expected) != _PAGE_USER", mirror)
        self.assertIn("return -EPERM;", mirror)
        self.assertIn("set_pgd(&vmpl1_pgd[index], __pgd(expected));", mirror)
        self.assertNotIn("set_pgd(&vmpl1_pgd[index], entry);", mirror)

        prepare_start = source.index("int svsm_prepare_vmpl1_current_mm(")
        prepare_end = source.index("EXPORT_SYMBOL_GPL(svsm_prepare_vmpl1_current_mm)", prepare_start)
        prepare = source[prepare_start:prepare_end]
        self.assertIn("ret = mirror_kernel_half_to_vmpl1_pgd(mm, vmpl1_pgd);", prepare)
        self.assertIn("if (ret)\n\t\treturn ret;", prepare)


if __name__ == "__main__":
    unittest.main()
