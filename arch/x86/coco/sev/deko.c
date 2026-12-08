// SPDX-License-Identifier: GPL-2.0-only
/*
 * Deko extension for AMD SEV-SNP support
 *
 * Copyright (C) 2026 Hiroki Chen
 *
 * Author: Hiroki Chen <haobchen@iu.edu>
 */

#define pr_fmt(fmt) "Deko: CPU%u: " fmt, raw_smp_processor_id()

#define CREATE_TRACE_POINTS

#include <trace/events/deko.h>

#undef CREATE_TRACE_POINTS

#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/wait.h>
#include <linux/atomic.h>
#include <linux/file.h>
#include <linux/futex.h>
#include <linux/sched/coredump.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>

/* VMPL0: this thread was retired by its context's warm reset (p20, S3). */
#define SVSM_ERR_DEKO_RETIRED 0x80000009

/* Deko engine-emulated futex pseudo-operations (see deko_futex_proxy()). */
static void deko_futex_forget_current(void);
static void deko_futex_reset_group(void);

/*
 * Asynchronous signals of protected tasks. The engine holds the handler
 * table; Linux keeps a "caught" disposition (a handler value no frame is ever
 * built for: the proxy never returns to user mode) so a handled signal stays
 * pending instead of being dropped (SIG_IGN) or killing the group. The proxy
 * dequeues it and hands (signo, code, pid, uid) to VMPL0 with the next launch
 * of this thread; the engine delivers it. One signal is held per task.
 */
struct deko_held_signal {
	u32 signo;
	u32 code;
	u32 pid;
	u32 uid;
};

static DEFINE_SPINLOCK(deko_held_signal_lock);
static DEFINE_XARRAY(deko_held_signals);

static bool deko_signal_held(pid_t pid)
{
	return xa_load(&deko_held_signals, pid) != NULL;
}

/* Keep a dequeued signal for the next launch of this task. */
static void deko_hold_signal(const struct ksignal *ksig)
{
	struct deko_held_signal *held = kzalloc(sizeof(*held), GFP_KERNEL);
	u32 code = (u32)ksig->info.si_code;
	u32 pid = 0, uid = 0;

	if (!held)
		return;
	if (ksig->info.si_code <= 0 || ksig->info.si_code == SI_USER) {
		pid = (u32)ksig->info.si_pid;
		uid = (u32)ksig->info.si_uid;
	}
	held->signo = (u32)ksig->sig;
	held->code = code;
	held->pid = pid;
	held->uid = uid;
	spin_lock(&deko_held_signal_lock);
	if (xa_load(&deko_held_signals, current->pid) ||
	    xa_err(xa_store(&deko_held_signals, current->pid, held, GFP_ATOMIC))) {
		spin_unlock(&deko_held_signal_lock);
		kfree(held);
		return;
	}
	spin_unlock(&deko_held_signal_lock);
}

static bool deko_peek_held_signal(pid_t pid, struct deko_held_signal *out)
{
	struct deko_held_signal *held;
	bool found = false;

	spin_lock(&deko_held_signal_lock);
	held = xa_load(&deko_held_signals, pid);
	if (held) {
		*out = *held;
		found = true;
	}
	spin_unlock(&deko_held_signal_lock);
	return found;
}

static void deko_drop_held_signal(pid_t pid)
{
	struct deko_held_signal *held;

	spin_lock(&deko_held_signal_lock);
	held = xa_erase(&deko_held_signals, pid);
	spin_unlock(&deko_held_signal_lock);
	kfree(held);
}

/* Dequeue one pending handled signal unless one is already held. */
static void deko_dequeue_signal_for_engine(void)
{
	struct ksignal ksig;

	if (!signal_pending(current) || fatal_signal_pending(current) ||
	    deko_signal_held(current->pid))
		return;
	if (get_signal(&ksig))
		deko_hold_signal(&ksig);
}
#define DEKO_FUTEX_PROXY_BLOCK 0x44454b7eUL
#define DEKO_FUTEX_PROXY_WAKE 0x44454b7fUL

#include <linux/hashtable.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mm_types.h>
#include <linux/shmem_fs.h>
#include <asm/mmu_context.h>
#include <linux/mnt_namespace.h>
#include <linux/mmap_lock.h>
#include <linux/ns_common.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kstrtox.h>
#include <linux/ktime.h>
#include <linux/local_lock.h>
#include <linux/mutex.h>
#include <linux/irqflags.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/pci.h>
#include <linux/sizes.h>
#include <linux/smp.h>
#include <linux/socket.h>
#include <linux/net.h>
#include <net/sock.h>
#include <net/tcp_states.h>
#include <linux/slab.h>
#include <linux/sched.h>
#ifdef DEKO_POLLER_METRICS
#include <linux/jiffies.h>
#include <linux/sched/cputime.h>
#endif
#include <linux/sched/prio.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/syscalls.h>
#include <linux/vmalloc.h>
#include <linux/moduleparam.h>
#include <linux/set_memory.h>
#include <linux/workqueue.h>
#include <asm/tlbflush.h>
#include <asm-generic/mman-common.h>
#include <asm/mem_encrypt.h>
#include <asm/processor.h>
#include <uapi/asm/prctl.h>
#include <asm/segment.h>
#include <asm/sev.h>
#include <asm/syscall.h>
#include <asm/trap_pf.h>
#include <asm/tsc.h>
#include <asm/current.h>
#include <asm/fsgsbase.h>
#include <uapi/linux/sched.h>

extern char __per_cpu_start[];

#define DEKO_DEFAULT_SHARED_BUF_SIZE SZ_2M
#define DEKO_RING_CAPACITY 32
#define DEKO_SYSCALL_RING_MAGIC 0x44535953U
#define DEKO_SYSCALL_RING_VERSION 2
#define DEKO_SYSCALL_RING_ENTRY_EMPTY 0
#define DEKO_SYSCALL_RING_ENTRY_READY 1
#define DEKO_SYSCALL_RING_ENTRY_DONE 2
#define DEKO_SYSCALL_RING_ENTRY_CLAIMED 3
#define DEKO_SYSCALL_RING_ENTRY_FLAG_EPOLL_PEEK 1U
#define DEKO_POLLER_ASLEEP 0
#define DEKO_POLLER_AWAKE 1
#define DEKO_RING_PRODUCER_IDLE 0
#define DEKO_RING_PRODUCER_ACTIVE 1
#define DEKO_RING_POLLER_IDLE_CYCLES_DEFAULT 1ULL
#define DEKO_RING_POLLER_SLEEP_MS_DEFAULT 10
#define DEKO_RING_POLLER_ACTIVE_SLEEP_US_DEFAULT 5U
#define DEKO_RING_POLLER_ACTIVE_SLEEP_US_MAX 1000000U
#define DEKO_RING_OWNER_SAFEPOINT_NS_DEFAULT (1ULL * NSEC_PER_SEC)
#define DEKO_RING_POLLER_AFFINITY_NONE 0
#define DEKO_RING_POLLER_AFFINITY_SAME 1
#define DEKO_RING_POLLER_AFFINITY_NEXT 2
#define DEKO_RING_POLLER_CREATE_RETRIES 4
#define DEKO_RING_CLAIM_SPIN_CHECK_INTERVAL 1024
#define DEKO_RING_CLAIM_SPIN_BUDGET_NS (10ULL * NSEC_PER_USEC)
#define DEKO_RING_EPOLL_NOTIFICATION_WAIT_MS 1
#define DEKO_RING_POLLER_RESCHED_INTERVAL 1024
#define DEKO_RING_POLLER_IDLE_GRACE_US 50ULL
#define DEKO_RING_POLLER_PARK_RECHECK_MS 100U
#define DEKO_DOMAIN_BITS 8
#define DEKO_PIN_PREFAULT_MAX_RETRIES 3
#define DEKO_EXEC_RANGE_MAX_PAGES 16384UL
#define DEKO_EXEC_RANGE_MAX_BYTES (DEKO_EXEC_RANGE_MAX_PAGES << PAGE_SHIFT)
#define DEKO_FORK_CHILD_STACK_PREFAULT_BELOW_PAGES 4UL
#define DEKO_FORK_CHILD_STACK_PREFAULT_ABOVE_PAGES 2UL
#define DEKO_DATA_ALIAS_CANARY_REGISTER_MAGIC 0x44454b4f414c5301ULL
#define DEKO_DATA_ALIAS_CANARY_INJECT_MAGIC 0x44454b4f414c5302ULL

struct deko_domain_entry {
	u64 mnt_ns_id;
	u32 domain_id;
	struct hlist_node node;
};

static DEFINE_HASHTABLE(deko_domain_table, DEKO_DOMAIN_BITS);
static DEFINE_MUTEX(deko_domain_lock);
static DEFINE_PER_CPU(local_lock_t,
		      deko_svsm_caa_lock) = INIT_LOCAL_LOCK(deko_svsm_caa_lock);
static bool deko_no_eager_fault = true;
static bool deko_pin_proxy_task = true;
static bool deko_syscall_ring_enabled;
static bool deko_ring_poll;
static bool deko_ring_msi;
static unsigned int deko_ring_msi_spin_us = 20;
/*
 * Test-only VMPL2 adversary hook.  It is disabled by default and never asks
 * VMPL0 to relax a check: when enabled, a magic getpid request can copy a
 * foreign protected PFN into the caller's Linux-owned leaf PTE while the
 * caller is quiesced in its normal syscall translation window.  The expected
 * outcome is that VMPL0's ordinary full-tree relock rejects the foreign alias
 * before VMPL1 executes another instruction.
 */
extern int sysctl_deko_data_alias_canary;
static DEFINE_MUTEX(deko_data_alias_canary_lock);
static u64 deko_data_alias_canary_source_pfn_bits;
static pid_t deko_data_alias_canary_source_pid;
static bool deko_data_alias_canary_source_valid;
/*
 * Test hook for exercising monitor-side stale-CR3 reclamation.  Linux is
 * untrusted and can always omit the exit hypercall, so disabling this liveness
 * courtesy does not weaken a monitor security invariant.
 */
static bool deko_exit_report = true;
static u64 deko_ring_poller_idle_cycles = DEKO_RING_POLLER_IDLE_CYCLES_DEFAULT;
static unsigned int deko_ring_poller_sleep_ms =
	DEKO_RING_POLLER_SLEEP_MS_DEFAULT;
static unsigned int deko_ring_poller_active_sleep_us =
	DEKO_RING_POLLER_ACTIVE_SLEEP_US_DEFAULT;
static u64 deko_ring_owner_safepoint_ns =
	DEKO_RING_OWNER_SAFEPOINT_NS_DEFAULT;
static int deko_ring_poller_nice;
static unsigned int deko_ring_poller_affinity =
	DEKO_RING_POLLER_AFFINITY_NONE;

static int deko_data_alias_canary_leaf_pfn(struct mm_struct *mm,
					  unsigned long address,
					  u64 *pfn_bits, bool replace,
					  u64 *old_pte_value,
					  u64 expected_pfn_bits)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;
	pte_t entry;
	spinlock_t *ptl;
	int ret = 0;

	if (!mm || !pfn_bits || !PAGE_ALIGNED(address) ||
	    address >= TASK_SIZE_MAX)
		return -EINVAL;

	mmap_read_lock(mm);
	pgd = pgd_offset(mm, address);
	if (pgd_none(*pgd) || !pgd_present(*pgd) || pgd_bad(*pgd)) {
		ret = -EFAULT;
		goto out_mmap;
	}
	p4d = p4d_offset(pgd, address);
	if (p4d_none(*p4d) || !p4d_present(*p4d) || p4d_bad(*p4d) ||
	    p4d_leaf(*p4d)) {
		ret = -EFAULT;
		goto out_mmap;
	}
	pud = pud_offset(p4d, address);
	if (pud_none(*pud) || !pud_present(*pud) || pud_bad(*pud) ||
	    pud_leaf(*pud)) {
		ret = -EFAULT;
		goto out_mmap;
	}
	pmd = pmd_offset(pud, address);
	if (pmd_none(*pmd) || !pmd_present(*pmd) || pmd_bad(*pmd) ||
	    pmd_leaf(*pmd)) {
		ret = -EFAULT;
		goto out_mmap;
	}

	ptep = pte_offset_map_lock(mm, pmd, address, &ptl);
	if (!ptep) {
		ret = -EAGAIN;
		goto out_mmap;
	}
	entry = ptep_get(ptep);
	if (!pte_present(entry) || !(pte_val(entry) & _PAGE_USER)) {
		ret = -EFAULT;
		goto out_pte;
	}
	if (replace) {
		u64 old_value = pte_val(entry);
		u64 new_value = (old_value & PTE_FLAGS_MASK) |
				(*pfn_bits & PTE_PFN_MASK);

		if (expected_pfn_bits &&
		    (old_value & PTE_PFN_MASK) !=
			    (expected_pfn_bits & PTE_PFN_MASK)) {
			ret = -ESTALE;
			goto out_pte;
		}
		if (!(*pfn_bits & PTE_PFN_MASK) ||
		    (old_value & PTE_PFN_MASK) == (new_value & PTE_PFN_MASK)) {
			ret = -EINVAL;
			goto out_pte;
		}
		if (old_pte_value)
			*old_pte_value = old_value;
		set_pte_at(mm, address, ptep, __pte(new_value));
	} else {
		*pfn_bits = pte_val(entry) & PTE_PFN_MASK;
		if (!*pfn_bits)
			ret = -EFAULT;
	}

out_pte:
	pte_unmap_unlock(ptep, ptl);
out_mmap:
	mmap_read_unlock(mm);
	return ret;
}

static int __init deko_pin_proxy_task_setup(char *str)
{
	return kstrtobool(str, &deko_pin_proxy_task) == 0;
}
__setup("deko_pin_proxy_task=", deko_pin_proxy_task_setup);

static int __init deko_syscall_ring_setup(char *str)
{
	return kstrtobool(str, &deko_syscall_ring_enabled) == 0;
}
__setup("deko_syscall_ring=", deko_syscall_ring_setup);

static int __init deko_ring_poll_setup(char *str)
{
	return kstrtobool(str, &deko_ring_poll) == 0;
}
__setup("deko_ring_poll=", deko_ring_poll_setup);

static int __init deko_ring_msi_setup(char *str)
{
	return kstrtobool(str, &deko_ring_msi) == 0;
}
__setup("deko_ring_msi=", deko_ring_msi_setup);

static int __init deko_ring_msi_spin_us_setup(char *str)
{
	unsigned int value;

	if (kstrtouint(str, 0, &value) || value > 200)
		return 0;
	deko_ring_msi_spin_us = value;
	return 1;
}
__setup("deko_ring_msi_spin_us=", deko_ring_msi_spin_us_setup);

static int __init deko_exit_report_setup(char *str)
{
	return kstrtobool(str, &deko_exit_report) == 0;
}
__setup("deko_exit_report=", deko_exit_report_setup);

static int __init deko_ring_poller_idle_cycles_setup(char *str)
{
	return kstrtoull(str, 0, &deko_ring_poller_idle_cycles) == 0;
}
__setup("deko_ring_poller_idle_cycles=", deko_ring_poller_idle_cycles_setup);

static int __init deko_ring_poller_sleep_ms_setup(char *str)
{
	return kstrtouint(str, 0, &deko_ring_poller_sleep_ms) == 0;
}
__setup("deko_ring_poller_sleep_ms=", deko_ring_poller_sleep_ms_setup);

static int __init deko_ring_poller_active_sleep_us_setup(char *str)
{
	unsigned int value;

	if (kstrtouint(str, 0, &value) != 0 ||
	    value > DEKO_RING_POLLER_ACTIVE_SLEEP_US_MAX)
		return 0;

	deko_ring_poller_active_sleep_us = value;
	return 1;
}
__setup("deko_ring_poller_active_sleep_us=",
	deko_ring_poller_active_sleep_us_setup);

static int __init deko_ring_owner_safepoint_ns_setup(char *str)
{
	return kstrtoull(str, 0, &deko_ring_owner_safepoint_ns) == 0;
}
__setup("deko_ring_owner_safepoint_ns=",
	deko_ring_owner_safepoint_ns_setup);

static int __init deko_ring_poller_nice_setup(char *str)
{
	int nice;

	if (kstrtoint(str, 0, &nice) != 0)
		return 0;
	if (nice < MIN_NICE)
		nice = MIN_NICE;
	if (nice > MAX_NICE)
		nice = MAX_NICE;
	deko_ring_poller_nice = nice;
	return 1;
}
__setup("deko_ring_poller_nice=", deko_ring_poller_nice_setup);

static int __init deko_ring_poller_affinity_setup(char *str)
{
	if (!str)
		return 0;
	if (!strcmp(str, "none")) {
		deko_ring_poller_affinity = DEKO_RING_POLLER_AFFINITY_NONE;
		return 1;
	}
	if (!strcmp(str, "same")) {
		deko_ring_poller_affinity = DEKO_RING_POLLER_AFFINITY_SAME;
		return 1;
	}
	if (!strcmp(str, "next")) {
		deko_ring_poller_affinity = DEKO_RING_POLLER_AFFINITY_NEXT;
		return 1;
	}

	return 0;
}
__setup("deko_ring_poller_affinity=", deko_ring_poller_affinity_setup);

struct deko_launch_app_call_args {
	const struct pt_regs *regs;
	u32 launch_type;
	u64 migration_version;
};

struct deko_migration_call_args {
	unsigned int old_cpu;
	unsigned int current_cpu;
	const struct deko_handoff_checkpoint *checkpoint;
};

struct deko_exec_range_ready_call_args {
	unsigned long start;
	unsigned long end;
};

struct deko_exec_range_unlift_call_args {
	unsigned long start;
	unsigned long end;
	unsigned int page_count;
	u64 page_gpas[DEKO_EXEC_RANGE_UNLIFT_MAX_PAGES];
};

struct deko_aspace_call_args {
	u16 op;
	u64 base_generation;
};

struct deko_exec_pin_entry {
	struct list_head node;
	struct mm_struct *mm;
	unsigned long addr;
	struct page *page;
};

static LIST_HEAD(deko_exec_pin_list);
static DEFINE_MUTEX(deko_exec_pin_lock);

/*
 * A data pin is a VMPL2 liveness commitment paired with VMPL0's authoritative
 * frame ledger.  The token is deliberately opaque: VMPL0 never treats it as
 * proof of ownership and still rewalks the shared page tables and rejects GPA
 * aliases before changing RMP permissions.
 */
struct deko_data_pin_entry {
	struct list_head node;
	struct hlist_node addr_hash_node;
	struct hlist_node page_hash_node;
	struct mm_struct *mm;
	unsigned long addr;
	struct page *page;
	u64 token;
};

#define DEKO_DATA_PIN_HASH_BITS 12
static LIST_HEAD(deko_data_pin_list);
static DEFINE_HASHTABLE(deko_data_pin_addr_table, DEKO_DATA_PIN_HASH_BITS);
static DEFINE_HASHTABLE(deko_data_pin_page_table, DEKO_DATA_PIN_HASH_BITS);
static DEFINE_MUTEX(deko_data_pin_lock);
static atomic64_t deko_data_pin_next_token = ATOMIC64_INIT(0);

static unsigned long deko_data_pin_addr_key(struct mm_struct *mm,
					    unsigned long addr)
{
	return (unsigned long)mm ^ (addr >> PAGE_SHIFT);
}

enum deko_data_pin_transition_kind {
	DEKO_DATA_PIN_TRANSITION_NONE = 0,
	DEKO_DATA_PIN_TRANSITION_UNPIN_RANGE,
	DEKO_DATA_PIN_TRANSITION_MREMAP,
};

/*
 * Kernel-local pin bookkeeping that may be applied only after the following
 * launch call succeeds.  A successful launch is the acknowledgement that
 * VMPL0 consumed the immutable syscall completion and finished either the
 * release or rollback transition before VMPL1 ran again.
 */
struct deko_data_pin_transition {
	bool awaiting_monitor;
	enum deko_data_pin_transition_kind kind;
	unsigned long old_start;
	unsigned long old_end;
	unsigned long new_start;
	unsigned long new_end;
	bool replace_destination;
};

static int deko_prepare_monitor_migration_call(struct svsm_call *call,
					       struct svsm_ca *caa, void *arg);
static int deko_prepare_exec_range_ready_call(struct svsm_call *call,
					     struct svsm_ca *caa, void *arg);
static int deko_prepare_exec_range_unlift_call(struct svsm_call *call,
					       struct svsm_ca *caa, void *arg);
static int deko_prepare_aspace_call(struct svsm_call *call,
				    struct svsm_ca *caa, void *arg);
struct deko_syscall_body;
static int deko_prepare_data_pin_transition(
	const struct deko_syscall_body *syscall_body, unsigned long syscall_nr,
	unsigned long returned_value, unsigned long old_brk,
	struct deko_data_pin_transition *transition);
static int deko_apply_data_pin_transition(
	struct mm_struct *mm, struct deko_data_pin_transition *transition);
static bool deko_lookup_user_page_state(struct mm_struct *mm,
					unsigned long address,
					u64 *page_gpa,
					bool *anon_exclusive);
static int deko_prefault_lift_exec_user_range(struct mm_struct *mm,
					      unsigned long start_addr,
					      unsigned long length,
					      const char *reason);
static int deko_pin_private_data_page(struct mm_struct *mm,
				      unsigned long addr, u64 *token_out,
				      u64 *page_gpa_out);
static int deko_pin_private_data_fault_around(struct mm_struct *mm,
					       unsigned long start_addr,
					       unsigned long max_pages,
					       u64 *first_token_out,
					       u64 *first_page_gpa_out,
					       unsigned long *page_count_out);

static int deko_refresh_launch_app_context(struct svsm_call *call,
					   struct svsm_ca *caa)
{
	if (unlikely(!caa))
		return -ENODEV;

	call->caa = caa;
	call->r9 = svsm_get_caa_pa() + offsetof(struct svsm_ca, svsm_buffer);

	return 0;
}

static void deko_heap_donate_kick(void);

static int deko_svsm_call_once(struct svsm_call *call,
			       int (*prepare)(struct svsm_call *,
					      struct svsm_ca *, void *),
			       void *arg)
{
	struct svsm_ca *caa;
	unsigned long flags;
	bool heap_low = false;
	int ret;

	migrate_disable();

	if (current->mm) {
		ret = svsm_prepare_vmpl1_current_mm(current->mm);
		if (ret < 0)
			goto out_migrate;
	}

	local_lock_irqsave(&deko_svsm_caa_lock, flags);

	caa = svsm_get_caa();
	ret = deko_refresh_launch_app_context(call, caa);
	if (ret < 0)
		goto out;

	if (prepare) {
		ret = prepare(call, caa, arg);
		if (ret < 0)
			goto out;
	}

	ret = svsm_perform_call_protocol(call);
	/* VMPL0 refreshed this byte while it serviced the call. */
	heap_low = READ_ONCE(caa->rsvd1[DEKO_CAA_HEAP_LOW_RSVD_IDX]) != 0;

out:
	local_unlock_irqrestore(&deko_svsm_caa_lock, flags);
out_migrate:
	migrate_enable();

	if (unlikely(heap_low))
		deko_heap_donate_kick();

	return ret;
}

/*
 * A monitor Busy on a Deko service call is retried here, with interrupts
 * restored and a backoff, instead of inside the SVSM call loop: the
 * contention may clear only after another task on this vCPU runs. Launch
 * keeps returning -EAGAIN to the proxy loop, which reschedules itself.
 */
static int deko_svsm_call_locked(struct svsm_call *call,
				 int (*prepare)(struct svsm_call *,
						struct svsm_ca *, void *),
				 void *arg)
{
	unsigned long attempt = 0;
	u64 started_ns = ktime_get_mono_fast_ns();
	int ret;

	for (;;) {
		ret = deko_svsm_call_once(call, prepare, arg);
		if (!svsm_deko_call_busy(ret, call) ||
		    call->rax == SVSM_EXTEND_CALL(SVSM_EXTEND_LAUNCH_APP))
			return ret;
		ret = svsm_deko_busy_backoff(call, ++attempt, started_ns);
		if (ret)
			return ret;
	}
}

/*
 * Monitor heap donation.
 *
 * VMPL0 keeps a modest static heap.  When its donated template memory runs
 * low it sets the heap-low byte of the calling area; the next Deko call
 * notices it and queues a worker that donates 2 MiB chunks of RAM through
 * SVSM_EXTEND_HEAP_DONATE.  A chunk that VMPL0 may own (RCX out = 1) is
 * permanently reserved: it stays allocated, out of the direct map, and is
 * never freed or reused, even if the call reported an error.  Refusing to
 * donate only makes later warm-reset commits fail (availability).
 */
#define DEKO_HEAP_DONATE_ORDER 9
#define DEKO_HEAP_DONATE_FRAMES (1U << DEKO_HEAP_DONATE_ORDER)

/*
 * Parameters live under /sys/module/deko_heap/: this file's own module name
 * ("deko") must stay free for the loadable deko.ko.
 */
#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "deko_heap."

static bool deko_heap_donate_enabled = true;
module_param_named(heap_donate, deko_heap_donate_enabled, bool, 0644);
static unsigned int deko_heap_donate_max_mb = 1024;
module_param_named(heap_donate_max_mb, deko_heap_donate_max_mb, uint, 0644);
static unsigned int deko_heap_donate_batch = 16;
module_param_named(heap_donate_batch, deko_heap_donate_batch, uint, 0644);
/* Statistics (read-only): chunks VMPL0 accepted, and chunks it holds unused. */
static unsigned int deko_heap_donated_chunks;
module_param_named(heap_donated_chunks, deko_heap_donated_chunks, uint, 0444);
static unsigned int deko_heap_quarantined_chunks;
module_param_named(heap_quarantined_chunks, deko_heap_quarantined_chunks, uint, 0444);
static unsigned int deko_heap_refused_chunks;
module_param_named(heap_refused_chunks, deko_heap_refused_chunks, uint, 0444);
static unsigned int deko_heap_transient_retries;
module_param_named(heap_transient_retries, deko_heap_transient_retries, uint, 0444);

static DEFINE_MUTEX(deko_heap_donate_lock);
static unsigned long deko_heap_donate_pending;
static unsigned long deko_heap_donate_backoff_until;
static phys_addr_t deko_heap_first_donated;

struct deko_heap_donate_args {
	phys_addr_t list_pa;
	phys_addr_t chunk_pa;
	u64 entries;
};

static int deko_prepare_heap_donate_call(struct svsm_call *call,
					 struct svsm_ca *caa, void *arg)
{
	struct deko_heap_donate_args *args = arg;

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_HEAP_DONATE);
	call->rcx = args->list_pa;
	call->rdx = args->chunk_pa;
	call->r8 = args->entries;
	return 0;
}

/* Issue one donation call for an already prepared list page. */
static int deko_heap_donate_call(struct page *list_page, phys_addr_t chunk_pa,
				 u64 entries, struct svsm_call *call)
{
	struct deko_heap_donate_args args = {
		.list_pa = page_to_phys(list_page),
		.chunk_pa = chunk_pa,
		.entries = entries,
	};

	memset(call, 0, sizeof(*call));
	return deko_svsm_call_locked(call, deko_prepare_heap_donate_call, &args);
}

static struct page *deko_heap_alloc_chunk(void)
{
	struct page *chunk;

	chunk = alloc_pages(GFP_KERNEL | __GFP_NOWARN | __GFP_NORETRY,
			    DEKO_HEAP_DONATE_ORDER);
	if (!chunk)
		return NULL;
	/* Keep the kernel off the chunk before VMPL0 revokes VMPL2 access. */
	if (set_direct_map_valid_noflush(chunk, DEKO_HEAP_DONATE_FRAMES, false)) {
		__free_pages(chunk, DEKO_HEAP_DONATE_ORDER);
		return NULL;
	}
	flush_tlb_kernel_range((unsigned long)page_address(chunk),
			       (unsigned long)page_address(chunk) + SZ_2M);
	return chunk;
}

static void deko_heap_give_back_chunk(struct page *chunk)
{
	set_direct_map_valid_noflush(chunk, DEKO_HEAP_DONATE_FRAMES, true);
	__free_pages(chunk, DEKO_HEAP_DONATE_ORDER);
}

static void deko_heap_keep_chunk(struct page *chunk)
{
	unsigned int i;

	for (i = 0; i < DEKO_HEAP_DONATE_FRAMES; i++)
		SetPageReserved(chunk + i);
}

static void deko_heap_fill_list(struct page *list_page, unsigned long first_pfn)
{
	u64 *list = page_address(list_page);
	unsigned int i;

	for (i = 0; i < DEKO_HEAP_DONATE_FRAMES; i++)
		list[i] = first_pfn + i;
}

/* Donate one freshly allocated chunk.  0 on success. */
static int deko_heap_donate_one(struct page *list_page, bool *still_low)
{
	struct svsm_call call;
	struct page *chunk;
	unsigned int tries;
	int ret;

	chunk = deko_heap_alloc_chunk();
	if (!chunk)
		return -ENOMEM;
	deko_heap_fill_list(list_page, page_to_pfn(chunk));
	for (tries = 0;; tries++) {
		ret = deko_heap_donate_call(list_page, page_to_phys(chunk),
					    DEKO_HEAP_DONATE_FRAMES, &call);
		/*
		 * RDX = 1 on a refusal is transient: another context holds the
		 * translation epoch or is relocking.  Retry for up to ~2 s.
		 */
		if (!ret || call.rcx_out || call.rdx_out != 1 || tries >= 400)
			break;
		usleep_range(4000, 6000);
	}
	deko_heap_transient_retries += tries;
	*still_low = call.r8_out != 0;
	if (call.rcx_out) {
		deko_heap_keep_chunk(chunk);
		if (!ret) {
			deko_heap_donated_chunks++;
			if (!deko_heap_first_donated)
				deko_heap_first_donated = page_to_phys(chunk);
		} else {
			deko_heap_quarantined_chunks++;
		}
		return ret;
	}
	deko_heap_refused_chunks++;
	deko_heap_give_back_chunk(chunk);
	return ret ? ret : -EIO;
}

static void deko_heap_donate_workfn(struct work_struct *work)
{
	unsigned int done = 0, limit;
	struct page *list_page;
	bool still_low = true;
	int ret = 0;

	list_page = alloc_page(GFP_KERNEL);
	if (!list_page)
		goto out;
	mutex_lock(&deko_heap_donate_lock);
	/*
	 * Probe first: a call without entries changes nothing and reports
	 * whether VMPL0 still wants memory, so a kick never donates blindly.
	 */
	{
		struct svsm_call probe;

		deko_heap_donate_call(list_page, 0, 0, &probe);
		still_low = probe.r8_out != 0;
	}
	limit = READ_ONCE(deko_heap_donate_max_mb) / 2;
	while (still_low && done < READ_ONCE(deko_heap_donate_batch) &&
	       deko_heap_donated_chunks + deko_heap_quarantined_chunks < limit) {
		ret = deko_heap_donate_one(list_page, &still_low);
		if (ret)
			break;
		done++;
	}
	if (done || ret)
		pr_info("deko heap: donated %u chunk(s) to VMPL0 (total %u = %u MiB, quarantined %u, refused %u, transient retries %u) still_low=%d ret=%d\n",
			done, deko_heap_donated_chunks,
			deko_heap_donated_chunks * 2,
			deko_heap_quarantined_chunks, deko_heap_refused_chunks,
			deko_heap_transient_retries, still_low, ret);
	mutex_unlock(&deko_heap_donate_lock);
	__free_page(list_page);
	if (ret)
		WRITE_ONCE(deko_heap_donate_backoff_until, jiffies + HZ);
out:
	clear_bit(0, &deko_heap_donate_pending);
}

static DECLARE_WORK(deko_heap_donate_work, deko_heap_donate_workfn);

static void deko_heap_donate_kick(void);

/*
 * A newly loaded policy may admit warm-reset functions; VMPL0 then wants
 * template memory before the first one commits.  The worker's probe decides.
 */
void deko_heap_donate_policy_loaded(void)
{
	deko_heap_donate_kick();
}

static void deko_heap_donate_kick(void)
{
	if (!READ_ONCE(deko_heap_donate_enabled))
		return;
	if (time_before(jiffies, READ_ONCE(deko_heap_donate_backoff_until)))
		return;
	if (test_and_set_bit(0, &deko_heap_donate_pending))
		return;
	queue_work(system_unbound_wq, &deko_heap_donate_work);
}

/*
 * Test hook (root only): write one of
 *   one            donate a fresh chunk now
 *   dup            a fresh chunk whose list repeats frame 0
 *   outside        a fresh chunk whose list names a frame past the chunk
 *   again          the first chunk VMPL0 accepted, a second time
 *   nonram         the 2 MiB MMIO range at 0xfec00000 (no guest RAM)
 *   caa            the chunk holding this CPU's calling area
 *   app            the chunk holding a pinned protected data page
 *   gpa:<hex>      the chunk holding this guest-physical address
 *   pidva:<pid>:<hex>  the chunk holding the frame mapped at a user address
 * Each line reports the call result; a refusal must leave taken=0.
 */
static int deko_heap_donate_test_chunk(const char *mode, phys_addr_t chunk_pa,
				       struct page *list_page)
{
	struct svsm_call call;
	int ret;

	deko_heap_fill_list(list_page, PHYS_PFN(chunk_pa));
	ret = deko_heap_donate_call(list_page, chunk_pa, DEKO_HEAP_DONATE_FRAMES,
				    &call);
	pr_info("deko heap test %s: chunk=%pa ret=%d rax_out=%#llx taken=%llu regions=%llu still_low=%llu\n",
		mode, &chunk_pa, ret, call.rax_out, call.rcx_out, call.rdx_out,
		call.r8_out);
	return ret;
}

static int deko_heap_donate_test_set(const char *val,
				     const struct kernel_param *kp)
{
	char mode[64];
	struct page *list_page, *chunk = NULL;
	struct svsm_call call;
	phys_addr_t chunk_pa = 0;
	bool unknown = false;
	int ret = 0;
	u64 *list;

	strscpy(mode, val, sizeof(mode));
	strim(mode);
	list_page = alloc_page(GFP_KERNEL);
	if (!list_page)
		return -ENOMEM;
	mutex_lock(&deko_heap_donate_lock);
	if (!strcmp(mode, "one")) {
		bool still_low;

		ret = deko_heap_donate_one(list_page, &still_low);
		pr_info("deko heap test one: ret=%d donated=%u still_low=%d\n",
			ret, deko_heap_donated_chunks, still_low);
	} else if (!strcmp(mode, "dup") || !strcmp(mode, "outside")) {
		chunk = deko_heap_alloc_chunk();
		if (!chunk) {
			ret = -ENOMEM;
			goto out;
		}
		chunk_pa = page_to_phys(chunk);
		deko_heap_fill_list(list_page, page_to_pfn(chunk));
		list = page_address(list_page);
		if (!strcmp(mode, "dup"))
			list[1] = list[0];
		else
			list[5] = page_to_pfn(chunk) + DEKO_HEAP_DONATE_FRAMES + 5;
		ret = deko_heap_donate_call(list_page, chunk_pa,
					    DEKO_HEAP_DONATE_FRAMES, &call);
		pr_info("deko heap test %s: chunk=%pa ret=%d rax_out=%#llx taken=%llu regions=%llu still_low=%llu\n",
			mode, &chunk_pa, ret, call.rax_out, call.rcx_out,
			call.rdx_out, call.r8_out);
		if (call.rcx_out)
			deko_heap_keep_chunk(chunk);
		else
			deko_heap_give_back_chunk(chunk);
	} else if (!strcmp(mode, "again")) {
		if (!deko_heap_first_donated) {
			ret = -ENOENT;
			goto out;
		}
		ret = deko_heap_donate_test_chunk(mode, deko_heap_first_donated,
						  list_page);
	} else if (!strcmp(mode, "nonram")) {
		ret = deko_heap_donate_test_chunk(mode, 0xfec00000ULL, list_page);
	} else if (!strcmp(mode, "caa")) {
		chunk_pa = svsm_get_caa_pa() & ~((phys_addr_t)SZ_2M - 1);
		ret = deko_heap_donate_test_chunk(mode, chunk_pa, list_page);
	} else if (!strcmp(mode, "app")) {
		struct deko_data_pin_entry *pin;
		phys_addr_t app_pa = 0;

		/*
		 * A pinned private data page of a protected process: VMPL0's
		 * protected-memory ledger owns that frame.
		 */
		mutex_lock(&deko_data_pin_lock);
		pin = list_first_entry_or_null(&deko_data_pin_list,
					       struct deko_data_pin_entry, node);
		if (pin && pin->page)
			app_pa = page_to_phys(pin->page);
		mutex_unlock(&deko_data_pin_lock);
		if (!app_pa) {
			ret = -ENOENT;
			goto out;
		}
		pr_info("deko heap test app: protected data frame %pa\n", &app_pa);
		ret = deko_heap_donate_test_chunk(mode,
			app_pa & ~((phys_addr_t)SZ_2M - 1), list_page);
	} else if (!strncmp(mode, "gpa:", 4)) {
		u64 gpa;

		ret = kstrtoull(mode + 4, 16, &gpa);
		if (!ret)
			ret = deko_heap_donate_test_chunk(mode,
				gpa & ~((u64)SZ_2M - 1), list_page);
	} else if (!strncmp(mode, "pidva:", 6)) {
		char *sep = strchr(mode + 6, ':');
		struct task_struct *task;
		struct mm_struct *mm;
		unsigned long va;
		bool anon = false;
		u64 gpa = 0;
		int pid;

		if (!sep) {
			ret = -EINVAL;
			goto out;
		}
		*sep = '\0';
		ret = kstrtoint(mode + 6, 10, &pid);
		if (!ret)
			ret = kstrtoul(sep + 1, 16, &va);
		if (ret)
			goto out;
		task = find_get_task_by_vpid(pid);
		if (!task) {
			ret = -ESRCH;
			goto out;
		}
		mm = get_task_mm(task);
		put_task_struct(task);
		if (!mm) {
			ret = -ESRCH;
			goto out;
		}
		/* The lookup takes the mmap lock itself. */
		if (!deko_lookup_user_page_state(mm, va, &gpa, &anon))
			gpa = 0;
		mmput(mm);
		if (!gpa) {
			ret = -EFAULT;
			goto out;
		}
		pr_info("deko heap test pidva: pid=%d va=%#lx gpa=%#llx\n", pid,
			va, gpa);
		ret = deko_heap_donate_test_chunk("pidva",
			gpa & ~((u64)SZ_2M - 1), list_page);
	} else {
		unknown = true;
	}
out:
	mutex_unlock(&deko_heap_donate_lock);
	__free_page(list_page);
	if (ret && !unknown)
		pr_info("deko heap test %s: result %d\n", mode, ret);
	/* The result is in the log; only an unknown mode fails the write. */
	return unknown ? -EINVAL : 0;
}

static const struct kernel_param_ops deko_heap_donate_test_ops = {
	.set = deko_heap_donate_test_set,
};
module_param_cb(heap_donate_test, &deko_heap_donate_test_ops, NULL, 0200);

static int deko_prepare_exec_range_ready_call(struct svsm_call *call,
					     struct svsm_ca *caa, void *arg)
{
	struct deko_exec_range_ready_call_args *range = arg;
	struct deko_exec_range_ready_req *req;

	req = (struct deko_exec_range_ready_req *)caa->svsm_buffer;
	memset(req, 0, sizeof(*req));
	req->version = DEKO_EXEC_RANGE_READY_REQ_VERSION_V1;
	req->req_size = sizeof(*req);
	req->flags = DEKO_EXEC_RANGE_F_PRIVATE_CANDIDATE;
	req->pid = current->pid;
	req->tgid = current->tgid;
	req->start_va = range->start;
	req->end_va = range->end;

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_EXEC_RANGE_READY);

	return 0;
}

static int deko_prepare_aspace_call(struct svsm_call *call,
				    struct svsm_ca *caa, void *arg)
{
	struct deko_aspace_call_args *args = arg;
	struct deko_address_space_op_req *req;

	BUILD_BUG_ON(sizeof(*req) > sizeof(caa->svsm_buffer));
	req = (struct deko_address_space_op_req *)caa->svsm_buffer;
	memset(req, 0, sizeof(*req));
	req->version = DEKO_ASPACE_OP_REQ_VERSION_V1;
	req->op = args->op;
	req->req_size = sizeof(*req);
	req->pid = current->pid;
	req->tgid = current->tgid;
	req->base_version_id = args->base_generation;

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_ASPACE_OP);
	return 0;
}

static int deko_run_aspace_op(u16 op, u64 base_generation,
                              u64 *generation, u64 *scrubbed_bytes,
                              u64 *restored_fs_base, u64 *restored_gs_base)
{
	struct deko_aspace_call_args args = {
		.op = op,
		.base_generation = base_generation,
	};
	struct svsm_call call = { 0 };
	int ret;

	ret = deko_svsm_call_locked(&call, deko_prepare_aspace_call, &args);
	if (ret < 0)
		return ret;
	if (!call.rdx_out)
		return -EIO;

    *generation = call.rdx_out;
    *scrubbed_bytes = call.r8_out;
    if (restored_fs_base)
        *restored_fs_base = call.rcx_out;
    if (restored_gs_base)
        *restored_gs_base = call.r9_out;
    return 0;
}

static int deko_process_pending_aspace_op(void)
{
	u16 pending = READ_ONCE(current->thread.deko_aspace_pending_op);
    u64 generation = READ_ONCE(current->thread.deko_invocation_generation);
    u64 scrubbed_bytes = 0;
    u64 restored_fs_base = 0;
    u64 restored_gs_base = 0;
	u64 started_ns;
	int ret;

	if (!pending)
		return 0;

	switch (pending) {
	case DEKO_ASPACE_OP_CREATE_CHECKPOINT:
        ret = deko_run_aspace_op(pending, 0, &generation,
                                 &scrubbed_bytes, NULL, NULL);
		if (ret < 0)
			return ret;
		started_ns = READ_ONCE(current->thread.deko_lifecycle_started_ns);
		WRITE_ONCE(current->thread.deko_checkpoint_boundary_ns,
			   ktime_get_ns() - started_ns);
		WRITE_ONCE(current->thread.deko_invocation_generation,
			   generation);
		WRITE_ONCE(current->thread.deko_aspace_pending_op,
			   DEKO_ASPACE_OP_FORK_VERSION);
		fallthrough;
	case DEKO_ASPACE_OP_FORK_VERSION:
		generation = READ_ONCE(current->thread.deko_invocation_generation);
		started_ns = ktime_get_ns();
        ret = deko_run_aspace_op(DEKO_ASPACE_OP_FORK_VERSION, generation,
                                 &generation, &scrubbed_bytes, NULL, NULL);
		if (ret < 0)
			return ret;
		WRITE_ONCE(current->thread.deko_last_derive_ns,
			   ktime_get_ns() - started_ns);
		WRITE_ONCE(current->thread.deko_invocation_generation,
			   generation);
		WRITE_ONCE(current->thread.deko_aspace_pending_op, 0);
		break;
	case DEKO_ASPACE_OP_REWIND:
        ret = deko_run_aspace_op(pending, generation, &generation,
                                 &scrubbed_bytes, NULL, NULL);
		if (ret < 0)
			return ret;
		WRITE_ONCE(current->thread.deko_aspace_pending_op,
			   DEKO_ASPACE_OP_ROLLBACK);
		fallthrough;
	case DEKO_ASPACE_OP_ROLLBACK:
		generation = READ_ONCE(current->thread.deko_invocation_generation);
        ret = deko_run_aspace_op(DEKO_ASPACE_OP_ROLLBACK, generation,
                                 &generation, &scrubbed_bytes,
                                 &restored_fs_base, &restored_gs_base);
        if (ret < 0)
            return ret;
        /*
         * VMPL0 has already restored the authoritative VMSA image.  Keep the
         * cooperative Linux task mirror in step so a later launch or
         * arch_prctl query cannot feed child-local bases back into VMPL0.
         * These values are monitor outputs; Linux remains outside the TCB.
         */
        x86_fsbase_write_cpu(restored_fs_base);
        x86_gsbase_write_cpu_inactive(restored_gs_base);
        current->thread.fsbase = restored_fs_base;
        current->thread.gsbase = restored_gs_base;
		WRITE_ONCE(current->thread.deko_invocation_generation,
			   generation);
		WRITE_ONCE(current->thread.deko_last_reset_scrubbed_bytes,
			   scrubbed_bytes);
		started_ns = READ_ONCE(current->thread.deko_reset_started_ns);
		WRITE_ONCE(current->thread.deko_last_reset_boundary_ns,
			   ktime_get_ns() - started_ns);
		WRITE_ONCE(current->thread.deko_warm_reset_count,
			   READ_ONCE(current->thread.deko_warm_reset_count) + 1);
		WRITE_ONCE(current->thread.deko_aspace_pending_op, 0);
		/*
		 * VMPL0 restored every checkpoint thread to a restart of its
		 * futex wait and retired the threads of the invocation. Their
		 * proxies may still sleep in a wait of the old invocation.
		 */
		deko_futex_reset_group();
		break;
	default:
		return -EINVAL;
	}

	pr_debug("completed address-space operation pid=%d generation=%llu scrubbed_bytes=%llu\n",
		 current->pid, (unsigned long long)generation,
		 (unsigned long long)scrubbed_bytes);
	return 0;
}

int deko_arch_prctl_aspace_op(struct task_struct *task, unsigned long user_arg)
{
	struct arch_deko_aspace_op request;
	u16 pending;

	if (task != current || !current->is_monitored || !current->mm)
		return -EPERM;
	if (copy_from_user(&request, (void __user *)user_arg, sizeof(request)))
		return -EFAULT;
	if (request.flags)
		return -EINVAL;

	pending = READ_ONCE(current->thread.deko_aspace_pending_op);
	switch (request.op) {
	case ARCH_DEKO_ASPACE_STATUS:
		break;
	case ARCH_DEKO_ASPACE_CHECKPOINT:
		if (pending)
			return -EBUSY;
		if (READ_ONCE(current->thread.deko_invocation_generation))
			return -EALREADY;
		WRITE_ONCE(current->thread.deko_aspace_pending_op,
			   DEKO_ASPACE_OP_CREATE_CHECKPOINT);
		WRITE_ONCE(current->thread.deko_lifecycle_started_ns, ktime_get_ns());
		WRITE_ONCE(current->thread.deko_checkpoint_boundary_ns, 0);
		WRITE_ONCE(current->thread.deko_last_derive_ns, 0);
		WRITE_ONCE(current->thread.deko_last_reset_boundary_ns, 0);
		WRITE_ONCE(current->thread.deko_warm_reset_count, 0);
		break;
	case ARCH_DEKO_ASPACE_RESET:
		if (pending)
			return -EBUSY;
		if (!READ_ONCE(current->thread.deko_invocation_generation))
			return -ENOENT;
		WRITE_ONCE(current->thread.deko_aspace_pending_op,
			   DEKO_ASPACE_OP_REWIND);
		WRITE_ONCE(current->thread.deko_reset_started_ns, ktime_get_ns());
		break;
	default:
		return -EINVAL;
	}

	request.pending_op = READ_ONCE(current->thread.deko_aspace_pending_op);
	request.generation =
		READ_ONCE(current->thread.deko_invocation_generation);
	request.scrubbed_bytes =
		READ_ONCE(current->thread.deko_last_reset_scrubbed_bytes);
	request.checkpoint_boundary_ns =
		READ_ONCE(current->thread.deko_checkpoint_boundary_ns);
	request.derive_ns = READ_ONCE(current->thread.deko_last_derive_ns);
	request.reset_boundary_ns =
		READ_ONCE(current->thread.deko_last_reset_boundary_ns);
	if (READ_ONCE(current->thread.deko_lifecycle_started_ns))
		request.lifecycle_elapsed_ns = ktime_get_ns() -
			READ_ONCE(current->thread.deko_lifecycle_started_ns);
	else
		request.lifecycle_elapsed_ns = 0;
	request.reset_count = READ_ONCE(current->thread.deko_warm_reset_count);
	if (copy_to_user((void __user *)user_arg, &request, sizeof(request)))
		return -EFAULT;
	return 0;
}

static int deko_prepare_exec_range_unlift_call(struct svsm_call *call,
					       struct svsm_ca *caa, void *arg)
{
	struct deko_exec_range_unlift_call_args *range = arg;
	struct deko_exec_range_unlift_req *req;

	if (!range->page_count ||
	    range->page_count > DEKO_EXEC_RANGE_UNLIFT_MAX_PAGES)
		return -EINVAL;

	req = (struct deko_exec_range_unlift_req *)caa->svsm_buffer;
	memset(req, 0, sizeof(*req));
	req->version = DEKO_EXEC_RANGE_UNLIFT_REQ_VERSION_V1;
	req->req_size = sizeof(*req);
	req->pid = current->pid;
	req->tgid = current->tgid;
	req->start_va = range->start;
	req->end_va = range->end;
	req->page_count = range->page_count;
	memcpy(req->page_gpas, range->page_gpas,
	       range->page_count * sizeof(req->page_gpas[0]));

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_EXEC_RANGE_UNLIFT);

	return 0;
}

static int deko_notify_monitor_exec_range_ready(unsigned long start,
						unsigned long end,
						const char *reason)
{
	struct deko_exec_range_ready_call_args args = {
		.start = start,
		.end = end,
	};
	struct svsm_call call = { 0 };
	int ret;

	if (!current->is_monitored)
		return 0;
	if (!start || start >= end)
		return -EINVAL;

	ret = deko_svsm_call_locked(&call, deko_prepare_exec_range_ready_call,
				    &args);
	if (ret < 0) {
		pr_err("Deko %s exec range lift failed pid=%d tgid=%d range=[0x%lx-0x%lx) ret=%d\n",
		       reason, current->pid, current->tgid, start, end, ret);
		return ret;
	}

	pr_debug("Deko %s exec range lifted pid=%d tgid=%d range=[0x%lx-0x%lx)\n",
		 reason, current->pid, current->tgid, start, end);
	return 0;
}

static int deko_notify_monitor_exec_range_unlift(unsigned long start,
						 unsigned long end,
						 const u64 *page_gpas,
						 unsigned int page_count,
						 const char *reason)
{
	struct deko_exec_range_unlift_call_args args = {
		.start = start,
		.end = end,
		.page_count = page_count,
	};
	struct svsm_call call = { 0 };
	int ret;

	if (!current->is_monitored)
		return 0;
	if (!start || start >= end || !page_count ||
	    page_count > DEKO_EXEC_RANGE_UNLIFT_MAX_PAGES)
		return -EINVAL;
	memcpy(args.page_gpas, page_gpas, page_count * sizeof(args.page_gpas[0]));

	ret = deko_svsm_call_locked(&call, deko_prepare_exec_range_unlift_call,
				    &args);
	if (ret < 0) {
		pr_err("Deko %s exec range unlift failed pid=%d tgid=%d range=[0x%lx-0x%lx) ret=%d\n",
		       reason, current->pid, current->tgid, start, end, ret);
		return ret;
	}

	pr_debug("Deko %s exec range unlifted pid=%d tgid=%d range=[0x%lx-0x%lx)\n",
		 reason, current->pid, current->tgid, start, end);
	return 0;
}

static struct deko_exec_pin_entry *
deko_exec_pin_find_locked(struct mm_struct *mm, unsigned long addr)
{
	struct deko_exec_pin_entry *entry;

	list_for_each_entry(entry, &deko_exec_pin_list, node) {
		if (entry->mm == mm && entry->addr == (addr & PAGE_MASK))
			return entry;
	}

	return NULL;
}

static int deko_pin_private_exec_page(struct mm_struct *mm, unsigned long addr,
				      const char *reason)
{
	struct deko_exec_pin_entry *entry;
	struct deko_exec_pin_entry *existing;
	struct page *page = NULL;
	unsigned long page_addr = addr & PAGE_MASK;
	u64 page_gpa = 0;
	bool anon_exclusive = false;
	long referenced;
	int locked = 1;
	int ret = 0;

	if (!mm)
		return -EINVAL;

	mmap_read_lock(mm);
	referenced = get_user_pages_remote(mm, page_addr, 1, FOLL_FORCE,
					   &page, &locked);
	if (locked)
		mmap_read_unlock(mm);
	if (referenced != 1) {
		pr_err("Deko %s exec page ref failed pid=%d addr=0x%lx referenced=%ld\n",
		       reason, current->pid, page_addr, referenced);
		return referenced < 0 ? (int)referenced : -EFAULT;
	}

	if (!PageAnon(page) || !PageAnonExclusive(page)) {
		pr_err("Deko %s exec pin rejected non-private page pid=%d addr=0x%lx anon=%d anon_exclusive=%d\n",
		       reason, current->pid, page_addr, PageAnon(page) ? 1 : 0,
		       PageAnonExclusive(page) ? 1 : 0);
		ret = -EFAULT;
		goto out_put;
	}

	if (!deko_lookup_user_page_state(mm, page_addr, &page_gpa,
					 &anon_exclusive) ||
	    !anon_exclusive ||
	    (page_gpa & PAGE_MASK) != ((u64)page_to_pfn(page) << PAGE_SHIFT)) {
		pr_err("Deko %s exec pin/PTE mismatch pid=%d addr=0x%lx gpa=0x%llx page_pfn=0x%lx anon_exclusive=%d\n",
		       reason, current->pid, page_addr,
		       (unsigned long long)page_gpa, page_to_pfn(page),
		       anon_exclusive ? 1 : 0);
		ret = -EFAULT;
		goto out_put;
	}

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry) {
		ret = -ENOMEM;
		goto out_put;
	}

	mutex_lock(&deko_exec_pin_lock);
	existing = deko_exec_pin_find_locked(mm, page_addr);
	if (existing) {
		ret = existing->page == page ? 0 : -EEXIST;
		mutex_unlock(&deko_exec_pin_lock);
		kfree(entry);
		goto out_put;
	}

	entry->mm = mm;
	entry->addr = page_addr;
	entry->page = page;
	list_add(&entry->node, &deko_exec_pin_list);
	mutex_unlock(&deko_exec_pin_lock);

	return 0;

out_put:
	put_page(page);
	return ret;
}

static unsigned long deko_unpin_exec_user_range_locked(struct mm_struct *mm,
						       unsigned long start,
						       unsigned long end)
{
	struct deko_exec_pin_entry *entry;
	struct deko_exec_pin_entry *tmp;
	unsigned long restored = 0;

	list_for_each_entry_safe(entry, tmp, &deko_exec_pin_list, node) {
		if (entry->mm != mm)
			continue;
		if (entry->addr < start || entry->addr >= end)
			continue;
		list_del(&entry->node);
		put_page(entry->page);
		kfree(entry);
		restored++;
	}

	return restored;
}

static unsigned long deko_unpin_all_exec_user_ranges_locked(struct mm_struct *mm)
{
	struct deko_exec_pin_entry *entry;
	struct deko_exec_pin_entry *tmp;
	unsigned long restored = 0;

	list_for_each_entry_safe(entry, tmp, &deko_exec_pin_list, node) {
		if (entry->mm != mm)
			continue;
		list_del(&entry->node);
		put_page(entry->page);
		kfree(entry);
		restored++;
	}

	return restored;
}

static bool deko_exec_pin_next_range_locked(struct mm_struct *mm,
					    unsigned long start,
					    unsigned long end,
					    unsigned long *range_start,
					    unsigned long *range_end)
{
	struct deko_exec_pin_entry *entry;
	unsigned long first = ULONG_MAX;
	bool extended;

	list_for_each_entry(entry, &deko_exec_pin_list, node) {
		if (entry->mm != mm)
			continue;
		if (entry->addr < start || entry->addr >= end)
			continue;
		if (entry->addr < first)
			first = entry->addr;
	}

	if (first == ULONG_MAX)
		return false;

	*range_start = first;
	*range_end = first + PAGE_SIZE;

	do {
		extended = false;
		list_for_each_entry(entry, &deko_exec_pin_list, node) {
			if (entry->mm != mm)
				continue;
			if (entry->addr == *range_end && *range_end < end) {
				*range_end += PAGE_SIZE;
				extended = true;
				break;
			}
		}
	} while (extended);

	return true;
}

static unsigned int deko_exec_pin_collect_gpas_locked(struct mm_struct *mm,
						      unsigned long start,
						      unsigned long end,
						      u64 *page_gpas,
						      unsigned int max_pages)
{
	unsigned long addr = start;
	unsigned int count = 0;

	while (addr < end && count < max_pages) {
		struct deko_exec_pin_entry *entry;

		entry = deko_exec_pin_find_locked(mm, addr);
		if (!entry)
			break;

		page_gpas[count++] = (u64)page_to_pfn(entry->page) << PAGE_SHIFT;
		addr += PAGE_SIZE;
	}

	return count;
}

int deko_unlift_exec_user_range(struct mm_struct *mm, unsigned long start_addr,
				unsigned long length, const char *reason)
{
	unsigned long end_addr;
	unsigned long cur;
	unsigned long unpinned;
	int ret;

	if (!mm || !length)
		return 0;
	if (check_add_overflow(start_addr, length, &end_addr))
		return -EINVAL;

	start_addr = PAGE_ALIGN_DOWN(start_addr);
	end_addr = PAGE_ALIGN(end_addr);
	if (start_addr >= end_addr)
		return 0;

	if (!current->is_monitored) {
		mutex_lock(&deko_exec_pin_lock);
		deko_unpin_exec_user_range_locked(mm, start_addr, end_addr);
		mutex_unlock(&deko_exec_pin_lock);
		return 0;
	}

	cur = start_addr;
	for (;;) {
		unsigned long sub_start;
		unsigned long sub_end;
		unsigned long notify_start;
		bool found;

		mutex_lock(&deko_exec_pin_lock);
		found = deko_exec_pin_next_range_locked(mm, cur, end_addr,
							&sub_start, &sub_end);
		mutex_unlock(&deko_exec_pin_lock);
		if (!found)
			break;

		notify_start = sub_start;
		while (notify_start < sub_end) {
			u64 page_gpas[DEKO_EXEC_RANGE_UNLIFT_MAX_PAGES];
			unsigned int page_count;
			unsigned long notify_end;

			mutex_lock(&deko_exec_pin_lock);
			page_count = deko_exec_pin_collect_gpas_locked(
				mm, notify_start, sub_end, page_gpas,
				DEKO_EXEC_RANGE_UNLIFT_MAX_PAGES);
			mutex_unlock(&deko_exec_pin_lock);
			if (!page_count)
				return -EFAULT;
			notify_end = notify_start + page_count * PAGE_SIZE;
			ret = deko_notify_monitor_exec_range_unlift(notify_start,
								   notify_end,
								   page_gpas,
								   page_count,
								   reason);
			if (ret < 0)
				return ret;
			notify_start = notify_end;
		}

		if (sub_end <= cur)
			return -EFAULT;
		cur = sub_end;
	}

	mutex_lock(&deko_exec_pin_lock);
	unpinned = deko_unpin_exec_user_range_locked(mm, start_addr, end_addr);
	mutex_unlock(&deko_exec_pin_lock);

	if (unpinned)
		pr_debug("Deko %s exec range page refs released pid=%d range=[0x%lx-0x%lx) pages=%lu\n",
			 reason, current->pid, start_addr, end_addr, unpinned);

	return 0;
}
EXPORT_SYMBOL_GPL(deko_unlift_exec_user_range);

int deko_unlift_all_exec_user_ranges(struct mm_struct *mm, const char *reason)
{
	unsigned long start = 0;
	int ret;

	if (!mm)
		return 0;
	if (!current->is_monitored) {
		mutex_lock(&deko_exec_pin_lock);
		deko_unpin_all_exec_user_ranges_locked(mm);
		mutex_unlock(&deko_exec_pin_lock);
		return 0;
	}

	for (;;) {
		unsigned long sub_start;
		unsigned long sub_end;
		bool found;

		mutex_lock(&deko_exec_pin_lock);
		found = deko_exec_pin_next_range_locked(mm, start, TASK_SIZE_MAX,
							&sub_start, &sub_end);
		mutex_unlock(&deko_exec_pin_lock);
		if (!found)
			break;

		ret = deko_unlift_exec_user_range(mm, sub_start,
						  sub_end - sub_start, reason);
		if (ret < 0)
			return ret;

		if (sub_end <= start)
			return -EFAULT;
		start = sub_end;
	}

	mutex_lock(&deko_exec_pin_lock);
	deko_unpin_all_exec_user_ranges_locked(mm);
	mutex_unlock(&deko_exec_pin_lock);

	return 0;
}
EXPORT_SYMBOL_GPL(deko_unlift_all_exec_user_ranges);

struct deko_exit_call_args {
	u16 version;
	bool exec_span;
	unsigned long exec_span_base;
};

static int deko_prepare_exit_call(struct svsm_call *call, struct svsm_ca *caa,
				  void *arg)
{
	struct deko_exit_call_args *args = arg;
	struct deko_new_app_req *req;

	req = (struct deko_new_app_req *)caa->svsm_buffer;
	memset(req, 0, sizeof(*req));
	req->version = args->version;
	req->req_size = args->version == DEKO_NEW_APP_REQ_VERSION_V4 ?
				sizeof(*req) : DEKO_NEW_APP_REQ_SIZE_V3;
	req->tgid = current->tgid;
	req->pid = current->pid;
	req->ppid = current->real_parent->pid;
	req->app_type = DEKO_DOCKER_APPS;
	if (args->exec_span) {
		req->exec_span_base = args->exec_span_base;
		req->exec_span_size = DEKO_EXEC_SPAN_SIZE;
		req->exec_span_pml4_index =
			args->exec_span_base >> DEKO_EXEC_SPAN_SHIFT;
	}

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_REPORT_APP);
	call->r8 = 0; /* Not a creation event */

	return 0;
}

static struct deko_domain_entry *deko_domain_find_locked(u64 mnt_ns_id)
{
	struct deko_domain_entry *entry;

	hash_for_each_possible(deko_domain_table, entry, node, mnt_ns_id) {
		if (entry->mnt_ns_id == mnt_ns_id)
			return entry;
	}

	return NULL;
}

int deko_domain_bind(u64 mnt_ns_id, u32 domain_id)
{
	struct deko_domain_entry *entry;

	if (!mnt_ns_id || !domain_id)
		return -EINVAL;

	mutex_lock(&deko_domain_lock);

	entry = deko_domain_find_locked(mnt_ns_id);
	if (entry) {
		int ret = (entry->domain_id == domain_id) ? 0 : -EEXIST;

		mutex_unlock(&deko_domain_lock);
		return ret;
	}

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry) {
		mutex_unlock(&deko_domain_lock);
		return -ENOMEM;
	}

	entry->mnt_ns_id = mnt_ns_id;
	entry->domain_id = domain_id;
	hash_add(deko_domain_table, &entry->node, entry->mnt_ns_id);

	mutex_unlock(&deko_domain_lock);

	pr_debug("bind mnt_ns_id=%llu domain_id=%u\n", mnt_ns_id, domain_id);
	return 0;
}
EXPORT_SYMBOL_GPL(deko_domain_bind);

int deko_domain_lookup(u64 mnt_ns_id, u32 *domain_id)
{
	struct deko_domain_entry *entry;
	int ret = -ENOENT;

	if (!mnt_ns_id || !domain_id)
		return -EINVAL;

	mutex_lock(&deko_domain_lock);
	entry = deko_domain_find_locked(mnt_ns_id);
	if (entry) {
		*domain_id = entry->domain_id;
		ret = 0;
	}
	mutex_unlock(&deko_domain_lock);

	return ret;
}
EXPORT_SYMBOL_GPL(deko_domain_lookup);

int deko_domain_unbind(u64 mnt_ns_id, u32 domain_id)
{
	struct deko_domain_entry *entry;

	if (!mnt_ns_id)
		return -EINVAL;

	mutex_lock(&deko_domain_lock);
	entry = deko_domain_find_locked(mnt_ns_id);
	if (!entry) {
		mutex_unlock(&deko_domain_lock);
		return -ENOENT;
	}
	if (domain_id && entry->domain_id != domain_id) {
		mutex_unlock(&deko_domain_lock);
		return -EEXIST;
	}
	hash_del(&entry->node);
	mutex_unlock(&deko_domain_lock);
	pr_debug("unbind mnt_ns_id=%llu domain_id=%u\n", entry->mnt_ns_id,
		 entry->domain_id);
	kfree(entry);
	return 0;
}
EXPORT_SYMBOL_GPL(deko_domain_unbind);

extern const sys_call_ptr_t sys_call_table[];

#define DEKO_SYSCALL_MAX_RESTARTS 64

static bool deko_syscall_wants_restart(long ret)
{
	return ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
	       ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK;
}

/*
 * A forwarded syscall never returns to user mode through Linux, so the
 * return-to-user signal step that consumes the kernel-internal restart codes
 * never runs and the protected application would see them as errno values.
 * Do that step here: let get_signal() run pending signal work and default
 * actions, then restart the call as Linux does when no handler is delivered.
 * A protected context cannot take a Linux signal handler, so a signal that
 * wants one ends the call with -EINTR (-ERESTARTNOINTR always restarts).
 */
static long deko_finish_interrupted_syscall(sys_call_ptr_t fn,
					    struct pt_regs *regs, long ret)
{
	unsigned int restarts = 0;

	while (deko_syscall_wants_restart(ret)) {
		struct ksignal ksig;

		if (fatal_signal_pending(current) ||
		    ++restarts > DEKO_SYSCALL_MAX_RESTARTS)
			return -EINTR;
		if (restarts == 1)
			pr_warn_ratelimited("Deko: restarting forwarded syscall nr=%lu after %ld pid=%d\n",
					    regs->orig_ax, ret, current->pid);
		if (deko_signal_held(current->pid))
			return ret; /* the engine resolves the restart code */
		if (get_signal(&ksig)) {
			/*
			 * A handled signal: the engine delivers it and decides
			 * between -EINTR and a restart from its handler flags.
			 */
			deko_hold_signal(&ksig);
			return ret;
		}
		if (ret == -ERESTART_RESTARTBLOCK)
			ret = current->restart_block.fn(&current->restart_block);
		else
			ret = fn(regs);
	}
	return ret;
}

struct deko_syscall_entry {
	u64 req_id;
	u64 ax;
	u64 di, si, dx, r10, r8, r9;
	u64 ret;
	u32 state;
	u32 _reserved;
};

struct deko_syscall_ring {
	u32 magic;
	u16 version;
	u16 capacity;
	u32 head;
	u32 tail;
	u32 poller_state;
	/* Untrusted performance hint; never authorizes or completes a request. */
	u32 producer_state;
	u64 poller_heartbeat;
	struct deko_syscall_entry entries[DEKO_RING_CAPACITY];
};

struct deko_shared_ring_buf {
	struct deko_syscall_ring tx;
	struct deko_syscall_ring rx;
};

struct deko_syscall_body {
	u64 ax;
	u64 di;
	u64 si;
	u64 dx;
	u64 r10;
	u64 r8;
	u64 r9;
	u64 rcx;
	u64 r11;
	/* Frozen monitor ABI: byte 0x48 carries the active guest CR3. */
	u64 cr3;
};

static int deko_run_data_alias_canary(struct deko_syscall_body *syscall_body,
				      unsigned long syscall_nr)
{
	u64 original_pte_value = 0;
	u64 source_pfn_bits = 0;
	int ret = 0;

	if (!READ_ONCE(sysctl_deko_data_alias_canary) || !current->is_monitored ||
	    syscall_nr != __NR_getpid)
		return 0;

	if (syscall_body->dx == DEKO_DATA_ALIAS_CANARY_REGISTER_MAGIC) {
		mutex_lock(&deko_data_alias_canary_lock);
		ret = deko_data_alias_canary_leaf_pfn(current->mm,
						       syscall_body->di,
						       &source_pfn_bits, false,
						       NULL, 0);
		if (!ret) {
			deko_data_alias_canary_source_pfn_bits = source_pfn_bits;
			deko_data_alias_canary_source_pid = current->pid;
			deko_data_alias_canary_source_valid = true;
		}
		mutex_unlock(&deko_data_alias_canary_lock);
		if (!ret)
			pr_err("data-alias canary registered protected source pid=%d va=0x%llx pfn_bits=0x%llx\n",
			       current->pid,
			       (unsigned long long)syscall_body->di,
			       (unsigned long long)source_pfn_bits);
		return ret;
	}

	if (syscall_body->dx != DEKO_DATA_ALIAS_CANARY_INJECT_MAGIC)
		return 0;

	mutex_lock(&deko_data_alias_canary_lock);
	if (!deko_data_alias_canary_source_valid ||
	    deko_data_alias_canary_source_pid == current->pid) {
		ret = -ENOENT;
	} else {
		source_pfn_bits = deko_data_alias_canary_source_pfn_bits;
		ret = deko_data_alias_canary_leaf_pfn(current->mm,
						       syscall_body->di,
						       &source_pfn_bits, true,
						       &original_pte_value, 0);
		if (!ret) {
			current->deko_data_alias_canary_target_va =
				syscall_body->di;
			current->deko_data_alias_canary_original_pte =
				original_pte_value;
			current->deko_data_alias_canary_foreign_pfn_bits =
				source_pfn_bits;
			WRITE_ONCE(current->deko_data_alias_canary_target_valid,
				   true);
		}
	}
	mutex_unlock(&deko_data_alias_canary_lock);
	if (!ret)
		pr_err("data-alias canary injected foreign PTE source_pid=%d target_pid=%d target_va=0x%llx pfn_bits=0x%llx\n",
		       deko_data_alias_canary_source_pid, current->pid,
		       (unsigned long long)syscall_body->di,
		       (unsigned long long)source_pfn_bits);
	return ret;
}

/*
 * Keep the deliberately corrupt Linux page table long enough for VMPL0 to
 * inspect and reject it, then restore Linux's original leaf before exit_mmap()
 * performs its ordinary rmap accounting.  This is test-harness hygiene only:
 * VMPL0 has already made the fail-closed decision, and Linux remains outside
 * the TCB.  No explicit TLB operation is needed because the rejected task is
 * never returned to userspace and the normal mm teardown follows immediately.
 */
static void deko_cleanup_data_alias_canary(void)
{
	u64 original_pfn_bits;
	u64 foreign_pfn_bits;
	unsigned long target_va;
	bool restored = false;
	int ret = 0;

	mutex_lock(&deko_data_alias_canary_lock);
	if (READ_ONCE(current->deko_data_alias_canary_target_valid)) {
		target_va = current->deko_data_alias_canary_target_va;
		foreign_pfn_bits =
			current->deko_data_alias_canary_foreign_pfn_bits;
		original_pfn_bits =
			current->deko_data_alias_canary_original_pte &
			PTE_PFN_MASK;
		if (!current->mm) {
			ret = -ESRCH;
		} else {
			ret = deko_data_alias_canary_leaf_pfn(
				current->mm, target_va, &original_pfn_bits, true,
				NULL, foreign_pfn_bits);
			restored = ret == 0;
		}
		WRITE_ONCE(current->deko_data_alias_canary_target_valid,
			   false);
	} else {
		target_va = 0;
	}
	if (deko_data_alias_canary_source_valid &&
	    deko_data_alias_canary_source_pid == current->pid)
		deko_data_alias_canary_source_valid = false;
	mutex_unlock(&deko_data_alias_canary_lock);

	if (restored)
		pr_err("data-alias canary restored rejected target PTE pid=%d va=0x%lx\n",
		       current->pid, target_va);
	else if (ret)
		pr_warn("data-alias canary target cleanup failed pid=%d va=0x%lx ret=%d\n",
			current->pid, target_va, ret);
}

struct deko_migration_req {
	u32 old_cpu;
	u32 new_cpu;
	u32 pid;
	u32 _reserved;
	u64 kernel_gs_base; /*  Linux Per-CPU  */
	u64 user_gs_base; /*  TLS  */
};

struct deko_shared_buf {
	struct deko_syscall_body syscall_body;
	void *buf;
	void *alias_buf;
	u64 alias_len;
	struct deko_page_fault_frame page_fault;
};

struct deko_ring_poller {
	struct deko_shared_buf *buf;
	struct deko_syscall_ring *ring;
	struct task_struct *owner;
	struct task_struct *task;
	struct completion exited;
	wait_queue_head_t completion_wait;
	wait_queue_head_t work_wait;
	atomic_t work_seq;
	int msi_slot;
	u64 last_owner_safepoint_ns;
	bool stop;
	bool started;
};

#include "deko-msi.h"

struct deko_page_fault_progress {
	u64 fault_va;
	u64 rip;
	u64 error_code;
	u32 access;
	u32 reason;
	unsigned int repeats;
};

struct deko_handoff_checkpoint {
	u64 seq;
	u32 pid;
	u32 owner_cpu;
	u64 generation;
	u64 user_rsp;
	u64 user_gs_base;
	u64 kernel_gs_base;
	bool valid;
};

struct deko_migration_state {
	u32 committed_owner_cpu;
	u64 committed_generation;
	u32 staged_target_cpu;
	u32 expected_owner_cpu;
	u64 expected_source_generation;
	u64 staged_generation;
	bool pending;
};

/*
 * The VMPL1/VMPL2 transport alias is a shared shmem mapping so that the same
 * frames appear in two address spaces: the protected mm (where VMPL1 reads
 * and writes them) and a per-proxy service mm.  Linux serves ordinary
 * forwarded syscalls on the service mm, whose page tables are never frozen by
 * VMPL0; only memory/process lifecycle calls touch the protected mm.
 */
struct deko_alias_backing {
	struct file *file;
	unsigned long len;
	struct vm_special_mapping svc_spec;
};

static struct mm_struct *deko_svc_mm_enter(struct mm_struct *svc);
static void deko_svc_mm_exit(struct mm_struct *svc, struct mm_struct *old);

/* Write-fault every alias page in mm so each PTE is present, dirty, young. */
static int deko_alias_prefault(struct mm_struct *mm, unsigned long addr,
			       unsigned long len)
{
	unsigned long off;

	for (off = 0; off < len; off += PAGE_SIZE) {
		struct page *page = NULL;
		int locked = 1;
		long got;

		mmap_read_lock(mm);
		got = get_user_pages_remote(mm, addr + off, 1,
					    FOLL_WRITE | FOLL_FORCE, &page,
					    &locked);
		if (locked)
			mmap_read_unlock(mm);
		if (got != 1)
			return got < 0 ? (int)got : -EFAULT;
		put_page(page);
	}
	return 0;
}

static void deko_alias_backing_free(struct deko_alias_backing *b)
{
	if (!b)
		return;
	if (b->file)
		fput(b->file);
	kfree(b);
}

/* Allocate a hidden reserved user VMA not visible to the application,
 * provided as a communication channel between VMPL1 and VMPL2, and the
 * matching service mm.
 */
static int deko_alloc_hidden_user_alias(struct mm_struct *mm,
					unsigned long *alias_addr,
					unsigned long len,
					struct deko_alias_backing **backing_out,
					struct mm_struct **svc_out)
{
	struct deko_alias_backing *b;
	struct mm_struct *svc = NULL;
	unsigned long addr;
	int ret;

	if (!mm || mm != current->mm || !alias_addr || !len || !backing_out ||
	    !svc_out || (len & ~PAGE_MASK))
		return -EINVAL;
	*backing_out = NULL;
	*svc_out = NULL;

	b = kzalloc(sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	b->len = len;
	b->file = shmem_file_setup("deko_alias", len, VM_NORESERVE);
	if (IS_ERR(b->file)) {
		ret = PTR_ERR(b->file);
		b->file = NULL;
		goto fail_backing;
	}

	/* Pick the address exactly like the former anonymous alias. */
	addr = vm_mmap(NULL, 0, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (!IS_ERR_VALUE(addr)) {
		unsigned long fixed = vm_mmap(b->file, addr, len,
					      PROT_READ | PROT_WRITE,
					      MAP_SHARED | MAP_FIXED, 0);

		if (fixed != addr) {
			vm_munmap(addr, len);
			addr = IS_ERR_VALUE(fixed) ? fixed : (unsigned long)-EFAULT;
		}
	}
	if (IS_ERR_VALUE(addr) || !addr) {
		if (!addr)
			addr = (unsigned long)-EFAULT;
		ret = (int)addr;
		pr_err("Deko alias setup failed at real mmap ret=%d\n", ret);
		addr = 0;
		goto fail_backing;
	}
	ret = deko_alias_prefault(mm, addr, len);
	if (ret) {
		pr_err("Deko alias setup failed at real prefault ret=%d\n", ret);
		goto fail_real;
	}

	svc = mm_alloc();
	if (!svc) {
		ret = -ENOMEM;
		goto fail_real;
	}
	/* exec normally sets these; the service mm mirrors the protected mm. */
	svc->task_size = mm->task_size;
	arch_pick_mmap_layout(svc, &current->signal->rlim[RLIMIT_STACK]);
	/*
	 * Map the same shmem pages into the service mm.  The PTEs are inserted
	 * up front, so Linux's accesses never fault there; this mm is never
	 * frozen by VMPL0, so no A/D bit must be pre-set.
	 */
	b->svc_spec.name = "[deko_alias]";
	if (mmap_write_lock_killable(svc)) {
		ret = -EINTR;
		goto fail_svc;
	}
	{
		struct vm_area_struct *vma;
		unsigned long off;

		vma = _install_special_mapping(svc, addr, len,
					       VM_READ | VM_WRITE | VM_MAYREAD |
					       VM_MAYWRITE | VM_SHARED |
					       VM_MAYSHARE | VM_MIXEDMAP |
					       VM_DONTEXPAND | VM_DONTDUMP,
					       &b->svc_spec);
		ret = IS_ERR(vma) ? PTR_ERR(vma) : 0;
		for (off = 0; !ret && off < len; off += PAGE_SIZE) {
			struct page *page;

			page = shmem_read_mapping_page(b->file->f_mapping,
						       off >> PAGE_SHIFT);
			if (IS_ERR(page)) {
				ret = PTR_ERR(page);
				break;
			}
			ret = vm_insert_page(vma, addr + off, page);
			put_page(page);
		}
	}
	mmap_write_unlock(svc);
	if (ret) {
		pr_err("Deko alias setup failed at svc map ret=%d\n", ret);
		goto fail_svc;
	}

	*alias_addr = addr;
	*backing_out = b;
	*svc_out = svc;
	pr_info("Deko alias ready pid=%d addr=0x%lx svc_mm=%px\n", current->pid, addr, svc);
	return 0;

fail_svc:
	mmput(svc);
fail_real:
	vm_munmap(addr, len);
fail_backing:
	deko_alias_backing_free(b);
	return ret;
}

static void deko_free_hidden_user_alias(unsigned long alias_addr,
					unsigned long len,
					struct deko_alias_backing *backing,
					struct mm_struct *svc)
{
	if (svc)
		mmput(svc);
	if (alias_addr && len)
		vm_munmap(alias_addr, len);
	deko_alias_backing_free(backing);
}

/*
 * Exactly the calls for which VMPL0 opens the protected mm's frozen tree
 * (memory/process lifecycle and MM control); every other forwarded call runs
 * on the service mm. arch_prctl is not among them: VMPL1 forwards only
 * ARCH_SET/GET_FS/GS and ARCH_DEKO_ASPACE_OP with staged alias pointers,
 * none of which changes a mapping, so the tree stays frozen across it.
 */
static bool deko_syscall_needs_real_mm(unsigned long nr)
{
	switch (nr) {
	case __NR_mmap:
	case __NR_brk:
	case __NR_mprotect:
	case __NR_munmap:
	case __NR_mremap:
	case __NR_clone:
	case __NR_clone3:
	case __NR_fork:
	case __NR_vfork:
	case __NR_exit:
	case __NR_exit_group:
	case __NR_madvise:
	case __NR_prctl:
		return true;
	default:
		return false;
	}
}

/* Temporarily run the current task on svc; returns the mm to restore. */
static struct mm_struct *deko_svc_mm_enter(struct mm_struct *svc)
{
	struct task_struct *tsk = current;
	struct mm_struct *old = tsk->mm;
	unsigned long flags;

	if (!svc || !old || old == svc)
		return NULL;
	/*
	 * Like execve(), move the task's scheduler MM CID from the old mm to
	 * the new one; the scheduler indexes per-mm CID state by tsk->mm.
	 */
	sched_mm_cid_before_execve(tsk);
	mmgrab(svc);
	task_lock(tsk);
	local_irq_save(flags);
	tsk->active_mm = svc;
	tsk->mm = svc;
	switch_mm_irqs_off(old, svc, tsk);
	local_irq_restore(flags);
	task_unlock(tsk);
	sched_mm_cid_after_execve(tsk);
	return old;
}

static void deko_svc_mm_exit(struct mm_struct *svc, struct mm_struct *old)
{
	struct task_struct *tsk = current;
	unsigned long flags;

	if (!old)
		return;
	sched_mm_cid_before_execve(tsk);
	task_lock(tsk);
	local_irq_save(flags);
	tsk->active_mm = old;
	tsk->mm = old;
	switch_mm_irqs_off(svc, old, tsk);
	local_irq_restore(flags);
	task_unlock(tsk);
	sched_mm_cid_after_execve(tsk);
	mmdrop(svc);
}

static inline bool is_exit_syscall(u64 syscall_num)
{
	return syscall_num == __NR_exit || syscall_num == __NR_exit_group;
}

static inline bool deko_memory_lifecycle_syscall(u64 syscall_num)
{
	switch (syscall_num) {
	case __NR_mmap:
	case __NR_brk:
	case __NR_mprotect:
	case __NR_pkey_mprotect:
	case __NR_munmap:
	case __NR_mremap:
	case __NR_madvise:
		return true;
	default:
		return false;
	}
}

static int deko_checked_page_range(unsigned long start, unsigned long length,
				   unsigned long *end_out)
{
	unsigned long rounded_length;
	unsigned long end;

	if (!length || !end_out || !PAGE_ALIGNED(start) ||
	    check_add_overflow(length, PAGE_SIZE - 1, &rounded_length))
		return -EINVAL;
	rounded_length &= PAGE_MASK;
	if (!rounded_length || check_add_overflow(start, rounded_length, &end) ||
	    end > TASK_SIZE_MAX)
		return -EINVAL;

	*end_out = end;
	return 0;
}

static int deko_prepare_data_pin_transition(
	const struct deko_syscall_body *syscall_body, unsigned long syscall_nr,
	unsigned long returned_value, unsigned long old_brk,
	struct deko_data_pin_transition *transition)
{
	struct deko_data_pin_transition next = {
		.awaiting_monitor = true,
		.kind = DEKO_DATA_PIN_TRANSITION_NONE,
	};
	unsigned long end;
	int ret;

	if (!syscall_body || !transition ||
	    !deko_memory_lifecycle_syscall(syscall_nr))
		return -EINVAL;
	if (transition->awaiting_monitor)
		return -EBUSY;

	switch (syscall_nr) {
	case __NR_mmap:
		if (IS_ERR_VALUE(returned_value) ||
		    !(syscall_body->r10 & MAP_FIXED))
			break;
		if (returned_value != syscall_body->di)
			return -EPROTO;
		ret = deko_checked_page_range(returned_value, syscall_body->si,
					      &end);
		if (ret < 0)
			return ret;
		next.kind = DEKO_DATA_PIN_TRANSITION_UNPIN_RANGE;
		next.old_start = returned_value;
		next.old_end = end;
		break;
	case __NR_munmap:
		if (IS_ERR_VALUE(returned_value))
			break;
		if (returned_value != 0)
			return -EPROTO;
		ret = deko_checked_page_range(syscall_body->di, syscall_body->si,
					      &end);
		if (ret < 0)
			return ret;
		next.kind = DEKO_DATA_PIN_TRANSITION_UNPIN_RANGE;
		next.old_start = syscall_body->di;
		next.old_end = end;
		break;
	case __NR_brk:
		if (!old_brk || returned_value >= old_brk)
			break;
		if (returned_value > ULONG_MAX - (PAGE_SIZE - 1) ||
		    old_brk > ULONG_MAX - (PAGE_SIZE - 1))
			return -EINVAL;
		next.old_start = PAGE_ALIGN(returned_value);
		next.old_end = PAGE_ALIGN(old_brk);
		if (next.old_start < next.old_end) {
			next.kind = DEKO_DATA_PIN_TRANSITION_UNPIN_RANGE;
			if (next.old_end > TASK_SIZE_MAX)
				return -EINVAL;
		}
		break;
	case __NR_mremap:
		if (IS_ERR_VALUE(returned_value))
			break;
		ret = deko_checked_page_range(syscall_body->di,
					      syscall_body->si, &next.old_end);
		if (ret < 0)
			return ret;
		ret = deko_checked_page_range(returned_value, syscall_body->dx,
					      &next.new_end);
		if (ret < 0)
			return ret;
		next.kind = DEKO_DATA_PIN_TRANSITION_MREMAP;
		next.old_start = syscall_body->di;
		next.new_start = returned_value;
		next.replace_destination =
			(syscall_body->r10 & MREMAP_FIXED) != 0;
		if (next.new_start != next.old_start &&
		    next.old_start < next.new_end &&
		    next.new_start < next.old_end)
			return -EINVAL;
		break;
	default:
		break;
	}

	*transition = next;
	return 0;
}

static inline bool deko_ring_poller_syscall_eligible(u64 syscall_num)
{
	switch (syscall_num) {
	/*
	 * These primitives do not require the owner's per-thread register or
	 * signal state. create_io_thread() shares VM, FS, files, credentials,
	 * namespaces, and the thread group, so executing them here preserves
	 * their process-visible semantics while avoiding a VMPL round trip.
	 * The clock and descriptor-control operations below are bounded local
	 * work: none waits for external readiness.  accept is handled separately
	 * because only a nonblocking listening descriptor has that property.
	 * Keep this an explicit allowlist: lifecycle and unknown syscalls must
	 * continue through the owner, where monitor quarantine and completion
	 * processing are serialized with protected execution.
	 */
	case __NR_getppid:
	case __NR_stat:
	case __NR_fstat:
	case __NR_newfstatat:
	case __NR_open:
	case __NR_openat:
	case __NR_close:
	case __NR_lseek:
	case __NR_setsockopt:
	case __NR_epoll_ctl:
		return true;
	default:
		return false;
	}
}

/*
 * The poller must not claim descriptor operations that can wait for external
 * readiness.  O_NONBLOCK and MSG_DONTWAIT make that contract explicit.  A
 * normal regular file is also bounded by storage service rather than peer
 * readiness; anonymous-inode "regular" files (eventfd, timerfd, and similar)
 * are excluded because their reads can block.  VMPL2 owns this file metadata,
 * so the result is only a scheduling decision and never a security decision.
 */
static bool deko_ring_fd_operation_is_poll_safe(u64 fd_num)
{
	struct fd fd;
	struct file *file;
	struct inode *inode;
	bool safe;

	if (fd_num > INT_MAX)
		return true;

	fd = fdget((int)fd_num);
	if (fd_empty(fd))
		return true;

	file = fd_file(fd);
	inode = file_inode(file);
	safe = (READ_ONCE(file->f_flags) & O_NONBLOCK) != 0 ||
		(S_ISREG(inode->i_mode) &&
		 READ_ONCE(inode->i_sb->s_magic) != ANON_INODE_FS_MAGIC) ||
		S_ISDIR(inode->i_mode);
	fdput(fd);
	return safe;
}

/*
 * A blocking sendto/recvfrom on a socket whose operation would complete now
 * returns the same result with MSG_DONTWAIT: a stream send with room for the
 * whole payload, a writable datagram socket, or a receive (without
 * MSG_WAITALL) with data queued.  The poller may then run it with
 * MSG_DONTWAIT and hand any -EAGAIN race back to the owner unchanged.
 */
static bool deko_ring_sock_completes_now(const struct deko_syscall_entry *entry)
{
	u64 syscall_num = READ_ONCE(entry->ax);
	u64 fd_num = READ_ONCE(entry->di);
	u64 len = READ_ONCE(entry->dx);
	u64 flags = READ_ONCE(entry->r10);
	struct socket *sock;
	struct sock *sk;
	bool ok = false;
	int err;

	if (syscall_num != __NR_sendto && syscall_num != __NR_recvfrom)
		return false;
	if (fd_num > INT_MAX || len > SZ_64K || (flags & MSG_WAITALL))
		return false;
	sock = sockfd_lookup((int)fd_num, &err);
	if (!sock)
		return false;
	sk = sock->sk;
	if (sk) {
		if (syscall_num == __NR_sendto) {
			if (sk->sk_type == SOCK_STREAM)
				ok = READ_ONCE(sk->sk_state) == TCP_ESTABLISHED &&
				     sk_stream_wspace(sk) >= (int)len;
			else if (sk->sk_type == SOCK_DGRAM)
				ok = sock_writeable(sk);
		} else {
			ok = !skb_queue_empty_lockless(&sk->sk_receive_queue);
		}
	}
	sockfd_put(sock);
	return ok;
}

static bool deko_ring_sock_needs_dontwait(const struct deko_syscall_entry *entry)
{
	u64 syscall_num = READ_ONCE(entry->ax);

	return (syscall_num == __NR_sendto || syscall_num == __NR_recvfrom) &&
	       (READ_ONCE(entry->r10) & MSG_DONTWAIT) == 0 &&
	       !deko_ring_fd_operation_is_poll_safe(READ_ONCE(entry->di));
}

static bool
deko_ring_entry_blocks_by_contract(const struct deko_syscall_entry *entry)
{
	u64 syscall_num = READ_ONCE(entry->ax);

	switch (syscall_num) {
	case __NR_epoll_wait_old:
	case __NR_epoll_wait:
	case __NR_epoll_pwait:
		return READ_ONCE(entry->r10) != 0;
#ifdef __NR_epoll_pwait2
	case __NR_epoll_pwait2:
		return true;
#endif
	case __NR_accept:
	case __NR_accept4:
		return !deko_ring_fd_operation_is_poll_safe(
			READ_ONCE(entry->di));
	case __NR_read:
	case __NR_write:
	case __NR_pread64:
	case __NR_pwrite64:
	case __NR_readv:
	case __NR_writev:
		return !deko_ring_fd_operation_is_poll_safe(
			READ_ONCE(entry->di));
	case __NR_recvfrom:
	case __NR_sendto:
		return (READ_ONCE(entry->r10) & MSG_DONTWAIT) == 0 &&
		       !deko_ring_fd_operation_is_poll_safe(
			       READ_ONCE(entry->di));
	case __NR_futex:
		if (READ_ONCE(entry->si) == DEKO_FUTEX_PROXY_BLOCK)
			return true;
		switch (READ_ONCE(entry->si) & FUTEX_CMD_MASK) {
		case FUTEX_WAIT:
		case FUTEX_WAIT_BITSET:
		case FUTEX_WAIT_REQUEUE_PI:
		case FUTEX_LOCK_PI:
		case FUTEX_LOCK_PI2:
			return true;
		default:
			return false;
		}
	case __NR_poll:
	case __NR_ppoll:
	case __NR_select:
	case __NR_pselect6:
	case __NR_nanosleep:
	case __NR_clock_nanosleep:
		return true;
	default:
		return false;
	}
}

static inline bool
deko_syscall_ring_entry_has_flag(const struct deko_syscall_entry *entry,
				 u32 flag)
{
	return (READ_ONCE(entry->_reserved) & flag) != 0;
}

static inline bool
deko_ring_poller_entry_eligible(const struct deko_syscall_entry *entry)
{
	u64 syscall_num = READ_ONCE(entry->ax);

	if (deko_ring_poller_syscall_eligible(syscall_num))
		return true;

	switch (syscall_num) {
	case __NR_read:
	case __NR_write:
	case __NR_pread64:
	case __NR_pwrite64:
	case __NR_readv:
	case __NR_writev:
		return deko_ring_fd_operation_is_poll_safe(
			READ_ONCE(entry->di));
	case __NR_recvfrom:
	case __NR_sendto:
		return (READ_ONCE(entry->r10) & MSG_DONTWAIT) != 0 ||
		       deko_ring_fd_operation_is_poll_safe(
			       READ_ONCE(entry->di)) ||
		       deko_ring_sock_completes_now(entry);
	case __NR_sendfile:
		return deko_ring_fd_operation_is_poll_safe(
			       READ_ONCE(entry->di)) &&
		       deko_ring_fd_operation_is_poll_safe(
			       READ_ONCE(entry->si));
	case __NR_accept:
	case __NR_accept4:
		return deko_ring_fd_operation_is_poll_safe(
			READ_ONCE(entry->di));
	case __NR_epoll_wait_old:
	case __NR_epoll_wait:
		return deko_syscall_ring_entry_has_flag(
			entry, DEKO_SYSCALL_RING_ENTRY_FLAG_EPOLL_PEEK);
	default:
		return false;
	}
}

static inline bool deko_ring_poller_may_claim(
	const struct deko_syscall_ring *ring,
	const struct deko_syscall_entry *entry)
{
	/*
	 * A flagged epoll_wait is only a bounded readiness wait during the
	 * monitor-defined VMPL1 asynchronous epoch. If the per-request epoch expires,
	 * VMPL0 clears the shared hint before entering the owner fallback, leaving
	 * the unchanged remainder of a long blocking operation for that owner. The
	 * hint is not authorization: entry publication and VMPL0 completion
	 * validation remain authoritative even if VMPL2 forges it.
	 */
	if (!deko_ring_poller_entry_eligible(entry))
		return false;
	if (deko_syscall_ring_entry_has_flag(
		    entry, DEKO_SYSCALL_RING_ENTRY_FLAG_EPOLL_PEEK))
		return READ_ONCE(ring->producer_state) ==
		       DEKO_RING_PRODUCER_ACTIVE;
	return true;
}

static inline bool deko_ring_poller_syscall_dangerous(u64 syscall_num)
{
	switch (syscall_num) {
	case __NR_exit:
	case __NR_exit_group:
	case __NR_clone:
	case __NR_clone3:
	case __NR_fork:
	case __NR_vfork:
	case __NR_execve:
	case __NR_execveat:
		return true;
	default:
		return false;
	}
}

static void deko_log_vma_attrs_for_range(struct mm_struct *mm,
					 unsigned long start_addr,
					 unsigned long end_addr,
					 unsigned long prot, const char *reason)
{
	struct vm_area_struct *vma;
	VMA_ITERATOR(vmi, mm, start_addr);
	bool saw_overlap = false;

	if (!mm)
		return;

	for_each_vma_range(vmi, vma, end_addr) {
		unsigned long overlap_start;
		unsigned long overlap_end;

		overlap_start = max(start_addr, vma->vm_start);
		overlap_end = min(end_addr, vma->vm_end);
		if (overlap_start >= overlap_end)
			continue;

		saw_overlap = true;
		if (vma->vm_file) {
			pr_err("Populate failure attrs for %s: req=[0x%lx-0x%lx) prot=0x%lx overlap=[0x%lx-0x%lx) vma=[0x%lx-0x%lx) flags=0x%lx pgoff=0x%lx file=%pD\n",
				reason, start_addr, end_addr, prot,
				overlap_start, overlap_end, vma->vm_start,
				vma->vm_end, vma->vm_flags, vma->vm_pgoff,
				vma->vm_file);
		} else {
			pr_err("Populate failure attrs for %s: req=[0x%lx-0x%lx) prot=0x%lx overlap=[0x%lx-0x%lx) vma=[0x%lx-0x%lx) flags=0x%lx pgoff=0x%lx file=<anon>\n",
				reason, start_addr, end_addr, prot,
				overlap_start, overlap_end, vma->vm_start,
				vma->vm_end, vma->vm_flags, vma->vm_pgoff);
		}
	}

	if (!saw_overlap) {
		vma = find_vma(mm, start_addr);
		if (!vma) {
			pr_err("Populate failure attrs for %s: req=[0x%lx-0x%lx) prot=0x%lx no following vma\n",
			       reason, start_addr, end_addr, prot);
		} else if (vma->vm_file) {
			pr_err("Populate failure attrs for %s: req=[0x%lx-0x%lx) prot=0x%lx no overlap next_vma=[0x%lx-0x%lx) flags=0x%lx pgoff=0x%lx file=%pD\n",
			       reason, start_addr, end_addr, prot,
			       vma->vm_start, vma->vm_end, vma->vm_flags,
			       vma->vm_pgoff, vma->vm_file);
		} else {
			pr_err("Populate failure attrs for %s: req=[0x%lx-0x%lx) prot=0x%lx no overlap next_vma=[0x%lx-0x%lx) flags=0x%lx pgoff=0x%lx file=<anon>\n",
			       reason, start_addr, end_addr, prot,
			       vma->vm_start, vma->vm_end, vma->vm_flags,
			       vma->vm_pgoff);
		}
	}
}

static void deko_log_pin_failure_vma(struct mm_struct *mm, unsigned long addr,
				     unsigned long end_addr,
				     unsigned long prot, const char *reason)
{
	struct vm_area_struct *vma;

	if (!mm)
		return;

	vma = find_vma(mm, addr);
	if (!vma) {
		pr_err("Pin failure VMA for %s: addr=0x%lx end=0x%lx prot=0x%lx no following vma\n",
		       reason, addr, end_addr, prot);
		return;
	}

	if (vma->vm_file) {
		pr_err("Pin failure VMA for %s: addr=0x%lx end=0x%lx prot=0x%lx covered=%d vma=[0x%lx-0x%lx) flags=0x%lx pgoff=0x%lx file=%pD\n",
		       reason, addr, end_addr, prot, addr >= vma->vm_start,
		       vma->vm_start, vma->vm_end, vma->vm_flags, vma->vm_pgoff,
		       vma->vm_file);
	} else {
		pr_err("Pin failure VMA for %s: addr=0x%lx end=0x%lx prot=0x%lx covered=%d vma=[0x%lx-0x%lx) flags=0x%lx pgoff=0x%lx file=<anon>\n",
		       reason, addr, end_addr, prot, addr >= vma->vm_start,
		       vma->vm_start, vma->vm_end, vma->vm_flags, vma->vm_pgoff);
	}
}

static void deko_clamp_file_tail_populate_range(struct mm_struct *mm,
						unsigned long start_addr,
						unsigned long *end_addr,
						unsigned long prot,
						const char *reason)
{
	struct vm_area_struct *vma;
	unsigned long orig_end = *end_addr;

	if (!mm || !end_addr || start_addr >= *end_addr)
		return;

	mmap_read_lock(mm);

	vma = find_vma(mm, start_addr);
	if (!vma || start_addr < vma->vm_start || orig_end > vma->vm_end ||
	    !vma->vm_file)
		goto out;

	{
		loff_t file_size = i_size_read(file_inode(vma->vm_file));
		u64 file_off = (u64)vma->vm_pgoff << PAGE_SHIFT;
		u64 backed_len = 0;
		unsigned long file_backed_end;

		if (file_size > file_off)
			backed_len = PAGE_ALIGN((u64)file_size - file_off);

		backed_len = min_t(u64, backed_len,
				   (u64)(vma->vm_end - vma->vm_start));
		file_backed_end = vma->vm_start + (unsigned long)backed_len;

		if (file_backed_end < *end_addr) {
			pr_debug("Clamping populate range for %s: req=[0x%lx-0x%lx) prot=0x%lx file=%pD size=0x%llx pgoff=0x%lx clamped=[0x%lx-0x%lx)\n",
				reason, start_addr, orig_end, prot,
				vma->vm_file, (unsigned long long)file_size,
				vma->vm_pgoff, start_addr,
				max(start_addr, file_backed_end));
			*end_addr = max(start_addr, file_backed_end);
		}
	}

out:
	mmap_read_unlock(mm);
}

static int deko_pin_prefault_user_range(struct mm_struct *mm,
					unsigned long start_addr,
					unsigned long end_addr,
					unsigned long prot,
					const char *reason)
{
	struct page *pages[64];
	unsigned long cur = start_addr;
	unsigned int gup_flags = FOLL_FORCE;

	if (!mm || start_addr >= end_addr)
		return 0;

	if (prot & PROT_WRITE)
		gup_flags |= FOLL_WRITE;

	while (cur < end_addr) {
		unsigned long remaining = (end_addr - cur) >> PAGE_SHIFT;
		unsigned long chunk_pages = min_t(unsigned long, remaining,
						  ARRAY_SIZE(pages));
		long pinned;
		unsigned int attempt;

		for (attempt = 0; attempt <= DEKO_PIN_PREFAULT_MAX_RETRIES;
		     attempt++) {
			int locked = 1;

			mmap_read_lock(mm);
			pinned = pin_user_pages_remote(mm, cur, chunk_pages,
						       gup_flags, pages,
						       &locked);
			if (locked)
				mmap_read_unlock(mm);
			if (pinned != -EINTR && pinned != -EAGAIN)
				break;
			if (fatal_signal_pending(current)) {
				pr_debug("Interrupted pin-prefault range for %s at 0x%lx due to pending fatal signal\n",
					reason, cur);
				return -EINTR;
			}
			cond_resched();
		}
		if (pinned < 0) {
			pr_err("Failed to pin-prefault range for %s at 0x%lx pages 0x%lx, err: %ld\n",
				reason, cur, chunk_pages, pinned);
			mmap_read_lock(mm);
			deko_log_pin_failure_vma(mm, cur, end_addr, prot, reason);
			mmap_read_unlock(mm);
			return (int)pinned;
		}
		if (!pinned) {
			pr_err("Failed to pin-prefault range for %s at 0x%lx: zero pages pinned\n",
				reason, cur);
			mmap_read_lock(mm);
			deko_log_pin_failure_vma(mm, cur, end_addr, prot, reason);
			mmap_read_unlock(mm);
			break;
		}

		unpin_user_pages(pages, pinned);
		cur += (unsigned long)pinned << PAGE_SHIFT;
		cond_resched();
	}

	if (cur < end_addr) {
		pr_err("Incomplete pin-prefault range for %s: requested [0x%lx-0x%lx), stopped at 0x%lx\n",
			reason, start_addr, end_addr, cur);
		return -EFAULT;
	}

	return 0;
}

static int eager_fault_user_range(struct mm_struct *mm,
				  unsigned long start_addr,
				  unsigned long length, unsigned long prot,
				  const char *reason)
{
	unsigned long end_addr;
	int ret;

	if (READ_ONCE(deko_no_eager_fault))
		return 0;

	if (!mm || !length || !prot)
		return 0;

	if (check_add_overflow(start_addr, length, &end_addr))
		return -EINVAL;

	end_addr = PAGE_ALIGN(end_addr);
	start_addr = PAGE_ALIGN_DOWN(start_addr);

	if (start_addr >= end_addr)
		return 0;

	deko_clamp_file_tail_populate_range(mm, start_addr, &end_addr, prot,
					    reason);
	if (start_addr >= end_addr)
		return 0;

	trace_deko_eager_paging(reason, start_addr, length, prot);

	ret = __mm_populate(start_addr, end_addr - start_addr, 0);
	if (ret < 0) {
		pr_err("Failed to populate range for %s at 0x%lx len 0x%lx, err: %d\n",
			reason, start_addr, end_addr - start_addr, ret);
		mmap_read_lock(mm);
		deko_log_vma_attrs_for_range(mm, start_addr, end_addr, prot,
					     reason);
		mmap_read_unlock(mm);
		return ret;
	}

	ret = deko_pin_prefault_user_range(mm, start_addr, end_addr, prot,
					   reason);
	if (ret < 0) {
		pr_err("Prefault range failed for %s: start=0x%lx end=0x%lx length=0x%lx prot=0x%lx ret=%d\n",
			reason, start_addr, end_addr, length, prot, ret);
		return ret;
	}

	return 0;
}

static inline int mmap_post_handler(struct mm_struct *mm,
				    unsigned long start_addr,
				    unsigned long length, unsigned long prot,
				    unsigned long ax)
{
	if (IS_ERR_VALUE(ax))
		return 0;

	if (prot & PROT_EXEC)
		return deko_prefault_lift_exec_user_range(mm, start_addr, length,
							  "mmap");

	return eager_fault_user_range(mm, start_addr, length, prot, "mmap");
}

static inline int brk_post_handler(struct mm_struct *mm, unsigned long old_brk,
				   unsigned long new_brk)
{
	if (!mm || new_brk <= old_brk)
		return 0;

	return eager_fault_user_range(mm, old_brk, new_brk - old_brk,
				      PROT_READ | PROT_WRITE, "brk");
}

static inline int mremap_post_handler(struct mm_struct *mm,
				      unsigned long ret_addr,
				      unsigned long old_length,
				      unsigned long new_length)
{
	unsigned long start_addr;

	if (!mm || IS_ERR_VALUE(ret_addr) || new_length <= old_length)
		return 0;

	start_addr = ret_addr + old_length;

	return eager_fault_user_range(mm, start_addr, new_length - old_length,
				      PROT_READ | PROT_WRITE, "mremap");
}

static inline int mprotect_post_handler(struct mm_struct *mm,
					unsigned long start_addr,
					unsigned long length,
					unsigned long prot,
					unsigned long ax)
{
	if (IS_ERR_VALUE(ax))
		return 0;

	if (!mm || !length)
		return 0;

	if (prot & PROT_EXEC)
		return deko_prefault_lift_exec_user_range(mm, start_addr, length,
							  "mprotect");

	if (current->is_monitored) {
		int ret = deko_unlift_exec_user_range(mm, start_addr, length,
						      "mprotect");

		if (ret < 0)
			return ret;
	}

	if (!(prot & (PROT_READ | PROT_WRITE)))
		return 0;

	return eager_fault_user_range(mm, start_addr, length, prot, "mprotect");
}

static inline int madvise_post_handler(struct mm_struct *mm,
				       unsigned long start_addr,
				       unsigned long length,
				       unsigned long advice,
				       unsigned long ax)
{
	if (!mm || IS_ERR_VALUE(ax) || advice != MADV_DONTNEED)
		return 0;

	return eager_fault_user_range(mm, start_addr, length,
				      PROT_READ | PROT_WRITE, "madvise");
}

static bool deko_vma_is_populatable(struct vm_area_struct *vma,
				    unsigned long prot)
{
	if (!vma_is_accessible(vma))
		return false;
	if ((vma->vm_flags & (VM_IO | VM_PFNMAP)))
		return false;
	if ((prot & PROT_WRITE) && !(vma->vm_flags & VM_WRITE))
		return false;

	return true;
}

static bool deko_vma_needs_write_prefault(struct vm_area_struct *vma)
{
	if (vma->vm_flags & VM_WRITE)
		return true;

	return (vma->vm_flags & VM_MAYWRITE) &&
	       !(vma->vm_flags & (VM_EXEC | VM_SHARED));
}

static int deko_unshare_populatable_user_range(struct mm_struct *mm,
					       unsigned long start_addr,
					       unsigned long length,
					       unsigned long prot,
					       const char *reason);

static int eager_fault_populatable_user_range(struct mm_struct *mm,
					      unsigned long start_addr,
					      unsigned long length,
					      unsigned long prot,
					      const char *reason)
{
	struct vm_area_struct *vma;
	unsigned long end_addr;
	unsigned long cur;
	bool populated = false;
	int ret;

	if (READ_ONCE(deko_no_eager_fault))
		return 0;

	if (!mm || !length)
		return 0;

	if (check_add_overflow(start_addr, length, &end_addr))
		return -EINVAL;

	end_addr = PAGE_ALIGN(end_addr);
	start_addr = PAGE_ALIGN_DOWN(start_addr);
	if (start_addr >= end_addr)
		return 0;

	cur = start_addr;
	while (cur < end_addr) {
		unsigned long sub_start;
		unsigned long sub_end;

		mmap_read_lock(mm);
		vma = find_vma(mm, cur);
		if (!vma) {
			mmap_read_unlock(mm);
			break;
		}

		if (cur < vma->vm_start)
			cur = vma->vm_start;
		if (cur >= end_addr) {
			mmap_read_unlock(mm);
			break;
		}

		sub_start = max(cur, vma->vm_start);
		sub_end = min(end_addr, vma->vm_end);
		if (!deko_vma_is_populatable(vma, prot)) {
			mmap_read_unlock(mm);
			cur = sub_end;
			continue;
		}
		mmap_read_unlock(mm);

		ret = eager_fault_user_range(mm, sub_start, sub_end - sub_start,
					     prot, reason);
		if (ret < 0)
			return ret;

		populated = true;
		cur = sub_end;
	}

	return populated ? 0 : -EFAULT;
}

static int eager_fault_vma_containing_addr(struct mm_struct *mm,
					   unsigned long addr,
					   unsigned long prot,
					   const char *reason)
{
	struct vm_area_struct *vma;
	unsigned long start;
	unsigned long length;

	if (READ_ONCE(deko_no_eager_fault))
		return 0;

	if (!mm || !addr)
		return 0;

	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	if (!deko_vma_is_populatable(vma, prot)) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}

	start = vma->vm_start;
	length = vma->vm_end - vma->vm_start;
	mmap_read_unlock(mm);

	return eager_fault_user_range(mm, start, length, prot, reason);
}

static int clone_stack_pre_handler(struct mm_struct *mm,
				   const struct deko_syscall_body *syscall_body,
				   unsigned long syscall_nr)
{
	if (!mm || !syscall_body)
		return 0;

	if (syscall_nr == __NR_clone3) {
		struct clone_args args = {};
		size_t size = min_t(size_t, syscall_body->si, sizeof(args));

		if (!syscall_body->di ||
		    size < offsetofend(struct clone_args, stack_size))
			return 0;

		if (copy_from_user(&args, (void __user *)syscall_body->di,
				   size)) {
			pr_warn("failed to copy clone3 args for deko pre-clone stack prefault: pid=%d\n",
				current->pid);
			return 0;
		}

		if (!(args.flags & CLONE_THREAD) || !args.stack ||
		    !args.stack_size)
			return 0;

		return eager_fault_populatable_user_range(mm,
							  (unsigned long)args.stack,
							  (unsigned long)args.stack_size,
							  PROT_READ | PROT_WRITE,
							  "clone_stack_pre");
	}

	if (syscall_nr == __NR_clone) {
		unsigned long clone_flags = syscall_body->di;
		unsigned long sp = syscall_body->si;

		if (!(clone_flags & CLONE_THREAD) || sp <= PAGE_SIZE)
			return 0;

		return eager_fault_vma_containing_addr(mm, sp - 1,
						       PROT_READ | PROT_WRITE,
						       "clone_stack_pre");
	}

	return 0;
}

static int deko_prefault_current_fork_child_stack(void)
{
	struct pt_regs *regs;
	unsigned long sp;
	unsigned long low_page;
	unsigned long high_page;
	unsigned long start;
	unsigned long end;
	unsigned long below_bytes =
		(DEKO_FORK_CHILD_STACK_PREFAULT_BELOW_PAGES - 1) << PAGE_SHIFT;
	unsigned long above_bytes =
		DEKO_FORK_CHILD_STACK_PREFAULT_ABOVE_PAGES << PAGE_SHIFT;

	if (!current->mm)
		return 0;

	regs = current_pt_regs();
	if (!regs)
		return 0;

	sp = regs->sp;
	if (sp <= PAGE_SIZE || sp >= TASK_SIZE_MAX)
		return 0;

	/*
	 * The child returns to userspace through the libc fork/clone wrapper.
	 * Near a page boundary, that wrapper may immediately touch words above
	 * the saved RSP as well as the downward-growing stack below it.  Fault
	 * both sides through Linux before VMPL1 admission so COW stack pages are
	 * private to the child and the monitor never has to trust a shared
	 * post-fork stack mapping.
	 */
	low_page = PAGE_ALIGN_DOWN(sp - 1);
	high_page = PAGE_ALIGN_DOWN(sp);
	start = low_page;
	if (below_bytes) {
		if (start > below_bytes)
			start -= below_bytes;
		else
			start = PAGE_SIZE;
	}

	if (check_add_overflow(high_page, PAGE_SIZE, &end))
		return 0;
	if (end > TASK_SIZE_MAX)
		end = TASK_SIZE_MAX;
	else if (above_bytes > TASK_SIZE_MAX - end)
		end = TASK_SIZE_MAX;
	else
		end += above_bytes;

	return deko_unshare_populatable_user_range(current->mm, start,
						  end - start,
						  PROT_READ | PROT_WRITE,
						  "fork_child_stack");
}

static bool deko_lifecycle_syscall_needs_vmpl1_pt_regs(unsigned long syscall_nr)
{
	switch (syscall_nr) {
	case __NR_clone:
	case __NR_clone3:
	case __NR_fork:
	case __NR_vfork:
		return true;
	default:
		return false;
	}
}

static void deko_fill_vmpl1_syscall_pt_regs(struct pt_regs *regs,
					    const struct deko_syscall_body *body,
					    unsigned long syscall_nr)
{
	memset(regs, 0, sizeof(*regs));
	regs->di = body->di;
	regs->si = body->si;
	regs->dx = body->dx;
	regs->r10 = body->r10;
	regs->r8 = body->r8;
	regs->r9 = body->r9;
	regs->ax = syscall_nr;
	regs->orig_ax = syscall_nr;
	regs->cx = body->rcx;
	regs->r11 = body->r11;
	regs->ip = body->rcx;
	regs->flags = body->r11;
	/* The monitor saves user RSP in the shared per-CPU scratch slot. */
	regs->sp = this_cpu_read(deko_user_rsp);
	regs->cs = __USER_CS;
	regs->ss = __USER_DS;
}

static int deko_queue_proxy_loop_for_task_alias(
	struct task_struct *task, const char *reason, u32 launch_type,
	unsigned long alias_addr, struct deko_alias_backing *alias_backing,
	struct mm_struct *svc_mm)
{
	struct deko_task_work *dw;
	int ret;

	if (!task || !task->mm)
		return -EINVAL;

	dw = kzalloc(sizeof(*dw), GFP_KERNEL);
	if (!dw)
		return -ENOMEM;

	init_task_work(&dw->work, deko_proxy_loop);
	dw->launch_type = launch_type;
	dw->alias_addr = alias_addr;
	dw->alias_backing = alias_backing;
	dw->svc_mm = svc_mm;
	ret = task_work_add(task, &dw->work, TWA_RESUME);
	if (ret) {
		kfree(dw);
		return ret;
	}

	pr_debug("queued proxy loop for %s child pid=%d tgid=%d comm=%s task=%px current_cpu=%u kernel_vmpl1_rsp=0x%lx launch_type=%u\n",
		reason, task->pid, task->tgid, task->comm, task,
		raw_smp_processor_id(), task->thread.kernel_vmpl1_rsp,
		launch_type);

	return 0;
}

static int deko_queue_proxy_loop_for_task(struct task_struct *task,
					  const char *reason,
					  u32 launch_type)
{
	return deko_queue_proxy_loop_for_task_alias(task, reason, launch_type,
						    0, NULL, NULL);
}

static int deko_pin_current_proxy_task(void)
{
	unsigned int cpu;
	int ret;

	if (!READ_ONCE(deko_pin_proxy_task))
		return 0;

	cpu = raw_smp_processor_id();
	ret = set_cpus_allowed_ptr(current, cpumask_of(cpu));
	if (ret) {
		pr_warn("failed to pin Deko proxy task pid=%d tgid=%d comm=%s to cpu=%u ret=%d\n",
			current->pid, current->tgid, current->comm, cpu, ret);
		return ret;
	}

	pr_debug("pinned Deko proxy task pid=%d tgid=%d comm=%s to cpu=%u\n",
		current->pid, current->tgid, current->comm, cpu);
	return 0;
}

static int deko_register_current_clone_child(void)
{
	unsigned long token_low = 0;
	unsigned long token_high = 0;
	u64 mnt_ns_id = 0;
	enum es_result res;
	int ret;

	ret = deko_prefault_current_fork_child_stack();
	if (ret < 0) {
		pr_warn("failed to prefault fork child stack pid=%d tgid=%d ret=%d\n",
			current->pid, current->tgid, ret);
		return ret;
	}

	if (current->nsproxy && current->nsproxy->mnt_ns)
		mnt_ns_id = from_mnt_ns(current->nsproxy->mnt_ns)->inum;

	pr_debug("Deko registering current clone child pid=%d tgid=%d ppid=%d comm=%s mnt_ns_id=%llu mm=%px launch_type=%u\n",
		current->pid, current->tgid, current->real_parent->pid,
		current->comm, (unsigned long long)mnt_ns_id, current->mm,
		DEKO_LAUNCH_TYPE_PROCESS_FORK);

	res = svsm_deko_new_app_req(current, mnt_ns_id, current->comm,
				    DEKO_REPORT_APP_FORK_CREATE,
				    &token_low, &token_high, DEKO_DOCKER_APPS);
	if (res != ES_OK) {
		pr_warn("failed to register current deko clone child pid=%d tgid=%d res=%d\n",
			current->pid, current->tgid, res);
		return -EIO;
	}

	current->thread.user_rsp = 0;
	current->thread.kernel_vmpl1_rsp = token_low;
	current->thread.deko_checkpoint_generation = 0;
	current->thread.deko_invocation_generation = 0;
	current->thread.deko_last_reset_scrubbed_bytes = 0;
	current->thread.deko_checkpoint_boundary_ns = 0;
	current->thread.deko_last_derive_ns = 0;
	current->thread.deko_last_reset_boundary_ns = 0;
	current->thread.deko_lifecycle_started_ns = 0;
	current->thread.deko_reset_started_ns = 0;
	current->thread.deko_warm_reset_count = 0;
	current->thread.deko_aspace_pending_op = 0;
	this_cpu_write(deko_user_rsp, current->thread.user_rsp);
	this_cpu_write(deko_kernel_vmpl1_rsp,
		       current->thread.kernel_vmpl1_rsp);

	pr_debug("Deko registered current clone child pid=%d tgid=%d token_low=0x%lx token_high=0x%lx kernel_vmpl1_rsp=0x%lx\n",
		current->pid, current->tgid, token_low, token_high,
		current->thread.kernel_vmpl1_rsp);

	return 0;
}

int deko_prepare_clone_child_before_wake(struct task_struct *child)
{
	unsigned long token_low = 0;
	unsigned long token_high = 0;
	unsigned long alias_addr = 0;
	struct deko_alias_backing *alias_backing = NULL;
	struct mm_struct *svc_mm = NULL;
	u64 mnt_ns_id = 0;
	enum es_result res;
	int ret;

	if (!current->is_monitored || !child)
		return 0;

	if (child->flags & (PF_IO_WORKER | PF_USER_WORKER)) {
		child->is_monitored = false;
		child->thread.user_rsp = 0;
		child->thread.kernel_vmpl1_rsp = 0;
		child->thread.deko_checkpoint_generation = 0;
		child->thread.deko_invocation_generation = 0;
		child->thread.deko_last_reset_scrubbed_bytes = 0;
		child->thread.deko_checkpoint_boundary_ns = 0;
		child->thread.deko_last_derive_ns = 0;
		child->thread.deko_last_reset_boundary_ns = 0;
		child->thread.deko_lifecycle_started_ns = 0;
		child->thread.deko_reset_started_ns = 0;
		child->thread.deko_warm_reset_count = 0;
		child->thread.deko_aspace_pending_op = 0;
		pr_debug("skip deko proxy loop for internal worker child_pid=%d child_tgid=%d parent_pid=%d flags=0x%x\n",
			 child->pid, child->tgid, current->pid, child->flags);
		return 0;
	}

	pr_debug("Deko prepare clone child before wake parent_pid=%d parent_tgid=%d child_pid=%d child_tgid=%d parent_mm=%px child_mm=%px child_comm=%s\n",
		current->pid, current->tgid, child->pid, child->tgid,
		current->mm, child->mm, child->comm);

	if (!child->mm) {
		pr_warn("skip deko proxy loop for clone child without mm pid=%d tgid=%d parent pid=%d tgid=%d\n",
			child->pid, child->tgid, current->pid, current->tgid);
		return 0;
	}

	child->is_monitored = true;

	if (child->tgid != current->tgid || child->mm != current->mm) {
		child->thread.user_rsp = 0;
		child->thread.kernel_vmpl1_rsp = 0;
		child->thread.deko_checkpoint_generation = 0;
		child->thread.deko_invocation_generation = 0;
		child->thread.deko_last_reset_scrubbed_bytes = 0;
		child->thread.deko_checkpoint_boundary_ns = 0;
		child->thread.deko_last_derive_ns = 0;
		child->thread.deko_last_reset_boundary_ns = 0;
		child->thread.deko_lifecycle_started_ns = 0;
		child->thread.deko_reset_started_ns = 0;
		child->thread.deko_warm_reset_count = 0;
		child->thread.deko_aspace_pending_op = 0;

		ret = deko_queue_proxy_loop_for_task(
			child, "fork", DEKO_LAUNCH_TYPE_PROCESS_FORK);
		pr_debug("Deko queued process-fork proxy loop child_pid=%d child_tgid=%d parent_pid=%d ret=%d\n",
			child->pid, child->tgid, current->pid, ret);
		if (ret < 0)
			child->is_monitored = false;
		return ret;
	}

	if (child->nsproxy && child->nsproxy->mnt_ns)
		mnt_ns_id = from_mnt_ns(child->nsproxy->mnt_ns)->inum;

	pr_debug("Deko reporting same-mm clone child pid=%d tgid=%d parent_pid=%d parent_tgid=%d mnt_ns_id=%llu\n",
		child->pid, child->tgid, current->pid, current->tgid,
		(unsigned long long)mnt_ns_id);

	/*
	 * Build the child's transport alias here, in the creator's clone
	 * window: VMPL0 keeps the shared translation tree open while Linux
	 * serves the clone and locks it again before the creator re-enters
	 * VMPL1.  The child's proxy runs only after that, when Linux may no
	 * longer write this address space's paging structures, so it adopts
	 * this alias instead of mapping one.  The registration below lets VMPL0
	 * retain the alias for the address space before that relock.
	 */
	ret = deko_alloc_hidden_user_alias(current->mm, &alias_addr,
					   DEKO_DEFAULT_SHARED_BUF_SIZE,
					   &alias_backing, &svc_mm);
	if (ret < 0) {
		pr_warn("failed to build deko clone child alias pid=%d parent pid=%d ret=%d\n",
			child->pid, current->pid, ret);
		child->is_monitored = false;
		return ret;
	}

	res = svsm_deko_new_thread_req(child, mnt_ns_id, alias_addr,
				       &token_low, &token_high);
	if (res != ES_OK) {
		pr_warn("failed to register deko clone child pid=%d tgid=%d parent pid=%d tgid=%d res=%d\n",
			child->pid, child->tgid, current->pid, current->tgid,
			res);
		deko_free_hidden_user_alias(alias_addr,
					    DEKO_DEFAULT_SHARED_BUF_SIZE,
					    alias_backing, svc_mm);
		child->is_monitored = false;
		return -EIO;
	}

	child->thread.user_rsp = 0;
	child->thread.kernel_vmpl1_rsp = token_low;
	child->thread.deko_checkpoint_generation = 0;
	child->thread.deko_invocation_generation = 0;
	child->thread.deko_last_reset_scrubbed_bytes = 0;
	child->thread.deko_checkpoint_boundary_ns = 0;
	child->thread.deko_last_derive_ns = 0;
	child->thread.deko_last_reset_boundary_ns = 0;
	child->thread.deko_lifecycle_started_ns = 0;
	child->thread.deko_reset_started_ns = 0;
	child->thread.deko_warm_reset_count = 0;
	child->thread.deko_aspace_pending_op = 0;

	ret = deko_queue_proxy_loop_for_task_alias(
		child, "clone", DEKO_LAUNCH_TYPE_THREAD, alias_addr,
		alias_backing, svc_mm);
	pr_debug("Deko queued same-mm clone proxy loop child_pid=%d child_tgid=%d token_low=0x%lx token_high=0x%lx kernel_vmpl1_rsp=0x%lx alias=0x%lx ret=%d\n",
		child->pid, child->tgid, token_low, token_high,
		child->thread.kernel_vmpl1_rsp, alias_addr, ret);
	if (ret < 0) {
		/*
		 * VMPL0 already retains the alias range for this address space;
		 * keep the mapping (it goes with the mm) and drop only our
		 * references.
		 */
		deko_free_hidden_user_alias(0, 0, alias_backing, svc_mm);
		child->is_monitored = false;
	}

	return ret;
}

/*
 * A thread's transport alias is a VMA of the shared protected mm. Its exit
 * report lets VMPL0 remove the thread; from then on a sibling's next kick may
 * freeze the shared translation tree again, and unmapping the alias after the
 * report would write frozen page tables, an RMP fault that the host cannot
 * resolve. The proxy records its alias here, and a normal exit unmaps it in
 * the exit call's own window, before the report, while the tree is open and
 * owned by this thread. The shmem backing keeps the frames referenced until
 * the proxy tears down, after VMPL0 has restored them.
 */
struct deko_exit_alias {
	unsigned long addr;
	unsigned long len;
	bool unmapped;
};

static DEFINE_XARRAY(deko_exit_aliases);

static void deko_exit_alias_record(unsigned long addr, unsigned long len)
{
	struct deko_exit_alias *a;

	if (!addr || !len)
		return;
	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return; /* The late unmap below stays the fallback. */
	a->addr = addr;
	a->len = len;
	if (xa_err(xa_store(&deko_exit_aliases, current->pid, a, GFP_KERNEL)))
		kfree(a);
}

static void deko_exit_alias_unmap_early(void)
{
	struct deko_exit_alias *a = xa_load(&deko_exit_aliases, current->pid);

	if (!a || a->unmapped || !current->mm)
		return;
	if (!vm_munmap(a->addr, a->len))
		a->unmapped = true;
}

/* Forget this proxy's alias record; true when its VMA is already unmapped. */
static bool deko_exit_alias_forget(void)
{
	struct deko_exit_alias *a = xa_erase(&deko_exit_aliases, current->pid);
	bool unmapped = a && a->unmapped;

	kfree(a);
	return unmapped;
}

static int exit_lifecycle_handler(struct mm_struct *mm, unsigned long ax)
{
	struct svsm_call call = { 0 };
	struct deko_exit_call_args args = {
		.version = DEKO_NEW_APP_REQ_VERSION_V4,
	};
	int ret;

	(void)ax;
	if (!deko_exit_report)
		return 0;

	if (mm && current->is_monitored) {
		args.exec_span = READ_ONCE(mm->deko_exec_span);
		args.exec_span_base = READ_ONCE(mm->deko_exec_span_base);
	}

	/*
	 * Do not unlift the mm here.  Every monitored thread reports its own
	 * exit, but threads sharing an mm also share the executable-page ledger.
	 * Unlifting on the first thread exit would restore the whole address
	 * space to VMPL2 while sibling VMPL1 threads can still execute.  VMPL0's
	 * monitor-owned address-space task count performs the authoritative final
	 * restoration when the last registered task is removed.  Linux retains
	 * only its local page pins until exit_mmap() tears down the mm.
	 */

	ret = deko_svsm_call_locked(&call, deko_prepare_exit_call, &args);
	if (ret == -EINVAL) {
		args.version = DEKO_NEW_APP_REQ_VERSION_V3;
		ret = deko_svsm_call_locked(&call, deko_prepare_exit_call,
					    &args);
	}
	if (ret < 0) {
		pr_err("Failed to report app exit to SVSM for process %s (pid: %d), err: %d\n",
		       current->comm, current->pid, ret);
		return ret;
	}

	/*
	 * Make lifecycle reporting idempotent.  do_exit() invokes
	 * deko_task_exit() as the final backstop, including SIGKILL and OOM
	 * paths.  A proxy-loop report that reached the monitor successfully must
	 * suppress that duplicate report, while a failed report deliberately
	 * leaves the binding set so do_exit() retries it.
	 */
	current->is_monitored = false;

	return 0;
}

/*
 * p20 (S4): an address space whose monitored exit VMPL0 did not acknowledge
 * stays allocated for good. VMPL0 still records its translation tree and
 * protected frames; were exit_mmap() to free the page tables (data pins are
 * already retained there), Linux would hand those frames to new address
 * spaces while the monitor still attributes them to this one. One extra
 * mm_users reference per such mm keeps exit_mmap() from ever running for it.
 * This only withholds memory from Linux (a leak until reboot); it never
 * releases anything the monitor holds.
 */
static DEFINE_XARRAY(deko_retained_mms);

static void deko_retain_unacked_mm(struct mm_struct *mm)
{
	int err;

	if (!mm)
		return;
	err = xa_insert(&deko_retained_mms, (unsigned long)mm, mm, GFP_KERNEL);
	if (err == -EBUSY)
		return;
	mmget(mm);
	pr_err("Deko: retaining address space of pid=%d tgid=%d comm=%s: exit not acknowledged by the monitor; its page tables and pages stay allocated%s\n",
	       current->pid, current->tgid, current->comm,
	       err ? " (untracked)" : "");
}

void deko_task_exit(void)
{
	int ret;

	deko_futex_forget_current();
	deko_drop_held_signal(current->pid);
	if (!deko_exit_report || !current->is_monitored)
		return;

	/*
	 * Every task death reaches do_exit() while current->mm is still live.
	 * Report there rather than depending on the task returning through the
	 * VMPL1 proxy loop: fatal signals, OOM kills, and forced pod deletion may
	 * interrupt that loop at any point.  Linux is only providing a liveness
	 * hint; the monitor validates the pid and owns all actual reclamation.
	 */
	ret = exit_lifecycle_handler(current->mm, 0);
	if (ret < 0) {
		pr_warn("final task-exit report failed pid=%d tgid=%d comm=%s ret=%d\n",
			current->pid, current->tgid, current->comm, ret);
		/* The last report this task makes: keep its mm out of Linux's hands. */
		deko_retain_unacked_mm(current->mm);
	}
}
EXPORT_SYMBOL_GPL(deko_task_exit);

/*
 * Engine-emulated futex for protected tasks.
 *
 * The futex word lives in protected memory that Linux cannot read. VMPL1
 * compares it and keeps the wait queues; Linux only blocks the waiting proxy
 * task and wakes the proxy tasks that VMPL1 names. The two pseudo-operations
 * reach the proxy as futex(2) calls whose command bits are invalid for a
 * real futex, so a kernel without this proxy returns -ENOSYS.
 *
 *   BLOCK: di = ticket, dx = timeout kind, r10 = seconds, r8 = nanoseconds,
 *          r9 = alias pointer for the remaining time of an interrupted
 *          relative wait (0: none; the engine's nanosleep/clock_nanosleep)
 *   WAKE:  di = alias pointer to struct deko_futex_wake[dx], dx = count
 *
 * Linux decides only when a blocked proxy returns (availability). A ticket
 * names one engine wait, so a late or repeated wake cannot end a later wait.
 */
#define DEKO_FUTEX_TIMEOUT_NONE 0
#define DEKO_FUTEX_TIMEOUT_REL_MONO 1
#define DEKO_FUTEX_TIMEOUT_ABS_MONO 2
#define DEKO_FUTEX_TIMEOUT_ABS_REAL 3
#define DEKO_FUTEX_WAKE_MAX 256
/* A pre-wake that ends whichever wait its thread blocks in next. */
#define DEKO_FUTEX_TICKET_ANY U64_MAX

struct deko_futex_wake {
	u32 tid;
	u32 reserved;
	u64 ticket;
};

struct deko_futex_slot {
	pid_t tgid;
	u64 ticket;
	bool woken;
	struct task_struct *waiter;
};

static DEFINE_SPINLOCK(deko_futex_lock);
static DEFINE_XARRAY(deko_futex_slots);

static bool deko_is_futex_proxy_op(unsigned long nr, u64 op)
{
	return nr == __NR_futex &&
	       (op == DEKO_FUTEX_PROXY_BLOCK || op == DEKO_FUTEX_PROXY_WAKE);
}

/* Bound on pending-flag rounds that turned out to carry no signal. */
#define DEKO_FUTEX_SPURIOUS_MAX 64

/*
 * A BLOCK ends early (-EINTR) only for a real signal of this task: a fatal
 * one, or a handled one the proxy holds for the engine (held earlier, or
 * dequeued now with get_signal(), which also runs task work and stops and
 * discards ignored signals). TIF_SIGPENDING/TIF_NOTIFY_SIGNAL alone is not
 * enough. The engine still returns -EINTR to the thread only when it has a
 * deliverable signal queued for it; any other early return is a spurious
 * wakeup. Called in TASK_RUNNING (get_signal() may sleep).
 */
static bool deko_futex_block_signalled(void)
{
	if (fatal_signal_pending(current) || deko_signal_held(current->pid))
		return true;
	deko_dequeue_signal_for_engine();
	return fatal_signal_pending(current) || deko_signal_held(current->pid);
}

/*
 * Remaining time of an interrupted relative BLOCK, as a struct timespec,
 * written to the engine's transport alias. The futex proxy runs before
 * deko_app_handle_system_calls() enters the service mm, i.e. on the protected
 * mm whose page tables VMPL0 keeps frozen; like deko_futex_proxy_wake(), touch
 * the alias only through the service mm, where the same shmem frames are
 * mapped with pre-inserted PTEs. Without a service mm nothing is written.
 * A failed write returns -EFAULT, as nanosleep(2) does for an unwritable rem.
 */
static long deko_futex_block_write_remainder(u64 rem_uaddr, ktime_t expires)
{
	struct mm_struct *svc = READ_ONCE(current->thread.deko_svc_mm);
	struct mm_struct *saved_mm;
	struct __kernel_timespec ts;
	ktime_t left = ktime_sub(expires, ktime_get());
	struct timespec64 t;
	unsigned long missing;

	if (!svc) {
		pr_warn_ratelimited("Deko: futex block pid=%d: no service mm for the remainder\n",
				    current->pid);
		return -EFAULT;
	}
	if (ktime_compare(left, 0) < 0)
		left = 0;
	t = ktime_to_timespec64(left);
	ts.tv_sec = t.tv_sec;
	ts.tv_nsec = t.tv_nsec;
	saved_mm = deko_svc_mm_enter(svc);
	missing = copy_to_user((void __user *)(unsigned long)rem_uaddr, &ts,
			       sizeof(ts));
	deko_svc_mm_exit(svc, saved_mm);
	if (missing) {
		pr_warn_ratelimited("Deko: futex block pid=%d: remainder write failed\n",
				    current->pid);
		return -EFAULT;
	}
	return 0;
}

static long deko_futex_proxy_block(u64 ticket, u64 kind, u64 sec, u64 nsec,
				   u64 rem_uaddr)
{
	struct deko_futex_slot *slot, *fresh;
	enum hrtimer_mode mode = HRTIMER_MODE_ABS;
	clockid_t clock = CLOCK_MONOTONIC;
	ktime_t expires = 0;
	unsigned int spurious = 0;
	bool woken;
	long ret = 0;

	switch (kind) {
	case DEKO_FUTEX_TIMEOUT_NONE:
		break;
	case DEKO_FUTEX_TIMEOUT_REL_MONO:
	case DEKO_FUTEX_TIMEOUT_ABS_MONO:
	case DEKO_FUTEX_TIMEOUT_ABS_REAL:
		if (nsec >= NSEC_PER_SEC || sec > (u64)KTIME_SEC_MAX)
			return -EINVAL;
		expires = ktime_set(sec, nsec);
		if (kind == DEKO_FUTEX_TIMEOUT_REL_MONO)
			expires = ktime_add_safe(ktime_get(), expires);
		else if (kind == DEKO_FUTEX_TIMEOUT_ABS_REAL)
			clock = CLOCK_REALTIME;
		break;
	default:
		return -EINVAL;
	}

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return -ENOMEM;

	spin_lock(&deko_futex_lock);
	slot = xa_load(&deko_futex_slots, current->pid);
	if (slot && slot->woken &&
	    (slot->ticket == ticket || slot->ticket == DEKO_FUTEX_TICKET_ANY)) {
		/* The wake for this wait arrived before the proxy blocked. */
		xa_erase(&deko_futex_slots, current->pid);
		spin_unlock(&deko_futex_lock);
		kfree(slot);
		kfree(fresh);
		return 0;
	}
	if (!slot) {
		if (xa_err(xa_store(&deko_futex_slots, current->pid, fresh,
				    GFP_ATOMIC))) {
			spin_unlock(&deko_futex_lock);
			kfree(fresh);
			return -ENOMEM;
		}
		slot = fresh;
		fresh = NULL;
	}
	slot->tgid = current->tgid;
	slot->ticket = ticket;
	slot->woken = false;
	slot->waiter = current;
	spin_unlock(&deko_futex_lock);
	kfree(fresh);

	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (READ_ONCE(slot->woken))
			break;
		if (signal_pending(current)) {
			__set_current_state(TASK_RUNNING);
			if (deko_futex_block_signalled()) {
				ret = -EINTR;
				break;
			}
			/*
			 * No signal for this task (task work, a freezer or
			 * job-control stop, an ignored signal): get_signal()
			 * consumed the flag; keep waiting (the deadline is
			 * absolute).
			 */
			if (++spurious > DEKO_FUTEX_SPURIOUS_MAX) {
				pr_warn_ratelimited("Deko: futex block pid=%d: pending flag without a signal\n",
						    current->pid);
				break; /* early return: the engine decides */
			}
			continue;
		}
		if (kind == DEKO_FUTEX_TIMEOUT_NONE) {
			schedule();
			continue;
		}
		if (!schedule_hrtimeout_range_clock(&expires,
						    current->timer_slack_ns,
						    mode, clock)) {
			ret = -ETIMEDOUT;
			break;
		}
	}
	__set_current_state(TASK_RUNNING);

	spin_lock(&deko_futex_lock);
	woken = slot->woken;
	slot->waiter = NULL;
	xa_erase(&deko_futex_slots, current->pid);
	spin_unlock(&deko_futex_lock);
	kfree(slot);
	/* -EINTR stays the interrupted result; only a failed remainder
	 * write turns it into -EFAULT, as in nanosleep(2). */
	if (!woken && ret == -EINTR && rem_uaddr &&
	    kind == DEKO_FUTEX_TIMEOUT_REL_MONO &&
	    deko_futex_block_write_remainder(rem_uaddr, expires))
		ret = -EFAULT;
	return woken ? 0 : ret;
}

static bool deko_futex_target_in_group(pid_t tid)
{
	struct task_struct *task;
	bool same;

	rcu_read_lock();
	task = find_task_by_pid_ns(tid, &init_pid_ns);
	same = task && same_thread_group(task, current);
	rcu_read_unlock();
	return same;
}

static long deko_futex_proxy_wake(u64 uaddr, u64 count)
{
	struct deko_futex_wake *wakes;
	struct mm_struct *svc = READ_ONCE(current->thread.deko_svc_mm);
	struct mm_struct *saved_mm = NULL;
	unsigned long missing;
	long woken = 0;
	u64 i;

	if (count == 0 || count > DEKO_FUTEX_WAKE_MAX)
		return -EINVAL;
	wakes = kmalloc_array(count, sizeof(*wakes), GFP_KERNEL);
	if (!wakes)
		return -ENOMEM;
	/* Read the staged list through the service address space. */
	if (svc)
		saved_mm = deko_svc_mm_enter(svc);
	missing = copy_from_user(wakes, (const void __user *)uaddr,
				 count * sizeof(wakes[0]));
	deko_svc_mm_exit(svc, saved_mm);
	if (missing) {
		kfree(wakes);
		return -EFAULT;
	}

	for (i = 0; i < count; i++) {
		struct deko_futex_slot *slot, *fresh = NULL;
		pid_t tid = (pid_t)wakes[i].tid;

		if (tid <= 0 || !deko_futex_target_in_group(tid))
			continue;
		fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
		spin_lock(&deko_futex_lock);
		slot = xa_load(&deko_futex_slots, tid);
		if (slot && slot->tgid != current->tgid) {
			spin_unlock(&deko_futex_lock);
			kfree(fresh);
			continue;
		}
		if (slot && slot->waiter) {
			if (slot->ticket == wakes[i].ticket) {
				WRITE_ONCE(slot->woken, true);
				wake_up_process(slot->waiter);
				woken++;
			}
		} else if (slot) {
			/* A stale early wake: keep only the newest ticket. */
			if (slot->ticket != DEKO_FUTEX_TICKET_ANY)
				slot->ticket = wakes[i].ticket;
			slot->woken = true;
			woken++;
		} else if (fresh && !xa_err(xa_store(&deko_futex_slots, tid,
						     fresh, GFP_ATOMIC))) {
			fresh->tgid = current->tgid;
			fresh->ticket = wakes[i].ticket;
			fresh->woken = true;
			fresh = NULL;
			woken++;
		}
		spin_unlock(&deko_futex_lock);
		kfree(fresh);
	}
	kfree(wakes);
	return woken;
}

static long deko_futex_proxy(struct deko_syscall_body *syscall_body)
{
	if (syscall_body->si == DEKO_FUTEX_PROXY_BLOCK)
		return deko_futex_proxy_block(syscall_body->di, syscall_body->dx,
					      syscall_body->r10,
					      syscall_body->r8,
					      syscall_body->r9);
	return deko_futex_proxy_wake(syscall_body->di, syscall_body->dx);
}

/*
 * After a warm reset of this thread group: wake every sibling proxy blocked
 * in an engine futex wait, and pre-wake every other sibling, so a BLOCK it
 * issued before the reset but has not slept on yet returns at once. VMPL0
 * already restored each checkpoint thread to a restart of its wait (or
 * retired it); an early return is a spurious wakeup for the engine, so this
 * affects availability only.
 */
static void deko_futex_reset_group(void)
{
	struct task_struct *t;

	deko_drop_held_signal(current->pid);
	rcu_read_lock();
	for_each_thread(current, t) {
		struct deko_futex_slot *slot, *fresh;
		pid_t tid = t->pid;

		if (t == current)
			continue;
		/* A signal of the old invocation is not handed to the new one. */
		{
			struct deko_held_signal *held;

			spin_lock(&deko_held_signal_lock);
			held = xa_erase(&deko_held_signals, tid);
			spin_unlock(&deko_held_signal_lock);
			kfree(held);
		}
		fresh = kzalloc(sizeof(*fresh), GFP_ATOMIC);
		spin_lock(&deko_futex_lock);
		slot = xa_load(&deko_futex_slots, tid);
		if (slot && slot->tgid != current->tgid) {
			/* Not ours. */
		} else if (slot && slot->waiter) {
			WRITE_ONCE(slot->woken, true);
			wake_up_process(slot->waiter);
		} else if (slot) {
			slot->ticket = DEKO_FUTEX_TICKET_ANY;
			slot->woken = true;
		} else if (fresh && !xa_err(xa_store(&deko_futex_slots, tid,
						     fresh, GFP_ATOMIC))) {
			fresh->tgid = current->tgid;
			fresh->ticket = DEKO_FUTEX_TICKET_ANY;
			fresh->woken = true;
			fresh = NULL;
		}
		spin_unlock(&deko_futex_lock);
		kfree(fresh);
	}
	rcu_read_unlock();
}

/* Drop a futex slot this task still owns (early wake that was never used). */
static void deko_futex_forget_current(void)
{
	struct deko_futex_slot *slot;

	spin_lock(&deko_futex_lock);
	slot = xa_load(&deko_futex_slots, current->pid);
	if (slot && !slot->waiter && slot->tgid == current->tgid)
		xa_erase(&deko_futex_slots, current->pid);
	else
		slot = NULL;
	spin_unlock(&deko_futex_lock);
	kfree(slot);
}

static int deko_app_handle_system_calls_pre(
	struct mm_struct *mm, const struct deko_syscall_body *syscall_body,
	unsigned long syscall_nr,
	const struct deko_data_pin_transition *pin_transition)
{
	int ret;

	if (deko_memory_lifecycle_syscall(syscall_nr)) {
		if (!pin_transition)
			return -EOPNOTSUPP;
		if (pin_transition->awaiting_monitor)
			return -EBUSY;
	}

	switch (syscall_nr) {
	case __NR_clone:
	case __NR_clone3:
		ret = clone_stack_pre_handler(mm, syscall_body, syscall_nr);
		if (ret < 0)
			return ret;
		break;
	case __NR_exit:
	case __NR_exit_group:
		/*
		 * exit()/exit_group() do not return to the post-syscall path, so
		 * lifecycle cleanup has to be reported before entering Linux's
		 * exit handler.
		 */
		ret = exit_lifecycle_handler(mm, 0);
		if (ret < 0)
			return ret;
		break;
	default:
		break;
	}

	return 0;
}

static int deko_app_handle_system_calls_post(
	struct mm_struct *mm, struct deko_syscall_body *syscall_body,
	unsigned long syscall_nr, unsigned long ax, unsigned long old_brk,
	struct deko_data_pin_transition *pin_transition)
{
	int ret;

	if (deko_memory_lifecycle_syscall(syscall_nr)) {
		ret = deko_prepare_data_pin_transition(syscall_body, syscall_nr,
						       ax, old_brk,
						       pin_transition);
		if (ret < 0)
			return ret;
		/* Publish the exact Linux completion before any post-work can fail. */
		syscall_body->ax = ax;
	}

	switch (syscall_nr) {
	case __NR_mmap:
		ret = mmap_post_handler(mm, ax, syscall_body->si,
					syscall_body->dx, ax);
		if (ret < 0)
			return ret;
		break;
	case __NR_brk:
		ret = brk_post_handler(mm, old_brk, ax);
		if (ret < 0)
			return ret;
		break;
	case __NR_mremap:
		ret = mremap_post_handler(mm, ax, syscall_body->si,
					  syscall_body->dx);
		if (ret < 0)
			return ret;
		break;
	case __NR_munmap:
		break;
	case __NR_mprotect:
	case __NR_pkey_mprotect:
		ret = mprotect_post_handler(mm, syscall_body->di,
					    syscall_body->si, syscall_body->dx,
					    ax);
		if (ret < 0)
			return ret;
		break;
	case __NR_madvise:
		ret = madvise_post_handler(mm, syscall_body->di,
					   syscall_body->si, syscall_body->dx,
					   ax);
		if (ret < 0)
			return ret;
		break;
	case __NR_exit:
	case __NR_exit_group:
		/* Notify us that this thread has exited. */
		ret = exit_lifecycle_handler(mm, ax);
		if (ret < 0)
			return ret;
		break;
	default:
		break;
	}

	syscall_body->ax = ax;

	return 0;
}

static int deko_app_handle_system_calls(
	struct deko_syscall_body *syscall_body,
	struct deko_data_pin_transition *pin_transition)
{
	struct pt_regs tmp_regs = { 0 };
	struct pt_regs saved_current_regs;
	struct pt_regs *current_regs = NULL;
	sys_call_ptr_t syscall_fn;
	unsigned long syscall_nr;
	unsigned long sys_retval;
	unsigned long old_brk = 0;
	bool override_current_regs = false;
	int ret;

	syscall_nr = syscall_body->ax;

	if (unlikely(syscall_nr >= NR_syscalls)) {
		pr_warn("Invalid syscall number %lu from VMPL1\n", syscall_nr);
		syscall_body->ax = -ENOSYS;
		return -EINVAL;
	}

	trace_deko_syscall_entry(syscall_nr, syscall_body->di, syscall_body->si,
				 syscall_body->dx);

	/*
	 * exit()/exit_group() never return from the syscall table.  Calling them
	 * here would bypass the proxy-loop cleanup below (ring poller stop,
	 * shared-buffer release, hidden-alias unmap, task_work free).  Report the
	 * lifecycle exit now, let the proxy loop unwind normally, and have the
	 * proxy call do_exit() after cleanup.
	 */
	if (is_exit_syscall(syscall_nr)) {
		/*
		 * A thread exit may carry the engine's CLONE_CHILD_CLEARTID wake
		 * (si = WAKE, dx = alias records, r10 = count): Linux never saw
		 * the protected tid word.
		 */
		if (syscall_nr == __NR_exit &&
		    syscall_body->si == DEKO_FUTEX_PROXY_WAKE && syscall_body->r10)
			deko_futex_proxy_wake(syscall_body->dx, syscall_body->r10);
		/*
		 * exit_group ends every thread of the protected context: mark the
		 * group exit and kill the sibling proxies, which report their own
		 * lifecycle exits as they die. This task unwinds its proxy loop.
		 */
		if (syscall_nr == __NR_exit_group) {
			struct signal_struct *sig = current->signal;

			spin_lock_irq(&current->sighand->siglock);
			if (!(sig->flags & SIGNAL_GROUP_EXIT) &&
			    !sig->group_exec_task) {
				sig->group_exit_code =
					(int)((syscall_body->di & 0xff) << 8);
				sig->flags = SIGNAL_GROUP_EXIT;
				zap_other_threads(current);
			}
			spin_unlock_irq(&current->sighand->siglock);
		}
		/* After the clear-tid wake, which reads the alias records. */
		deko_exit_alias_unmap_early();
		ret = exit_lifecycle_handler(current->mm, syscall_body->di);
		if (ret < 0)
			return ret;
		syscall_body->ax = 0;
		return 0;
	}

	if (deko_is_futex_proxy_op(syscall_nr, syscall_body->si)) {
		syscall_body->ax = deko_futex_proxy(syscall_body);
		return 0;
	}

	deko_fill_vmpl1_syscall_pt_regs(&tmp_regs, syscall_body, syscall_nr);

	if (current->mm)
		old_brk = current->mm->brk;

	ret = deko_app_handle_system_calls_pre(current->mm, syscall_body,
					       syscall_nr, pin_transition);
	if (ret < 0)
		return ret;

	syscall_fn = sys_call_table[syscall_nr];
	if (unlikely(!syscall_fn)) {
		pr_warn("Missing syscall handler for syscall number %lu\n",
			syscall_nr);
		syscall_body->ax = -ENOSYS;
		return -EINVAL;
	}

	override_current_regs =
		deko_lifecycle_syscall_needs_vmpl1_pt_regs(syscall_nr) &&
		tmp_regs.sp;
	if (override_current_regs) {
		current_regs = current_pt_regs();
		saved_current_regs = *current_regs;
		*current_regs = tmp_regs;
	}

	{
		struct mm_struct *svc = READ_ONCE(current->thread.deko_svc_mm);
		struct mm_struct *saved_mm = NULL;

		if (svc && !deko_syscall_needs_real_mm(syscall_nr))
			saved_mm = deko_svc_mm_enter(svc);
		sys_retval = syscall_fn(&tmp_regs);
		sys_retval = deko_finish_interrupted_syscall(syscall_fn,
							     &tmp_regs,
							     sys_retval);
		deko_svc_mm_exit(svc, saved_mm);
	}
	ret = deko_run_data_alias_canary(syscall_body, syscall_nr);
	if (ret < 0)
		sys_retval = ret;

	if (override_current_regs)
		*current_regs = saved_current_regs;

	trace_deko_syscall_exit(tmp_regs.orig_ax, sys_retval);

	return deko_app_handle_system_calls_post(
		current->mm, syscall_body, syscall_nr, sys_retval, old_brk,
		pin_transition);
}

static void deko_syscall_ring_init(struct deko_syscall_ring *ring)
{
	BUILD_BUG_ON(sizeof(*ring) > DEKO_DEFAULT_SHARED_BUF_SIZE);

	memset(ring, 0, sizeof(*ring));
	if (!READ_ONCE(deko_syscall_ring_enabled)) {
		pr_debug("Deko syscall ring disabled; using legacy syscall buffer\n");
		return;
	}

	pr_info_once("Deko syscall ring enabled\n");
	WRITE_ONCE(ring->magic, DEKO_SYSCALL_RING_MAGIC);
	WRITE_ONCE(ring->version, DEKO_SYSCALL_RING_VERSION);
	WRITE_ONCE(ring->capacity, DEKO_RING_CAPACITY);
	WRITE_ONCE(ring->poller_state, DEKO_POLLER_ASLEEP);
	WRITE_ONCE(ring->poller_heartbeat, 0);
}

static bool deko_syscall_ring_available(const struct deko_syscall_ring *ring)
{
	return READ_ONCE(ring->magic) == DEKO_SYSCALL_RING_MAGIC &&
	       READ_ONCE(ring->version) == DEKO_SYSCALL_RING_VERSION &&
	       READ_ONCE(ring->capacity) == DEKO_RING_CAPACITY;
}

static inline u32 deko_syscall_ring_next(u32 index)
{
	index++;
	if (index == DEKO_RING_CAPACITY)
		index = 0;
	return index;
}

static u32 deko_syscall_ring_advance_head(struct deko_syscall_ring *ring,
					  u32 old_head)
{
	u32 next = deko_syscall_ring_next(old_head);
	u32 observed = cmpxchg(&ring->head, old_head, next);

	if (observed == old_head)
		return next;

	if (observed >= DEKO_RING_CAPACITY) {
		pr_err("Deko syscall ring head became corrupt pid=%d observed=%u\n",
		       current->pid, observed);
		return observed;
	}

	return observed;
}

static void deko_syscall_ring_entry_to_body(
	const struct deko_syscall_entry *entry,
	struct deko_syscall_body *syscall_body)
{
	syscall_body->ax = READ_ONCE(entry->ax);
	syscall_body->di = READ_ONCE(entry->di);
	syscall_body->si = READ_ONCE(entry->si);
	syscall_body->dx = READ_ONCE(entry->dx);
	syscall_body->r10 = READ_ONCE(entry->r10);
	syscall_body->r8 = READ_ONCE(entry->r8);
	syscall_body->r9 = READ_ONCE(entry->r9);
}

static void deko_syscall_ring_signal_owner(struct deko_ring_poller *poller,
					   bool from_poller)
{
	if (!poller || !from_poller)
		return;

	/* Pairs with wait_event()'s queue publication and predicate recheck. */
	smp_mb();
	if (waitqueue_active(&poller->completion_wait))
		wake_up_all(&poller->completion_wait);
}

static void deko_syscall_ring_wake_poller(struct deko_ring_poller *poller)
{
	if (!poller || !poller->task)
		return;

	/*
	 * The sequence closes the race between publishing ASLEEP and entering the
	 * wait queue.  A wake that arrives in that window changes the predicate,
	 * so wait_event() cannot turn it into a scheduler-tick-sized delay.
	 */
	atomic_inc(&poller->work_seq);
	smp_mb__after_atomic();
	wake_up_all(&poller->work_wait);
}

static bool
deko_syscall_ring_owner_safepoint_due(struct deko_ring_poller *poller)
{
	u64 interval_ns = READ_ONCE(deko_ring_owner_safepoint_ns);
	u64 now_ns;
	u64 last_ns;

	/* A zero interval retains the conservative per-boundary behavior. */
	if (!poller || !interval_ns)
		return true;

	now_ns = ktime_get_mono_fast_ns();
	last_ns = READ_ONCE(poller->last_owner_safepoint_ns);
	if (now_ns >= last_ns && now_ns - last_ns < interval_ns)
		return false;

	WRITE_ONCE(poller->last_owner_safepoint_ns, now_ns);
	return true;
}

/*
 * The dedicated poller performs at most one short readiness wait for a flagged
 * epoll request. Already-ready descriptors return immediately; readiness that
 * arrives just after publication wakes the poller directly instead of requiring
 * hundreds of repeated zero-timeout syscalls. A miss is requeued and the owner
 * performs the caller's original long wait. The one-millisecond bound is fixed,
 * public, and independent of labels, payload data, and readiness state.
 */
static int deko_syscall_ring_run_epoll_probe(
	struct deko_syscall_body *syscall_body,
	struct deko_data_pin_transition *pin_transition)
{
	u64 syscall_nr = syscall_body->ax;
	u64 started_ns = ktime_get_ns();
	s32 original_timeout = (s32)syscall_body->r10;
	s32 probe_timeout = original_timeout == 0 ? 0 :
		DEKO_RING_EPOLL_NOTIFICATION_WAIT_MS;
	int ret;

	syscall_body->r10 = probe_timeout;
	syscall_body->ax = syscall_nr;
	ret = deko_app_handle_system_calls(syscall_body, pin_transition);
	trace_deko_ring_epoll_probe(original_timeout, probe_timeout,
				     (s64)syscall_body->ax, ret,
				     ktime_get_ns() - started_ns);
	return ret;
}

static int deko_syscall_ring_complete_claimed(
	struct deko_shared_buf *buf, struct deko_syscall_entry *entry, u32 index,
	bool *normal_exit, int *exit_code, bool from_poller,
	struct deko_ring_poller *poller,
	bool *requeued,
	struct deko_data_pin_transition *pin_transition)
{
	struct deko_syscall_body syscall_body = { 0 };
	u64 syscall_nr;
	s32 original_timeout;
	int ret;

	*requeued = false;
	deko_syscall_ring_entry_to_body(entry, &syscall_body);
	syscall_nr = syscall_body.ax;

	if (from_poller && !deko_ring_poller_entry_eligible(entry) &&
	    deko_ring_poller_syscall_dangerous(syscall_nr)) {
		pr_warn_once("Deko syscall ring poller refused lifecycle syscall pid=%d index=%u syscall=%llu\n",
			     current->pid, index, (unsigned long long)syscall_nr);
		syscall_body.ax = (u64)-EAGAIN;
		WRITE_ONCE(entry->ret, syscall_body.ax);
		WRITE_ONCE(buf->syscall_body.ax, syscall_body.ax);
		smp_store_release(&entry->state, DEKO_SYSCALL_RING_ENTRY_DONE);
		deko_syscall_ring_signal_owner(poller, from_poller);
		return 0;
	}

	if (from_poller &&
	    deko_syscall_ring_entry_has_flag(
		    entry, DEKO_SYSCALL_RING_ENTRY_FLAG_EPOLL_PEEK)) {
		original_timeout = (s32)syscall_body.r10;
		ret = deko_syscall_ring_run_epoll_probe(&syscall_body,
						  pin_transition);
		if (ret == 0 && syscall_body.ax == 0 &&
		    (original_timeout < 0 ||
		     original_timeout > DEKO_RING_EPOLL_NOTIFICATION_WAIT_MS)) {
			/*
			 * A bounded miss transfers this request exclusively to the
			 * owner.  Leaving EPOLL_PEEK set lets the poller win the READY
			 * race again and repeat the bounded wait indefinitely.  The flag
			 * is only an untrusted scheduling hint; clearing it changes no
			 * request field, authorization decision, or completion check.
			 */
			WRITE_ONCE(entry->_reserved,
				   READ_ONCE(entry->_reserved) &
					   ~DEKO_SYSCALL_RING_ENTRY_FLAG_EPOLL_PEEK);
			smp_store_release(&entry->state,
					  DEKO_SYSCALL_RING_ENTRY_READY);
			deko_syscall_ring_signal_owner(poller, true);
			*requeued = true;
			return 0;
		}
	} else if (from_poller && deko_ring_sock_needs_dontwait(entry)) {
		/*
		 * Eligible only because the socket operation completes now; run
		 * it without blocking the poller.  The flag is added to this local
		 * copy only, never to the published request.  If readiness was
		 * lost, nothing was transferred: return the request to the owner.
		 */
		syscall_body.r10 |= MSG_DONTWAIT;
		ret = deko_app_handle_system_calls(&syscall_body, pin_transition);
		if (ret == 0 && (s64)syscall_body.ax == -EAGAIN) {
			smp_store_release(&entry->state,
					  DEKO_SYSCALL_RING_ENTRY_READY);
			deko_syscall_ring_signal_owner(poller, true);
			*requeued = true;
			return 0;
		}
	} else {
		ret = deko_app_handle_system_calls(&syscall_body, pin_transition);
	}
	if (ret != 0) {
		pr_err("Error handling syscall ring entry pid=%d index=%u syscall=%llu ret=%d\n",
		       current->pid, index, (unsigned long long)syscall_nr, ret);
		syscall_body.ax = (u64)ret;
	}

	WRITE_ONCE(entry->ret, syscall_body.ax);
	WRITE_ONCE(buf->syscall_body.ax, syscall_body.ax);
	smp_store_release(&entry->state, DEKO_SYSCALL_RING_ENTRY_DONE);
	deko_syscall_ring_signal_owner(poller, from_poller);

	if (!from_poller && is_exit_syscall(syscall_nr)) {
		if (exit_code)
			*exit_code = (int)(syscall_body.di & 0xff);
		*normal_exit = true;
	}

	return ret;
}

static int deko_syscall_ring_wait_done(struct deko_syscall_entry *entry,
				       u32 index,
				       struct deko_ring_poller *poller,
				       bool blocks_by_contract)
{
	u64 spin_started_ns = ktime_get_ns();
	unsigned int spins = 0;
	u32 state;

	while (!blocks_by_contract) {
		state = smp_load_acquire(&entry->state);

		if (state == DEKO_SYSCALL_RING_ENTRY_DONE)
			return 0;
		if (state == DEKO_SYSCALL_RING_ENTRY_READY)
			return 1;

		if (state != DEKO_SYSCALL_RING_ENTRY_CLAIMED) {
			pr_err("Deko syscall ring wait saw invalid state pid=%d index=%u state=%u\n",
			       current->pid, index, state);
			return -EIO;
		}

		cpu_relax();
		spins++;
		if ((spins & (DEKO_RING_CLAIM_SPIN_CHECK_INTERVAL - 1)) == 0 &&
		    ktime_get_ns() - spin_started_ns >=
			    DEKO_RING_CLAIM_SPIN_BUDGET_NS)
			break;
	}

	/*
	 * A claimed request may be waiting on external readiness in the poller.
	 * Use a service-time budget rather than an instruction-count budget: the
	 * former covers normal mediated copies without depending on a particular
	 * CPU's pause cost.  After the budget, sleeping is required so one blocking
	 * syscall cannot consume the owner's CPU indefinitely.
	 */
	if (!poller) {
		pr_err("Deko syscall ring wait has no poller pid=%d index=%u\n",
		       current->pid, index);
		return -EIO;
	}

	wait_event(poller->completion_wait,
		   smp_load_acquire(&entry->state) !=
			   DEKO_SYSCALL_RING_ENTRY_CLAIMED ||
		   READ_ONCE(poller->stop));

	state = smp_load_acquire(&entry->state);
	if (state == DEKO_SYSCALL_RING_ENTRY_DONE)
		return 0;
	if (state == DEKO_SYSCALL_RING_ENTRY_READY)
		return 1;
	if (READ_ONCE(poller->stop))
		return -ECANCELED;

	pr_err("Deko syscall ring wait woke in invalid state pid=%d index=%u state=%u\n",
	       current->pid, index, state);
	return -EIO;
}

static bool deko_syscall_ring_has_poller_wake_work(
	const struct deko_syscall_ring *ring)
{
	u32 head = READ_ONCE(ring->head);
	u32 tail = READ_ONCE(ring->tail);

	if (head >= DEKO_RING_CAPACITY || tail >= DEKO_RING_CAPACITY)
		return false;

	while (head != tail) {
		const struct deko_syscall_entry *entry = &ring->entries[head];
		u32 state = smp_load_acquire(&entry->state);

		if (state == DEKO_SYSCALL_RING_ENTRY_READY)
			return deko_ring_poller_may_claim(ring, entry);
		if (state == DEKO_SYSCALL_RING_ENTRY_CLAIMED)
			return false;

		head = deko_syscall_ring_next(head);
	}

	return false;
}

/*
 * Pollers are an optional latency optimization, not part of request
 * authorization or completion.  Starting one for every clone at task launch
 * makes an otherwise idle helper thread permanently consume scheduler quota
 * while it executes VMPL1 code.  Instead, let the owner service the first
 * poller-eligible request synchronously and use that validated, release-
 * published request as the demand signal for subsequent asynchronous work.
 * Contract-blocking and poller-ineligible requests therefore never allocate a
 * polling worker merely because the protected thread exists.
 */
static bool deko_syscall_ring_needs_poller(struct deko_shared_buf *buf)
{
	struct deko_syscall_ring *ring;

	if (!buf || !buf->buf)
		return false;

	ring = (struct deko_syscall_ring *)buf->buf;
	if (!deko_syscall_ring_available(ring))
		return false;

	return deko_syscall_ring_has_poller_wake_work(ring);
}

static int deko_syscall_ring_drain_common(struct deko_shared_buf *buf,
					  bool *normal_exit, bool *handled,
					  bool *ring_present,
					  int *exit_code,
					  bool from_poller,
					  struct deko_ring_poller *poller,
					  bool *owner_blocking_service,
					  bool *made_progress,
#ifdef DEKO_POLLER_METRICS
					  u64 *completions_serviced,
#endif
					  struct deko_data_pin_transition *pin_transition)
{
	struct deko_syscall_ring *ring;
	u32 head, tail;
	unsigned int drained = 0;

	*handled = false;
	*ring_present = false;
	if (made_progress)
		*made_progress = false;
	if (owner_blocking_service)
		*owner_blocking_service = false;
	if (!buf || !buf->buf)
		return 0;

	ring = (struct deko_syscall_ring *)buf->buf;
	if (!deko_syscall_ring_available(ring))
		return 0;
	*ring_present = true;

	head = READ_ONCE(ring->head);
	tail = READ_ONCE(ring->tail);
	if (head >= DEKO_RING_CAPACITY || tail >= DEKO_RING_CAPACITY) {
		pr_err("Deko syscall ring corrupt head/tail pid=%d head=%u tail=%u\n",
		       current->pid, head, tail);
		return -EINVAL;
	}

	while (head != tail) {
		struct deko_syscall_entry *entry = &ring->entries[head];
		bool requeued = false;
		u32 state;
		int ret;

		state = smp_load_acquire(&entry->state);
		if (state == DEKO_SYSCALL_RING_ENTRY_READY) {
			if (from_poller &&
			    !deko_ring_poller_may_claim(ring, entry))
				break;
			if (cmpxchg(&entry->state, DEKO_SYSCALL_RING_ENTRY_READY,
				    DEKO_SYSCALL_RING_ENTRY_CLAIMED) !=
			    DEKO_SYSCALL_RING_ENTRY_READY)
				continue;
			if (!from_poller && owner_blocking_service &&
			    deko_ring_entry_blocks_by_contract(entry))
				*owner_blocking_service = true;

			ret = deko_syscall_ring_complete_claimed(
				buf, entry, head, normal_exit, exit_code,
				from_poller, poller, &requeued,
				pin_transition);
			if (requeued) {
				/*
				 * A zero-result epoll probe is handled work, but it
				 * leaves the original request at the current head for
				 * the next probe or the owner's blocking service.
				 */
				*handled = true;
				return 0;
			}
		} else if (state == DEKO_SYSCALL_RING_ENTRY_CLAIMED) {
			bool blocks_by_contract;

			if (from_poller)
				break;
			blocks_by_contract =
				deko_ring_entry_blocks_by_contract(entry);
			if (owner_blocking_service && blocks_by_contract)
				*owner_blocking_service = true;
			ret = deko_syscall_ring_wait_done(
				entry, head, poller, blocks_by_contract);
			if (ret < 0)
				return ret;
			if (ret > 0)
				continue;
		} else if (state == DEKO_SYSCALL_RING_ENTRY_DONE) {
			ret = 0;
		} else if (state == DEKO_SYSCALL_RING_ENTRY_EMPTY) {
			break;
		} else {
			pr_err("Deko syscall ring entry invalid pid=%d index=%u state=%u head=%u tail=%u\n",
			       current->pid, head, state, READ_ONCE(ring->head),
			       READ_ONCE(ring->tail));
			return -EIO;
		}

		*handled = true;
		if (made_progress)
			*made_progress = true;
		drained++;
		head = deko_syscall_ring_advance_head(ring, head);
		if (head >= DEKO_RING_CAPACITY)
			return -EINVAL;
#ifdef DEKO_POLLER_METRICS
		if (completions_serviced)
			(*completions_serviced)++;
#endif

		if (ret != 0)
			return ret;
		if (*normal_exit)
			return 0;
	}

	if (drained > 1)
		pr_debug("Deko syscall ring drained %u entries pid=%d\n",
			 drained, current->pid);

	return 0;
}

static int deko_syscall_ring_drain(struct deko_shared_buf *buf,
				   bool *normal_exit, bool *handled,
				   bool *ring_present, int *exit_code,
				   struct deko_ring_poller *poller,
				   bool *owner_blocking_service,
				   struct deko_data_pin_transition *pin_transition)
{
	return deko_syscall_ring_drain_common(buf, normal_exit, handled,
					      ring_present, exit_code, false,
					      poller, owner_blocking_service, NULL,
#ifdef DEKO_POLLER_METRICS
					      NULL,
#endif
					      pin_transition);
}

static int deko_syscall_ring_poller_main(void *data)
{
	struct deko_ring_poller *poller = data;
	struct deko_syscall_ring *ring = poller->ring;
	struct deko_ring_msi_control *msi;
	u64 idle_episode_start = 0;
	u64 msi_last_work = rdtsc_ordered();
	u64 msi_spin_cycles = (u64)tsc_khz * READ_ONCE(deko_ring_msi_spin_us) / 1000;
	unsigned int resched_ticks = 0;
	char comm[TASK_COMM_LEN] = {};
#ifdef DEKO_POLLER_METRICS
	u64 metrics_iterations = 0;
	u64 metrics_iterations_with_work = 0;
	u64 metrics_completions_serviced = 0;
	u64 metrics_start_cycles;
	u64 metrics_start_utime_ns;
	u64 metrics_start_stime_ns;
#endif

	snprintf(comm, sizeof(comm), "deko-ring-%d", current->pid);
	set_task_comm(current, comm);
	/*
	 * The I/O thread inherits the owner's task fields, but it is monitor
	 * infrastructure rather than a separately admitted application.  In
	 * particular, its do_exit() must not send an app-exit report using the
	 * poller's pid after the owner has already reclaimed the application.
	 */
	current->is_monitored = false;
	WRITE_ONCE(current->thread.deko_svc_mm,
		   READ_ONCE(poller->owner->thread.deko_svc_mm));
	msi = deko_msi_attach(poller);
#ifdef DEKO_POLLER_METRICS
	metrics_start_cycles = rdtsc_ordered();
	task_cputime_adjusted(current, &metrics_start_utime_ns,
			       &metrics_start_stime_ns);
#endif

	for (;;) {
		bool handled = false;
		bool made_progress = false;
		bool normal_exit = false;
		bool ring_present = false;
		u64 now;
		int ret;

		if (READ_ONCE(poller->stop) ||
		    READ_ONCE(poller->owner->exit_state) ||
		    (READ_ONCE(poller->owner->flags) & PF_EXITING))
			break;

		/*
		 * A fatal signal cannot reach do_exit() until the owner returns from
		 * VMPL1, while the VMPL1 proxy loop only checks the signal after a
		 * launch iteration returns.  Actively kick a running owner so the
		 * reschedule interrupt crosses the VMPL boundary and closes that
		 * circular wait.  The owner remains responsible for reporting its
		 * lifecycle exit and stopping this poller.
		 */
		if (fatal_signal_pending(poller->owner))
			kick_process(poller->owner);

		WRITE_ONCE(ring->poller_state, DEKO_POLLER_AWAKE);
		WRITE_ONCE(ring->poller_heartbeat, rdtsc_ordered());

		ret = deko_syscall_ring_drain_common(poller->buf, &normal_exit,
						     &handled, &ring_present,
						     NULL, true, poller, NULL,
						     &made_progress,
#ifdef DEKO_POLLER_METRICS
						     &metrics_completions_serviced,
#endif
						     NULL);
#ifdef DEKO_POLLER_METRICS
		barrier();
		metrics_iterations++;
#endif
		if (ret != 0)
			pr_warn("Deko syscall ring poller drain failed pid=%d ret=%d\n",
				current->pid, ret);

		now = rdtsc_ordered();
		WRITE_ONCE(ring->poller_heartbeat, now);

		if (made_progress) {
			if (msi) {
				msi_last_work = now;
				WRITE_ONCE(msi->progress_batches, msi->progress_batches + 1);
			}
#ifdef DEKO_POLLER_METRICS
			metrics_iterations_with_work++;
#endif
			idle_episode_start = 0;
			resched_ticks++;
			if ((resched_ticks &
			     (DEKO_RING_POLLER_RESCHED_INTERVAL - 1)) == 0)
				cond_resched();
			continue;
		}
		if (handled) {
			/* A zero-result readiness probe is work, but not progress. */
			resched_ticks++;
			if ((resched_ticks &
			     (DEKO_RING_POLLER_RESCHED_INTERVAL - 1)) == 0)
				cond_resched();
		}

		if (msi && smp_load_acquire(&msi->enabled)) {
			DEFINE_WAIT(wait);
			int work_seq;

			/* Empty IRQs and timeout checks never renew the spin budget. */
			if (now >= msi_last_work && now - msi_last_work < msi_spin_cycles) {
				cpu_relax();
				cond_resched();
				continue;
			}
			work_seq = atomic_read(&poller->work_seq);
			/* The owner joins and explicitly wakes this infrastructure task.
			 * Killable sleep also receives the thread group's fatal-signal
			 * wake. The loop retires the worker before serving more requests.
			 * TASK_NOLOAD avoids charging idle infrastructure to load average.
			 * Device, owner and teardown wakes use TASK_NORMAL. */
			prepare_to_wait(&poller->work_wait, &wait,
					TASK_KILLABLE | TASK_NOLOAD);
			WRITE_ONCE(ring->poller_state, DEKO_POLLER_ASLEEP);
			smp_store_release(&msi->parked, 1);
			smp_mb();
			/* Pair with publication/barrier/parked in the producer. An IRQ
			 * after this check makes the task runnable before schedule(). */
			if (!READ_ONCE(poller->stop) &&
			    !READ_ONCE(poller->owner->exit_state) &&
			    !(READ_ONCE(poller->owner->flags) & PF_EXITING) &&
			    !fatal_signal_pending(poller->owner) &&
			    !fatal_signal_pending(current) &&
			    smp_load_acquire(&msi->enabled) &&
			    atomic_read(&poller->work_seq) == work_seq &&
			    !deko_syscall_ring_has_poller_wake_work(ring)) {
				WRITE_ONCE(msi->sleeps, msi->sleeps + 1);
				schedule();
				/* Count actual scheduler returns, not arm/recheck aborts.
				 * "Spurious" means no worker-eligible work at this resume;
				 * empty-ring wakes are a subset. Neither class asserts the
				 * cause of the wake or influences the next drain attempt. */
				{
					bool empty = smp_load_acquire(&ring->head) ==
						     smp_load_acquire(&ring->tail);

					WRITE_ONCE(msi->wakes, msi->wakes + 1);
					if (empty)
						WRITE_ONCE(msi->empty_ring_wakes,
							   msi->empty_ring_wakes + 1);
					if (empty || !deko_syscall_ring_has_poller_wake_work(ring))
						WRITE_ONCE(msi->spurious_wakes,
							   msi->spurious_wakes + 1);
				}
			}
			finish_wait(&poller->work_wait, &wait);
			smp_store_release(&msi->parked, 0);
			continue;
		}

		/*
		 * VMPL1 cannot notify a sleeping VMPL2 thread without taking the very
		 * transition this asynchronous path avoids. Keep the dedicated consumer
		 * runnable for the complete monitor-defined VMPL1 epoch, including the
		 * user-mode gap between requests. VMPL0 publishes IDLE before every real
		 * owner fallback, so externally blocking waits consume no poller CPU.
		 * This shared value remains only a scheduling hint: even if forged, the
		 * poller executes nothing until the normal ring state machine accepts a
		 * fully published, explicitly eligible entry.
		 */
		if (READ_ONCE(ring->producer_state) ==
		    DEKO_RING_PRODUCER_ACTIVE) {
			unsigned int sleep_us =
				READ_ONCE(deko_ring_poller_active_sleep_us);

			idle_episode_start = 0;

			/*
			 * The protected producer cannot wake this VMPL2 task without
			 * taking the transition that the asynchronous ring avoids.  A
			 * continuously runnable empty-ring consumer, however, spends the
			 * application's cgroup quota in parallel with VMPL1 and can
			 * throttle both tasks for the rest of every CFS period.  Poll at a
			 * fixed high-resolution cadence instead.  The interval is a public
			 * boot-time scheduling parameter and never depends on labels,
			 * payload bytes, or a protected completion value.  A published
			 * request is still claimed and completed immediately on the next
			 * pass through the unchanged validation state machine.
			 */
			if (sleep_us) {
				usleep_range(sleep_us, sleep_us + 1);
				continue;
			}

			cpu_relax();
			resched_ticks++;
			if ((resched_ticks &
			     (DEKO_RING_POLLER_RESCHED_INTERVAL - 1)) == 0)
				cond_resched();
			continue;
		}

		/*
		 * The producer is IDLE: VMPL0 cleared the hint before a real owner
		 * fallback, so the owner is inside a Linux scheduling boundary and
		 * publishes no new entry until it re-arms ACTIVE.  Every re-arm (the
		 * lazy start and each VMPL1 relaunch) also wakes this worker.  An
		 * owner blocked in a long external wait (a socket read, a futex)
		 * must therefore cost no CPU here, whatever the tuning.  Spin only
		 * for a short grace window from the start of this IDLE episode, so a
		 * quick fallback finds the worker hot, then park until the owner
		 * re-arms or the worker is stopped.  deko_ring_poller_idle_cycles
		 * sets the window (0 selects DEKO_RING_POLLER_IDLE_GRACE_US) and
		 * deko_ring_poller_sleep_ms how often a parked worker rechecks (0
		 * selects DEKO_RING_POLLER_PARK_RECHECK_MS).  Spinning for the whole
		 * episode used to burn the CPU this worker is pinned to, which under
		 * affinity=next is another application's CPU.
		 */
		{
			u64 grace = READ_ONCE(deko_ring_poller_idle_cycles);
			unsigned int sleep_ms =
				READ_ONCE(deko_ring_poller_sleep_ms);
			int work_seq;

			if (!grace)
				grace = div_u64((u64)tsc_khz *
						DEKO_RING_POLLER_IDLE_GRACE_US,
						1000);
			if (!idle_episode_start)
				idle_episode_start = now;
			if (now >= idle_episode_start &&
			    now - idle_episode_start <= grace) {
				cpu_relax();
				resched_ticks++;
				if ((resched_ticks &
				     (DEKO_RING_POLLER_RESCHED_INTERVAL - 1)) == 0)
					cond_resched();
				continue;
			}

			if (!sleep_ms)
				sleep_ms = DEKO_RING_POLLER_PARK_RECHECK_MS;
			work_seq = atomic_read(&poller->work_seq);
			WRITE_ONCE(ring->poller_state, DEKO_POLLER_ASLEEP);
			smp_mb();
			if (atomic_read(&poller->work_seq) != work_seq ||
			    READ_ONCE(ring->producer_state) ==
				    DEKO_RING_PRODUCER_ACTIVE ||
			    deko_syscall_ring_has_poller_wake_work(ring)) {
				WRITE_ONCE(ring->poller_state, DEKO_POLLER_AWAKE);
				idle_episode_start = 0;
				continue;
			}
			wait_event_interruptible_timeout(
				poller->work_wait,
				atomic_read(&poller->work_seq) != work_seq ||
					READ_ONCE(poller->stop),
				msecs_to_jiffies(sleep_ms));
		}
	}

#ifdef DEKO_POLLER_METRICS
	{
		u64 metrics_end_cycles = rdtsc_ordered();
		u64 metrics_end_utime_ns;
		u64 metrics_end_stime_ns;

		task_cputime_adjusted(current, &metrics_end_utime_ns,
				       &metrics_end_stime_ns);
		pr_info("POLLER_METRICS_V1 poller_tid=%d owner_tid=%d owner_tgid=%d owner_comm=%s iterations=%llu iterations_with_work=%llu completions_serviced=%llu cycles=%llu utime_start_ns=%llu stime_start_ns=%llu utime_end_ns=%llu stime_end_ns=%llu proc_utime_start_ticks=%llu proc_stime_start_ticks=%llu proc_utime_end_ticks=%llu proc_stime_end_ticks=%llu proc_clk_tck=%u\n",
			current->pid, poller->owner->pid, poller->owner->tgid,
			poller->owner->comm,
			(unsigned long long)metrics_iterations,
			(unsigned long long)metrics_iterations_with_work,
			(unsigned long long)metrics_completions_serviced,
			(unsigned long long)(metrics_end_cycles -
					     metrics_start_cycles),
			(unsigned long long)metrics_start_utime_ns,
			(unsigned long long)metrics_start_stime_ns,
			(unsigned long long)metrics_end_utime_ns,
			(unsigned long long)metrics_end_stime_ns,
			(unsigned long long)nsec_to_clock_t(
				metrics_start_utime_ns),
			(unsigned long long)nsec_to_clock_t(
				metrics_start_stime_ns),
			(unsigned long long)nsec_to_clock_t(
				metrics_end_utime_ns),
			(unsigned long long)nsec_to_clock_t(
				metrics_end_stime_ns), USER_HZ);
	}
#endif
	deko_msi_detach(poller);
	WRITE_ONCE(ring->poller_state, DEKO_POLLER_ASLEEP);
	WRITE_ONCE(ring->poller_heartbeat, 0);
	wake_up_all(&poller->completion_wait);
	complete(&poller->exited);
	do_exit(0);
	return 0;
}

static unsigned int deko_ring_poller_next_cpu(unsigned int owner_cpu)
{
	unsigned int cpu;

	cpu = cpumask_next(owner_cpu, cpu_online_mask);
	if (cpu >= nr_cpu_ids)
		cpu = cpumask_first(cpu_online_mask);
	if (cpu >= nr_cpu_ids)
		return owner_cpu;

	return cpu;
}

static void deko_ring_poller_configure_task(struct task_struct *task,
					    unsigned int owner_cpu)
{
	unsigned int affinity = READ_ONCE(deko_ring_poller_affinity);
	unsigned int target_cpu = owner_cpu;
	int nice = READ_ONCE(deko_ring_poller_nice);
	int ret;

	if (nice)
		set_user_nice(task, nice);

	/*
	 * create_io_thread() inherits the owner's affinity.  The owner is already
	 * pinned to keep its VMPL1 doorbell and VMSA state CPU-local, so leaving
	 * the inherited mask intact places producer and consumer on the same CPU
	 * and makes the purportedly asynchronous path unable to run concurrently.
	 * "none" means no explicit poller pinning: restore the normal online CPU
	 * mask and let the scheduler place the infrastructure thread.
	 */
	if (affinity == DEKO_RING_POLLER_AFFINITY_NONE) {
		ret = set_cpus_allowed_ptr(task, cpu_online_mask);
		if (ret)
			pr_warn("failed to restore Deko syscall ring poller scheduler mask pid=%d owner_cpu=%u ret=%d\n",
				task->pid, owner_cpu, ret);
		return;
	}
	if (affinity == DEKO_RING_POLLER_AFFINITY_NEXT)
		target_cpu = deko_ring_poller_next_cpu(owner_cpu);
	else if (affinity != DEKO_RING_POLLER_AFFINITY_SAME)
		return;

	ret = set_cpus_allowed_ptr(task, cpumask_of(target_cpu));
	if (ret)
		pr_warn("failed to pin Deko syscall ring poller pid=%d owner_cpu=%u target_cpu=%u ret=%d\n",
			task->pid, owner_cpu, target_cpu, ret);
	else
		pr_debug("configured Deko syscall ring poller pid=%d owner_cpu=%u target_cpu=%u nice=%d idle_cycles=%llu sleep_ms=%u active_sleep_us=%u affinity=%u\n",
				task->pid, owner_cpu, target_cpu, nice,
				(unsigned long long)READ_ONCE(deko_ring_poller_idle_cycles),
				READ_ONCE(deko_ring_poller_sleep_ms),
				READ_ONCE(deko_ring_poller_active_sleep_us), affinity);
}

static int deko_syscall_ring_poller_start(struct deko_ring_poller **poller_out,
					  struct deko_shared_buf *buf)
{
	struct deko_ring_poller *poller;
	struct task_struct *task;
	unsigned int owner_cpu;
	int ret;
	int attempt;

	if (!poller_out)
		return -EINVAL;
	*poller_out = NULL;

	if (!READ_ONCE(deko_ring_poll))
		return 0;
	if (!READ_ONCE(deko_syscall_ring_enabled)) {
		pr_warn_once("Deko ring poll requested without deko_syscall_ring=1\n");
		return 0;
	}
	if (!buf || !buf->buf)
		return -EINVAL;

	poller = kzalloc(sizeof(*poller), GFP_KERNEL);
	if (!poller)
		return -ENOMEM;
	init_completion(&poller->exited);
	init_waitqueue_head(&poller->completion_wait);
	init_waitqueue_head(&poller->work_wait);
	atomic_set(&poller->work_seq, 0);
	poller->msi_slot = -1;
	poller->last_owner_safepoint_ns = ktime_get_mono_fast_ns();

	poller->buf = buf;
	poller->ring = (struct deko_syscall_ring *)buf->buf;
	poller->owner = get_task_struct(current);
	owner_cpu = raw_smp_processor_id();
	for (attempt = 0; attempt <= DEKO_RING_POLLER_CREATE_RETRIES; attempt++) {
		task = create_io_thread(deko_syscall_ring_poller_main, poller,
					NUMA_NO_NODE);
		if (!IS_ERR(task))
			break;

		ret = PTR_ERR(task);
		if (ret != -ERESTARTNOINTR)
			break;

		cond_resched();
	}
	if (IS_ERR(task)) {
		ret = PTR_ERR(task);
		if (ret == -ERESTARTNOINTR) {
			pr_warn_ratelimited("Deko syscall ring poller creation interrupted by pending signal pid=%d; continuing without background poller\n",
					    current->pid);
			put_task_struct(poller->owner);
			kfree(poller);
			return 0;
		}
		put_task_struct(poller->owner);
		kfree(poller);
		return ret;
	}

	poller->task = get_task_struct(task);
	poller->started = true;
	*poller_out = poller;
	deko_ring_poller_configure_task(task, owner_cpu);
	wake_up_new_task(task);
	pr_debug("Deko syscall ring poller started proxy_pid=%d poller_pid=%d\n",
		current->pid, task->pid);

	return 0;
}

static void deko_syscall_ring_poller_stop(struct deko_ring_poller *poller)
{
	if (!poller || !poller->started || !poller->task)
		return;

	WRITE_ONCE(poller->stop, true);
	wake_up_all(&poller->completion_wait);
	deko_syscall_ring_wake_poller(poller);
	wait_for_completion(&poller->exited);
	put_task_struct(poller->task);
	put_task_struct(poller->owner);
	poller->task = NULL;
	poller->owner = NULL;
	poller->started = false;
	kfree(poller);
}

static int __maybe_unused deko_pin_pages(struct mm_struct *mm,
					 struct page ***pages)
{
	struct vm_area_struct *vma;
	unsigned long expected_pages;
	unsigned long total_pinned = 0;
	unsigned long start, end;
	unsigned long nr_pages;
	unsigned long remaining;
	unsigned long cur;
	unsigned long chunk_pages;
	unsigned int gup_flags;
	int ret = 0;

retry:
	*pages = NULL;
	total_pinned = 0;

	mmap_read_lock(mm);
	expected_pages = mm->total_vm;
	mmap_read_unlock(mm);

	if (!expected_pages)
		return 0;

	*pages = kvmalloc_array(expected_pages, sizeof(struct page *),
				GFP_KERNEL);
	if (!*pages) {
		pr_err("Failed to allocate page pointer array for %lu pages\n",
		       expected_pages);
		return -ENOMEM;
	}

	mmap_read_lock(mm);

	/*
	 * If the address space grew after allocation, retry with a larger page
	 * pointer array instead of risking writes past the allocation.
	 */
	if (mm->total_vm > expected_pages) {
		mmap_read_unlock(mm);
		kvfree(*pages);
		*pages = NULL;
		cond_resched();
		goto retry;
	}

	VMA_ITERATOR(vmi, mm, 0);
	for_each_vma(vmi, vma) {
		start = vma->vm_start;
		end = vma->vm_end;
		nr_pages = (end - start + PAGE_SIZE - 1) / PAGE_SIZE;
		gup_flags = FOLL_FORCE | FOLL_LONGTERM;

		/* Handle vDSO and vvar pages. */
		if (vma->vm_flags & (VM_IO | VM_PFNMAP | VM_DONTEXPAND)) {
			ret = fixup_user_fault(mm, start, FAULT_FLAG_USER,
					       NULL);
			if (ret < 0) {
				pr_warn("Failed to fault in special VMA at 0x%lx, err: %d\n",
					start, ret);
			}
			cond_resched();
			continue;
		}

		if (deko_vma_needs_write_prefault(vma))
			gup_flags |= FOLL_WRITE;

		remaining = nr_pages;
		cur = start;

		while (remaining) {
			int locked = 1;

			chunk_pages = min(remaining, 256UL);
			if (chunk_pages > expected_pages - total_pinned) {
				ret = -EOVERFLOW;
				pr_err("Page pin array overflow for VMA [0x%lx-0x%lx]: pinned=%lu chunk=%lu capacity=%lu\n",
				       start, end, total_pinned, chunk_pages,
				       expected_pages);
				goto out_err;
			}

			ret = pin_user_pages_remote(mm, cur, chunk_pages,
						    gup_flags,
						    (*pages) + total_pinned,
						    &locked);
			if (!locked) {
				pr_debug("Restarting Deko VMA pin walk after GUP dropped mmap_lock at 0x%lx\n",
					cur);
				if (ret > 0)
					unpin_user_pages((*pages) + total_pinned,
							 ret);
				if (ret == 0)
					ret = 1;
				goto out_retry_unlocked;
			}
			if (ret < 0) {
				pr_err("Failed to pin VMA [0x%lx-0x%lx] chunk at 0x%lx, err: %d\n",
				       start, end, cur, ret);
				goto out_err;
			}
			if (!ret) {
				pr_err("Failed to pin VMA [0x%lx-0x%lx] chunk at 0x%lx: zero pages pinned\n",
				       start, end, cur);
				ret = -EFAULT;
				goto out_err;
			}

			total_pinned += ret;
			remaining -= ret;
			cur += (unsigned long)ret * PAGE_SIZE;
			cond_resched();
		}

		pr_debug("Pinned %lu pages for VMA [0x%lx-0x%lx]\n", nr_pages,
			 start, end);
	}

	mmap_read_unlock(mm);

	pr_debug("Successfully pinned %lu pages out of total_vm %lu\n",
		 total_pinned, expected_pages);

	return total_pinned;

out_err:
	mmap_read_unlock(mm);

out_retry_unlocked:
	if (total_pinned > 0)
		unpin_user_pages(*pages, total_pinned);

	kvfree(*pages);
	*pages = NULL;

	if (ret > 0) {
		cond_resched();
		goto retry;
	}

	return ret;
}

/*
 * When the old CPU is detected to be different from the current CPU, we need to notify
 * the monitor of the migration and update the CPU information in the monitor so that
 * the monitor can update the corresponding CPU bitmask and thus ensure the correct VMPL1
 * is scheduled on the new CPU.
 */
static int
deko_notify_monitor_migration(unsigned int old_cpu,
			      const struct deko_handoff_checkpoint *checkpoint,
			      unsigned int *new_cpu, u64 *staged_generation)
{
	struct svsm_call call = { 0 };
	struct deko_migration_call_args args = {
		.old_cpu = old_cpu,
		.current_cpu = raw_smp_processor_id(),
		.checkpoint = checkpoint,
	};
	int ret;

	if (!current->is_monitored)
		return 0;

	ret = deko_svsm_call_locked(&call, deko_prepare_monitor_migration_call,
				    &args);
	if (unlikely(ret < 0)) {
		pr_warn("Failed to notify monitor for task migration (tid=%d, tgid=%d, old_cpu=%u, new_cpu=%u, err=%d)\n",
			current->pid, current->tgid, old_cpu, args.current_cpu,
			ret);
		return ret;
	}

	if (staged_generation)
		*staged_generation = call.rdx_out;
	if (new_cpu)
		*new_cpu = args.current_cpu;

	return 0;
}

static int deko_prepare_monitor_migration_call(struct svsm_call *call,
					       struct svsm_ca *caa, void *arg)
{
	struct deko_migration_req *req;
	struct deko_migration_call_args *migration = arg;
	unsigned int current_cpu;

	current_cpu = smp_processor_id();
	migration->current_cpu = current_cpu;

	req = (struct deko_migration_req *)caa->svsm_buffer;
	req->old_cpu = migration->old_cpu;
	req->new_cpu = current_cpu;
	req->pid = current->pid;
	req->kernel_gs_base = (u64)(cpu_kernelmode_gs_base(current_cpu) +
				    (unsigned long)__per_cpu_start);
	req->user_gs_base = migration->checkpoint->user_gs_base;

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_TASK_MIGRATE);

	return 0;
}

static int deko_prepare_launch_app_call(struct svsm_call *call,
					struct svsm_ca *caa, void *arg)
{
	const struct deko_launch_app_call_args *launch = arg;
	struct deko_launch_app_req *req;
	unsigned int current_cpu;

	current_cpu = raw_smp_processor_id();
	req = (struct deko_launch_app_req *)caa->svsm_buffer;
	memset(req, 0, sizeof(*req));
	memcpy(&req->regs, launch->regs, sizeof(*launch->regs));
	req->launch_type = launch->launch_type;
	req->fs_base = x86_fsbase_read_task(current);
	req->user_gs_base = x86_gsbase_read_task(current);
	req->kernel_gs_base = (u64)(cpu_kernelmode_gs_base(current_cpu) +
				    (unsigned long)__per_cpu_start);
	{
		struct deko_held_signal held;

		if (deko_peek_held_signal(current->pid, &held)) {
			req->sig_signo = held.signo;
			req->sig_code = held.code;
			req->sig_pid = held.pid;
			req->sig_uid = held.uid;
		}
	}
	call->r8 = launch->migration_version;

	return 0;
}

static void
deko_publish_handoff_checkpoint(struct deko_handoff_checkpoint *checkpoint,
				const struct deko_migration_state *migration,
				unsigned int current_cpu)
{
	u64 seq = READ_ONCE(checkpoint->seq);

	/* Publish writer-in-progress before rewriting the checkpoint. */
	WRITE_ONCE(checkpoint->seq, seq + 1);
	smp_wmb();

	WRITE_ONCE(checkpoint->pid, current->pid);
	WRITE_ONCE(checkpoint->owner_cpu, migration->committed_owner_cpu);
	WRITE_ONCE(checkpoint->generation, migration->committed_generation);
	WRITE_ONCE(checkpoint->user_rsp, this_cpu_read(deko_user_rsp));
	WRITE_ONCE(checkpoint->user_gs_base, x86_gsbase_read_task(current));
	WRITE_ONCE(checkpoint->kernel_gs_base,
		   (u64)(cpu_kernelmode_gs_base(current_cpu) +
			 (unsigned long)__per_cpu_start));
	WRITE_ONCE(checkpoint->valid, true);
	smp_store_release(&checkpoint->seq, seq + 2);
}

static bool
deko_load_handoff_checkpoint(const struct deko_handoff_checkpoint *checkpoint,
			     struct deko_handoff_checkpoint *snapshot)
{
	u64 start_seq, end_seq;

	for (;;) {
		start_seq = smp_load_acquire(&checkpoint->seq);
		if (start_seq & 1) {
			cpu_relax();
			continue;
		}

		snapshot->pid = READ_ONCE(checkpoint->pid);
		snapshot->owner_cpu = READ_ONCE(checkpoint->owner_cpu);
		snapshot->generation = READ_ONCE(checkpoint->generation);
		snapshot->user_rsp = READ_ONCE(checkpoint->user_rsp);
		snapshot->user_gs_base = READ_ONCE(checkpoint->user_gs_base);
		snapshot->kernel_gs_base =
			READ_ONCE(checkpoint->kernel_gs_base);
		snapshot->valid = READ_ONCE(checkpoint->valid);

		end_seq = smp_load_acquire(&checkpoint->seq);
		if (likely(start_seq == end_seq))
			break;

		cpu_relax();
	}

	return snapshot->valid;
}

static int deko_validate_handoff_checkpoint(
	const struct deko_handoff_checkpoint *checkpoint,
	const struct deko_migration_state *migration)
{
	if (!checkpoint->valid) {
		pr_warn("handoff checkpoint invalid for pid=%d\n",
			current->pid);
		return -EINVAL;
	}
	if (checkpoint->pid != current->pid) {
		pr_warn("handoff checkpoint pid mismatch: expected=%d actual=%u\n",
			current->pid, checkpoint->pid);
		return -EINVAL;
	}
	if (checkpoint->owner_cpu != migration->committed_owner_cpu) {
		pr_warn("handoff checkpoint owner mismatch: expected=%u actual=%u pid=%d\n",
			migration->committed_owner_cpu, checkpoint->owner_cpu,
			current->pid);
		return -EINVAL;
	}
	if (checkpoint->generation != migration->committed_generation) {
		pr_warn("handoff checkpoint generation mismatch: expected=%llu actual=%llu pid=%d\n",
			(unsigned long long)migration->committed_generation,
			(unsigned long long)checkpoint->generation,
			current->pid);
		return -EINVAL;
	}
	if (migration->pending &&
	    (migration->expected_owner_cpu != migration->committed_owner_cpu ||
	     migration->expected_source_generation !=
		     migration->committed_generation)) {
		pr_warn("handoff pending state stale: expected_owner=%u committed_owner=%u expected_gen=%llu committed_gen=%llu pid=%d\n",
			migration->expected_owner_cpu,
			migration->committed_owner_cpu,
			(unsigned long long)
				migration->expected_source_generation,
			(unsigned long long)migration->committed_generation,
			current->pid);
		return -EINVAL;
	}
	if (migration->pending &&
	    (checkpoint->owner_cpu != migration->expected_owner_cpu ||
	     checkpoint->generation != migration->expected_source_generation)) {
		pr_warn("handoff checkpoint staging mismatch: expected_owner=%u actual_owner=%u expected_gen=%llu actual_gen=%llu pid=%d\n",
			migration->expected_owner_cpu, checkpoint->owner_cpu,
			(unsigned long long)
				migration->expected_source_generation,
			(unsigned long long)checkpoint->generation,
			current->pid);
		return -EINVAL;
	}

	return 0;
}

static void deko_restore_local_handoff_state(
	const struct deko_handoff_checkpoint *checkpoint)
{
	this_cpu_write(deko_user_rsp, checkpoint->user_rsp);
	this_cpu_write(deko_kernel_vmpl1_rsp, current->thread.kernel_vmpl1_rsp);
}

static int
deko_check_and_handle_migration(struct svsm_call *call,
				struct deko_migration_state *migration,
				struct deko_handoff_checkpoint *checkpoint)
{
	struct deko_handoff_checkpoint snapshot = { 0 };
	unsigned int current_cpu;
	int ret;

	current_cpu = smp_processor_id();

	/*
	 * Before the first successful VMPL1 round there is no published
	 * checkpoint yet. Claim the current CPU as the initial owner only after
	 * the outer loop has pinned this task to a CPU.
	 */
	if (!migration->pending && !READ_ONCE(checkpoint->valid)) {
		migration->committed_owner_cpu = current_cpu;
		call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_LAUNCH_APP);
		return 0;
	}

	if (!migration->pending &&
	    current_cpu == migration->committed_owner_cpu)
		return 0;

	trace_deko_monitor_migration_detected(
		current->pid, migration->committed_owner_cpu, current_cpu);

	if (!deko_load_handoff_checkpoint(checkpoint, &snapshot)) {
		pr_warn("handoff checkpoint missing for pid=%d owner=%u current_cpu=%u\n",
			current->pid, migration->committed_owner_cpu,
			current_cpu);
		return -EINVAL;
	}

	ret = deko_validate_handoff_checkpoint(&snapshot, migration);
	if (unlikely(ret < 0))
		return ret;

	if (migration->pending || current_cpu != migration->committed_owner_cpu)
		deko_restore_local_handoff_state(&snapshot);

	call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_LAUNCH_APP);

	if (migration->pending && current_cpu == migration->staged_target_cpu)
		return 0;

	ret = deko_notify_monitor_migration(migration->committed_owner_cpu,
					    &snapshot, &current_cpu,
					    &migration->staged_generation);
	if (unlikely(ret < 0))
		return ret;

	trace_deko_monitor_migration_notified(current->pid,
					      migration->staged_generation);

	migration->staged_target_cpu = current_cpu;
	migration->expected_owner_cpu = snapshot.owner_cpu;
	migration->expected_source_generation = snapshot.generation;
	migration->pending = true;

	return 0;
}

static void deko_commit_handoff_adoption(struct deko_migration_state *migration,
					 unsigned int current_cpu)
{
	pr_debug(
		"handoff commit pid=%d old_owner=%u new_owner=%u old_gen=%llu new_gen=%llu\n",
		current->pid, migration->committed_owner_cpu, current_cpu,
		(unsigned long long)migration->committed_generation,
		(unsigned long long)migration->staged_generation);

	migration->committed_owner_cpu = current_cpu;
	migration->committed_generation = migration->staged_generation;
	migration->staged_target_cpu = 0;
	migration->expected_owner_cpu = 0;
	migration->expected_source_generation = 0;
	migration->staged_generation = 0;
	migration->pending = false;
}

static int
deko_finalize_launch_round(struct svsm_call *call,
			   struct deko_migration_state *migration,
			   struct deko_handoff_checkpoint *checkpoint,
			   bool adopting, unsigned int current_cpu)
{
	switch (call->rax_out) {
	case DEKO_SERVICE_APP_ENTER_OK:
	case DEKO_TIMER_SERVICE:
	case DEKO_PAGE_FAULT_SERVICE:
		if (adopting)
			deko_commit_handoff_adoption(migration, current_cpu);
		if (current_cpu == migration->committed_owner_cpu) {
			/*
			 * Publish the VMPL1 exit snapshot before this task is
			 * allowed to migrate again so passive migration can
			 * only observe a fresh restart point.
			 */
			deko_publish_handoff_checkpoint(checkpoint, migration,
							current_cpu);
		}
		return 0;
	default:
		pr_warn("Received unknown call return value: 0x%llx\n",
			call->rax_out);
		return -EINVAL;
	}
}

static unsigned int
deko_page_fault_flags_from_req(const struct deko_page_fault_req *req)
{
	unsigned int flags = FAULT_FLAG_USER;

	if (req->access & DEKO_PF_ACCESS_WRITE)
		flags |= FAULT_FLAG_WRITE;
	if (req->access & DEKO_PF_ACCESS_INSTR)
		flags |= FAULT_FLAG_INSTRUCTION;

	return flags;
}

static bool deko_page_fault_exec_needs_unshare(struct mm_struct *mm,
					       unsigned long address)
{
	struct vm_area_struct *vma;
	bool needs_unshare = false;

	if (!mm)
		return false;

	mmap_read_lock(mm);
	vma = find_vma(mm, address);
	if (vma && address >= vma->vm_start &&
	    (vma->vm_flags & VM_EXEC) &&
	    !(vma->vm_flags & (VM_IO | VM_PFNMAP)) &&
	    is_cow_mapping(vma->vm_flags))
		needs_unshare = true;
	mmap_read_unlock(mm);

	return needs_unshare;
}

static bool deko_lookup_user_page_state(struct mm_struct *mm,
					unsigned long address,
					u64 *page_gpa,
					bool *anon_exclusive)
{
	struct vm_area_struct *vma;
	spinlock_t *ptl;
	struct page *page;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;
	pte_t pte;
	bool ok = false;

	*page_gpa = 0;
	*anon_exclusive = false;

	if (!mm)
		return false;

	mmap_read_lock(mm);
	vma = find_vma(mm, address);
	if (!vma || address < vma->vm_start)
		goto out_unlock;

	pgd = pgd_offset(mm, address);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		goto out_unlock;
	p4d = p4d_offset(pgd, address);
	if (p4d_none(*p4d) || p4d_bad(*p4d) || p4d_leaf(*p4d))
		goto out_unlock;
	pud = pud_offset(p4d, address);
	if (pud_none(*pud) || pud_bad(*pud) || pud_leaf(*pud))
		goto out_unlock;
	pmd = pmd_offset(pud, address);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
		goto out_unlock;

	ptep = pte_offset_map_lock(mm, pmd, address, &ptl);
	if (!ptep)
		goto out_unlock;
	pte = ptep_get(ptep);
	if (!pte_present(pte))
		goto out_pte;

	page = vm_normal_page(vma, address, pte);
	if (!page)
		goto out_pte;

	*page_gpa = ((u64)page_to_pfn(page) << PAGE_SHIFT) |
		    (address & ~PAGE_MASK);
	*page_gpa = __sme_clr(*page_gpa);
	*anon_exclusive = PageAnon(page) && PageAnonExclusive(page);
	ok = true;

out_pte:
	pte_unmap_unlock(ptep, ptl);
out_unlock:
	mmap_read_unlock(mm);
	return ok;
}

static struct deko_data_pin_entry *
deko_data_pin_find_locked(struct mm_struct *mm, unsigned long addr)
{
	struct deko_data_pin_entry *entry;
	unsigned long page_addr = addr & PAGE_MASK;
	unsigned long key = deko_data_pin_addr_key(mm, page_addr);

	hash_for_each_possible(deko_data_pin_addr_table, entry, addr_hash_node,
				       key) {
		if (entry->mm == mm && entry->addr == page_addr)
			return entry;
	}

	return NULL;
}

static struct deko_data_pin_entry *
deko_data_pin_find_page_locked(const struct page *page)
{
	struct deko_data_pin_entry *entry;

	hash_for_each_possible(deko_data_pin_page_table, entry, page_hash_node,
				       (unsigned long)page) {
		if (entry->page == page)
			return entry;
	}

	return NULL;
}

static bool deko_vma_is_private_data_candidate(const struct vm_area_struct *vma)
{
	if (!vma || !vma_is_accessible(vma))
		return false;
	if (vma->vm_flags & (VM_EXEC | VM_SHARED | VM_IO | VM_PFNMAP |
			     VM_MIXEDMAP))
		return false;

	return is_cow_mapping(vma->vm_flags);
}

/*
 * Return 1 only for a present 4 KiB leaf, including a special zero-page PTE.
 * Initial admission deliberately rejects huge leaves because VMPL0's data
 * ownership ledger is page-granular and rewalks only 4 KiB translations.
 */
static int deko_user_leaf_present_4k(struct mm_struct *mm,
				     unsigned long address)
{
	struct vm_area_struct *vma;
	spinlock_t *ptl;
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;
	pte_t pte;
	int ret = 0;

	if (!mm)
		return -EINVAL;

	mmap_read_lock(mm);
	vma = find_vma(mm, address);
	if (!vma || address < vma->vm_start ||
	    !deko_vma_is_private_data_candidate(vma))
		goto out_unlock;

	pgd = pgd_offset(mm, address);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		goto out_unlock;
	p4d = p4d_offset(pgd, address);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		goto out_unlock;
	if (p4d_leaf(*p4d)) {
		ret = -E2BIG;
		goto out_unlock;
	}
	pud = pud_offset(p4d, address);
	if (pud_none(*pud) || pud_bad(*pud))
		goto out_unlock;
	if (pud_leaf(*pud)) {
		ret = -E2BIG;
		goto out_unlock;
	}
	pmd = pmd_offset(pud, address);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		goto out_unlock;
	if (pmd_leaf(*pmd)) {
		ret = -E2BIG;
		goto out_unlock;
	}

	ptep = pte_offset_map_lock(mm, pmd, address, &ptl);
	if (!ptep)
		goto out_unlock;
	pte = ptep_get(ptep);
	ret = pte_present(pte) ? 1 : 0;
	pte_unmap_unlock(ptep, ptl);

out_unlock:
	mmap_read_unlock(mm);
	return ret;
}

/*
 * Establish or retrieve the durable FOLL_PIN commitment for one data page.
 * The PTE/PFN/exclusivity checks are repeated after pinning. VMPL0 repeats the
 * translation and ownership checks independently before RMPADJUST.
 */
static int deko_pin_private_data_page(struct mm_struct *mm,
				      unsigned long addr, u64 *token_out,
				      u64 *page_gpa_out)
{
	struct deko_data_pin_entry *entry;
	struct deko_data_pin_entry *existing;
	struct deko_data_pin_entry *alias;
	struct vm_area_struct *vma;
	struct page *page = NULL;
	unsigned long page_addr = addr & PAGE_MASK;
	u64 page_gpa = 0;
	u64 token;
	bool anon_exclusive = false;
	long pinned;
	int locked = 1;
	int ret = 0;

	if (!mm || !token_out || !page_gpa_out || page_addr >= TASK_SIZE_MAX)
		return -EINVAL;

	*token_out = 0;
	*page_gpa_out = 0;

	/* Fast path for a page VMPL0 already owns and Linux still pins. */
	mutex_lock(&deko_data_pin_lock);
	existing = deko_data_pin_find_locked(mm, page_addr);
	if (existing) {
		if (!PageAnon(existing->page) ||
		    !PageAnonExclusive(existing->page) ||
		    !deko_lookup_user_page_state(mm, page_addr, &page_gpa,
						 &anon_exclusive) ||
		    !anon_exclusive ||
		    (page_gpa & PAGE_MASK) !=
			    ((u64)page_to_pfn(existing->page) << PAGE_SHIFT)) {
			ret = -EFAULT;
		} else {
			*token_out = existing->token;
			*page_gpa_out = page_gpa;
		}
		mutex_unlock(&deko_data_pin_lock);
		return ret;
	}
	mutex_unlock(&deko_data_pin_lock);

	mmap_read_lock(mm);
	vma = find_vma(mm, page_addr);
	if (!vma || page_addr < vma->vm_start ||
	    !deko_vma_is_private_data_candidate(vma)) {
		mmap_read_unlock(mm);
		return -EACCES;
	}
	mmap_read_unlock(mm);

	/*
	 * FOLL_WRITE materializes private COW and special zero pages even for a
	 * read-first VMPL1 fault. pin_user_pages_remote supplies FOLL_PIN itself.
	 */
	mmap_read_lock(mm);
	pinned = pin_user_pages_remote(mm, page_addr, 1,
				       FOLL_FORCE | FOLL_WRITE, &page, &locked);
	if (locked)
		mmap_read_unlock(mm);
	if (pinned != 1)
		return pinned < 0 ? (int)pinned : -EFAULT;

	if (!PageAnon(page) || !PageAnonExclusive(page)) {
		ret = -EFAULT;
		goto out_unpin;
	}

	if (!deko_lookup_user_page_state(mm, page_addr, &page_gpa,
					 &anon_exclusive) ||
	    !anon_exclusive ||
	    (page_gpa & PAGE_MASK) != ((u64)page_to_pfn(page) << PAGE_SHIFT)) {
		ret = -EFAULT;
		goto out_unpin;
	}

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry) {
		ret = -ENOMEM;
		goto out_unpin;
	}

	mutex_lock(&deko_data_pin_lock);
	existing = deko_data_pin_find_locked(mm, page_addr);
	if (existing) {
		ret = existing->page == page ? 0 : -EEXIST;
		token = existing->token;
		mutex_unlock(&deko_data_pin_lock);
		kfree(entry);
		if (!ret) {
			*token_out = token;
			*page_gpa_out = page_gpa;
		}
		goto out_unpin;
	}

	alias = deko_data_pin_find_page_locked(page);
	if (alias) {
		mutex_unlock(&deko_data_pin_lock);
		kfree(entry);
		ret = -EEXIST;
		goto out_unpin;
	}

	do {
		token = (u64)atomic64_inc_return(&deko_data_pin_next_token);
	} while (!token);
	/* Keep the mm identity stable even on a fail-closed exit that leaks pins. */
	mmgrab(mm);
	entry->mm = mm;
	entry->addr = page_addr;
	entry->page = page;
	entry->token = token;
	list_add(&entry->node, &deko_data_pin_list);
	hash_add(deko_data_pin_addr_table, &entry->addr_hash_node,
		 deko_data_pin_addr_key(mm, page_addr));
	hash_add(deko_data_pin_page_table, &entry->page_hash_node,
		 (unsigned long)page);
	mutex_unlock(&deko_data_pin_lock);

	*token_out = token;
	*page_gpa_out = page_gpa;
	return 0;

out_unpin:
	unpin_user_page(page);
	return ret;
}

/*
 * Materialize a fixed, forward fault-around window while retaining one
 * durable data-pin entry per page.  Only the first absent run is returned:
 * stopping at an already-present successor prevents VMPL0 from treating
 * application data as a newly created page that must be zeroed.  VMPL0 chose
 * whether this optimization was eligible and independently rewalks,
 * classifies, and admits every returned 4 KiB leaf.
 */
static int deko_pin_private_data_fault_around(struct mm_struct *mm,
					       unsigned long start_addr,
					       unsigned long max_pages,
					       u64 *first_token_out,
					       u64 *first_page_gpa_out,
					       unsigned long *page_count_out)
{
	struct deko_data_pin_entry **entries;
	struct page **pages;
	u64 *page_gpas;
	bool *reused;
	struct vm_area_struct *vma;
	unsigned long end_addr;
	unsigned long page;
	unsigned long candidate_pages = 1;
	unsigned long pinned_pages;
	unsigned long page_count;
	unsigned long i;
	long pinned;
	int locked = 1;
	int ret = 0;

	if (!mm || max_pages < 2 ||
	    max_pages > DEKO_PF_FAULT_AROUND_MAX_PAGES ||
	    !first_token_out || !first_page_gpa_out ||
	    !page_count_out || start_addr >= TASK_SIZE_MAX ||
	    start_addr & ~PAGE_MASK)
		return -EINVAL;

	*first_token_out = 0;
	*first_page_gpa_out = 0;
	*page_count_out = 0;
	entries = kcalloc(max_pages, sizeof(*entries), GFP_KERNEL);
	pages = kcalloc(max_pages, sizeof(*pages), GFP_KERNEL);
	page_gpas = kcalloc(max_pages, sizeof(*page_gpas), GFP_KERNEL);
	reused = kcalloc(max_pages, sizeof(*reused), GFP_KERNEL);
	if (!entries || !pages || !page_gpas || !reused) {
		ret = -ENOMEM;
		goto out_free_arrays;
	}

	if (check_add_overflow(start_addr,
			       max_pages << PAGE_SHIFT,
			       &end_addr)) {
		ret = -EINVAL;
		goto out_free_arrays;
	}
	mmap_read_lock(mm);
	vma = find_vma(mm, start_addr);
	if (!vma || start_addr < vma->vm_start ||
	    !deko_vma_is_private_data_candidate(vma)) {
		mmap_read_unlock(mm);
		ret = -EACCES;
		goto out_free_arrays;
	}
	end_addr = min(end_addr, vma->vm_end);
	mmap_read_unlock(mm);

	/*
	 * Anonymous admission retains the absent-prefix rule: a present
	 * successor may contain application state and must not be re-zeroed.
	 */
	for (page = start_addr + PAGE_SIZE; page < end_addr;
	     page += PAGE_SIZE) {
		int present = deko_user_leaf_present_4k(mm, page);

		if (present != 0)
			break;
		candidate_pages++;
	}

	/*
	 * Materialize and pin the complete prefix with one GUP walk.  The old
	 * implementation repeated the complete single-page path -- including
	 * mmap locking, GUP, allocation, and the global pin mutex -- once per
	 * page, which defeated most of the transition amortization.
	 */
	mmap_read_lock(mm);
	pinned = pin_user_pages_remote(mm, start_addr, candidate_pages,
				       FOLL_FORCE | FOLL_WRITE, pages, &locked);
	if (locked)
		mmap_read_unlock(mm);
	if (pinned < 1) {
		ret = pinned < 0 ? (int)pinned : -EFAULT;
		goto out_free_arrays;
	}
	pinned_pages = pinned;
	page_count = pinned_pages;

	/*
	 * Validate and allocate the candidate prefix before mutating the pin
	 * tables.  A bad suffix shortens the batch; a bad first page fails it.
	 */
	for (i = 0; i < pinned_pages; i++) {
		unsigned long page_addr = start_addr + (i << PAGE_SHIFT);
		bool anon_exclusive = false;

		if (!PageAnon(pages[i]) || !PageAnonExclusive(pages[i]) ||
		    !deko_lookup_user_page_state(mm, page_addr, &page_gpas[i],
						 &anon_exclusive) ||
		    !anon_exclusive ||
		    (page_gpas[i] & PAGE_MASK) !=
			    ((u64)page_to_pfn(pages[i]) << PAGE_SHIFT)) {
			if (!i) {
				ret = -EFAULT;
				goto out_unpin_all;
			}
			page_count = i;
			break;
		}

		entries[i] = kzalloc(sizeof(*entries[i]), GFP_KERNEL);
		if (!entries[i]) {
			if (!i) {
				ret = -ENOMEM;
				goto out_unpin_all;
			}
			page_count = i;
			break;
		}
	}

	/*
	 * Preflight the whole accepted prefix under one mutex, then publish all
	 * new durable pins atomically.  Exact entries installed by a racing
	 * sibling are reused; address/PFN conflicts still fail closed.
	 */
	mutex_lock(&deko_data_pin_lock);
	for (i = 0; i < page_count; i++) {
		unsigned long page_addr = start_addr + (i << PAGE_SHIFT);
		struct deko_data_pin_entry *existing;
		struct deko_data_pin_entry *alias;
		unsigned long j;

		existing = deko_data_pin_find_locked(mm, page_addr);
		alias = deko_data_pin_find_page_locked(pages[i]);
		for (j = 0; j < i; j++) {
			if (pages[j] == pages[i]) {
				ret = -EEXIST;
				goto out_unlock_failed;
			}
		}
		if (existing) {
			if (existing->page != pages[i] ||
			    (alias && alias != existing)) {
				ret = -EEXIST;
				goto out_unlock_failed;
			}
			reused[i] = true;
			continue;
		}
		if (alias) {
			ret = -EEXIST;
			goto out_unlock_failed;
		}
	}

	for (i = 0; i < page_count; i++) {
		struct deko_data_pin_entry *entry;
		u64 token;

		if (reused[i]) {
			entry = deko_data_pin_find_locked(
				mm, start_addr + (i << PAGE_SHIFT));
			if (!i)
				*first_token_out = entry->token;
			continue;
		}

		entry = entries[i];
		do {
			token = (u64)atomic64_inc_return(
				&deko_data_pin_next_token);
		} while (!token);
		mmgrab(mm);
		entry->mm = mm;
		entry->addr = start_addr + (i << PAGE_SHIFT);
		entry->page = pages[i];
		entry->token = token;
		list_add(&entry->node, &deko_data_pin_list);
		hash_add(deko_data_pin_addr_table, &entry->addr_hash_node,
			 deko_data_pin_addr_key(mm, entry->addr));
		hash_add(deko_data_pin_page_table, &entry->page_hash_node,
			 (unsigned long)entry->page);
		entries[i] = NULL;
		if (!i)
			*first_token_out = token;
	}
	mutex_unlock(&deko_data_pin_lock);

	*first_page_gpa_out = page_gpas[0];
	*page_count_out = page_count;

	/* Drop only the extra references taken for exact reused entries. */
	for (i = 0; i < page_count; i++) {
		if (reused[i])
			unpin_user_page(pages[i]);
		kfree(entries[i]);
	}
	if (page_count < pinned_pages)
		unpin_user_pages(pages + page_count,
				 pinned_pages - page_count);
	ret = 0;
	goto out_free_arrays;

out_unlock_failed:
	mutex_unlock(&deko_data_pin_lock);
out_unpin_all:
	for (i = 0; i < max_pages; i++)
		kfree(entries[i]);
	unpin_user_pages(pages, pinned_pages);

out_free_arrays:
	kfree(reused);
	kfree(page_gpas);
	kfree(pages);
	kfree(entries);
	return ret;
}

int deko_pin_present_private_data_vmas(struct mm_struct *mm,
					const char *reason)
{
	unsigned long cur = 0;

	if (!mm)
		return 0;

	for (;;) {
		struct vm_area_struct *vma;
		unsigned long start;
		unsigned long end;
		bool eligible;

		mmap_read_lock(mm);
		vma = find_vma(mm, cur);
		if (!vma) {
			mmap_read_unlock(mm);
			return 0;
		}
		start = max(cur, vma->vm_start);
		end = vma->vm_end;
		eligible = deko_vma_is_private_data_candidate(vma);
		mmap_read_unlock(mm);

		if (eligible) {
			unsigned long page;

			for (page = PAGE_ALIGN_DOWN(start); page < end;
			     page += PAGE_SIZE) {
				u64 token;
				u64 page_gpa;
				int present;
				int ret;

				present = deko_user_leaf_present_4k(mm, page);
				if (present < 0) {
					pr_err("Deko %s data pin scan rejected non-4K leaf addr=0x%lx ret=%d\n",
					       reason, page, present);
					return present;
				}
				if (!present)
					continue;

				ret = deko_pin_private_data_page(mm, page, &token,
							 &page_gpa);
				if (ret < 0) {
					pr_err("Deko %s data pin scan failed addr=0x%lx ret=%d\n",
					       reason, page, ret);
					return ret;
				}
				cond_resched();
			}
		}

		if (end <= cur)
			return -EFAULT;
		cur = end;
	}
}
EXPORT_SYMBOL_GPL(deko_pin_present_private_data_vmas);

static unsigned long deko_detach_data_user_range_locked(
	struct mm_struct *mm, unsigned long start, unsigned long end,
	struct list_head *detached)
{
	struct deko_data_pin_entry *entry;
	struct deko_data_pin_entry *tmp;
	unsigned long detached_count = 0;

	list_for_each_entry_safe(entry, tmp, &deko_data_pin_list, node) {
		if (entry->mm != mm || entry->addr < start || entry->addr >= end)
			continue;
		hash_del(&entry->addr_hash_node);
		hash_del(&entry->page_hash_node);
		list_move_tail(&entry->node, detached);
		detached_count++;
	}

	return detached_count;
}

static void deko_release_detached_data_pins(struct list_head *detached)
{
	struct deko_data_pin_entry *entry;
	struct deko_data_pin_entry *tmp;

	list_for_each_entry_safe(entry, tmp, detached, node) {
		list_del(&entry->node);
		unpin_user_page(entry->page);
		mmdrop(entry->mm);
		kfree(entry);
	}
}

unsigned long deko_unpin_all_data_user_ranges(struct mm_struct *mm,
					       const char *reason)
{
	LIST_HEAD(detached);
	unsigned long released;

	if (!mm)
		return 0;

	mutex_lock(&deko_data_pin_lock);
	released = deko_detach_data_user_range_locked(mm, 0, TASK_SIZE_MAX,
						      &detached);
	mutex_unlock(&deko_data_pin_lock);
	deko_release_detached_data_pins(&detached);

	pr_debug("Deko %s released all data pins mm=%px pages=%lu\n",
		 reason, mm, released);
	return released;
}
EXPORT_SYMBOL_GPL(deko_unpin_all_data_user_ranges);

static bool deko_addr_in_range(unsigned long addr, unsigned long start,
			       unsigned long end)
{
	return start <= addr && addr < end;
}

/*
 * Apply pin-key changes only after VMPL0 acknowledged the preceding Linux
 * memory syscall.  The validation pass is mutation-free; an unexpected
 * destination collision therefore retains every pin fail-closed.
 */
static int deko_apply_data_pin_transition(
	struct mm_struct *mm, struct deko_data_pin_transition *transition)
{
	LIST_HEAD(detached);
	struct deko_data_pin_entry *entry;
	unsigned long released = 0;
	unsigned long preserved;
	bool moved;

	if (!transition || !transition->awaiting_monitor)
		return 0;
	if (!mm)
		return -EINVAL;

	if (transition->kind == DEKO_DATA_PIN_TRANSITION_NONE) {
		memset(transition, 0, sizeof(*transition));
		return 0;
	}

	mutex_lock(&deko_data_pin_lock);
	if (transition->kind == DEKO_DATA_PIN_TRANSITION_UNPIN_RANGE) {
		released = deko_detach_data_user_range_locked(
			mm, transition->old_start, transition->old_end, &detached);
		goto out_commit;
	}

	if (transition->kind != DEKO_DATA_PIN_TRANSITION_MREMAP ||
	    transition->old_start >= transition->old_end ||
	    transition->new_start >= transition->new_end) {
		mutex_unlock(&deko_data_pin_lock);
		return -EINVAL;
	}

	preserved = min(transition->old_end - transition->old_start,
			transition->new_end - transition->new_start);
	moved = transition->old_start != transition->new_start;

	if (moved) {
		list_for_each_entry(entry, &deko_data_pin_list, node) {
			struct deko_data_pin_entry *collision;
			unsigned long target;

			if (entry->mm != mm)
				continue;
			if (deko_addr_in_range(entry->addr,
					       transition->new_start,
					       transition->new_end) &&
			    !transition->replace_destination) {
				mutex_unlock(&deko_data_pin_lock);
				return -EEXIST;
			}
			if (!deko_addr_in_range(entry->addr,
						transition->old_start,
						transition->old_start + preserved))
				continue;

			target = transition->new_start +
				 (entry->addr - transition->old_start);
			collision = deko_data_pin_find_locked(mm, target);
			if (collision && collision != entry &&
			    !(transition->replace_destination &&
			      deko_addr_in_range(collision->addr,
						 transition->new_start,
						 transition->new_end))) {
				mutex_unlock(&deko_data_pin_lock);
				return -EEXIST;
			}
		}

		if (transition->replace_destination)
			released += deko_detach_data_user_range_locked(
				mm, transition->new_start, transition->new_end,
				&detached);
	}

	released += deko_detach_data_user_range_locked(
		mm, transition->old_start + preserved, transition->old_end,
		&detached);

	if (moved) {
		list_for_each_entry(entry, &deko_data_pin_list, node) {
			if (entry->mm == mm &&
			    deko_addr_in_range(entry->addr,
					       transition->old_start,
					       transition->old_start + preserved))
			{
				hash_del(&entry->addr_hash_node);
				entry->addr = transition->new_start +
					      (entry->addr - transition->old_start);
				hash_add(deko_data_pin_addr_table,
					 &entry->addr_hash_node,
					 deko_data_pin_addr_key(mm, entry->addr));
			}
		}
	}

out_commit:
	mutex_unlock(&deko_data_pin_lock);
	deko_release_detached_data_pins(&detached);
	pr_debug("Deko applied data pin transition mm=%px kind=%u released=%lu old=[0x%lx-0x%lx) new=[0x%lx-0x%lx)\n",
		 mm, transition->kind, released, transition->old_start,
		 transition->old_end, transition->new_start,
		 transition->new_end);
	memset(transition, 0, sizeof(*transition));
	return 0;
}

static int deko_fixup_user_fault(struct mm_struct *mm, unsigned long address,
				 unsigned int flags)
{
	bool unlocked = false;
	int ret;

	mmap_read_lock(mm);
	ret = fixup_user_fault(mm, address, flags, &unlocked);
	if (ret != -EFAULT) {
		/*
		 * fixup_user_fault() may drop and retake mmap_lock internally,
		 * but it does not return with mmap_lock unlocked.
		 */
		mmap_read_unlock(mm);
		return ret;
	}

	/*
	 * fixup_user_fault() uses the GUP VMA lookup path, which no longer
	 * expands grow-down stacks. Mirror the regular user fault path enough
	 * to grow a valid stack VMA, then fault the page in normally.
	 */
	if (!expand_stack(mm, address)) {
		/*
		 * expand_stack() drops mmap_lock before returning NULL.  Do not
		 * unlock again here: the bad-address path (for example fault_va
		 * 0x1) would otherwise corrupt the rwsem state and make later
		 * cleanup block forever in vm_munmap().
		 */
		return -EFAULT;
	}

	unlocked = false;
	ret = fixup_user_fault(mm, address, flags, &unlocked);
	mmap_read_unlock(mm);
	return ret;
}

static int deko_unshare_populatable_user_range(struct mm_struct *mm,
					       unsigned long start_addr,
					       unsigned long length,
					       unsigned long prot,
					       const char *reason)
{
	struct vm_area_struct *vma;
	unsigned long end_addr;
	unsigned long cur;
	bool populated = false;
	int ret;

	if (READ_ONCE(deko_no_eager_fault))
		return 0;

	if (!mm || !length)
		return 0;

	if (check_add_overflow(start_addr, length, &end_addr))
		return -EINVAL;

	end_addr = PAGE_ALIGN(end_addr);
	start_addr = PAGE_ALIGN_DOWN(start_addr);
	if (start_addr >= end_addr)
		return 0;

	cur = start_addr;
	while (cur < end_addr) {
		unsigned long sub_start;
		unsigned long sub_end;
		unsigned long page;

		mmap_read_lock(mm);
		vma = find_vma(mm, cur);
		if (!vma) {
			mmap_read_unlock(mm);
			break;
		}

		if (cur < vma->vm_start)
			cur = vma->vm_start;
		if (cur >= end_addr) {
			mmap_read_unlock(mm);
			break;
		}

		sub_start = max(cur, vma->vm_start);
		sub_end = min(end_addr, vma->vm_end);
		if (!deko_vma_is_populatable(vma, prot)) {
			mmap_read_unlock(mm);
			cur = sub_end;
			continue;
		}
		mmap_read_unlock(mm);

		for (page = PAGE_ALIGN_DOWN(sub_start); page < sub_end;
		     page += PAGE_SIZE) {
			u64 page_gpa = 0;
			bool anon_exclusive = false;

			ret = deko_fixup_user_fault(mm, page,
						    FAULT_FLAG_USER |
							    FAULT_FLAG_WRITE);
			if (ret < 0) {
				pr_warn("Deko %s write prefault failed pid=%d addr=0x%lx ret=%d\n",
					reason, current->pid, page, ret);
				return ret;
			}

			ret = deko_fixup_user_fault(mm, page,
						    FAULT_FLAG_USER |
							    FAULT_FLAG_UNSHARE);
			if (ret < 0) {
				pr_warn("Deko %s unshare prefault failed pid=%d addr=0x%lx ret=%d\n",
					reason, current->pid, page, ret);
				return ret;
			}

			if (!deko_lookup_user_page_state(mm, page, &page_gpa,
							 &anon_exclusive) ||
			    !anon_exclusive) {
				pr_warn("Deko %s prefault did not produce anonymous-exclusive page pid=%d addr=0x%lx gpa=0x%llx anon_exclusive=%d\n",
					reason, current->pid, page,
					(unsigned long long)page_gpa,
					anon_exclusive ? 1 : 0);
				return -EFAULT;
			}

			populated = true;
		}

		cur = sub_end;
	}

	return populated ? 0 : -EFAULT;
}

static int deko_prefault_private_exec_range(struct mm_struct *mm,
					    unsigned long start,
					    unsigned long end,
					    const char *reason)
{
	unsigned long cur;
	unsigned int flags = FAULT_FLAG_USER | FAULT_FLAG_INSTRUCTION;
	int ret;

	for (cur = start; cur < end; cur += PAGE_SIZE) {
		u64 page_gpa = 0;
		bool anon_exclusive = false;

		ret = deko_fixup_user_fault(mm, cur, flags);
		if (ret < 0) {
			pr_err("Deko %s exec prefault failed pid=%d addr=0x%lx ret=%d\n",
			       reason, current->pid, cur, ret);
			return ret;
		}

		ret = deko_fixup_user_fault(mm, cur,
					    flags | FAULT_FLAG_UNSHARE);
		if (ret < 0) {
			pr_err("Deko %s exec unshare failed pid=%d addr=0x%lx ret=%d\n",
			       reason, current->pid, cur, ret);
			return ret;
		}

			if (!deko_lookup_user_page_state(mm, cur, &page_gpa,
							 &anon_exclusive) ||
			    !anon_exclusive) {
				pr_err("Deko %s exec prefault did not produce private page pid=%d addr=0x%lx gpa=0x%llx anon_exclusive=%d\n",
				       reason, current->pid, cur,
				       (unsigned long long)page_gpa,
				       anon_exclusive ? 1 : 0);
				return -EFAULT;
			}

			ret = deko_pin_private_exec_page(mm, cur, reason);
			if (ret < 0)
				return ret;
		}

		return 0;
	}

int deko_prefault_private_exec_vmas(struct mm_struct *mm, const char *reason)
{
	unsigned long cur = 0;

	if (!mm)
		return 0;

	for (;;) {
		struct vm_area_struct *vma;
		unsigned long start;
		unsigned long end;
		vm_flags_t vm_flags;
		int ret;

		mmap_read_lock(mm);
		vma = find_vma(mm, cur);
		if (!vma) {
			mmap_read_unlock(mm);
			return 0;
		}

		if (cur < vma->vm_start)
			cur = vma->vm_start;
		start = cur;
		end = vma->vm_end;
		vm_flags = vma->vm_flags;
		mmap_read_unlock(mm);

		if ((vm_flags & VM_EXEC) && !(vm_flags & (VM_IO | VM_PFNMAP))) {
			if (!is_cow_mapping(vm_flags)) {
				pr_err("Deko %s exec VMA is not private-COW eligible pid=%d range=[0x%lx-0x%lx) flags=0x%lx\n",
				       reason, current->pid, start, end,
				       vm_flags);
				return -EACCES;
			}

			ret = deko_prefault_private_exec_range(mm, start, end,
							      reason);
			if (ret < 0)
				return ret;
		}

		if (end <= cur)
			return -EFAULT;
		cur = end;
	}
}

static int deko_prefault_lift_exec_user_range(struct mm_struct *mm,
					      unsigned long start_addr,
					      unsigned long length,
					      const char *reason)
{
	unsigned long end_addr;
	unsigned long cur;

	if (!mm || !length)
		return 0;
	if (check_add_overflow(start_addr, length, &end_addr))
		return -EINVAL;

	start_addr = PAGE_ALIGN_DOWN(start_addr);
	end_addr = PAGE_ALIGN(end_addr);
	if (!start_addr || start_addr >= end_addr)
		return 0;

	cur = start_addr;
	while (cur < end_addr) {
		struct vm_area_struct *vma;
		unsigned long sub_start;
		unsigned long sub_end;
		unsigned long next;
		vm_flags_t vm_flags;
		int ret;

		mmap_read_lock(mm);
		vma = find_vma(mm, cur);
		if (!vma) {
			mmap_read_unlock(mm);
			break;
		}

		if (cur < vma->vm_start)
			cur = vma->vm_start;
		if (cur >= end_addr) {
			mmap_read_unlock(mm);
			break;
		}

		sub_start = max(cur, vma->vm_start);
		sub_end = min(end_addr, vma->vm_end);
		next = sub_end;
		vm_flags = vma->vm_flags;
		if (!(vm_flags & VM_EXEC) || (vm_flags & (VM_IO | VM_PFNMAP))) {
			mmap_read_unlock(mm);
			cur = next;
			continue;
		}
		if (!is_cow_mapping(vm_flags)) {
			pr_err("Deko %s exec range VMA is not private-COW eligible pid=%d range=[0x%lx-0x%lx) vma=[0x%lx-0x%lx) flags=0x%lx\n",
			       reason, current->pid, sub_start, sub_end,
			       vma->vm_start, vma->vm_end, vm_flags);
			mmap_read_unlock(mm);
			return -EACCES;
		}
		mmap_read_unlock(mm);

		deko_clamp_file_tail_populate_range(mm, sub_start, &sub_end,
						    PROT_READ | PROT_EXEC,
						    reason);
			if (sub_start < sub_end) {
				ret = deko_prefault_private_exec_range(mm, sub_start,
								      sub_end, reason);
				if (ret < 0) {
					mutex_lock(&deko_exec_pin_lock);
					deko_unpin_exec_user_range_locked(mm,
									  sub_start,
									  sub_end);
					mutex_unlock(&deko_exec_pin_lock);
					return ret;
				}

				ret = deko_notify_monitor_exec_range_ready(sub_start,
									  sub_end,
									  reason);
				if (ret < 0) {
					int cleanup_ret;

					cleanup_ret = deko_unlift_exec_user_range(
						mm, sub_start, sub_end - sub_start,
						"lift-fail");
					if (cleanup_ret < 0)
						pr_err("Deko %s exec lift cleanup failed pid=%d range=[0x%lx-0x%lx) ret=%d\n",
						       reason, current->pid,
						       sub_start, sub_end,
						       cleanup_ret);
					return ret;
				}
			}

		if (next <= cur)
			return -EFAULT;
		cur = next;
	}

	return 0;
}

/* Prefault continuation discriminator; not an architectural PF error bit. */
#define DEKO_PF_USER_BUFFER BIT_ULL(63)

static int deko_handle_page_fault_service(struct deko_shared_buf *buf)
{
	struct deko_page_fault_frame *frame;
	struct deko_page_fault_req *req;
	struct deko_page_fault_resp *resp;
	struct mm_struct *mm = current->mm;

	unsigned int flags;
	unsigned int resolve_flags = 0;
	u64 page_gpa = 0;
	u64 data_pin_token = 0;
	unsigned long resolved_pages = 0;
	unsigned long fault_around_pages = 0;
	bool anon_exclusive = false;
	bool unshare_exec = false;
	bool user_buffer;
	u64 started_ns;
	int ret;

	if (unlikely(!buf))
		return -EFAULT;
	started_ns = ktime_get_ns();

	frame = &buf->page_fault;
	req = &frame->req;
	resp = &frame->resp;
	user_buffer = req->error_code & DEKO_PF_USER_BUFFER;

	resp->version = DEKO_PAGE_FAULT_RESP_VERSION_V1;
	resp->resp_size = sizeof(*resp);
	resp->seq = req->seq;
	resp->status = -EINVAL;
	resp->resolution = DEKO_PF_RESOLUTION_DENY;
	resp->page_flags = 0;
	resp->page_va = req->page_va;
	resp->page_gpa = 0;
	resp->page_len = 0;
	resp->backing_id = 0;
	resp->backing_offset = 0;

	if (unlikely(!mm)) {
		ret = -EFAULT;
		goto out_response;
	}
	if (unlikely(req->version != DEKO_PAGE_FAULT_REQ_VERSION_V1 ||
		     req->req_size != sizeof(*req))) {
		ret = -EINVAL;
		goto out_response;
	}
	if (unlikely(req->flags & ~(DEKO_PF_REQ_F_FAULT_AROUND |
				    DEKO_PF_REQ_FAULT_AROUND_PAGES_MASK))) {
		ret = -EINVAL;
		goto out_response;
	}
	fault_around_pages =
		(req->flags & DEKO_PF_REQ_FAULT_AROUND_PAGES_MASK) >>
		DEKO_PF_REQ_FAULT_AROUND_PAGES_SHIFT;
	if (unlikely((req->flags & DEKO_PF_REQ_F_FAULT_AROUND) ?
		     (fault_around_pages < 2 ||
		      fault_around_pages > DEKO_PF_FAULT_AROUND_MAX_PAGES) :
		     fault_around_pages != 0)) {
		ret = -EINVAL;
		goto out_response;
	}
	if (unlikely(req->access & DEKO_PF_ACCESS_RSVD)) {
		ret = -EFAULT;
		goto out_response;
	}
	if (unlikely(req->fault_va >= TASK_SIZE_MAX)) {
		ret = -EFAULT;
		goto out_response;
	}
	if (unlikely(req->pid && req->pid != current->pid))
		pr_warn("page fault pid mismatch req_pid=%u current_pid=%d fault=0x%llx\n",
			req->pid, current->pid,
			(unsigned long long)req->fault_va);

	if (user_buffer) {
		struct vm_area_struct *vma;
		unsigned long needed = (req->access & DEKO_PF_ACCESS_WRITE) ?
			VM_WRITE : VM_READ;

		/* Only a page/access pair; never a syscall buffer or register set. */
		if (req->rip || req->rsp || req->fault_va != req->page_va ||
		    (req->page_va & ~PAGE_MASK) ||
		    !(req->access & DEKO_PF_ACCESS_USER) ||
		    (req->access & (DEKO_PF_ACCESS_INSTR | DEKO_PF_ACCESS_RSVD))) {
			ret = -EFAULT;
			goto out_response;
		}
		mmap_read_lock(mm);
		vma = find_vma(mm, req->page_va);
		ret = (!vma || !(vma->vm_flags & needed) ||
		       (req->page_va < vma->vm_start &&
			!(vma->vm_flags & VM_GROWSDOWN))) ? -EFAULT : 0;
		mmap_read_unlock(mm);
		if (ret)
			goto out_response;
	}

	flags = deko_page_fault_flags_from_req(req);
	if (req->access & DEKO_PF_ACCESS_INSTR) {
		unshare_exec = deko_page_fault_exec_needs_unshare(mm,
								  req->fault_va);
	}

	ret = deko_fixup_user_fault(mm, req->fault_va, flags);
	if (!ret && unshare_exec) {
		ret = deko_fixup_user_fault(mm, req->fault_va,
						    (flags & ~FAULT_FLAG_WRITE) |
							    FAULT_FLAG_UNSHARE);
	}

	/*
	 * Data admission requires a durable FOLL_PIN reference. The helper also
	 * forces a private COW for read-first anonymous/RODATA faults, so the
	 * kernel-global zero page can never be advertised for RMP transfer.
	 * Executable pages retain their separate exec-pin lifecycle.
	 */
	if (!ret && !(req->access & DEKO_PF_ACCESS_INSTR)) {
		if (!user_buffer && req->flags & DEKO_PF_REQ_F_FAULT_AROUND &&
		    req->reason == DEKO_PF_REASON_DEMAND &&
		    !(req->access & DEKO_PF_ACCESS_PRESENT)) {
			ret = deko_pin_private_data_fault_around(
				mm, req->page_va, fault_around_pages,
				&data_pin_token, &page_gpa, &resolved_pages);
		} else {
			ret = deko_pin_private_data_page(mm, req->fault_va,
							 &data_pin_token,
							 &page_gpa);
			if (!ret)
				resolved_pages = 1;
		}
		if (!ret) {
			anon_exclusive = true;
			resolve_flags |= DEKO_PF_RESOLVE_F_DATA_PINNED;
			if (resolved_pages > 1)
				resolve_flags |=
					DEKO_PF_RESOLVE_F_FAULT_AROUND;
		}
	} else if (!ret) {
		if (!deko_lookup_user_page_state(mm, req->fault_va, &page_gpa,
						 &anon_exclusive)) {
			pr_warn("Deko page fault service could not resolve executable leaf frame pid=%d seq=%llu fault=0x%llx\n",
				current->pid, (unsigned long long)req->seq,
				(unsigned long long)req->fault_va);
			ret = -EFAULT;
		} else {
			resolved_pages = 1;
		}
	}
	if (!ret && anon_exclusive) {
		resolve_flags |= DEKO_PF_RESOLVE_F_PRIVATE_CANDIDATE;
		if (req->reason == DEKO_PF_REASON_DEMAND)
			resolve_flags |= DEKO_PF_RESOLVE_F_FRESH_PAGE;
	}

out_response:
	resp->status = ret;
	resp->resolution = ret ? DEKO_PF_RESOLUTION_DENY :
		((resolve_flags & DEKO_PF_RESOLVE_F_PRIVATE_CANDIDATE) ?
			 DEKO_PF_RESOLUTION_ANON_PRIVATE :
			 DEKO_PF_RESOLUTION_NONE);
	resp->page_flags = ret ? 0 : resolve_flags;
	resp->page_gpa = ret ? 0 : page_gpa;
	resp->page_len = ret ? 0 : resolved_pages << PAGE_SHIFT;
	resp->backing_id = ret ? 0 : data_pin_token;
	resp->backing_offset = ret || !data_pin_token ? 0 : req->page_va;
	trace_deko_page_fault_service(req->reason, fault_around_pages,
				      resolved_pages, ret,
				      ktime_get_ns() - started_ns);

	if (unlikely(ret))
		pr_warn("page fault resolve failed pid=%d fault=0x%llx access=0x%x reason=%u ret=%d\n",
			current->pid, (unsigned long long)req->fault_va,
			req->access, req->reason, ret);

	/*
	 * A resolver failure is still a completed VMPL2 service response.  Do
	 * not abort the proxy loop here: VMPL1 is suspended in the page-fault
	 * service call and must be relaunched so VMPL0 can consume resp.status
	 * and clear the pending page-fault state.  Returning an error here
	 * strands that VMPL1 service frame and turns a bad user fault into a
	 * vCPU wedge during proxy-loop cleanup.
	 */
	return 0;
}

static int
deko_track_page_fault_progress(struct deko_shared_buf *buf,
			       struct deko_page_fault_progress *progress)
{
	struct deko_page_fault_req *req = &buf->page_fault.req;
	struct deko_page_fault_resp *resp = &buf->page_fault.resp;

	/* The protected syscall continuation owns a three-whole-pass budget.
	 * A denied prefault must relaunch it to produce -EFAULT, not kill the
	 * group via the ordinary repeated-instruction-fault safeguard.
	 */
	if (req->error_code & DEKO_PF_USER_BUFFER) {
		progress->repeats = 0;
		return 0;
	}

	if (req->fault_va == progress->fault_va &&
	    req->rip == progress->rip &&
	    req->error_code == progress->error_code &&
	    req->access == progress->access &&
	    req->reason == progress->reason) {
		progress->repeats++;
	} else {
		progress->fault_va = req->fault_va;
		progress->rip = req->rip;
		progress->error_code = req->error_code;
		progress->access = req->access;
		progress->reason = req->reason;
		progress->repeats = 1;
	}

	if (progress->repeats <= 256)
		return 0;

	pr_err("Deko page fault made no progress pid=%d fault=0x%llx rip=0x%llx access=0x%x reason=%u error=0x%llx seq=%llu status=%lld resolution=%u\n",
	       current->pid, (unsigned long long)req->fault_va,
	       (unsigned long long)req->rip, req->access, req->reason,
	       (unsigned long long)req->error_code,
	       (unsigned long long)req->seq, resp->status, resp->resolution);
	return -ELOOP;
}

static int deko_run_launch_iteration(struct svsm_call *call,
				     const struct pt_regs *regs,
				     u32 launch_type,
				     struct deko_migration_state *migration,
				     bool *adopting, unsigned int *launch_cpu)
{
	struct deko_launch_app_call_args args = {
		.regs = regs,
		.launch_type = launch_type,
	};
	unsigned int current_cpu;
	int ret;
	u64 generation = 0;

	current_cpu = smp_processor_id();
	*launch_cpu = current_cpu;
	*adopting = false;

	if (migration->pending && current_cpu != migration->staged_target_cpu) {
		return -EAGAIN;
	}

	if (migration->pending) {
		generation = migration->staged_generation;
		*adopting = true;
	}

	args.migration_version = generation;
	ret = deko_svsm_call_locked(call, deko_prepare_launch_app_call, &args);
	/* A bounded monitor Busy: the proxy loop reschedules and retries. */
	if (ret == -EAGAIN)
		return ret;
	/* VMPL0 queued a handed-over signal before it kicked the thread. */
	if (ret == 0)
		deko_drop_held_signal(current->pid);
	if (unlikely(ret < 0)) {
		pr_err("Failed to perform call launch protocol for task %d, err: %d pending=%d current_cpu=%u staged_target=%u staged_gen=%llu committed_owner=%u committed_gen=%llu\n",
		       current->pid, ret, migration->pending, current_cpu,
		       migration->staged_target_cpu,
		       (unsigned long long)migration->staged_generation,
		       migration->committed_owner_cpu,
		       (unsigned long long)migration->committed_generation);
		return ret;
	}

	return 0;
}

static int deko_handle_vmpl1_exit_reason(struct svsm_call *call,
					 struct deko_shared_buf *buf,
					 bool *normal_exit,
					 int *exit_code,
					 struct deko_ring_poller *poller,
					 struct deko_data_pin_transition *pin_transition)
{
	u64 handled_syscall_nr;
	unsigned long flags;
	int ret;

	*normal_exit = false;

	switch (call->rax_out) {
	case DEKO_SERVICE_APP_ENTER_OK:
		{
			bool owner_blocking_service = false;
			bool ring_handled = false;
			bool ring_present = false;

			ret = deko_syscall_ring_drain(buf, normal_exit,
						      &ring_handled,
						      &ring_present,
						      exit_code,
						      poller,
						      &owner_blocking_service,
						      pin_transition);
			if (ret != 0)
				return ret;
			if (ring_present && poller && poller->task)
				deko_syscall_ring_wake_poller(poller);
			if (ring_present) {
				/*
				 * A present syscall ring owns ENTER_OK delivery.
				 * Falling through here can re-execute a stale
				 * legacy syscall body after the poller already
				 * completed the ring entry.  This owner entry is
				 * also the monitor-owned end of a bounded async
				 * epoch. Rate-limit real scheduler safepoints by a
				 * fixed wall-clock interval: the timer-service path
				 * remains the primary liveness boundary, while a
				 * fallback no longer yields once per syscall. Neither
				 * this interval nor the poller's idle deadline depends
				 * on labels, payload contents, or completion values.
				 */
				if (!*normal_exit && !owner_blocking_service &&
				    deko_syscall_ring_owner_safepoint_due(poller)) {
					migrate_disable();
					local_irq_save(flags);
					set_need_resched_current();
					local_irq_restore(flags);
					cond_resched();
					migrate_enable();
				}
				/*
				 * A contract-blocking service already passed through
				 * Linux's scheduler.  Even an otherwise conditional
				 * reschedule here can hand the freshly woken owner away
				 * for a complete CFS slice, so do not add a second
				 * scheduling point before relaunching VMPL1.
				 */
				break;
			}
		}

		/* Handle one legacy shared-buffer syscall when no ring exists. */
		handled_syscall_nr = buf->syscall_body.ax;
		if (is_exit_syscall(handled_syscall_nr) && exit_code)
			*exit_code = (int)(buf->syscall_body.di & 0xff);
		ret = deko_app_handle_system_calls(&buf->syscall_body,
						   pin_transition);
		if (ret != 0) {
			pr_err("Error handling system calls: %d\n", ret);
			return ret;
		}
		*normal_exit = is_exit_syscall(handled_syscall_nr);
		break;

	case DEKO_TIMER_SERVICE:
		trace_deko_timer_service(current->pid);

		/*
		 * VMPL1 consumes the restricted timer event outside Linux's
		 * normal irq-entry tick path. Synthesize the reschedule bit that
		 * the tick would otherwise set, then use the regular voluntary
		 * reschedule point. Keep the VMPL1 task pinned while doing so:
		 * timer delivery is per-CPU doorbell state, and passive migration
		 * in the middle of this synthetic tick can strand the next event
		 * on the wrong CPU.
		 */
		migrate_disable();
		local_irq_save(flags);
		set_need_resched_current();
		local_irq_restore(flags);
		cond_resched();
		migrate_enable();
		break;
	case DEKO_PAGE_FAULT_SERVICE:
		ret = deko_handle_page_fault_service(buf);
		if (ret != 0)
			return ret;
		cond_resched();
		break;
	default:
		return -EINVAL;
	}

	if (!*normal_exit) {
		/*
		 * The monitor clears producer_state before every real VMPL2
		 * scheduling boundary. Re-arm the performance hint only after that
		 * service has completed and this owner is about to resume VMPL1, then
		 * wake a poller that went idle while Linux was handling the boundary.
		 * This state remains untrusted: the poller still validates and claims
		 * a release-published READY entry before executing any syscall.
		 */
		if (poller && poller->task &&
		    deko_syscall_ring_available(poller->ring)) {
			WRITE_ONCE(poller->ring->producer_state,
				   DEKO_RING_PRODUCER_ACTIVE);
			smp_wmb();
			deko_syscall_ring_wake_poller(poller);
		}
		call->rax = SVSM_EXTEND_CALL(SVSM_EXTEND_LAUNCH_APP);
	}

	return 0;
}

struct deko_map_vmpl1_state {
	int ret;
};

static void deko_map_vmpl1_on_cpu(void *info)
{
	struct deko_map_vmpl1_state *state = info;
	enum es_result res;

	res = svsm_map_vmpl1();
	if (res != ES_OK) {
		pr_err("Failed to map VMPL1 trampoline on this CPU, err: %d\n",
		       res);
		cmpxchg(&state->ret, 0, -EIO);
	}
}

void deko_proxy_loop(struct callback_head *work)
{
	int errno = 0;
	struct svsm_call call = { 0 };
	struct pt_regs *regs = task_pt_regs(current);
	unsigned long long iteration = 0;
	u64 busy_started_ns = 0;
	unsigned long busy_attempts = 0;
	u64 launch_identity = ((u64)(u32)current->tgid << 32) |
			      (u32)current->pid;
	struct deko_shared_buf *buf = NULL;
	unsigned long alias_addr = 0;
	struct deko_alias_backing *alias_backing = NULL;
	struct mm_struct *svc_mm = NULL;
	bool normal_exit = false;
	bool exit_reported = false;
	bool adopting = false;
	bool iteration_cpu_pinned = false;
	int exit_code = 0;
	unsigned int launch_cpu = 0;
	struct deko_migration_state migration = { 0 };
	struct deko_handoff_checkpoint checkpoint = { 0 };
	struct deko_page_fault_progress page_fault_progress = { 0 };
	struct deko_data_pin_transition pin_transition = { 0 };
	struct deko_ring_poller *poller = NULL;

	struct deko_task_work *dw =
		container_of(work, struct deko_task_work, work);

	if (unlikely(!current->mm || fatal_signal_pending(current))) {
		pr_debug("Skipping Deko proxy loop for exiting task pid=%d tgid=%d comm=%s mm=%px fatal_signal=%d\n",
			current->pid, current->tgid, current->comm, current->mm,
			fatal_signal_pending(current));
		/*
		 * An adopted alias stays mapped (the tree may be frozen); it goes
		 * with the mm.  Drop only the references the creator handed over.
		 */
		deko_free_hidden_user_alias(0, 0, dw->alias_backing, dw->svc_mm);
		kfree(dw);
		return;
	}

	/*
	 * task_work_run() detached this batch and saved work->next.  From here
	 * every path exits the task rather than returning to that executor, so
	 * drain its saved tail now, before anything can free dw.  In particular,
	 * CLOEXEC may have queued ____fput for a Popen errpipe: without its
	 * deferred pipe_release(), the parent can wait for EOF even after exit.
	 * Keep this below the returning skip path to avoid running the tail twice.
	 */
	{
		struct callback_head *tail = work->next;

		while (tail) {
			struct callback_head *next = tail->next;

			tail->func(tail);
			tail = next;
			cond_resched();
		}
	}

	if (unlikely(!current->thread.kernel_vmpl1_rsp)) {
		errno = deko_register_current_clone_child();
		if (errno < 0) {
			current->is_monitored = false;
			goto err_pin;
		}
		pr_debug("Deko proxy loop registered missing clone context pid=%d tgid=%d kernel_vmpl1_rsp=0x%lx\n",
			current->pid, current->tgid,
			current->thread.kernel_vmpl1_rsp);
	}
	WRITE_ONCE(current->deko_data_alias_canary_target_valid, false);
	current->deko_data_alias_canary_target_va = 0;
	current->deko_data_alias_canary_original_pte = 0;
	current->deko_data_alias_canary_foreign_pfn_bits = 0;

	current->is_monitored = true;
	/*
	 * Linux must never dump a protected address space. A core dump reads
	 * user memory through the protected mm (vfs_coredump() ->
	 * dump_vma_snapshot() copy_from_user()s every file mapping's first
	 * bytes, then the dump copies pages), and such an access from this
	 * proxy never completes. A default-action fatal signal (abort()'s
	 * SIGABRT, a raised SIGSEGV) reaches it through get_signal() in
	 * deko_dequeue_signal_for_engine(). Not dumpable, coredump_skip()
	 * returns before touching user memory and the group still dies of the
	 * signal. Threads share the mm; a fork child inherits the flag and
	 * an exec starts a new mm that comes through here again.
	 */
	set_dumpable(current->mm, SUID_DUMP_DISABLE);
	pr_info("Deko proxy loop start pid=%d tgid=%d comm=%s task=%px current_cpu=%u monitored=%d launch_type=%u\n",
		current->pid, current->tgid, current->comm, current,
		raw_smp_processor_id(), current->is_monitored,
		dw->launch_type);

	if (dw->alias_addr) {
		/*
		 * A thread child: its creator built and registered this alias in
		 * its clone window.  Mapping a new one here would write the shared
		 * paging structures while VMPL0 holds them frozen.
		 */
		alias_addr = dw->alias_addr;
		alias_backing = dw->alias_backing;
		svc_mm = dw->svc_mm;
		dw->alias_addr = 0;
		dw->alias_backing = NULL;
		dw->svc_mm = NULL;
		errno = 0;
	} else {
		errno = deko_alloc_hidden_user_alias(current->mm, &alias_addr,
						     DEKO_DEFAULT_SHARED_BUF_SIZE,
						     &alias_backing, &svc_mm);
	}
	if (!errno)
		WRITE_ONCE(current->thread.deko_svc_mm, svc_mm);
	if (errno < 0) {
		pr_err("Failed to allocate hidden alias VMA for task %d, err: %d\n",
		       current->pid, errno);
		goto err_pin;
	}
	pr_debug("Deko proxy loop allocated hidden alias pid=%d tgid=%d alias=0x%lx len=0x%lx\n",
		current->pid, current->tgid, alias_addr,
		(unsigned long)DEKO_DEFAULT_SHARED_BUF_SIZE);

	/*
	 * Do not prefault or pin application memory here. VMPL1 page faults
	 * are reported back through DEKO_PAGE_FAULT_SERVICE and resolved by
	 * Linux on demand before VMPL1 retries the faulting instruction.
	 */

	/*
	 * VMPL0 rewalks this untrusted control-buffer VA before consuming a
	 * memory-syscall completion and requires a stable 4 KiB leaf mapping.
	 * A kmalloc allocation can live in a huge direct-map leaf, so keep the
	 * complete control structure in one dedicated vmalloc page instead.
	 */
	BUILD_BUG_ON(sizeof(*buf) > PAGE_SIZE);
	buf = vzalloc(PAGE_SIZE);
	if (!buf) {
		pr_err("Failed to allocate shared buffer for task %d\n",
		       current->pid);
		errno = -ENOMEM;
		goto err_alias;
	}

	buf->buf = kzalloc(DEKO_DEFAULT_SHARED_BUF_SIZE, GFP_KERNEL);
	if (!buf->buf) {
		pr_err("Failed to allocate shared buffer for task %d\n",
		       current->pid);
		errno = -ENOMEM;
		goto err_inner_buf;
	}
	deko_syscall_ring_init((struct deko_syscall_ring *)buf->buf);

	buf->alias_buf = (void *)alias_addr;
	buf->alias_len = DEKO_DEFAULT_SHARED_BUF_SIZE;
	deko_exit_alias_record(alias_addr, DEKO_DEFAULT_SHARED_BUF_SIZE);
	pr_debug("Deko proxy loop shared buffer pid=%d tgid=%d buf=%px payload=%px alias=%px alias_len=0x%lx ring_enabled=%d ring_poll=%d launch_identity=0x%llx\n",
		current->pid, current->tgid, buf, buf->buf, buf->alias_buf,
		(unsigned long)buf->alias_len,
		READ_ONCE(deko_syscall_ring_enabled) ? 1 : 0,
		READ_ONCE(deko_ring_poll) ? 1 : 0,
		(unsigned long long)launch_identity);

	call.rax = SVSM_EXTEND_CALL(SVSM_EXTEND_LAUNCH_APP);
	/* Shared buffer between VMPL1 and VMPL2. */
	call.rcx = (u64)buf;
	call.rdx = launch_identity;
	call.r8 = 0;

	errno = deko_pin_current_proxy_task();
	if (unlikely(errno < 0))
		goto err_loop;

	/* Application main loop. */
	for (;;) {
		bool start_poller_after_service = false;

		iteration++;
		if (fatal_signal_pending(current)) {
			errno = -EINTR;
			pr_debug("Deko proxy loop exiting pid=%d tgid=%d comm=%s due to pending fatal signal\n",
				current->pid, current->tgid, current->comm);
			goto err_loop;
		}
		deko_dequeue_signal_for_engine();

		migrate_disable();
		iteration_cpu_pinned = true;

		errno = deko_check_and_handle_migration(&call, &migration,
							&checkpoint);
		if (errno == -EAGAIN) {
			migrate_enable();
			iteration_cpu_pinned = false;

			if (!busy_started_ns)
				busy_started_ns = ktime_get_mono_fast_ns();
			errno = svsm_deko_busy_backoff(&call, ++busy_attempts,
						       busy_started_ns);
			if (errno)
				goto err_loop;
			continue;
		}
		if (unlikely(errno < 0)) {
			migrate_enable();
			iteration_cpu_pinned = false;
			pr_err("Deko proxy migration check failed pid=%d iter=%llu err=%d cpu=%u pending=%d committed_owner=%u staged_target=%u\n",
			       current->pid, iteration, errno,
			       raw_smp_processor_id(), migration.pending,
			       migration.committed_owner_cpu,
			       migration.staged_target_cpu);
			goto err_loop;
		}

		errno = deko_run_launch_iteration(
			&call, regs, dw->launch_type, &migration, &adopting,
			&launch_cpu);
		if (iteration <= 3)
			pr_debug("Deko proxy launch iteration returned pid=%d tgid=%d iter=%llu err=%d rax_out=0x%llx rcx_out=0x%llx launch_cpu=%u adopting=%d\n",
				current->pid, current->tgid, iteration,
				errno, call.rax_out, call.rcx_out,
				launch_cpu, adopting ? 1 : 0);
		if (errno == -EAGAIN) {
			migrate_enable();
			iteration_cpu_pinned = false;
			if (!busy_started_ns)
				busy_started_ns = ktime_get_mono_fast_ns();
			errno = svsm_deko_busy_backoff(&call, ++busy_attempts,
						       busy_started_ns);
			if (errno)
				goto err_loop;
			continue;
		}
		if (unlikely(errno < 0)) {
			migrate_enable();
			iteration_cpu_pinned = false;
			pr_err("Deko proxy launch failed pid=%d iter=%llu err=%d cpu=%u pending=%d staged_target=%u committed_owner=%u\n",
			       current->pid, iteration, errno,
			       raw_smp_processor_id(), migration.pending,
			       migration.staged_target_cpu,
			       migration.committed_owner_cpu);
			goto err_loop;
		}

		busy_started_ns = 0;
		busy_attempts = 0;
		errno = deko_finalize_launch_round(
			&call, &migration, &checkpoint, adopting, launch_cpu);
		migrate_enable();
		iteration_cpu_pinned = false;

		if (unlikely(errno < 0))
			goto err_loop;

		/*
		 * The successful launch reconciled the preceding memory completion
		 * before VMPL1 ran.  Only now may Linux drop or re-key its FOLL_PIN
		 * references for frames VMPL0 released or moved.
		 */
		errno = deko_apply_data_pin_transition(current->mm,
						       &pin_transition);
		if (unlikely(errno < 0)) {
			pr_err("Deko data pin transition failed after monitor acknowledgement pid=%d iter=%llu err=%d\n",
			       current->pid, iteration, errno);
			goto err_loop;
		}

		if (!poller && call.rax_out == DEKO_SERVICE_APP_ENTER_OK)
			start_poller_after_service =
				deko_syscall_ring_needs_poller(buf);

		errno = deko_handle_vmpl1_exit_reason(
			&call, buf, &normal_exit, &exit_code, poller,
			&pin_transition);
		if (!errno && !normal_exit && start_poller_after_service) {
			errno = deko_syscall_ring_poller_start(&poller, buf);
			if (unlikely(errno < 0)) {
				pr_warn_ratelimited("Failed to lazily start Deko syscall ring poller pid=%d err=%d; retaining synchronous owner service\n",
						    current->pid, errno);
				errno = 0;
			} else if (poller && poller->task &&
				   deko_syscall_ring_available(poller->ring)) {
				/*
				 * The owner already completed the request that triggered
				 * activation.  Publish the normal producer epoch before
				 * relaunch so the new worker is awake for the next eligible
				 * request; VMPL0 will narrow or retire this hint at syscall
				 * entry exactly as it does for an eagerly created poller.
				 */
				WRITE_ONCE(poller->ring->producer_state,
					   DEKO_RING_PRODUCER_ACTIVE);
				smp_wmb();
				deko_syscall_ring_wake_poller(poller);
			}
		}
		if (!errno && !normal_exit && call.rax_out == DEKO_TIMER_SERVICE &&
		    READ_ONCE(current->thread.deko_aspace_pending_op))
			errno = deko_process_pending_aspace_op();

		if (unlikely(errno < 0) || normal_exit)
			goto err_loop;
		/*
		 * A protected task can stay in this loop for its whole lifetime
		 * (every forwarded call, fault and completion returns here).
		 * Offer a voluntary scheduling point each round so this CPU
		 * reports RCU quiescent states and does not stall expedited
		 * grace periods on other CPUs.
		 */
		cond_resched();
		if (call.rax_out == DEKO_PAGE_FAULT_SERVICE) {
			errno = deko_track_page_fault_progress(
				buf, &page_fault_progress);
			if (unlikely(errno < 0))
				goto err_loop;
		} else {
			page_fault_progress.repeats = 0;
		}
	}

err_loop:
	if (iteration_cpu_pinned)
		migrate_enable();
	deko_cleanup_data_alias_canary();

	if (normal_exit)
		pr_debug("Deko proxy loop normal exit pid=%d tgid=%d comm=%s iter=%llu rax_out=0x%llx errno=%d\n",
			current->pid, current->tgid, current->comm, iteration,
			call.rax_out, errno);
	else
		pr_err("Deko proxy loop abnormal exit pid=%d tgid=%d comm=%s iter=%llu rax_out=0x%llx errno=%d shared_buf=%px payload=%px alias=0x%lx\n",
		       current->pid, current->tgid, current->comm, iteration,
		       call.rax_out, errno, buf, buf ? buf->buf : NULL,
		       alias_addr);

	deko_syscall_ring_poller_stop(poller);

	if (buf)
		kfree(buf->buf);

err_inner_buf:
err_alias:
	vfree(buf);

	/*
	 * An abnormal exit can leave the protected translation tree read-only to
	 * Linux, e.g. when the monitor refuses the relaunch after a page-fault
	 * service window that unlocked only the faulting path. The alias unmap
	 * below writes those page tables, so report the exit first: the monitor's
	 * exit handling restores Linux's access to them. A normal exit reaches
	 * this point from a syscall window that already unlocked the tree.
	 */
	if (!normal_exit) {
		exit_lifecycle_handler(current->mm, errno);
		exit_reported = true;
	}

	WRITE_ONCE(current->thread.deko_svc_mm, NULL);
	if (deko_exit_alias_forget())
		alias_addr = 0; /* Unmapped in the exit window. */
	else if (!normal_exit && ((current->signal->flags & SIGNAL_GROUP_EXIT) ||
				   atomic_read(&current->signal->live) > 1))
		/*
		 * A sibling killed by a group exit, or a thread that leaves
		 * abnormally (e.g. retired by a warm reset) while siblings
		 * live: a sibling may freeze the tree again right after this
		 * report, so do not write the page tables here. exit_mmap()
		 * removes the VMA once the last member's report opened the
		 * tree.
		 */
		alias_addr = 0;
	deko_free_hidden_user_alias(alias_addr, DEKO_DEFAULT_SHARED_BUF_SIZE,
				    alias_backing, svc_mm);

err_pin:
	deko_free_hidden_user_alias(0, 0, dw->alias_backing, dw->svc_mm);
	kfree(dw);

	/*
	 * Exit can also cause end of loop so we need to check if this is a "normal" exit, which
	 * will enter this path with an exit syscall; or an error that happens during the loop and
	 * the loop is exited by a non-exit syscall.
	 *
	 * In the former case, we should not treat it as an error and just exit normally; while in
	 * the latter case, we should kill the process with the appropriate error code.
	 *
	 */
	if (normal_exit)
		do_exit((exit_code & 0xff) << 8);

	if (!exit_reported)
		exit_lifecycle_handler(current->mm, errno);
	/*
	 * p20 (S3): only a thread retired by its context's warm reset
	 * (SVSM_ERR_DEKO_RETIRED), or one already taken down by a group exit or
	 * a fatal signal, leaves alone. Any other abnormal end -- a refused
	 * launch, an unrecoverable service error -- would strand sibling
	 * threads that wait on this one forever: fail closed for the group.
	 */
	if (call.rax_out != SVSM_ERR_DEKO_RETIRED &&
	    !fatal_signal_pending(current) &&
	    !(current->signal->flags & SIGNAL_GROUP_EXIT)) {
		pr_err("Deko proxy refused pid=%d tgid=%d comm=%s rax_out=0x%llx errno=%d: ending its thread group\n",
		       current->pid, current->tgid, current->comm,
		       call.rax_out, errno);
		do_group_exit(SIGKILL);
	}
	do_exit(errno);
}

int deko_bootstrap(void)
{
	int ret;
	enum es_result res;
	struct deko_map_vmpl1_state map_state = { 0 };

	pr_info("Bootstrapping Deko once\n");

	ret = alloc_isolated_trampoline();
	if (ret) {
		pr_err("Failed to allocate isolated trampoline, err: %d\n",
		       ret);
		return ret;
	}

	res = svsm_handle_trampoline_setup((u64)entry_SYSCALL_64);
	if (res != ES_OK) {
		pr_err("Failed to set up VMPL1 trampoline, err: %d\n", res);
		return -EIO;
	}

	pr_info("Mapping VMPL1 on all CPUs\n");

	on_each_cpu(deko_map_vmpl1_on_cpu, &map_state, 1);
	if (map_state.ret)
		return map_state.ret;

	return 0;
}
