#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/ftrace.h>
#include <linux/seq_file.h>
#include <linux/proc_fs.h>

#include <linux/kprobes.h>
#define USE_FENTRY_OFFSET 0

#pragma GCC optimize("-fno-optimize-sibling-calls")

unsigned long lookup_kallsyms_lookup_name(void);
unsigned long (*ptr_kallsyms_lookup_name)(const char *name);
static int gs_proc_show_patched(struct seq_file *m, void *v);
static int (*gs_proc_show)(struct seq_file *m, void *v);

struct ftrace_hook
{
    const char *name;
    void *function;
    void *original;

    unsigned long address;
    struct ftrace_ops ops;
};

int fh_install_hook(struct ftrace_hook *hook);
void fh_remove_hook(struct ftrace_hook *hook);

static struct ftrace_hook demo_hooks[] = {
    {
        .name = "gs_proc_show",
        .function = gs_proc_show_patched,
        .original = &gs_proc_show,
    }};

static void notrace fh_trace_helper(unsigned long ip, unsigned long parent_ip,
                                    struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
    struct pt_regs *regs = ftrace_get_regs(fregs);
    struct ftrace_hook *hook = container_of(ops, struct ftrace_hook, ops);

#if USE_FENTRY_OFFSET
    regs->ip = (unsigned long)hook->function;
#else
    if (!within_module(parent_ip, THIS_MODULE))
        regs->ip = (unsigned long)hook->function;
#endif
}

int fh_install_hook(struct ftrace_hook *hook)
{
    hook->address = ptr_kallsyms_lookup_name(hook->name);
    if (!hook->address)
    {
        pr_info("Patcher: Unresolved symbol: %s\n", hook->name);
        return -ENOENT;
    }
#if USE_FENTRY_OFFSET
    *((unsigned long *)hook->original) = hook->address + MCOUNT_INSN_SIZE;
#else
    *((unsigned long *)hook->original) = hook->address;
#endif
    hook->ops.func = fh_trace_helper;
    hook->ops.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION | FTRACE_OPS_FL_IPMODIFY;

    int err = ftrace_set_filter_ip(&hook->ops, hook->address, 0, 0);
    if (err)
    {
        pr_info("Patcher: ftrace_set_filter_ip failed: %d\n", err);
        return err;
    }

    err = register_ftrace_function(&hook->ops);
    if (err)
    {
        pr_info("Patcher: register_ftrace_function failed: %d\n", err);
        return err;
    }
    return 0;
}
void fh_remove_hook(struct ftrace_hook *hook)
{
    unregister_ftrace_function(&hook->ops);
    ftrace_set_filter_ip(&hook->ops, hook->address, 1, 0);
}

static int gs_proc_show_patched(struct seq_file *m, void *v)
{
    seq_printf(m, "hello from patched gs_proc_show\n");
    seq_printf(m, "no jiffies this time\n");
    return 0;
}

unsigned long lookup_kallsyms_lookup_name(void)
{
    struct kprobe kp;
    unsigned long addr;

    memset(&kp, 0, sizeof(struct kprobe));
    kp.symbol_name = "kallsyms_lookup_name";
    if (register_kprobe(&kp) < 0)
    {
        return 0;
    }
    addr = (unsigned long)kp.addr;
    unregister_kprobe(&kp);
    return addr;
}

static int __init patcher_init(void)
{
    unsigned long addr = lookup_kallsyms_lookup_name();
    int err;

    if (!addr)
    {
        pr_info("Patcher: kallsyms_lookup_name not found\n");
        return -1;
    }

    ptr_kallsyms_lookup_name = (void *)addr;
    unsigned long gs_proc_show_addr = ptr_kallsyms_lookup_name("gs_proc_show");

    gs_proc_show = (void *)gs_proc_show_addr;

    pr_info("Patcher: loaded\n");
    pr_info("Patcher: kallsyms_lookup_name address: %lx\n", addr);
    pr_info("Patcher: gs_proc_show address: %lx\n", gs_proc_show_addr);

    err = fh_install_hook(demo_hooks);
    if (err)
    {
        return err;
    }

    return 0;
}

static void __exit patcher_exit(void)
{
    fh_remove_hook(demo_hooks);
    pr_info("Patcher: unloaded\n");
}

module_init(patcher_init);
module_exit(patcher_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("0xdvt");
MODULE_DESCRIPTION("LP demo");