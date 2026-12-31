#!/usr/bin/env python3
from bcc import BPF
import ctypes as ct
import platform

program = r"""
BPF_PROG_ARRAY(syscall, 500);

int hello(struct bpf_raw_tracepoint_args *ctx) {
    int opcode = ctx->args[1];
    syscall.call(ctx, opcode);
    bpf_trace_printk("Another syscall: %d", opcode);
    return 0;
}

int hello_exec(void *ctx) {
    bpf_trace_printk("Executing a program");
    return 0;
}

int hello_timer(struct bpf_raw_tracepoint_args *ctx) {
    int opcode = ctx->args[1];
    switch (opcode) {
        case TIMER_CREATE:
            bpf_trace_printk("Creating a timer");
            break;
        case TIMER_DELETE:
            bpf_trace_printk("Deleting a timer");
            break;
        default:
            bpf_trace_printk("Some other timer operation");
            break;
    }
    return 0;
}

int ignore_opcode(void *ctx) {
    return 0;
}
"""

# Syscall numbers are different on different architectures
if platform.machine() == "aarch64":
    EXECVE = 221
    TIMER_CREATE = 107
    TIMER_DELETE = 111
else:
    # x86_64
    EXECVE = 59
    TIMER_CREATE = 222
    TIMER_DELETE = 226

b = BPF(text=program, cflags=[f"-DTIMER_CREATE={TIMER_CREATE}", f"-DTIMER_DELETE={TIMER_DELETE}"])

ignore_fn = b.load_func("ignore_opcode", BPF.RAW_TRACEPOINT)
exec_fn = b.load_func("hello_exec", BPF.RAW_TRACEPOINT)
timer_fn = b.load_func("hello_timer", BPF.RAW_TRACEPOINT)

prog_array = b.get_table("syscall")

# Ignore all syscalls initially
for i in range(len(prog_array)):
    prog_array[ct.c_int(i)] = ct.c_int(ignore_fn.fd)

# Only enable few syscalls which are of interest
prog_array[ct.c_int(EXECVE)] = ct.c_int(exec_fn.fd)
# The timer syscalls are numbered consecutively, from timer_create to timer_delete
for i in range(TIMER_CREATE, TIMER_DELETE + 1):
    prog_array[ct.c_int(i)] = ct.c_int(timer_fn.fd)
b.attach_raw_tracepoint(tp="sys_enter", fn_name="hello")

b.trace_print()
