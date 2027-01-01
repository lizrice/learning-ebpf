# Chapter 7 - eBPF Program and Attachment Types

On ARM processors, fentry programs require kernel version 6.0 or later. On older kernels
`hello` prints a message and runs the other programs without it.

## `do_execve()` and `bprm_execve()`

The book attaches the kprobe and fentry examples to `do_execve()`. That function doesn't
exist in the Ubuntu 22.04 kernels, probably because the compiler inlined it, so the code
here attaches them to `bprm_execve()` instead.
