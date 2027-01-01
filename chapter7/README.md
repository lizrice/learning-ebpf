# Chapter 7 - eBPF Program and Attachment Types

Chapter 7 examples not currently running on ARM processor

* fentry at do_execve() (fentry requires kernel version 6.0 on ARM)
* kprobe at do_execve() - libbpf: prog 'kprobe_do_execve': failed to create kprobe 'do_execve+0x0' perf event: No such file or directory

## If `do_execve()` isn't available

On some kernels, including the x86_64 Ubuntu 22.04 kernels (5.15 and 6.8), there is no
`do_execve()` function to attach to. In that case `hello` prints a message to say that
it's skipping the kprobe and fentry programs for `do_execve()`, and runs the others.
