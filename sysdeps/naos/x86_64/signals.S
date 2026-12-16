.section .text
.globl __mlibc_signal_restore
.type __mlibc_signal_restore, @function
__mlibc_signal_restore:
	leaq -8(%rsp), %rdi
	movq $53, %rax
	syscall
	ud2
.size __mlibc_signal_restore, . - __mlibc_signal_restore

.section .note.GNU-stack,"",@progbits
