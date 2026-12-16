#include <mlibc/elf/startup.h>
#include <stdint.h>
#include <stdlib.h>

// defined by the POSIX library
void __mlibc_initLocale();

// NaOS uses the statically initialized C locale.
void __mlibc_initLocale() {}

extern "C" void __dlapi_enter(uintptr_t *);

extern char **environ;

namespace mlibc::naos_native {
int ensure_bootstrap();
bool initialize_loader(const uintptr_t *);
} // namespace mlibc::naos_native

extern "C" {
[[gnu::visibility("default")]] void __naos_crt_set_initial_stack(uintptr_t *stack) {
	// ld-naos invokes this before running any image constructor. Bring up mlibc
	// before dependency constructors can use its TLS, allocator, or sysdeps.
	__dlapi_enter(stack);
	__mlibc_initLocale();

	if (!mlibc::naos_native::initialize_loader(stack))
		_Exit(127);
	if (mlibc::naos_native::ensure_bootstrap() != 0)
		_Exit(127);
}

void __mlibc_entry(uintptr_t *entry_stack, int (*main_fn)(int argc, char *argv[], char *env[])) {
	(void)entry_stack;
	auto result = main_fn(mlibc::entry_stack.argc, mlibc::entry_stack.argv, environ);
	exit(result);
}
}
