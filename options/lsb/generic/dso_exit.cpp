
// for memcpy()
#include <string.h>

#include <bits/ensure.h>
#include <mlibc/allocator.hpp>
#include <mlibc/lock.hpp>

#include <frg/eternal.hpp>
#include <frg/vector.hpp>

extern "C" bool __naos_loader_retain_dso(void *, uintptr_t *) __attribute__((weak));
extern "C" void __naos_loader_release_dso(uintptr_t) __attribute__((weak));

struct ExitHandler {
	void (*function)(void *);
	void *argument;
	void *dsoHandle;
	uintptr_t codeCookie;
	enum class State : uint8_t {
		pending,
		running,
		completed,
	} state;
};

using ExitQueue = frg::vector<ExitHandler, MemoryAllocator>;

struct ExitQueueWrapper {
	ExitQueueWrapper() : queue{getAllocator()} {}
	ExitQueue queue;
};

constinit mlibc::lazy_eternal<ExitQueueWrapper> global_exit_queue;
FutexLock exit_queue_lock;
RecursiveFutexLock exit_finalizer_lock;

ExitQueue &getExitQueue() { return global_exit_queue.get().queue; }

extern "C" int __cxa_atexit(void (*function)(void *), void *argument, void *handle) {
	if (!function)
		return -1;

	// A plain atexit() in the executable may be given a dlsym result.
	// Keep that code mapped until the process callback has returned.
	uintptr_t cookie = 0;
	if (!handle && __naos_loader_retain_dso
	    && !__naos_loader_retain_dso(reinterpret_cast<void *>(function), &cookie))
		return -1;
	exit_queue_lock.lock();
	getExitQueue().push({function, argument, handle, cookie, ExitHandler::State::pending});
	exit_queue_lock.unlock();
	return 0;
}

extern "C" void __dlapi_exit();
extern "C" void __naos_loader_process_exit() __attribute__((weak));

namespace {

void run_exit_handlers(void *dso, bool only_unassociated) {
	// The recursive lock protects finalizer ownership, but user callbacks run
	// outside it. This permits a destructor to wait for another thread that
	// calls __cxa_finalize() without deadlocking the process-wide finalizer.
	exit_finalizer_lock.lock();
	for (;;) {
		ExitHandler claimed{};
		size_t index = 0;
		bool found = false;
		exit_queue_lock.lock();
		ExitQueue &queue = getExitQueue();
		for (size_t i = queue.size(); i > 0; --i) {
			auto &handler = queue[i - 1];
			if (handler.state != ExitHandler::State::pending)
				continue;
			if (only_unassociated ? handler.dsoHandle != nullptr
			                      : (dso && handler.dsoHandle != dso))
				continue;

			handler.state = ExitHandler::State::running;
			claimed = handler;
			index = i - 1;
			found = true;
			break;
		}
		exit_queue_lock.unlock();
		if (!found) {
			exit_finalizer_lock.unlock();
			break;
		}

		// User code may register more handlers or recursively finalize this
		// DSO. The queue entry is claimed before the call and no vector
		// reference or finalizer lock is kept across it.
		exit_finalizer_lock.unlock();
		claimed.function(claimed.argument);
		if (claimed.codeCookie)
			__naos_loader_release_dso(claimed.codeCookie);

		exit_finalizer_lock.lock();
		exit_queue_lock.lock();
		if (index < queue.size() && queue[index].state == ExitHandler::State::running)
			queue[index].state = ExitHandler::State::completed;
		exit_queue_lock.unlock();
	}
}

} // namespace

extern "C" void __cxa_finalize(void *dso) { run_exit_handlers(dso, false); }

// In static builds, these should be provided by the crtbegin.o/crtend.o that
// is linked into the executable.
#ifndef MLIBC_STATIC_BUILD
// This is referenced by the compiler when generating constructors for global
// C++ objects so that it can call __cxa_finalize with a unique argument.
extern "C" {
[[gnu::visibility("hidden")]] void *__dso_handle;
}
#else
extern "C" void *__dso_handle;
#endif

[[gnu::destructor]] void __mlibc_do_destructors() {
	// In normal programs this call to __cxa_finalize is provided by libgcc.
	__cxa_finalize(&__dso_handle);
}

void __mlibc_do_finalize() {
	mlibc::run_thread_local_destructors();
	// Invoke any handlers registered with atexit (NOT associated with a DSO).
	// Note that we deliberately do not invoke other handlers here, since
	// that would destroy mlibc's global objects including stdout and flushing
	// open FILEs, but we'd like those to be available to [[gnu::destructor]]
	// functions which we invoke below.
	run_exit_handlers(nullptr, true);
	if (__naos_loader_process_exit)
		__naos_loader_process_exit();
	__dlapi_exit();

	// Call fini/fini_array functions of each loaded object. This is necessary
	// to implement [[gnu::destructor]]. Note that C++ applications will call
	// __cxa_finalize from here.
}
