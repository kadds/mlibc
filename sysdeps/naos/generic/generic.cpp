#include <abi-bits/ioctls.h>
#include <abi-bits/seek-whence.h>
#include <abi-bits/stat.h>
#include <abi-bits/vm-flags.h>
#include <bits/ansi/timespec.h>
#include <bits/ensure.h>
#include <bits/off_t.h>
#include <bits/ssize_t.h>
#include <cstddef>
#include <cstdint>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fb.h>
#include <mlibc/all-sysdeps.hpp>
#include <mlibc/allocator.hpp>
#include <mlibc/debug.hpp>
#include <mlibc/fsfd_target.hpp>
#include <mlibc/naos-tcb.hpp>
#include <mlibc/tcb.hpp>
#include <mlibc/threads.hpp>
#include <naos/abi.h>
#include <naos/canonical.hpp>
#include <naos/generated/system/Directory.hpp>
#include <naos/generated/system/EntropySource.hpp>
#include <naos/generated/system/File.hpp>
#include <naos/generated/system/FifoManager.hpp>
#include <naos/generated/system/MemoryObject.hpp>
#include <naos/generated/system/Process.hpp>
#include <naos/generated/system/PseudoDevice.hpp>
#include <naos/generated/system/RtcClock.hpp>
#include <naos/generated/system/SharedMemoryManager.hpp>
#include <naos/generated/system/UserDirectory.hpp>
#include <arpa/inet.h>
#include <naos/generated/system/NetStack.hpp>
#include <naos/generated/system/TcpListener.hpp>
#include <naos/generated/system/TcpStream.hpp>
#include <naos/generated/system/UdpSocket.hpp>
#include <naos/generated/system/UnixSocketListener.hpp>
#include <naos/generated/system/UnixSocketManager.hpp>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <naos/generated/system/Process_client.hpp>
#include <naos/generated/system/ServiceDirectory_client.hpp>
#include <naos/generated/system/Stream.hpp>
#include <naos/generated/system/SystemStatus.hpp>
#include <naos/generated/system/SystemStatus_client.hpp>
#include <naos/generated/system/TerminalJobControl_client.hpp>
#include <naos/generated/system/TerminalManager.hpp>
#include <naos/generated/system/TerminalManager_client.hpp>
#include <naos/generated/system/TerminalMaster.hpp>
#include <naos/generated/system/TerminalMaster_client.hpp>
#include <naos/generated/system/TerminalSlave.hpp>
#include <naos/generated/system/TerminalSlave_client.hpp>
#include <naos/generated/system_uapi.h>
#include <naos/libnao.hpp>
#include <naos/loader.h>
#include <naos/outcome.hpp>
#include <naos/service_directory.hpp>
#include <naos/syscall.h>
#include <naos/system_status.h>
#include <new>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/pidfd.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <termios.h>
#include <time.h>

static_assert(sizeof(naos_tls_abi_v1_t) == 0x38);
static_assert(offsetof(Tcb, selfPointer) == offsetof(naos_tls_abi_v1_t, self_pointer));
static_assert(offsetof(Tcb, dtvSize) == offsetof(naos_tls_abi_v1_t, dtv_size));
static_assert(offsetof(Tcb, dtvPointers) == offsetof(naos_tls_abi_v1_t, dtv_pointer));
static_assert(offsetof(Tcb, tid) == offsetof(naos_tls_abi_v1_t, tid));
static_assert(offsetof(Tcb, didExit) == offsetof(naos_tls_abi_v1_t, did_exit));
static_assert(offsetof(Tcb, stackCanary) == offsetof(naos_tls_abi_v1_t, stack_canary));
static_assert(offsetof(Tcb, cancelBits) == offsetof(naos_tls_abi_v1_t, cancel_bits));
static_assert(sizeof(Tcb::cancelBits) == sizeof(uint32_t));

extern "C" void __mlibc_signal_restore(void);

#define SYS_CALL(index, name)                                                                      \
	__asm__(".globl " #name " \n\t "                                                               \
	        ".type	" #name ",	@function \n\t" #name ": \n\t"                                     \
	        "movq $" #index ", %rax \n\t"                                                          \
	        "pushq %r10 \n\t"                                                                      \
	        "pushq %r11 \n\t"                                                                      \
	        "pushq %r12 \n\t"                                                                      \
	        "movq %rcx, %r12 \n\t"                                                                 \
	        "movq %rsp, %r10 \n\t"                                                                 \
	        "syscall \n\t"                                                                         \
	        "popq %r12 \n\t"                                                                       \
	        "popq %r11 \n\t"                                                                       \
	        "popq %r10 \n\t"                                                                       \
	        "retq");

SYS_CALL(0, _s_none)
SYS_CALL(1, _s_log)
SYS_CALL(2, _s_clock)
SYS_CALL(45, _s_getrandom)

// Native object-call ABI. These wrappers intentionally expose the kernel's
// status return directly; the adapter below maps it to POSIX errno values.
SYS_CALL(17, _na_handle_close)
SYS_CALL(18, _na_channel_create)
SYS_CALL(19, _na_channel_send)
SYS_CALL(20, _na_channel_receive)
SYS_CALL(21, _na_channel_discard)
SYS_CALL(22, _na_epoll_create)
SYS_CALL(23, _na_epoll_ctl)
SYS_CALL(24, _na_epoll_wait)
SYS_CALL(25, _na_handle_duplicate)
SYS_CALL(26, _na_handle_restrict)
SYS_CALL(27, _na_handle_get_info)
SYS_CALL(28, _na_protocol_descriptor_create)
SYS_CALL(29, _na_protocol_endpoint_create)
SYS_CALL(50, _na_protocol_endpoint_metrics_get)
SYS_CALL(51, _na_protocol_endpoint_metrics_control)
SYS_CALL(30, _na_invoke_submit)
SYS_CALL(31, _na_invoke_oneway)
SYS_CALL(32, _na_invocation_cancel)
SYS_CALL(33, _na_invocation_take_result)
SYS_CALL(34, _na_responder_reply)
SYS_CALL(35, _na_responder_fail)
SYS_CALL(36, _na_bootstrap)
SYS_CALL(38, _na_memory_map)
SYS_CALL(39, _na_memory_unmap)
SYS_CALL(40, _na_process_exec)
SYS_CALL(41, _na_process_handle_open)
SYS_CALL(42, _na_process_spawn)
SYS_CALL(43, _na_pipe_create)
SYS_CALL(44, _na_memory_create)
SYS_CALL(46, _na_memory_protect)
SYS_CALL(54, _na_eventfd_create)
SYS_CALL(55, _na_eventfd_read)
SYS_CALL(56, _na_eventfd_write)
SYS_CALL(57, _na_timerfd_create)
SYS_CALL(58, _na_timerfd_settime)
SYS_CALL(59, _na_timerfd_gettime)
SYS_CALL(60, _na_timerfd_read)
SYS_CALL(61, _na_signalfd_create)
SYS_CALL(62, _na_signalfd_read)
SYS_CALL(63, _na_memory_resize)
SYS_CALL(66, _na_invoke_call)
SYS_CALL(67, _na_client_take_completed)
SYS_CALL(68, _na_client_cancel_token)
SYS_CALL(69, _na_channel_reply_recv)

#define OPEN_MODE_READ 1
#define OPEN_MODE_WRITE 2
#define OPEN_MODE_BIN 4
#define OPEN_MODE_APPEND 8
#define OPEN_MODE_UNLINK_ON_CLOSE 32

#define STDIN 0
#define STDOUT 1
#define STDERR 2
typedef int fd_t;

namespace {

// Kernel syscalls return negative POSIX errno values. Convert them to the
// positive errno values expected by libc. -1 remains the legacy EOF/internal
// sentinel used by a few older kernel paths.
int naos_syscall_error(int64_t status) {
	if (status == -1)
		return EIO;
	return status < 0 ? static_cast<int>(-status) : static_cast<int>(status);
}

} // namespace

static_assert(sizeof(struct termios) == 60, "NaOS termios ABI must match x86-64 Linux layout");
static_assert(offsetof(struct termios, c_iflag) == 0);
static_assert(offsetof(struct termios, c_oflag) == 4);
static_assert(offsetof(struct termios, c_cflag) == 8);
static_assert(offsetof(struct termios, c_lflag) == 12);
static_assert(offsetof(struct termios, c_line) == 16);
static_assert(offsetof(struct termios, c_cc) == 17);
static_assert(offsetof(struct termios, c_ibaud) == 52);
static_assert(offsetof(struct termios, c_obaud) == 56);
static_assert(sizeof(struct winsize) == 8, "NaOS winsize ABI must contain four 16-bit fields");
static_assert(offsetof(struct winsize, ws_row) == 0);
static_assert(offsetof(struct winsize, ws_col) == 2);
static_assert(offsetof(struct winsize, ws_xpixel) == 4);
static_assert(offsetof(struct winsize, ws_ypixel) == 6);

#define OPEN_ATTR_AUTO_CREATE_FILE 1
#define OPEN_ATTR_TRUNC 256
#define OPEN_ATTR_APPEND 2048
#define OPEN_ATTR_WRITE 512
#define OPEN_ATTR_EXEC 1024
#define OPEN_ATTR_FILE 32

#define RWFLAGS_NO_BLOCK 1
#define RWFLAGS_OVERRIDE 2

#define LSEEK_MODE_CURRENT 0
#define LSEEK_MODE_BEGIN 1
#define LSEEK_MODE_END 2

// SYS_CALL(10, int64_t, _s_get_pipe, fd_t *fd1, fd_t *fd2)
// SYS_CALL(11, int, _s_create_fifo, const char *path, uint64_t mode)

struct dentry {
	uint64_t inode;
	uint32_t name_offset; // offset of entry_name_buffer
	uint32_t type;
};

struct dentries {
	int64_t offset;
	char *entry_name_buffer;
	uint64_t buffer_size;
	uint64_t entry_count;
	dentry entry[0];
};

#define FUTEX_WAIT 1
#define FUTEX_WAKE 2

SYS_CALL(3, _s_futex)
SYS_CALL(4, _s_exit)
SYS_CALL(5, _s_exit_thread)
SYS_CALL(6, _s_sleep)
SYS_CALL(7, _s_current_pid)
SYS_CALL(8, _s_current_tid)
#define CP_FLAG_NORETURN 1
#define CP_FLAG_BINARY 2
#define CP_FLAG_SHARED_FILE 8
#define CP_FLAG_SHARED_NOROOT 16
#define CP_FLAG_SHARED_WORK_DIR 32

#define CT_FLAG_IMMEDIATELY 1
#define CT_FLAG_NORETURN 4

#define SIGHUP 1
#define SIGINT 2
#define SIGQUIT 3
#define SIGILL 4
#define SIGTRAP 5
#define SIGABRT 6
#define SIGBUS 7
#define SIGFPE 8
#define SIGKILL 9
#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGTERM 15
#define SIGSTKFLT 16
#define SIGCHILD 17
#define SIGCOUT 18
#define SIGSTOP 19
#define SIGPWR 30
#define SIGSYS 31
// more ...

#define SIGOPT_GET 1
#define SIGOPT_SET 2
#define SIGOPT_OR 3
#define SIGOPT_AND 4
#define SIGOPT_XOR 5
#define SIGOPT_INVALID_ALL 6

#define SIGTGT_PROC 1
#define SIGTGT_GROUP 2

static inline void sig_mask_init(na_signal_mask_t &mask) { mask = 0; }

static inline void sig_mask_set(na_signal_mask_t &mask, int idx) { mask |= (1ul << idx); }

static inline void sig_mask_clear(na_signal_mask_t &mask, int idx) { mask &= ~(1ul << idx); }

static inline bool sig_mask_get(na_signal_mask_t mask, int idx) { return mask & (1ul << idx); }

SYS_CALL(9, _s_sigsend)
SYS_CALL(10, _s_sigmask)
SYS_CALL(11, _s_tcb_set)
SYS_CALL(12, _s_fork)
SYS_CALL(13, _s_clone)
SYS_CALL(14, _s_yield)
SYS_CALL(52, _s_sigaction)

SYS_CALL(15, _s_brk)
SYS_CALL(16, _s_sbrk)

#define MMAP_READ 1
#define MMAP_WRITE 2
#define MMAP_EXEC 4
#define MMAP_FILE 8
#define MMAP_SHARED 16

struct NaosThreadContext {
	void *entry;
	void *user_arg;
	void *tcb;
};

extern "C" [[noreturn]] void __mlibc_naos_thread_entry(void *raw_context);

namespace mlibc {

namespace naos_native {

constexpr uint64_t resource_capacity = NA_CHANNEL_MAX_RESOURCES;
constexpr int max_fds = 1024;
constexpr uint64_t terminal_status_nonblock = 4;
constexpr uint64_t terminal_clone_share_open_description = 8;
constexpr uint64_t terminal_clone_initial_nonblock = 16;

enum class descriptor_kind : uint8_t {
	stream,
	file,
	terminal,
	eventfd,
	timerfd,
	signalfd,
	pidfd,
	pseudo,
	entropy,
	rtc,
	memory,
	socket,
};

struct socket_stream_buffer;

struct fd_slot {
	na_handle_t handle = NA_HANDLE_INVALID;
	int flags = 0;
	int fd_flags = 0;
	descriptor_kind kind = descriptor_kind::stream;
	bool terminal = false;
	bool master = false;
	na_handle_t job_control = NA_HANDLE_INVALID;
	bool tostop = false;
	int pty_number = -1;
	na_terminal_locator_t pty_locator{};
	bool has_pty_locator = false;
	// Type-specific metadata: pseudo kind, socket type or pid.
	uint32_t aux = 0;
	// O_RDWR FIFO descriptors keep the write end here, `handle` is read.
	na_handle_t write_handle = NA_HANDLE_INVALID;
	bool fifo = false;
	socket_stream_buffer *socket_buffer = nullptr;
	// AF_INET / AF_UNIX socket domain and dual epoll eventfd handles.
	uint16_t sock_domain = 0;
	na_handle_t sock_rx_event = NA_HANDLE_INVALID;
	na_handle_t sock_tx_event = NA_HANDLE_INVALID;
	bool has_peer_cred = false;
	uint32_t peer_pid = 0;
	uint32_t peer_uid = 0;
	uint32_t peer_gid = 0;
	// Pending options set before SOCK_STREAM materializes into TcpListener/TcpStream.
	// bits: 0=SO_REUSEADDR, 1=IPV6_V6ONLY, 2=TCP_NODELAY, 3=SO_RCVTIMEO, 4=SO_SNDTIMEO
	uint8_t sock_pending_opts = 0;
	uint8_t sock_opt_flags = 0;
	uint64_t sock_rcvtimeo_ms = 0;
	uint64_t sock_sndtimeo_ms = 0;
};

struct socket_stream_buffer {
	uint8_t *data = nullptr;
	size_t length = 0;
	size_t offset = 0;
	uint32_t refs = 1;
};

struct call_result {
	uint8_t *bytes = nullptr;
	uint64_t byte_count = 0;
	na_handle_t resources[resource_capacity] = {};
	uint64_t resource_count = 0;
	na_result_frame_t frame = {};
};

void destroy_result(call_result &result);
int native_call(
    na_handle_t target,
    uint64_t method,
    const void *request,
    uint64_t request_bytes,
    call_result &result
);

int native_call_with_resources(
    na_handle_t target,
    uint64_t method,
    const void *request,
    uint64_t request_bytes,
    na_resource_disposition_t *dispositions,
    uint64_t disposition_count,
    call_result &result,
    const struct timespec *deadline = nullptr
);

// Defined with the errno mapping table further down; the region helpers above
// it need the syscall-status conversion.
int status_errno(uint64_t status);

// Request envelopes and result frames are small control messages; the old
// per-call full-size allocation only made every I/O call touch 64 KiB of heap.
// Each thread now reuses one grow-only buffer per direction, which also keeps
// concurrent I/O on different threads from serializing on a shared lock.
constexpr uint64_t call_scratch_bytes = 4096;

thread_local uint8_t *request_scratch = nullptr;
thread_local uint64_t request_scratch_capacity = 0;
thread_local uint8_t *result_scratch = nullptr;
thread_local uint64_t result_scratch_capacity = 0;
thread_local Tcb *pending_thread_exit_tcb = nullptr;

// Grow-only bulk payload region. A memory object the client owns, created on
// first use and enlarged in place when a transfer needs a bigger window so the
// common path pays no MEMORY_CREATE, MEMORY_MAP or MEMORY_UNMAP per call.
struct bulk_region {
	na_handle_t handle = NA_HANDLE_INVALID;
	uint8_t *address = nullptr;
	uint64_t size = 0;
	na_handle_t registered_file = NA_HANDLE_INVALID;
	uint32_t registered_id = 0;
	uint64_t registered_size = 0;
	bool registered_unsupported = false;
};

thread_local bulk_region thread_bulk_region;
thread_local na_handle_t prepared_bulk_view = NA_HANDLE_INVALID;

struct native_wire_buffer {
	static constexpr uint64_t capacity = NA_CHANNEL_MAX_MESSAGE_BYTES;
	uint8_t *bytes = static_cast<uint8_t *>(getAllocator().allocate(capacity));

	native_wire_buffer() = default;
	native_wire_buffer(const native_wire_buffer &) = delete;
	native_wire_buffer &operator=(const native_wire_buffer &) = delete;
	~native_wire_buffer() {
		if (bytes != nullptr)
			getAllocator().deallocate(bytes, capacity);
	}
	operator uint8_t *() const { return bytes; }
};

template <typename T>
struct native_heap_object {
	T *value = nullptr;

	native_heap_object() {
		void *storage = getAllocator().allocate(sizeof(T));
		if (storage != nullptr)
			value = ::new (storage) T{};
	}
	native_heap_object(const native_heap_object &) = delete;
	native_heap_object &operator=(const native_heap_object &) = delete;
	~native_heap_object() {
		if (value != nullptr) {
			value->~T();
			getAllocator().deallocate(value, sizeof(T));
		}
	}
	T *operator->() const { return value; }
};

int grow_call_buffer(uint8_t *&buffer, uint64_t &capacity, uint64_t required) {
	uint64_t next = required < call_scratch_bytes ? call_scratch_bytes : required;
	next = (next + call_scratch_bytes - 1) & ~(call_scratch_bytes - 1);
	if (next <= capacity)
		return 0;
	auto *grown = static_cast<uint8_t *>(getAllocator().allocate(next));
	if (grown == nullptr)
		return ENOMEM;
	if (buffer != nullptr)
		getAllocator().deallocate(buffer, capacity);
	buffer = grown;
	capacity = next;
	return 0;
}

int ensure_request_scratch() {
	if (request_scratch == nullptr)
		return grow_call_buffer(request_scratch, request_scratch_capacity, call_scratch_bytes);
	return 0;
}

int ensure_result_scratch() {
	if (result_scratch == nullptr)
		return grow_call_buffer(result_scratch, result_scratch_capacity, call_scratch_bytes);
	return 0;
}

// Encode `request` into the thread's request buffer. The generated encoders
// store the full encoded size in `written` before rejecting a short capacity,
// so a size past the current capacity means the request needs a bigger buffer
// rather than that the request is invalid.
template <typename Request, typename Encoder>
int encode_request(const Request &request, Encoder encoder, uint8_t *&wire, uint64_t &wire_bytes) {
	for (;;) {
		int error = ensure_request_scratch();
		if (error != 0)
			return error;
		uint64_t written = 0;
		if (encoder(request_scratch, request_scratch_capacity, request, written)) {
			wire = written == 0 ? nullptr : request_scratch;
			wire_bytes = written;
			return 0;
		}
		if (written <= request_scratch_capacity)
			return EINVAL;
		error = grow_call_buffer(request_scratch, request_scratch_capacity, written);
		if (error != 0)
			return error;
	}
}

// Map a caller-owned region of at least `length` bytes and describe it as
// resource slot 0 for a `duplicate` disposition. The window the caller grants
// is the whole mapped region.
int prepare_bulk_region(uint64_t length, na_resource_disposition_t &disposition, uint64_t &window) {
	if (length > NA_MEMORY_OBJECT_MAX_BYTES)
		return EOVERFLOW;
	if (thread_bulk_region.handle == NA_HANDLE_INVALID || length > thread_bulk_region.size) {
		uint64_t next = (length + call_scratch_bytes - 1) & ~(call_scratch_bytes - 1);
		if (next < call_scratch_bytes)
			next = call_scratch_bytes;
		na_handle_t fresh = NA_HANDLE_INVALID;
		const auto create_status = _na_memory_create(next, 0, &fresh);
		if (create_status != NA_STATUS_OK)
			return status_errno(create_status);
		na_memory_map_frame_t frame{};
		frame.struct_size = sizeof(frame);
		frame.flags = NA_MEMORY_MAP_READ | NA_MEMORY_MAP_WRITE | NA_MEMORY_MAP_SHARED
		              | NA_MEMORY_MAP_POPULATE;
		frame.object = fresh;
		frame.length = next;
		const auto map_status = _na_memory_map(&frame);
		if (map_status != NA_STATUS_OK) {
			_na_handle_close(fresh);
			return status_errno(map_status);
		}
		if (thread_bulk_region.handle != NA_HANDLE_INVALID) {
			na_memory_unmap_frame_t unmap{};
			unmap.struct_size = sizeof(unmap);
			unmap.address = reinterpret_cast<uint64_t>(thread_bulk_region.address);
			unmap.length = thread_bulk_region.size;
			(void)_na_memory_unmap(&unmap);
			(void)_na_handle_close(thread_bulk_region.handle);
		}
		thread_bulk_region.handle = fresh;
		thread_bulk_region.address = reinterpret_cast<uint8_t *>(frame.address);
		thread_bulk_region.size = next;
		thread_bulk_region.registered_file = NA_HANDLE_INVALID;
		thread_bulk_region.registered_id = 0;
		thread_bulk_region.registered_size = 0;
		thread_bulk_region.registered_unsupported = false;
	}
	if (prepared_bulk_view != NA_HANDLE_INVALID) {
		(void)_na_handle_close(prepared_bulk_view);
		prepared_bulk_view = NA_HANDLE_INVALID;
	}
	na_handle_t duplicate = NA_HANDLE_INVALID;
	auto status = _na_handle_duplicate(thread_bulk_region.handle, 0, &duplicate);
	if (status != NA_STATUS_OK)
		return status_errno(status);
	na_handle_restriction_t restriction{};
	restriction.struct_size = sizeof(restriction);
	restriction.flags = NA_RESTRICTION_RANGE;
	restriction.view_offset = 0;
	restriction.view_length = length;
	na_handle_t view = NA_HANDLE_INVALID;
	status = _na_handle_restrict(duplicate, &restriction, &view);
	(void)_na_handle_close(duplicate);
	if (status != NA_STATUS_OK)
		return status_errno(status);
	prepared_bulk_view = view;
	disposition = {};
	disposition.handle = view;
	disposition.operation = NA_RESOURCE_DUPLICATE;
	disposition.scope = NA_SCOPE_MEMORY_OBJECT;
	window = length;
	return 0;
}

template <typename Request>
int attach_bulk_region(Request &request, uint64_t length, na_resource_disposition_t &disposition) {
	uint64_t window = 0;
	const int error = prepare_bulk_region(length, disposition, window);
	if (error != 0)
		return error;
	request.buffer.value = 0;
	(void)window;
	return 0;
}

template <typename Request, typename Encoder>
int encoded_native_call(
    na_handle_t target,
    uint64_t method,
    const Request &request,
    Encoder encoder,
    call_result &result
) {
	result = {};
	uint8_t *wire = nullptr;
	uint64_t wire_bytes = 0;
	const int error = encode_request(request, encoder, wire, wire_bytes);
	if (error != 0)
		return error;
	return native_call(target, method, wire, wire_bytes, result);
}

template <typename Request, typename Encoder>
int encoded_native_call_with_resources(
    na_handle_t target,
    uint64_t method,
    const Request &request,
    Encoder encoder,
    na_resource_disposition_t *dispositions,
    uint64_t disposition_count,
    call_result &result
) {
	result = {};
	uint8_t *wire = nullptr;
	uint64_t wire_bytes = 0;
	const int error = encode_request(request, encoder, wire, wire_bytes);
	if (error != 0)
		return error;
	return native_call_with_resources(
	    target, method, wire, wire_bytes, dispositions, disposition_count, result
	);
}

template <typename StatValue>
void assign_stat(const StatValue &stat, struct stat &value) {
	value = {};
	value.st_dev = stat.device;
	value.st_ino = stat.inode;
	value.st_nlink = stat.links;
	value.st_mode = stat.mode;
	value.st_uid = stat.uid;
	value.st_gid = stat.gid;
	value.__pad0 = stat.padding;
	value.st_rdev = stat.device_id;
	value.st_size = stat.size;
	value.st_blksize = stat.block_size;
	value.st_blocks = stat.blocks;
	value.st_atim.tv_sec = stat.access_seconds;
	value.st_atim.tv_nsec = stat.access_nanoseconds;
	value.st_mtim.tv_sec = stat.modify_seconds;
	value.st_mtim.tv_nsec = stat.modify_nanoseconds;
	value.st_ctim.tv_sec = stat.change_seconds;
	value.st_ctim.tv_nsec = stat.change_nanoseconds;
}

bool decode_stat(const uint8_t *bytes, uint64_t size, struct stat &value) {
	naos::system::File::stat_response response{};
	if (!naos::system::File::decode_stat_response(bytes, size, response))
		return false;
	assign_stat(response.value, value);
	return true;
}

bool decode_directory_stat(const uint8_t *bytes, uint64_t size, struct stat &value) {
	naos::system::Directory::stat_response response{};
	if (!naos::system::Directory::decode_stat_response(bytes, size, response))
		return false;
	assign_stat(response.value, value);
	return true;
}

fd_slot fd_slots[max_fds] = {};
na_process_fd_entry_t exec_inherited_fd_buffer[max_fds] = {};
na_process_fd_entry_t bootstrap_inherited_fd_buffer[max_fds] = {};
na_handle_t exec_close_on_exec_handle_buffer[max_fds * 2] = {};
na_handle_t service_directory = NA_HANDLE_INVALID;
bool bootstrapped = false;
volatile uint32_t fd_lock = 0;

int ensure_bootstrap();
const na_process_start_v1_t *process_start_snapshot();
bool loader_thread_event(uint32_t, void *);
bool loader_begin_fork();
void loader_finish_fork(bool);
int terminal_job_control_for(na_handle_t endpoint, bool master, na_handle_t &job_control);
int terminal_attach_controlling(na_handle_t job_control);
int terminal_clone_binding(
    na_handle_t endpoint,
    bool master,
    na_handle_t &clone,
    bool share_open_description,
    bool initial_nonblock = false
);
int terminal_get_status_flags(const fd_slot &slot, int &flags);
int terminal_set_status_flags(const fd_slot &slot, int flags);
int update_status_flags(int fd, int flags);
int allocate_fd_with_kind(
    na_handle_t handle,
    int flags,
    int fd_flags,
    descriptor_kind kind,
    uint32_t aux = 0,
    na_handle_t write_handle = NA_HANDLE_INVALID,
    bool fifo = false
);
void socket_buffer_retain(socket_stream_buffer *buffer);
void socket_buffer_release(socket_stream_buffer *buffer);
int pseudo_ensure_kind(int fd, uint32_t &kind);
int pseudo_read_local(uint32_t kind, void *buf, size_t count, ssize_t *out);
int pseudo_write_local(uint32_t kind, const void *buf, size_t count, ssize_t *out);
int entropy_fill(na_handle_t handle, void *buf, size_t count);
int rtc_ioctl_call(na_handle_t handle, unsigned long request, void *argument, int *result);
int virtual_path_stat(const char *path, struct stat *st, bool &handled);
int virtual_path_open(const char *path, int flags, mode_t mode, int *fd, bool &handled);
int fifo_stat_path(const char *path, struct stat *st, bool &handled);
int fifo_open_special(const char *path, int flags, int *fd, bool &handled);
int fifo_mkfifo_path(int dirfd, const char *path, mode_t mode);
int fifo_unlink_path(int dirfd, const char *path, bool &handled);
int memory_object_fstat(na_handle_t handle, struct stat *st);
int memory_object_truncate(na_handle_t handle, size_t size);
int shm_unlink_path(const char *name);
int fill_fd_stat_public(const fd_slot &slot, struct stat *st);
int file_flock_call(na_handle_t handle, uint32_t operation, uint32_t flags);
int socket_send_impl(int fd, const fd_slot &slot, const void *buf, size_t count, int flags, ssize_t *written);
int socket_recv_impl(int fd, const fd_slot &slot, void *buf, size_t count, int flags, ssize_t *read);

void lock_fds() {
	while (__atomic_exchange_n(&fd_lock, 1, __ATOMIC_ACQUIRE))
		__asm__ volatile("pause");
}

void unlock_fds() { __atomic_store_n(&fd_lock, 0, __ATOMIC_RELEASE); }
// ---------------------------------------------------------------------------
// Runtime root/cwd ownership (USERSPACE_FILESYSTEM_PRD §5.2, §5.3 item 4,
// §6 Phase 3): mlibc owns the root and current-directory bindings itself;
// SET_CURRENT/SET_ROOT are frozen compatibility no-ops and are never sent.
// A binding refcounts one native Directory handle; dup()/fchdir() share the
// SAME handle via runtime reference counting and NEVER call
// _na_handle_duplicate for File/Directory handles (PRD §5.2 rule).
struct directory_binding {
	na_handle_t handle = NA_HANDLE_INVALID;
	// Peer-provided visible-root identity (e.g. mount-derived pseudo st_dev),
	// zero until a peer reports one.
	uint64_t visible_root_identity = 0;
	// Number of roles (root / cwd) currently attached to this binding.
	uint32_t refs = 0;
	bool active = false;
	// True when the binding registered a claim in shared_handles instead of
	// uniquely owning the native handle.
	bool shared_claim = false;
};

constexpr int max_directory_bindings = 8;
directory_binding directory_bindings[max_directory_bindings];
directory_binding *root_binding = nullptr;
directory_binding *current_binding = nullptr;

// Reference counts for native handles shared by more than one runtime owner
// (dup'ed File/Directory descriptors, fchdir-shared cwd handles). Handles
// without a table entry have exactly one owner. Callers hold fd_lock.
struct shared_handle_ref {
	na_handle_t handle = NA_HANDLE_INVALID;
	uint32_t owners = 0;
};
shared_handle_ref shared_handles[max_fds];

// Register one additional runtime owner of `handle`. The first caller turns
// the implicit single owner into an explicit count of two. Returns false when
// the tracking table is full; callers fall back to _na_handle_duplicate then.
bool shared_retain(na_handle_t handle) {
	if (handle == NA_HANDLE_INVALID)
		return false;
	for (auto &ref : shared_handles) {
		if (ref.owners != 0 && ref.handle == handle) {
			ref.owners++;
			return true;
		}
	}
	for (auto &ref : shared_handles) {
		if (ref.owners == 0) {
			ref.handle = handle;
			ref.owners = 2;
			return true;
		}
	}
	return false;
}

// Drop one runtime owner of `handle`. Returns true when the caller removed
// the last owner and must close the native handle itself.
bool shared_release(na_handle_t handle) {
	for (auto &ref : shared_handles) {
		if (ref.owners != 0 && ref.handle == handle) {
			ref.owners--;
			if (ref.owners == 0)
				ref.handle = NA_HANDLE_INVALID;
			return ref.owners == 0;
		}
	}
	return true;
}

na_handle_t root_directory() {
	return root_binding != nullptr ? root_binding->handle : NA_HANDLE_INVALID;
}

na_handle_t current_directory() {
	return current_binding != nullptr ? current_binding->handle : NA_HANDLE_INVALID;
}

// Attach a new role to `handle`. When a binding already wraps this exact
// native handle it is reused (root and cwd share one binding after chroot).
// Otherwise a fresh binding takes either unique ownership or, when `shared`
// is set, an additional counted claim on a handle owned elsewhere too.
directory_binding *binding_acquire(na_handle_t handle, bool shared) {
	if (handle == NA_HANDLE_INVALID)
		return nullptr;
	for (auto &binding : directory_bindings) {
		if (binding.active && binding.handle == handle) {
			binding.refs++;
			return &binding;
		}
	}
	directory_binding *binding = nullptr;
	for (auto &candidate : directory_bindings) {
		if (!candidate.active) {
			binding = &candidate;
			break;
		}
	}
	if (binding == nullptr)
		return nullptr;
	if (shared && !shared_retain(handle))
		return nullptr;
	binding->handle = handle;
	binding->visible_root_identity = 0;
	binding->refs = 1;
	binding->active = true;
	binding->shared_claim = shared;
	return binding;
}

void binding_unref(directory_binding *binding) {
	if (binding == nullptr)
		return;
	if (binding->refs > 0)
		binding->refs--;
	if (binding->refs != 0)
		return;
	const auto handle = binding->handle;
	const bool was_shared = binding->shared_claim;
	binding->active = false;
	binding->handle = NA_HANDLE_INVALID;
	binding->shared_claim = false;
	bool close_now = true;
	if (was_shared)
		close_now = shared_release(handle);
	if (close_now && handle != NA_HANDLE_INVALID)
		_na_handle_close(handle);
}

void set_current_binding(directory_binding *binding) {
	lock_fds();
	directory_binding *old = current_binding;
	current_binding = binding;
	unlock_fds();
	binding_unref(old);
}

void set_root_and_current_binding(directory_binding *binding) {
	// chroot (PRD §6.3): root and cwd attach to the SAME restricted binding.
	binding->refs++;
	lock_fds();
	directory_binding *old_root = root_binding;
	directory_binding *old_current = current_binding;
	root_binding = binding;
	current_binding = binding;
	unlock_fds();
	binding_unref(old_root);
	binding_unref(old_current);
}

// ---------------------------------------------------------------------------
// Transitional revision-2 capability probe. Probed ONCE per process against
// the root Directory peer; every rev2 call site falls back to its documented
// legacy path while the probe reports unsupported (the Phase-3 kernel VFS
// adapter answers NOT_SUPPORTED). Removing the kernel adapter in Phase 4
// reduces to deleting this probe and the guarded branches.
enum class directory_revision_support : uint8_t { unknown, rev2, legacy };
directory_revision_support directory_revision_state = directory_revision_support::unknown;

enum class file_materialize_support : uint8_t { unknown, available, unavailable };
file_materialize_support file_materialize_state = file_materialize_support::unknown;

bool directory_supports_revision2() {
	if (directory_revision_state == directory_revision_support::unknown) {
		naos::system::Directory::clone_binding_request request{};
		call_result result{};
		const int error = encoded_native_call(
		    root_directory(),
		    NA_METHOD_DIRECTORY_CLONE_BINDING,
		    request,
		    naos::system::Directory::encode_clone_binding_request,
		    result
		);
		// destroy_result drops the cloned endpoint carried by a successful
		// response; failed responses never carry live resources.
		destroy_result(result);
		directory_revision_state =
		    error == 0 ? directory_revision_support::rev2 : directory_revision_support::legacy;
	}
	return directory_revision_state == directory_revision_support::rev2;
}

// Obtain a new unique Directory endpoint for `directory` via the revision-2
// clone_binding method (PRD §5.3 item 6 disposition rules).
int clone_directory_binding(na_handle_t directory, na_handle_t &clone) {
	clone = NA_HANDLE_INVALID;
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Directory::clone_binding_request request{};
	call_result result{};
	const int error = encoded_native_call(
	    directory,
	    NA_METHOD_DIRECTORY_CLONE_BINDING,
	    request,
	    naos::system::Directory::encode_clone_binding_request,
	    result
	);
	if (error != 0) {
		destroy_result(result);
		return error;
	}
	naos::system::Directory::clone_binding_response response{};
	if (!naos::system::Directory::decode_clone_binding_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.directory.value >= result.resource_count) {
		destroy_result(result);
		return EIO;
	}
	clone = result.resources[response.directory.value];
	result.resources[response.directory.value] = NA_HANDLE_INVALID;
	destroy_result(result);
	return 0;
}

// Create a lazy, read-only MemoryObject sized from the File endpoint. The
// caller supplies the same File capability as the pager on the existing map or
// process-spawn boundary; no file payload is copied here.
int materialize_file(na_handle_t file, na_handle_t &memory_object) {
	memory_object = NA_HANDLE_INVALID;
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::File::stat_request request{};
	call_result result{};
	const int error = encoded_native_call(
	    file, NA_METHOD_FILE_STAT, request, naos::system::File::encode_stat_request, result
	);
	if (error != 0) {
		destroy_result(result);
		return error;
	}
	naos::system::File::stat_response response{};
	if (!naos::system::File::decode_stat_response(result.bytes, result.byte_count, response)
	    || result.resource_count != 0) {
		destroy_result(result);
		return EIO;
	}
	if (response.value.size <= 0) {
		destroy_result(result);
		return EINVAL;
	}
	const auto size = static_cast<uint64_t>(response.value.size);
	if (size > NA_MEMORY_OBJECT_MAX_BYTES) {
		destroy_result(result);
		return EFBIG;
	}
	destroy_result(result);
	return naos_syscall_error(_na_memory_create(size, NA_MEMORY_FLAG_READ_ONLY, &memory_object));
}

int snapshot_file(
	na_handle_t file, na_handle_t &image, naos_loader_source_identity_t *identity = nullptr
) {
	image = NA_HANDLE_INVALID;
	naos::system::File::materialize_request request{};
	call_result result{};
	const int error = encoded_native_call(
	    file,
	    NA_METHOD_FILE_MATERIALIZE,
	    request,
	    naos::system::File::encode_materialize_request,
	    result
	);
	naos::system::File::materialize_response response{};
	if (error != 0) {
		destroy_result(result);
		return error;
	}
	if (!naos::system::File::decode_materialize_response(result.bytes, result.byte_count, response)
	    || result.resource_count != 1 || response.object.value != 0 || response.length == 0
	    || response.length > NA_MEMORY_OBJECT_MAX_BYTES) {
		destroy_result(result);
		return EIO;
	}
	image = result.resources[0];
	result.resources[0] = NA_HANDLE_INVALID;
	if (identity != nullptr) {
		identity->kind = NAOS_LOADER_SOURCE_FILESYSTEM_FILE;
		identity->device = response.device;
		identity->inode = response.inode;
		identity->generation = response.generation;
	}
	destroy_result(result);
	return image != NA_HANDLE_INVALID ? 0 : EIO;
}

void reset_after_fork() {
	// The child inherited the parent's bulk region mapping. Shared pages would
	// let parent and child overwrite each other's payloads, so drop the child's
	// copy and let it lazily create its own on the next transfer.
	if (thread_bulk_region.handle != NA_HANDLE_INVALID) {
		na_memory_unmap_frame_t frame{};
		frame.struct_size = sizeof(frame);
		frame.address = reinterpret_cast<uint64_t>(thread_bulk_region.address);
		frame.length = thread_bulk_region.size;
		(void)_na_memory_unmap(&frame);
		(void)_na_handle_close(thread_bulk_region.handle);
		thread_bulk_region = {};
	}
	fd_slot snapshot[max_fds] = {};
	na_handle_t original_terminal_handles[max_fds] = {};
	na_handle_t original_terminal_jobs[max_fds] = {};
	na_handle_t snapshot_root = NA_HANDLE_INVALID;
	na_handle_t snapshot_current = NA_HANDLE_INVALID;
	na_handle_t snapshot_service = NA_HANDLE_INVALID;
	lock_fds();
	// Capture the namespace roles while their binding records still exist. The
	// records are child-local bookkeeping and are cleared below, but the
	// inherited native handles are the inputs used to obtain fresh bindings.
	snapshot_root = root_directory();
	snapshot_current = current_directory();
	snapshot_service = service_directory;
	// The child inherited the parent's memory image; binding roles and shared
	// claims describe the PARENT and are rebuilt from scratch below. Inherited
	// native handles stay valid as fresh per-process copies.
	for (auto &binding : directory_bindings)
		binding = {};
	root_binding = nullptr;
	current_binding = nullptr;
	for (auto &ref : shared_handles)
		ref = {};
	for (int fd = 0; fd < max_fds; fd++) {
		snapshot[fd] = fd_slots[fd];
		if (snapshot[fd].terminal) {
			original_terminal_handles[fd] = snapshot[fd].handle;
			original_terminal_jobs[fd] = snapshot[fd].job_control;
		}
	}
	unlock_fds();

	// Fork copies the process resource table, but typed endpoint capabilities
	// remain single-owner connections. Rebind every unique terminal binding in
	// the child, while preserving same-process dup sharing.
	for (int fd = 0; fd < max_fds; fd++) {
		if (!snapshot[fd].terminal || snapshot[fd].handle == NA_HANDLE_INVALID)
			continue;
		bool shared_binding = false;
		for (int previous = 0; previous < fd; previous++) {
			if (original_terminal_handles[previous] != original_terminal_handles[fd])
				continue;
			if (snapshot[previous].handle != NA_HANDLE_INVALID) {
				snapshot[fd].handle = snapshot[previous].handle;
				snapshot[fd].job_control = snapshot[previous].job_control;
				shared_binding = true;
			}
			break;
		}
		if (shared_binding)
			continue;
		na_handle_t clone = NA_HANDLE_INVALID;
		na_handle_t job_control = NA_HANDLE_INVALID;
		if (terminal_clone_binding(snapshot[fd].handle, snapshot[fd].master, clone, true) != 0
		    || terminal_job_control_for(clone, snapshot[fd].master, job_control) != 0) {
			if (clone != NA_HANDLE_INVALID)
				_na_handle_close(clone);
			// If re-binding fails, retain the inherited capability. A child must
			// never observe an open terminal descriptor as silently closed.
			continue;
		}
		snapshot[fd].handle = clone;
		snapshot[fd].job_control = job_control;
	}
	for (int fd = 0; fd < max_fds; fd++) {
		if (original_terminal_handles[fd] == NA_HANDLE_INVALID)
			continue;
		bool first_handle = true;
		bool first_job = true;
		for (int previous = 0; previous < fd; previous++) {
			first_handle = first_handle
			               && original_terminal_handles[previous] != original_terminal_handles[fd];
			first_job = first_job && original_terminal_jobs[previous] != original_terminal_jobs[fd];
		}
		bool inherited_handle_still_used = false;
		bool inherited_job_still_used = false;
		for (int current = 0; current < max_fds; current++) {
			inherited_handle_still_used =
			    inherited_handle_still_used
			    || snapshot[current].handle == original_terminal_handles[fd];
			inherited_job_still_used =
			    inherited_job_still_used
			    || (original_terminal_jobs[fd] != NA_HANDLE_INVALID
			        && snapshot[current].job_control == original_terminal_jobs[fd]);
		}
		if (first_handle && !inherited_handle_still_used)
			_na_handle_close(original_terminal_handles[fd]);
		if (first_job && original_terminal_jobs[fd] != NA_HANDLE_INVALID
		    && !inherited_job_still_used)
			_na_handle_close(original_terminal_jobs[fd]);
	}

	auto inspect = [](na_handle_t handle, na_handle_info_t &info) {
		if (handle == NA_HANDLE_INVALID)
			return false;
		info = {};
		info.struct_size = sizeof(info);
		return _na_handle_get_info(handle, &info) == NA_STATUS_OK;
	};
	bool valid_fd_slots[max_fds] = {};
	for (int fd = 0; fd < max_fds; fd++) {
		if (snapshot[fd].handle != NA_HANDLE_INVALID) {
			na_handle_info_t info{};
			valid_fd_slots[fd] = snapshot[fd].terminal || inspect(snapshot[fd].handle, info);
		}
	}
	const bool namespace_handles_present = snapshot_root != NA_HANDLE_INVALID
	                                       && snapshot_current != NA_HANDLE_INVALID
	                                       && snapshot_service != NA_HANDLE_INVALID;
	// The namespace handles are the fork contract.  Stdio may be a terminal
	// binding whose metadata is intentionally non-duplicable; it is rebound
	// independently below and must not cause root/cwd to be discarded.
	const bool bootstrap_valid = namespace_handles_present;
	const na_handle_t rebound_stdin = snapshot[STDIN].handle;
	const na_handle_t rebound_stdout = snapshot[STDOUT].handle;
	const na_handle_t rebound_stderr = snapshot[STDERR].handle;

	na_handle_t handles[max_fds + 3] = {};
	uint64_t handle_count = 0;
	auto queue_close = [&](na_handle_t handle) {
		if (handle == NA_HANDLE_INVALID)
			return;
		for (uint64_t i = 0; i < handle_count; i++) {
			if (handles[i] == handle)
				return;
		}
		if (handle_count < sizeof(handles) / sizeof(handles[0]))
			handles[handle_count++] = handle;
	};

	// Fresh unique Directory endpoints for the child (PRD §5.2: fork/spawn
	// obtain new endpoints via Directory.clone_binding). Transitional
	// fallback: keep the inherited KERNEL_VIEW handle when the peer lacks
	// revision 2 (Phase-3 kernel VFS adapter); Phase 4 deletes the fallback.
	auto referenced_by_fd = [&](na_handle_t handle) {
		for (int fd = 0; fd < max_fds; fd++) {
			if (!snapshot[fd].terminal && snapshot[fd].handle == handle)
				return true;
		}
		return false;
	};
	na_handle_t child_root = NA_HANDLE_INVALID;
	na_handle_t child_current = NA_HANDLE_INVALID;
	if (bootstrap_valid) {
		auto rebind_child_directory =
		    [&](na_handle_t inherited, na_handle_t &child, na_handle_t &drop) {
			    child = inherited;
			    drop = NA_HANDLE_INVALID;
			    if (inherited == NA_HANDLE_INVALID || !directory_supports_revision2())
				    return;
			    na_handle_t cloned = NA_HANDLE_INVALID;
			    if (clone_directory_binding(inherited, cloned) != 0)
				    return;
			    child = cloned;
			    if (!referenced_by_fd(inherited))
				    drop = inherited;
		    };
		na_handle_t drop_root = NA_HANDLE_INVALID;
		na_handle_t drop_current = NA_HANDLE_INVALID;
		rebind_child_directory(snapshot_root, child_root, drop_root);
		rebind_child_directory(snapshot_current, child_current, drop_current);
		queue_close(drop_root);
		queue_close(drop_current);
	}

	lock_fds();
	for (int fd = 0; fd < max_fds; fd++) {
		const bool replace_stdio = !bootstrap_valid && fd <= STDERR;
		if (snapshot[fd].handle == NA_HANDLE_INVALID || !valid_fd_slots[fd] || replace_stdio) {
			if (snapshot[fd].handle != NA_HANDLE_INVALID)
				queue_close(snapshot[fd].handle);
			fd_slots[fd] = {};
		} else
			fd_slots[fd] = snapshot[fd];
	}
	if (bootstrap_valid) {
		service_directory = snapshot_service;
	} else {
		queue_close(snapshot_root);
		queue_close(snapshot_current);
		queue_close(snapshot_service);
		service_directory = NA_HANDLE_INVALID;
	}
	// Re-register dup sharing among the child's inherited File/Directory
	// handles: every slot now owns a fresh copy of its parent handle.
	if (bootstrap_valid) {
		for (int fd = 0; fd < max_fds; fd++) {
			if (snapshot[fd].terminal || snapshot[fd].handle == NA_HANDLE_INVALID)
				continue;
			for (int previous = 0; previous < fd; previous++) {
				if (!snapshot[previous].terminal
				    && snapshot[previous].handle == snapshot[fd].handle) {
					shared_retain(snapshot[fd].handle);
					break;
				}
			}
		}
		const bool root_shared = child_root == snapshot_root && referenced_by_fd(child_root);
		const bool current_shared =
		    child_current == snapshot_current && referenced_by_fd(child_current);
		root_binding = binding_acquire(child_root, root_shared);
		current_binding = binding_acquire(child_current, current_shared);
	} else {
		root_binding = nullptr;
		current_binding = nullptr;
	}
	bootstrapped = bootstrap_valid;
	unlock_fds();

	for (uint64_t i = 0; i < handle_count; i++)
		_na_handle_close(handles[i]);

	if (!bootstrap_valid)
		(void)ensure_bootstrap();
	else {
		na_bootstrap_frame_t frame{};
		frame.struct_size = sizeof(frame);
		frame.flags = NA_BOOTSTRAP_FLAG_REBIND_CONSOLE;
		frame.stdin_stream = rebound_stdin;
		frame.stdout_stream = rebound_stdout;
		frame.stderr_stream = rebound_stderr;
		(void)_na_bootstrap(&frame);
	}
}

uint32_t capture_exec_close_on_exec_handles(
    int excluded_fd, na_handle_t root, na_handle_t current, na_handle_t service
) {
	uint32_t count = 0;
	lock_fds();
	auto referenced_by_inheritable_fd = [&](na_handle_t handle) {
		if (handle == NA_HANDLE_INVALID || handle == root || handle == current || handle == service)
			return true;
		for (int candidate = STDERR + 1; candidate < max_fds; candidate++) {
			const auto &slot = fd_slots[candidate];
			if (slot.handle == NA_HANDLE_INVALID || (slot.fd_flags & FD_CLOEXEC) != 0)
				continue;
			if (slot.handle == handle || slot.job_control == handle)
				return true;
		}
		return false;
	};
	auto append_unique = [&](na_handle_t handle) {
		if (referenced_by_inheritable_fd(handle))
			return;
		for (uint32_t previous = 0; previous < count; previous++)
			if (exec_close_on_exec_handle_buffer[previous] == handle)
				return;
		exec_close_on_exec_handle_buffer[count++] = handle;
	};
	for (int fd = STDERR + 1; fd < max_fds; fd++) {
		const auto &slot = fd_slots[fd];
		if (fd == excluded_fd || slot.handle == NA_HANDLE_INVALID
		    || (slot.fd_flags & FD_CLOEXEC) == 0)
			continue;
		append_unique(slot.handle);
		append_unique(slot.job_control);
	}
	unlock_fds();
	return count;
}

int status_errno(uint64_t status) {
	switch (status) {
		case NA_STATUS_OK:
			return 0;
		case NA_STATUS_INVALID_HANDLE:
			return EBADF;
		case NA_STATUS_WRONG_BINDING:
			return ENOTTY;
		case NA_STATUS_WRONG_SCOPE:
			return EINVAL;
		case NA_STATUS_ACCESS_DENIED:
			return EACCES;
		case NA_STATUS_INVALID_ARGUMENT:
		case NA_STATUS_INVALID_MESSAGE:
			return EINVAL;
		case NA_STATUS_BUFFER_TOO_SMALL:
			return EOVERFLOW;
		case NA_STATUS_WOULD_BLOCK:
			return EAGAIN;
		case NA_STATUS_WAIT_TIMED_OUT:
			return ETIMEDOUT;
		case NA_STATUS_RESOURCE_EXHAUSTED:
			return ENOMEM;
		case NA_STATUS_FAULT:
			return EFAULT;
		case NA_STATUS_IO_ERROR:
			return EIO;
		case NA_STATUS_OBJECT_REVOKED:
			return EIO;
		case NA_STATUS_PEER_CLOSED:
			return EPIPE;
		case NA_STATUS_ALREADY_CONSUMED:
			return EALREADY;
		case NA_STATUS_NOT_SUPPORTED:
			return ENOTSUP;
		case NA_STATUS_INTERRUPTED:
			return EINTR;
		default:
			return EIO;
	}
}

int result_errno(const na_result_frame_t &frame) { return naos::result_errno(frame); }

bool terminal_handle_scope(na_handle_t handle, bool &master) {
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(handle, &info) != NA_STATUS_OK)
		return false;
	if (info.scope == NA_SCOPE_TERMINAL_MASTER) {
		master = true;
		return true;
	}
	if (info.scope == NA_SCOPE_TERMINAL_SLAVE) {
		master = false;
		return true;
	}
	return false;
}

descriptor_kind descriptor_kind_for_handle(na_handle_t handle, bool terminal) {
	if (terminal)
		return descriptor_kind::terminal;
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(handle, &info) != NA_STATUS_OK)
		return descriptor_kind::stream;
	if (info.binding == NA_BINDING_EVENTFD)
		return descriptor_kind::eventfd;
	if (info.binding == NA_BINDING_TIMERFD)
		return descriptor_kind::timerfd;
	if (info.binding == NA_BINDING_SIGNALFD)
		return descriptor_kind::signalfd;
	if (info.binding == NA_BINDING_RAW_CHANNEL_END)
		return descriptor_kind::socket;
	if (info.binding == NA_BINDING_MEMORY_OBJECT || info.scope == NA_SCOPE_MEMORY_OBJECT)
		return descriptor_kind::memory;
	if (info.scope == NA_SCOPE_PSEUDO_DEVICE)
		return descriptor_kind::pseudo;
	if (info.scope == NA_SCOPE_ENTROPY_SOURCE)
		return descriptor_kind::entropy;
	if (info.scope == NA_SCOPE_RTC_CLOCK)
		return descriptor_kind::rtc;
	if (info.scope == NA_SCOPE_PROCESS && info.binding == NA_BINDING_KERNEL_VIEW)
		return descriptor_kind::pidfd;
	if (info.scope == NA_SCOPE_FILE)
		return descriptor_kind::file;
	return descriptor_kind::stream;
}

// PRD §5.2 rule: File and Directory descriptors share the SAME native handle
// across dup() with runtime reference counting; other scopes (streams) keep
// their per-descriptor kernel duplicates.
bool handle_is_sharable_binding(na_handle_t handle) {
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(handle, &info) != NA_STATUS_OK)
		return false;
	return info.scope == NA_SCOPE_FILE || info.scope == NA_SCOPE_DIRECTORY
	    || info.scope == NA_SCOPE_PSEUDO_DEVICE || info.scope == NA_SCOPE_ENTROPY_SOURCE
	    || info.scope == NA_SCOPE_RTC_CLOCK || info.scope == NA_SCOPE_MEMORY_OBJECT;
}

int ensure_bootstrap() {
	if (bootstrapped)
		return 0;
	na_bootstrap_frame_t frame{};
	frame.struct_size = sizeof(frame);
	frame.inherited_fds = reinterpret_cast<uint64_t>(bootstrap_inherited_fd_buffer);
	frame.inherited_fd_capacity = max_fds;
	auto status = static_cast<na_status_t>(NA_STATUS_OK);
	if (auto start = process_start_snapshot()) {
		if ((start->flags & NA_PROCESS_START_FLAG_EXEC) != 0) {
			status = _na_bootstrap(&frame);
		} else {
			if (start->flags & NA_PROCESS_START_FLAG_EARLY_SERVICE)
				frame.flags = NA_BOOTSTRAP_FLAG_EARLY_SERVICE;
			frame.root_directory = start->root_directory;
			frame.current_directory = start->current_directory;
			frame.service_directory = start->service_directory;
			frame.stdin_stream = start->stdin_stream;
			frame.stdout_stream = start->stdout_stream;
			frame.stderr_stream = start->stderr_stream;
		}
	} else {
		status = _na_bootstrap(&frame);
	}
	// Kernel-launched early modules deliberately have no root/cwd in their
	// first bootstrap. Retry with the explicit flag after the normal
	// channel-backed request reports NOT_SUPPORTED; ordinary spawned children
	// still take the normal branch and receive their complete namespace.
	if (status == NA_STATUS_NOT_SUPPORTED) {
		frame = {};
		frame.struct_size = sizeof(frame);
		frame.flags = NA_BOOTSTRAP_FLAG_EARLY_SERVICE;
		frame.inherited_fds = reinterpret_cast<uint64_t>(bootstrap_inherited_fd_buffer);
		frame.inherited_fd_capacity = max_fds;
		status = _na_bootstrap(&frame);
	}
	if (status != NA_STATUS_OK) {
		return status_errno(status);
	}
	constexpr uint32_t known_bootstrap_flags =
	    NA_BOOTSTRAP_FLAG_EARLY_SERVICE | NA_BOOTSTRAP_FLAG_EXEC_FD_SNAPSHOT;
	const bool early_service = (frame.flags & NA_BOOTSTRAP_FLAG_EARLY_SERVICE) != 0;
	const bool exec_fd_snapshot = (frame.flags & NA_BOOTSTRAP_FLAG_EXEC_FD_SNAPSHOT) != 0;
	if ((frame.flags & ~known_bootstrap_flags) != 0 || (early_service && exec_fd_snapshot))
		return EIO;
	if (frame.service_directory == NA_HANDLE_INVALID
	    || (!exec_fd_snapshot
	        && (frame.stdin_stream == NA_HANDLE_INVALID || frame.stdout_stream == NA_HANDLE_INVALID
	            || frame.stderr_stream == NA_HANDLE_INVALID))
	    || (!early_service
	        && (frame.root_directory == NA_HANDLE_INVALID
	            || frame.current_directory == NA_HANDLE_INVALID))) {
		return EIO;
	}
	if (frame.inherited_fd_count > frame.inherited_fd_capacity
	    || frame.inherited_fd_count > NA_PROCESS_FD_MAX_INHERITED)
		return EIO;
	na_handle_t stdin_job_control = NA_HANDLE_INVALID;
	na_handle_t stdout_job_control = NA_HANDLE_INVALID;
	na_handle_t stderr_job_control = NA_HANDLE_INVALID;
	bool master = false;
	if (!exec_fd_snapshot) {
		if (terminal_handle_scope(frame.stdin_stream, master)) {
			const int error =
			    terminal_job_control_for(frame.stdin_stream, master, stdin_job_control);
			if (error != 0)
				return EIO;
			if (!master && stdin_job_control != NA_HANDLE_INVALID)
				(void)terminal_attach_controlling(stdin_job_control);
		}
		if (frame.stdout_stream == frame.stdin_stream) {
			stdout_job_control = stdin_job_control;
		} else if (
		    terminal_handle_scope(frame.stdout_stream, master)
		    && terminal_job_control_for(frame.stdout_stream, master, stdout_job_control) != 0
		) {
			if (stdin_job_control != NA_HANDLE_INVALID)
				_na_handle_close(stdin_job_control);
			return EIO;
		}
		if (frame.stderr_stream == frame.stdin_stream) {
			stderr_job_control = stdin_job_control;
		} else if (frame.stderr_stream == frame.stdout_stream) {
			stderr_job_control = stdout_job_control;
		} else if (
		    terminal_handle_scope(frame.stderr_stream, master)
		    && terminal_job_control_for(frame.stderr_stream, master, stderr_job_control) != 0
		) {
			if (stdin_job_control != NA_HANDLE_INVALID)
				_na_handle_close(stdin_job_control);
			if (stdout_job_control != NA_HANDLE_INVALID && stdout_job_control != stdin_job_control)
				_na_handle_close(stdout_job_control);
			return EIO;
		}
	}
	lock_fds();
	auto install_stdio = [](na_handle_t handle, bool write, na_handle_t job_control) {
		bool master = false;
		const bool terminal = terminal_handle_scope(handle, master);
		return fd_slot{
		    handle,
		    write ? O_WRONLY : O_RDONLY,
		    0,
		    descriptor_kind_for_handle(handle, terminal),
		    terminal,
		    master,
		    job_control
		};
	};
	if (!exec_fd_snapshot) {
		fd_slots[STDIN] = install_stdio(frame.stdin_stream, false, stdin_job_control);
		fd_slots[STDOUT] = install_stdio(frame.stdout_stream, true, stdout_job_control);
		fd_slots[STDERR] = install_stdio(frame.stderr_stream, true, stderr_job_control);
	}
	for (uint32_t index = 0; index < frame.inherited_fd_count; index++) {
		const auto &inherited = bootstrap_inherited_fd_buffer[index];
		if (inherited.fd >= max_fds || (inherited.fd < 3 && !exec_fd_snapshot)
		    || inherited.handle == NA_HANDLE_INVALID) {
			unlock_fds();
			return EIO;
		}
		const bool terminal = (inherited.attributes & NA_PROCESS_FD_FLAG_TERMINAL) != 0;
		const bool master = (inherited.attributes & NA_PROCESS_FD_FLAG_MASTER) != 0;
		fd_slot slot{
		    inherited.handle,
		    static_cast<int>(inherited.flags),
		    0,
		    descriptor_kind_for_handle(inherited.handle, terminal),
		    terminal,
		    master,
		    inherited.job_control
		};
		slot.tostop = (inherited.attributes & NA_PROCESS_FD_FLAG_TOSTOP) != 0;
		slot.pty_number = inherited.pty_number;
		slot.pty_locator = inherited.pty_locator;
		slot.has_pty_locator = (inherited.attributes & NA_PROCESS_FD_FLAG_HAS_PTY_LOCATOR) != 0;
		fd_slots[inherited.fd] = slot;
	}
	for (uint32_t index = 0; index < frame.inherited_fd_count; index++) {
		const auto &inherited = bootstrap_inherited_fd_buffer[index];
		if ((inherited.attributes & NA_PROCESS_FD_FLAG_TERMINAL) != 0
		    || !handle_is_sharable_binding(inherited.handle))
			continue;
		for (uint32_t previous = 0; previous < index; previous++) {
			const auto &other = bootstrap_inherited_fd_buffer[previous];
			if (other.handle == inherited.handle) {
				shared_retain(inherited.handle);
				break;
			}
		}
	}
	// Runtime-owned bindings (PRD §5.3 item 4): identical bootstrap handles
	// collapse into one shared binding; otherwise each role owns its endpoint.
	// Early services install these roles later, after the mount manager has
	// published the root route.
	auto referenced_by_fd = [&](na_handle_t handle) {
		for (uint32_t index = 0; index < frame.inherited_fd_count; index++) {
			const auto &inherited = bootstrap_inherited_fd_buffer[index];
			if ((inherited.attributes & NA_PROCESS_FD_FLAG_TERMINAL) == 0
			    && inherited.handle == handle)
				return true;
		}
		return false;
	};
	root_binding =
	    early_service
	        ? nullptr
	        : binding_acquire(frame.root_directory, referenced_by_fd(frame.root_directory));
	current_binding =
	    early_service
	        ? nullptr
	        : binding_acquire(frame.current_directory, referenced_by_fd(frame.current_directory));
	service_directory = frame.service_directory;
	bootstrapped = true;
	unlock_fds();
	return 0;
}

uint32_t capture_exec_inherited_fds(int excluded_fd) {
	uint32_t count = 0;
	lock_fds();
	for (int fd = STDIN; fd < max_fds; fd++) {
		if (fd == excluded_fd)
			continue;
		const auto &slot = fd_slots[fd];
		if (slot.handle == NA_HANDLE_INVALID || (slot.fd_flags & FD_CLOEXEC) != 0)
			continue;
		auto &inherited = exec_inherited_fd_buffer[count++];
		inherited = {};
		inherited.fd = static_cast<uint32_t>(fd);
		inherited.flags = static_cast<uint32_t>(slot.flags);
		inherited.handle = slot.handle;
		inherited.job_control = slot.job_control;
		inherited.pty_number = slot.pty_number;
		if (slot.terminal)
			inherited.attributes |= NA_PROCESS_FD_FLAG_TERMINAL;
		if (slot.master)
			inherited.attributes |= NA_PROCESS_FD_FLAG_MASTER;
		if (slot.tostop)
			inherited.attributes |= NA_PROCESS_FD_FLAG_TOSTOP;
		if (slot.has_pty_locator)
			inherited.attributes |= NA_PROCESS_FD_FLAG_HAS_PTY_LOCATOR;
		inherited.pty_locator = slot.pty_locator;
	}
	unlock_fds();
	return count;
}

/// Install the mounted root for the kernel-launched init module.
///
/// The first Directory endpoint is the vfsd namespace route. `/data` is the
/// reserved root mountpoint in the current topology; opening it yields the
/// worker-owned Directory endpoint, which becomes both the libc root and cwd.
/// The retry is intentionally userland-owned so the kernel never waits on a
/// filesystem worker or interprets a mount transaction.
extern "C" int naos_native_install_root_namespace() {
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;

	constexpr int max_attempts = 300;
	constexpr na_time_clock_t retry_delay{0, 100000000};
	for (int attempt = 0; attempt < max_attempts; attempt++) {
		na_handle_t namespace_root = NA_HANDLE_INVALID;
		int error = naos_service_connect_versioned(
		    NAOS_SERVICE_VFS,
		    &naos::system::Directory::protocol_uuid,
		    NA_PROTOCOL_RIGHT_INVOKE,
		    naos::system::Directory::revision,
		    naos::system::Directory::features,
		    &namespace_root
		);
		if (error == 0) {
			if (attempt == 0)
				_s_log("init: root route endpoint acquired\n");
			const uint8_t mount_path[] = {'/', 'd', 'a', 't', 'a', 0};
			naos::system::Directory::open_request request{};
			request.mode = OPEN_MODE_READ;
			request.flags = 16; // O_DIRECTORY
			request.path = {mount_path, sizeof(mount_path)};
			call_result result{};
			error = encoded_native_call(
			    namespace_root,
			    NA_METHOD_DIRECTORY_OPEN,
			    request,
			    naos::system::Directory::encode_open_request,
			    result
			);
			if (error == 0) {
				naos::system::Directory::open_response response{};
				if (naos::system::Directory::decode_open_response(
				        result.bytes, result.byte_count, response
				    )
				    && response.object.value < result.resource_count) {
					const na_handle_t mounted_root = result.resources[response.object.value];
					result.resources[response.object.value] = NA_HANDLE_INVALID;
					na_handle_info_t info{};
					info.struct_size = sizeof(info);
					if (_na_handle_get_info(mounted_root, &info) == NA_STATUS_OK
					    && info.scope == NA_SCOPE_DIRECTORY) {
						auto *binding = binding_acquire(mounted_root, false);
						if (binding != nullptr) {
							set_root_and_current_binding(binding);
							destroy_result(result);
							(void)_na_handle_close(namespace_root);
							return 0;
						}
					}
					(void)_na_handle_close(mounted_root);
					error = ENOMEM;
				}
			}
			destroy_result(result);
			(void)_na_handle_close(namespace_root);
		} else if (attempt == 0) {
			char message[96]{};
			snprintf(
			    message, sizeof(message), "init: root route service not ready error=%d\n", error
			);
			_s_log(message);
		}

		if (error != ENOENT && error != ENODEV && error != EAGAIN && error != EPIPE && error != EIO)
			return error;
		if (_s_sleep(&retry_delay) != 0)
			return EINTR;
	}
	return ETIMEDOUT;
}

extern "C" int naos_resolve_terminal_driver_factory(na_handle_t *handle) {
	return naos_service_resolve(NAOS_SERVICE_TERMINAL_DRIVER_FACTORY, handle);
}

bool valid_fd(int fd) {
	return fd >= 0 && fd < max_fds && fd_slots[fd].handle != NA_HANDLE_INVALID;
}

na_handle_t handle_for_fd(int fd) {
	if (fd < 0 || fd >= max_fds)
		return NA_HANDLE_INVALID;
	lock_fds();
	const auto handle = fd_slots[fd].handle;
	unlock_fds();
	return handle;
}

int status_flags_for_fd(int fd) {
	if (fd < 0 || fd >= max_fds)
		return 0;
	lock_fds();
	const auto slot = fd_slots[fd];
	unlock_fds();
	if (slot.terminal) {
		int flags = slot.flags;
		if (terminal_get_status_flags(slot, flags) == 0) {
			(void)update_status_flags(fd, flags);
			return flags;
		}
	}
	return slot.flags;
}

int descriptor_flags_for_fd(int fd) {
	if (fd < 0 || fd >= max_fds)
		return -1;
	lock_fds();
	const int result = valid_fd(fd) ? fd_slots[fd].fd_flags : -1;
	unlock_fds();
	return result;
}

int update_descriptor_flags(int fd, int flags) {
	if (fd < 0 || fd >= max_fds)
		return EBADF;
	lock_fds();
	if (!valid_fd(fd)) {
		unlock_fds();
		return EBADF;
	}
	fd_slots[fd].fd_flags = flags & FD_CLOEXEC;
	unlock_fds();
	return 0;
}

int update_status_flags(int fd, int flags) {
	if (fd < 0 || fd >= max_fds)
		return EBADF;
	lock_fds();
	if (!valid_fd(fd)) {
		unlock_fds();
		return EBADF;
	}
	const auto handle = fd_slots[fd].handle;
	const int updated_flags =
	    (fd_slots[fd].flags & ~(O_APPEND | O_NONBLOCK)) | (flags & (O_APPEND | O_NONBLOCK));
	if (fd_slots[fd].terminal) {
		for (int candidate = 0; candidate < max_fds; candidate++) {
			if (fd_slots[candidate].terminal && fd_slots[candidate].handle == handle)
				fd_slots[candidate].flags = updated_flags;
		}
	} else {
		fd_slots[fd].flags = updated_flags;
	}
	unlock_fds();
	return 0;
}

bool other_fd_references_handle(na_handle_t handle, int skip_fd) {
	if (handle == NA_HANDLE_INVALID)
		return false;
	for (int candidate = 0; candidate < max_fds; candidate++) {
		if (candidate == skip_fd)
			continue;
		if (fd_slots[candidate].handle == handle)
			return true;
	}
	return false;
}

int allocate_fd(
    na_handle_t handle,
    int flags,
    int fd_flags = 0,
    bool terminal = false,
    bool master = false,
    na_handle_t job_control = NA_HANDLE_INVALID
) {
	if (handle == NA_HANDLE_INVALID)
		return -1;
	const auto kind = descriptor_kind_for_handle(handle, terminal);
	lock_fds();
	for (int fd = 3; fd < max_fds; fd++) {
		if (fd_slots[fd].handle == NA_HANDLE_INVALID) {
			fd_slots[fd] = {handle, flags, fd_flags, kind, terminal, master, job_control};
			unlock_fds();
			return fd;
		}
	}
	unlock_fds();
	return -1;
}

int close_fd(int fd) {
	lock_fds();
	if (!valid_fd(fd)) {
		unlock_fds();
		return EBADF;
	}
	const auto handle = fd_slots[fd].handle;
	const auto job_control = fd_slots[fd].job_control;
	const auto write_handle = fd_slots[fd].write_handle;
	const auto socket_buffer = fd_slots[fd].socket_buffer;
	const auto sock_rx_event = fd_slots[fd].sock_rx_event;
	const auto sock_tx_event = fd_slots[fd].sock_tx_event;
	const bool terminal = fd_slots[fd].terminal;
	fd_slots[fd] = {};
	bool close_handle = true;
	bool close_job_control = true;
	if (terminal) {
		for (int candidate = 0; candidate < max_fds; candidate++) {
			if (!fd_slots[candidate].terminal)
				continue;
			if (fd_slots[candidate].handle == handle)
				close_handle = false;
			if (fd_slots[candidate].job_control == job_control)
				close_job_control = false;
		}
	} else {
		// File/Directory handles can be shared with dup'ed descriptors or the
		// cwd/root bindings; close the native handle only with the last owner.
		// Bootstrap stdio can also put the same kernel-view handle in several
		// fds (stdout/stderr), so check remaining slots as a last line of defense.
		close_handle = shared_release(handle);
		if (close_handle && other_fd_references_handle(handle, fd))
			close_handle = false;
	}
	unlock_fds();
	const auto close_status = close_handle ? status_errno(_na_handle_close(handle)) : 0;
	if (write_handle != NA_HANDLE_INVALID && write_handle != handle)
		(void)_na_handle_close(write_handle);
	if (sock_rx_event != NA_HANDLE_INVALID)
		(void)_na_handle_close(sock_rx_event);
	if (sock_tx_event != NA_HANDLE_INVALID)
		(void)_na_handle_close(sock_tx_event);
	if (close_job_control && job_control != NA_HANDLE_INVALID)
		(void)_na_handle_close(job_control);
	socket_buffer_release(socket_buffer);
	return close_status;
}

int duplicate_fd(int fd, int requested_fd, int requested_fd_flags = 0) {
	lock_fds();
	if (!valid_fd(fd)) {
		unlock_fds();
		return -EBADF;
	}
	const auto source = fd_slots[fd].handle;
	const int source_flags = fd_slots[fd].flags;
	const bool source_terminal = fd_slots[fd].terminal;
	const auto source_kind = fd_slots[fd].kind;
	const bool source_master = fd_slots[fd].master;
	const auto source_job_control = fd_slots[fd].job_control;
	const bool source_tostop = fd_slots[fd].tostop;
	const int source_pty_number = fd_slots[fd].pty_number;
	const auto source_pty_locator = fd_slots[fd].pty_locator;
	const bool source_has_pty_locator = fd_slots[fd].has_pty_locator;
	const uint32_t source_aux = fd_slots[fd].aux;
	const na_handle_t source_write_handle = fd_slots[fd].write_handle;
	const bool source_fifo = fd_slots[fd].fifo;
	auto *source_socket_buffer = fd_slots[fd].socket_buffer;
	const uint16_t source_sock_domain = fd_slots[fd].sock_domain;
	const na_handle_t source_sock_rx = fd_slots[fd].sock_rx_event;
	const na_handle_t source_sock_tx = fd_slots[fd].sock_tx_event;
	const uint8_t source_sock_pending_opts = fd_slots[fd].sock_pending_opts;
	const uint8_t source_sock_opt_flags = fd_slots[fd].sock_opt_flags;
	const uint64_t source_sock_rcvtimeo_ms = fd_slots[fd].sock_rcvtimeo_ms;
	const uint64_t source_sock_sndtimeo_ms = fd_slots[fd].sock_sndtimeo_ms;
	// Classify under the lock: File/Directory descriptors share the native
	// handle via runtime refcounting; terminals share by convention; other
	// scopes keep kernel duplicates.
	const bool source_sharable = !source_terminal && handle_is_sharable_binding(source);
	unlock_fds();

	na_handle_t duplicate = NA_HANDLE_INVALID;
	na_handle_t job_duplicate = NA_HANDLE_INVALID;
	na_handle_t write_duplicate = NA_HANDLE_INVALID;
	na_handle_t sock_rx_duplicate = NA_HANDLE_INVALID;
	na_handle_t sock_tx_duplicate = NA_HANDLE_INVALID;
	bool shared_handle = false;
	if (source_terminal) {
		// POSIX dup shares the same open-description within one process.
		duplicate = source;
		job_duplicate = source_job_control;
	} else if (source_sharable) {
		lock_fds();
		shared_handle = shared_retain(source);
		unlock_fds();
		if (shared_handle) {
			duplicate = source;
		} else {
			// Transitional safety net: shared-owner table full, fall back to a
			// per-descriptor kernel duplicate.
			const auto status = _na_handle_duplicate(source, 0, &duplicate);
			if (status != NA_STATUS_OK)
				return -status_errno(status);
		}
	} else {
		const auto status = _na_handle_duplicate(source, 0, &duplicate);
		if (status != NA_STATUS_OK) {
				return -status_errno(status);
		}
	}
	// Release this descriptor's claim on a shared handle (closes only with
	// the last owner); no-op for terminals.
	auto discard_duplicate = [&]() {
		if (shared_handle) {
			lock_fds();
			const bool last = shared_release(duplicate);
			unlock_fds();
			if (last)
				_na_handle_close(duplicate);
		} else if (!source_terminal && duplicate != NA_HANDLE_INVALID) {
			_na_handle_close(duplicate);
		}
	};
	if (!source_terminal && source_job_control != NA_HANDLE_INVALID) {
		const auto job_status = _na_handle_duplicate(source_job_control, 0, &job_duplicate);
		if (job_status != NA_STATUS_OK) {
			discard_duplicate();
			return -status_errno(job_status);
		}
	}
	if (source_write_handle != NA_HANDLE_INVALID) {
		const auto write_status = _na_handle_duplicate(source_write_handle, 0, &write_duplicate);
		if (write_status != NA_STATUS_OK) {
			discard_duplicate();
			if (job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			return -status_errno(write_status);
		}
	}
	if (source_sock_rx != NA_HANDLE_INVALID) {
		const auto rx_status = _na_handle_duplicate(source_sock_rx, 0, &sock_rx_duplicate);
		if (rx_status != NA_STATUS_OK) {
			discard_duplicate();
			if (write_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(write_duplicate);
			if (job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			return -status_errno(rx_status);
		}
	}
	if (source_sock_tx != NA_HANDLE_INVALID) {
		const auto tx_status = _na_handle_duplicate(source_sock_tx, 0, &sock_tx_duplicate);
		if (tx_status != NA_STATUS_OK) {
			discard_duplicate();
			if (sock_rx_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(sock_rx_duplicate);
			if (write_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(write_duplicate);
			if (job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			return -status_errno(tx_status);
		}
	}
	socket_buffer_retain(source_socket_buffer);

	if (requested_fd >= 0) {
		if (requested_fd >= max_fds || requested_fd == fd) {
			if (!source_terminal)
				discard_duplicate();
			if (write_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(write_duplicate);
			if (sock_rx_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(sock_rx_duplicate);
			if (sock_tx_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(sock_tx_duplicate);
			if (!source_terminal && job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			socket_buffer_release(source_socket_buffer);
			return requested_fd == fd ? requested_fd : -EBADF;
		}
		lock_fds();
		const auto old = fd_slots[requested_fd].handle;
		const auto old_job = fd_slots[requested_fd].job_control;
		const auto old_write = fd_slots[requested_fd].write_handle;
		const auto old_sock_rx = fd_slots[requested_fd].sock_rx_event;
		const auto old_sock_tx = fd_slots[requested_fd].sock_tx_event;
		auto *old_socket_buffer = fd_slots[requested_fd].socket_buffer;
		const bool old_terminal = fd_slots[requested_fd].terminal;
		fd_slots[requested_fd] = {
		    duplicate,
		    source_flags,
		    requested_fd_flags,
		    source_kind,
		    source_terminal,
		    source_master,
		    job_duplicate,
		    source_tostop,
		    source_pty_number
		};
		fd_slots[requested_fd].pty_locator = source_pty_locator;
		fd_slots[requested_fd].has_pty_locator = source_has_pty_locator;
		fd_slots[requested_fd].aux = source_aux;
		fd_slots[requested_fd].write_handle = write_duplicate;
		fd_slots[requested_fd].fifo = source_fifo;
		fd_slots[requested_fd].socket_buffer = source_socket_buffer;
		fd_slots[requested_fd].sock_domain = source_sock_domain;
		fd_slots[requested_fd].sock_rx_event = sock_rx_duplicate;
		fd_slots[requested_fd].sock_tx_event = sock_tx_duplicate;
		fd_slots[requested_fd].sock_pending_opts = source_sock_pending_opts;
		fd_slots[requested_fd].sock_opt_flags = source_sock_opt_flags;
		fd_slots[requested_fd].sock_rcvtimeo_ms = source_sock_rcvtimeo_ms;
		fd_slots[requested_fd].sock_sndtimeo_ms = source_sock_sndtimeo_ms;
		bool close_old = old != NA_HANDLE_INVALID;
		bool close_old_job = old_job != NA_HANDLE_INVALID;
		if (old_terminal) {
			for (int candidate = 0; candidate < max_fds; candidate++) {
				if (!fd_slots[candidate].terminal)
					continue;
				if (fd_slots[candidate].handle == old)
					close_old = false;
				if (fd_slots[candidate].job_control == old_job)
					close_old_job = false;
			}
		} else {
			close_old = shared_release(old);
			if (close_old && other_fd_references_handle(old, requested_fd))
				close_old = false;
		}
		unlock_fds();
		if (close_old)
			_na_handle_close(old);
		if (old_write != NA_HANDLE_INVALID && old_write != old)
			_na_handle_close(old_write);
		if (old_sock_rx != NA_HANDLE_INVALID)
			_na_handle_close(old_sock_rx);
		if (old_sock_tx != NA_HANDLE_INVALID)
			_na_handle_close(old_sock_tx);
		if (close_old_job)
			_na_handle_close(old_job);
		socket_buffer_release(old_socket_buffer);
		return requested_fd;
	}

	const int new_fd = allocate_fd(
	    duplicate, source_flags, requested_fd_flags, source_terminal, source_master, job_duplicate
	);
	if (new_fd < 0) {
		if (!source_terminal)
			discard_duplicate();
		if (write_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(write_duplicate);
		if (sock_rx_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(sock_rx_duplicate);
		if (sock_tx_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(sock_tx_duplicate);
		if (!source_terminal && job_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(job_duplicate);
		socket_buffer_release(source_socket_buffer);
		return -EMFILE;
	}
	lock_fds();
	fd_slots[new_fd].kind = source_kind;
	fd_slots[new_fd].aux = source_aux;
	fd_slots[new_fd].write_handle = write_duplicate;
	fd_slots[new_fd].fifo = source_fifo;
	fd_slots[new_fd].socket_buffer = source_socket_buffer;
	fd_slots[new_fd].sock_domain = source_sock_domain;
	fd_slots[new_fd].sock_rx_event = sock_rx_duplicate;
	fd_slots[new_fd].sock_tx_event = sock_tx_duplicate;
	fd_slots[new_fd].sock_pending_opts = source_sock_pending_opts;
	fd_slots[new_fd].sock_opt_flags = source_sock_opt_flags;
	fd_slots[new_fd].sock_rcvtimeo_ms = source_sock_rcvtimeo_ms;
	fd_slots[new_fd].sock_sndtimeo_ms = source_sock_sndtimeo_ms;
	if (source_terminal) {
		fd_slots[new_fd].tostop = source_tostop;
		fd_slots[new_fd].pty_number = source_pty_number;
		fd_slots[new_fd].pty_locator = source_pty_locator;
		fd_slots[new_fd].has_pty_locator = source_has_pty_locator;
	}
	unlock_fds();
	return new_fd;
}

int duplicate_fd_min(int fd, int minimum, int new_fd_flags) {
	if (minimum < 0)
		return -EINVAL;
	lock_fds();
	if (!valid_fd(fd)) {
		unlock_fds();
		return -EBADF;
	}
	const auto source = fd_slots[fd].handle;
	const int source_flags = fd_slots[fd].flags;
	const bool source_terminal = fd_slots[fd].terminal;
	const auto source_kind = fd_slots[fd].kind;
	const bool source_master = fd_slots[fd].master;
	const auto source_job_control = fd_slots[fd].job_control;
	const bool source_tostop = fd_slots[fd].tostop;
	const int source_pty_number = fd_slots[fd].pty_number;
	const auto source_pty_locator = fd_slots[fd].pty_locator;
	const bool source_has_pty_locator = fd_slots[fd].has_pty_locator;
	const uint32_t source_aux = fd_slots[fd].aux;
	const na_handle_t source_write_handle = fd_slots[fd].write_handle;
	const bool source_fifo = fd_slots[fd].fifo;
	auto *source_socket_buffer = fd_slots[fd].socket_buffer;
	const uint16_t source_sock_domain = fd_slots[fd].sock_domain;
	const na_handle_t source_sock_rx = fd_slots[fd].sock_rx_event;
	const na_handle_t source_sock_tx = fd_slots[fd].sock_tx_event;
	const uint8_t source_sock_pending_opts = fd_slots[fd].sock_pending_opts;
	const uint8_t source_sock_opt_flags = fd_slots[fd].sock_opt_flags;
	const uint64_t source_sock_rcvtimeo_ms = fd_slots[fd].sock_rcvtimeo_ms;
	const uint64_t source_sock_sndtimeo_ms = fd_slots[fd].sock_sndtimeo_ms;
	const bool source_sharable = !source_terminal && handle_is_sharable_binding(source);
	unlock_fds();

	na_handle_t duplicate = NA_HANDLE_INVALID;
	na_handle_t job_duplicate = NA_HANDLE_INVALID;
	na_handle_t write_duplicate = NA_HANDLE_INVALID;
	na_handle_t sock_rx_duplicate = NA_HANDLE_INVALID;
	na_handle_t sock_tx_duplicate = NA_HANDLE_INVALID;
	bool shared_handle = false;
	if (source_terminal) {
		duplicate = source;
		job_duplicate = source_job_control;
	} else if (source_sharable) {
		lock_fds();
		shared_handle = shared_retain(source);
		unlock_fds();
		if (shared_handle)
			duplicate = source;
	}
	if (!shared_handle && !source_terminal && duplicate == NA_HANDLE_INVALID) {
		const auto status = _na_handle_duplicate(source, 0, &duplicate);
		if (status != NA_STATUS_OK)
			return -status_errno(status);
	}
	auto discard_duplicate = [&]() {
		if (shared_handle) {
			lock_fds();
			const bool last = shared_release(duplicate);
			unlock_fds();
			if (last)
				_na_handle_close(duplicate);
		} else if (!source_terminal && duplicate != NA_HANDLE_INVALID) {
			_na_handle_close(duplicate);
		}
	};
	if (!source_terminal && source_job_control != NA_HANDLE_INVALID) {
		const auto job_status = _na_handle_duplicate(source_job_control, 0, &job_duplicate);
		if (job_status != NA_STATUS_OK) {
			discard_duplicate();
			return -status_errno(job_status);
		}
	}
	if (source_write_handle != NA_HANDLE_INVALID) {
		const auto write_status = _na_handle_duplicate(source_write_handle, 0, &write_duplicate);
		if (write_status != NA_STATUS_OK) {
			discard_duplicate();
			if (job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			return -status_errno(write_status);
		}
	}
	if (source_sock_rx != NA_HANDLE_INVALID) {
		const auto rx_status = _na_handle_duplicate(source_sock_rx, 0, &sock_rx_duplicate);
		if (rx_status != NA_STATUS_OK) {
			discard_duplicate();
			if (write_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(write_duplicate);
			if (job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			return -status_errno(rx_status);
		}
	}
	if (source_sock_tx != NA_HANDLE_INVALID) {
		const auto tx_status = _na_handle_duplicate(source_sock_tx, 0, &sock_tx_duplicate);
		if (tx_status != NA_STATUS_OK) {
			discard_duplicate();
			if (sock_rx_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(sock_rx_duplicate);
			if (write_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(write_duplicate);
			if (job_duplicate != NA_HANDLE_INVALID)
				_na_handle_close(job_duplicate);
			return -status_errno(tx_status);
		}
	}
	socket_buffer_retain(source_socket_buffer);
	lock_fds();
	int new_fd = -1;
	for (int candidate = minimum < 3 ? 3 : minimum; candidate < max_fds; candidate++) {
		if (fd_slots[candidate].handle == NA_HANDLE_INVALID) {
			fd_slots[candidate] = {
			    duplicate,
			    source_flags,
			    new_fd_flags,
			    source_kind,
			    source_terminal,
			    source_master,
			    job_duplicate,
			    source_tostop,
			    source_pty_number
			};
			fd_slots[candidate].pty_locator = source_pty_locator;
			fd_slots[candidate].has_pty_locator = source_has_pty_locator;
			fd_slots[candidate].aux = source_aux;
			fd_slots[candidate].write_handle = write_duplicate;
			fd_slots[candidate].fifo = source_fifo;
			fd_slots[candidate].socket_buffer = source_socket_buffer;
			fd_slots[candidate].sock_domain = source_sock_domain;
			fd_slots[candidate].sock_rx_event = sock_rx_duplicate;
			fd_slots[candidate].sock_tx_event = sock_tx_duplicate;
			fd_slots[candidate].sock_pending_opts = source_sock_pending_opts;
			fd_slots[candidate].sock_opt_flags = source_sock_opt_flags;
			fd_slots[candidate].sock_rcvtimeo_ms = source_sock_rcvtimeo_ms;
			fd_slots[candidate].sock_sndtimeo_ms = source_sock_sndtimeo_ms;
			new_fd = candidate;
			break;
		}
	}
	unlock_fds();
	if (new_fd < 0) {
		discard_duplicate();
		if (write_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(write_duplicate);
		if (sock_rx_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(sock_rx_duplicate);
		if (sock_tx_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(sock_tx_duplicate);
		if (job_duplicate != NA_HANDLE_INVALID)
			_na_handle_close(job_duplicate);
		socket_buffer_release(source_socket_buffer);
		return -EMFILE;
	}
	return new_fd;
}

uint64_t get_u64(const uint8_t *buffer) {
	uint64_t value = 0;
	for (uint64_t i = 0; i < sizeof(value); i++)
		value |= static_cast<uint64_t>(buffer[i]) << (i * 8);
	return value;
}

uint32_t get_u32(const uint8_t *buffer) {
	uint32_t value = 0;
	for (uint64_t i = 0; i < sizeof(value); i++)
		value |= static_cast<uint32_t>(buffer[i]) << (i * 8);
	return value;
}

naoidl::native_transport make_transport() {
	naoidl::native_transport_api api{};
	api.handle_close = [](void *, na_handle_t handle) {
		return static_cast<na_status_t>(_na_handle_close(handle));
	};
	api.handle_get_info = [](void *, na_handle_t handle, na_handle_info_t *info) {
		return static_cast<na_status_t>(_na_handle_get_info(handle, info));
	};
	api.invoke_submit =
	    [](void *, na_handle_t target, const na_submit_frame_t *frame, na_handle_t *invocation) {
		    return static_cast<na_status_t>(_na_invoke_submit(target, frame, invocation));
	    };
	api.invoke_send_oneway = [](void *, na_handle_t target, const na_submit_frame_t *frame) {
		return static_cast<na_status_t>(_na_invoke_oneway(target, frame));
	};
	api.invocation_take_result = [](void *, na_handle_t invocation, na_result_frame_t *frame) {
		return static_cast<na_status_t>(_na_invocation_take_result(invocation, frame));
	};
	api.channel_receive = [](void *, na_handle_t endpoint, na_channel_receive_frame_t *frame) {
		return static_cast<na_status_t>(_na_channel_receive(endpoint, frame));
	};
	api.responder_reply = [](void *, na_handle_t responder, const na_reply_frame_t *frame) {
		return static_cast<na_status_t>(_na_responder_reply(responder, frame));
	};
	api.responder_fail = [](void *, na_handle_t responder, const na_fail_frame_t *frame) {
		return static_cast<na_status_t>(_na_responder_fail(responder, frame));
	};
	return naoidl::native_transport(api);
}

int service_uri(const char *uri, std::uint32_t &size) {
	constexpr std::size_t max_service_uri_bytes = 65536;
	if (uri == nullptr)
		return EFAULT;
	const auto length = strlen(uri);
	if (length == 0)
		return EINVAL;
	if (length > max_service_uri_bytes)
		return ENAMETOOLONG;
	constexpr char prefix[] = "naos://";
	if (length <= sizeof(prefix) - 1 || memcmp(uri, prefix, sizeof(prefix) - 1) != 0)
		return EINVAL;
	bool segment_has_value = false;
	bool segment_is_dot = true;
	std::size_t segment_size = 0;
	for (std::size_t i = sizeof(prefix) - 1; i < length; i++) {
		const auto value = static_cast<unsigned char>(uri[i]);
		if (value == '/') {
			if (!segment_has_value || segment_is_dot)
				return EINVAL;
			segment_has_value = false;
			segment_is_dot = true;
			segment_size = 0;
			continue;
		}
		const bool alpha = (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
		const bool digit = value >= '0' && value <= '9';
		if (!alpha && !digit && value != '-' && value != '_' && value != '.' && value != '~')
			return EINVAL;
		segment_has_value = true;
		segment_size++;
		if (segment_size > 2 || value != '.')
			segment_is_dot = false;
	}
	if (!segment_has_value || segment_is_dot)
		return EINVAL;
	size = static_cast<std::uint32_t>(length);
	return 0;
}

int wait_service_invocation(na_handle_t invocation, const struct timespec *deadline = nullptr) {
	const auto status = nao::event_loop::wait_invocation(invocation, deadline);
	if (status == NA_STATUS_WAIT_TIMED_OUT)
		return ETIMEDOUT;
	return naos_syscall_error(status);
}

int terminal_job_control_for(na_handle_t endpoint, bool master, na_handle_t &job_control) {
	job_control = NA_HANDLE_INVALID;
	uint8_t wire[256] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_handle_t resources[1] = {NA_HANDLE_INVALID};
	na_result_frame_t result = {};
	auto transport = make_transport();
	na_status_t status = NA_STATUS_OK;
	int error = 0;
	if (master) {
		naos::system::TerminalMaster::get_job_control_request request{};
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), endpoint);
		status =
		    client.submit_get_job_control(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::get_job_control_response response{};
			status = client.take_get_job_control(
			    invocation, response, wire, sizeof(wire), resources, 1, result
			);
			if (status == NA_STATUS_OK && result_errno(result) == 0 && result.actual_resources == 1
			    && response.job_control.value == 0) {
				job_control = resources[0];
				resources[0] = NA_HANDLE_INVALID;
			} else if (status == NA_STATUS_OK) {
				error = result_errno(result) != 0 ? result_errno(result) : EIO;
			}
		}
	} else {
		naos::system::TerminalSlave::get_job_control_request request{};
		auto client = naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), endpoint);
		status =
		    client.submit_get_job_control(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalSlave::get_job_control_response response{};
			status = client.take_get_job_control(
			    invocation, response, wire, sizeof(wire), resources, 1, result
			);
			if (status == NA_STATUS_OK && result_errno(result) == 0 && result.actual_resources == 1
			    && response.job_control.value == 0) {
				job_control = resources[0];
				resources[0] = NA_HANDLE_INVALID;
			} else if (status == NA_STATUS_OK) {
				error = result_errno(result) != 0 ? result_errno(result) : EIO;
			}
		}
	}
	if (invocation != NA_HANDLE_INVALID)
		_na_handle_close(invocation);
	if (resources[0] != NA_HANDLE_INVALID)
		_na_handle_close(resources[0]);
	if (error != 0)
		return error;
	return status == NA_STATUS_OK && job_control != NA_HANDLE_INVALID ? 0 : status_errno(status);
}

int terminal_attach_controlling(na_handle_t job_control) {
	if (job_control == NA_HANDLE_INVALID)
		return EBADF;
	uint8_t wire[64] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t frame = {};
	auto transport = make_transport();
	auto client = naos::system::TerminalJobControl::TerminalJobControlClient(
	    transport.async(), job_control
	);
	naos::system::TerminalJobControl::attach_request request{};
	request.force = 0;
	int error = 0;
	na_status_t status = client.submit_attach(request, nullptr, 0, &invocation, wire, sizeof(wire));
	if (status == NA_STATUS_OK)
		error = wait_service_invocation(invocation);
	if (error == 0) {
		naos::system::TerminalJobControl::attach_response response{};
		status = client.take_attach(
		    invocation, response, wire, sizeof(wire), nullptr, 0, frame
		);
		if (status == NA_STATUS_OK && result_errno(frame) != 0)
			error = result_errno(frame);
	}
	if (invocation != NA_HANDLE_INVALID)
		_na_handle_close(invocation);
	if (error != 0)
		return error;
	return status == NA_STATUS_OK ? 0 : status_errno(status);
}


int terminal_clone_binding(
    na_handle_t endpoint,
    bool master,
    na_handle_t &clone,
    bool share_open_description,
    bool initial_nonblock
) {
	clone = NA_HANDLE_INVALID;
	uint8_t wire[256] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_handle_t resources[1] = {NA_HANDLE_INVALID};
	na_result_frame_t result = {};
	auto transport = make_transport();
	na_status_t status = NA_STATUS_OK;
	int error = 0;
	if (master) {
		naos::system::TerminalMaster::clone_binding_request request{};
		request.flags = (share_open_description ? terminal_clone_share_open_description : 0)
		                | (initial_nonblock ? terminal_clone_initial_nonblock : 0);
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), endpoint);
		status = client.submit_clone_binding(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::clone_binding_response response{};
			status = client.take_clone_binding(
			    invocation, response, wire, sizeof(wire), resources, 1, result
			);
			if (status == NA_STATUS_OK && result_errno(result) == 0 && result.actual_resources == 1
			    && response.endpoint.value == 0) {
				clone = resources[0];
				resources[0] = NA_HANDLE_INVALID;
			} else if (status == NA_STATUS_OK) {
				error = result_errno(result) != 0 ? result_errno(result) : EIO;
			}
		}
	} else {
		naos::system::TerminalSlave::clone_binding_request request{};
		request.flags = (share_open_description ? terminal_clone_share_open_description : 0)
		                | (initial_nonblock ? terminal_clone_initial_nonblock : 0);
		auto client = naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), endpoint);
		status = client.submit_clone_binding(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalSlave::clone_binding_response response{};
			status = client.take_clone_binding(
			    invocation, response, wire, sizeof(wire), resources, 1, result
			);
			if (status == NA_STATUS_OK && result_errno(result) == 0 && result.actual_resources == 1
			    && response.endpoint.value == 0) {
				clone = resources[0];
				resources[0] = NA_HANDLE_INVALID;
			} else if (status == NA_STATUS_OK) {
				error = result_errno(result) != 0 ? result_errno(result) : EIO;
			}
		}
	}
	if (invocation != NA_HANDLE_INVALID)
		_na_handle_close(invocation);
	if (resources[0] != NA_HANDLE_INVALID)
		_na_handle_close(resources[0]);
	if (error != 0)
		return error;
	return status == NA_STATUS_OK && clone != NA_HANDLE_INVALID ? 0 : status_errno(status);
}

int terminal_get_status_flags(const fd_slot &slot, int &flags) {
	if (!slot.terminal || slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	uint8_t wire[256] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result = {};
	na_status_t status = NA_STATUS_OK;
	int error = 0;
	uint64_t protocol_flags = 0;
	auto transport = make_transport();
	if (slot.master) {
		naos::system::TerminalMaster::get_status_flags_request request{};
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status =
		    client.submit_get_status_flags(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::get_status_flags_response response{};
			status = client.take_get_status_flags(
			    invocation, response, wire, sizeof(wire), nullptr, 0, result
			);
			if (status == NA_STATUS_OK)
				protocol_flags = response.flags;
		}
	} else {
		naos::system::TerminalSlave::get_status_flags_request request{};
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status =
		    client.submit_get_status_flags(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalSlave::get_status_flags_response response{};
			status = client.take_get_status_flags(
			    invocation, response, wire, sizeof(wire), nullptr, 0, result
			);
			if (status == NA_STATUS_OK)
				protocol_flags = response.flags;
		}
	}
	if (invocation != NA_HANDLE_INVALID)
		_na_handle_close(invocation);
	if (error != 0)
		return error;
	if (status != NA_STATUS_OK)
		return status_errno(status);
	if (result.execution_outcome != NA_EXECUTION_NONE || result.protocol_error != 0)
		return result_errno(result);
	flags = (slot.flags & ~(O_APPEND | O_NONBLOCK))
	        | ((protocol_flags & terminal_status_nonblock) != 0 ? O_NONBLOCK : 0);
	return 0;
}

int terminal_set_status_flags(const fd_slot &slot, int flags) {
	if (!slot.terminal || slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	uint8_t wire[256] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result = {};
	na_status_t status = NA_STATUS_OK;
	int error = 0;
	const auto protocol_flags = (flags & O_NONBLOCK) != 0 ? terminal_status_nonblock : 0;
	auto transport = make_transport();
	if (slot.master) {
		naos::system::TerminalMaster::set_status_flags_request request{};
		request.flags = protocol_flags;
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status =
		    client.submit_set_status_flags(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::set_status_flags_response response{};
			status = client.take_set_status_flags(
			    invocation, response, wire, sizeof(wire), nullptr, 0, result
			);
		}
	} else {
		naos::system::TerminalSlave::set_status_flags_request request{};
		request.flags = protocol_flags;
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status =
		    client.submit_set_status_flags(request, nullptr, 0, &invocation, wire, sizeof(wire));
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalSlave::set_status_flags_response response{};
			status = client.take_set_status_flags(
			    invocation, response, wire, sizeof(wire), nullptr, 0, result
			);
		}
	}
	if (invocation != NA_HANDLE_INVALID)
		_na_handle_close(invocation);
	if (error != 0)
		return error;
	if (status != NA_STATUS_OK)
		return status_errno(status);
	if (result.execution_outcome != NA_EXECUTION_NONE || result.protocol_error != 0)
		return result_errno(result);
	return 0;
}

na_handle_t ttyd_manager_handle = NA_HANDLE_INVALID;

void invalidate_ttyd_manager_if_dead(uint64_t status) {
	if (status == NA_STATUS_PEER_CLOSED || status == NA_STATUS_OBJECT_REVOKED
	    || status == NA_STATUS_INVALID_HANDLE) {
		if (ttyd_manager_handle != NA_HANDLE_INVALID) {
			(void)_na_handle_close(ttyd_manager_handle);
			ttyd_manager_handle = NA_HANDLE_INVALID;
		}
	}
}

int ensure_ttyd_manager() {
	if (ttyd_manager_handle != NA_HANDLE_INVALID)
		return 0;
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	return naos_service_connect_versioned(
	    "naos://system/terminal",
	    &naos::system::TerminalManager::protocol_uuid,
	    NA_PROTOCOL_RIGHT_INVOKE,
	    naos::system::TerminalManager::revision,
	    naos::system::TerminalManager::features,
	    &ttyd_manager_handle
	);
}

uint64_t terminal_open_mode(int flags);

naos::system::TerminalManager::create_pty_request default_create_pty_request() {
	naos::system::TerminalManager::create_pty_request request{};
	request.attributes.input_flags = 0400 | 02000;
	request.attributes.output_flags = 0001 | 0004;
	request.attributes.control_flags = 0060 | 0200;
	request.attributes.local_flags = 0001 | 0002 | 0010 | 0020 | 0040 | 0100000;
	request.attributes.control_chars[0] = 3;
	request.attributes.control_chars[1] = 28;
	request.attributes.control_chars[2] = 127;
	request.attributes.control_chars[3] = 21;
	request.attributes.control_chars[4] = 4;
	request.attributes.control_chars[5] = 0;
	request.attributes.control_chars[6] = 1;
	request.attributes.control_chars[10] = 26;
	request.attributes.input_baud = 15;
	request.attributes.output_baud = 15;
	request.size.rows = 24;
	request.size.columns = 80;
	request.locked = 1;
	return request;
}

int allocate_terminal_fd(
    na_handle_t handle,
    int flags,
    bool master,
    int fd_flags = 0,
    na_handle_t job_control = NA_HANDLE_INVALID
) {
	if (handle == NA_HANDLE_INVALID)
		return -1;
	lock_fds();
	for (int fd = 3; fd < max_fds; fd++) {
		if (fd_slots[fd].handle == NA_HANDLE_INVALID) {
			fd_slots[fd] = {
			    handle, flags, fd_flags, descriptor_kind::terminal, true, master, job_control
			};
			unlock_fds();
			return fd;
		}
	}
	unlock_fds();
	return -1;
}

int ttyd_create_pty(int flags, int *fd) {
	if (fd == nullptr)
		return EFAULT;
	const int manager_error = ensure_ttyd_manager();
	if (manager_error != 0)
		return manager_error;

	auto transport = make_transport();
	auto client = naos::system::TerminalManager::TerminalManagerClient(
	    transport.async(), ttyd_manager_handle
	);
	auto request = default_create_pty_request();
	request.mode = terminal_open_mode(flags);
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto status = client.submit_create_pty(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(status);
	}
	int error = wait_service_invocation(invocation);
	if (error != 0) {
		invalidate_ttyd_manager_if_dead(static_cast<uint64_t>(error));
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::TerminalManager::create_pty_response response{};
	na_handle_t resources[NA_CHANNEL_MAX_RESOURCES]{};
	na_result_frame_t result{};
	status = client.take_create_pty(
	    invocation, response, wire, wire_capacity, resources, NA_CHANNEL_MAX_RESOURCES, result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		return status_errno(status);
	}
	error = result_errno(result);
	if (error != 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(resources[i]);
		return error;
	}
	if (result.actual_resources != 2 || response.number == 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(resources[i]);
		return EIO;
	}
	const auto master_handle = resources[response.master.value];
	const auto job_control = resources[response.job_control.value];
	const int new_fd = allocate_terminal_fd(
	    master_handle, flags, true, (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0, job_control
	);
	if (new_fd < 0) {
		_na_handle_close(master_handle);
		if (job_control != NA_HANDLE_INVALID)
			_na_handle_close(job_control);
		return EMFILE;
	}
	{
		lock_fds();
		fd_slots[new_fd].pty_number = static_cast<int>(response.number);
		fd_slots[new_fd].pty_locator.terminal_id = response.slave_locator.pair_id;
		fd_slots[new_fd].pty_locator.generation = response.slave_locator.generation;
		for (std::size_t i = 0; i < sizeof(response.slave_locator.token); i++)
			fd_slots[new_fd].pty_locator.token[i] = response.slave_locator.token[i];
		fd_slots[new_fd].has_pty_locator = true;
		unlock_fds();
	}
	*fd = new_fd;
	return 0;
}

int ttyd_open_pty_slave(std::uint32_t number, int flags, int *fd) {
	if (fd == nullptr || number == 0)
		return EFAULT;
	const int manager_error = ensure_ttyd_manager();
	if (manager_error != 0)
		return manager_error;
	auto transport = make_transport();
	auto client = naos::system::TerminalManager::TerminalManagerClient(
	    transport.async(), ttyd_manager_handle
	);
	naos::system::TerminalManager::open_pty_slave_by_number_request request{};
	request.number = number;
	request.mode = terminal_open_mode(flags);
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto status = client.submit_open_pty_slave_by_number(
	    request, nullptr, 0, &invocation, wire, wire_capacity
	);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(status);
	}
	int error = wait_service_invocation(invocation);
	if (error != 0) {
		invalidate_ttyd_manager_if_dead(static_cast<uint64_t>(error));
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::TerminalManager::open_pty_slave_by_number_response response{};
	na_handle_t resources[NA_CHANNEL_MAX_RESOURCES]{};
	na_result_frame_t result{};
	status = client.take_open_pty_slave_by_number(
	    invocation, response, wire, wire_capacity, resources, NA_CHANNEL_MAX_RESOURCES, result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		return status_errno(status);
	}
	error = result_errno(result);
	if (error != 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(resources[i]);
		return error;
	}
	if (result.actual_resources != 2) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(resources[i]);
		return EIO;
	}
	const auto slave_handle = resources[response.slave.value];
	const auto job_control = resources[response.job_control.value];
	const int new_fd = allocate_terminal_fd(
	    slave_handle, flags, false, (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0, job_control
	);
	if (new_fd < 0) {
		_na_handle_close(slave_handle);
		if (job_control != NA_HANDLE_INVALID)
			_na_handle_close(job_control);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int ttyd_open_controlling(const na_terminal_locator_t &locator, int flags, int *fd) {
	if (fd == nullptr)
		return EFAULT;
	const int manager_error = ensure_ttyd_manager();
	if (manager_error != 0)
		return manager_error;

	auto transport = make_transport();
	auto client = naos::system::TerminalManager::TerminalManagerClient(
	    transport.async(), ttyd_manager_handle
	);
	naos::system::TerminalManager::open_controlling_request request{};
	request.locator.pair_id = locator.terminal_id;
	request.locator.generation = locator.generation;
	for (std::size_t i = 0; i < sizeof(locator.token); i++)
		request.locator.token[i] = locator.token[i];
	request.mode = terminal_open_mode(flags);
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto status =
	    client.submit_open_controlling(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(status);
	}
	int error = wait_service_invocation(invocation);
	if (error != 0) {
		invalidate_ttyd_manager_if_dead(static_cast<uint64_t>(error));
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::TerminalManager::open_controlling_response response{};
	na_handle_t resources[NA_CHANNEL_MAX_RESOURCES]{};
	na_result_frame_t result{};
	status = client.take_open_controlling(
	    invocation, response, wire, wire_capacity, resources, NA_CHANNEL_MAX_RESOURCES, result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		return status_errno(status);
	}
	error = result_errno(result);
	if (error != 0 || result.actual_resources != 2
	    || response.slave.value >= result.actual_resources
	    || response.job_control.value >= result.actual_resources
	    || response.slave.value == response.job_control.value) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(resources[i]);
		return error != 0 ? error : EIO;
	}
	const auto slave_handle = resources[response.slave.value];
	const auto job_control = resources[response.job_control.value];
	const int new_fd = allocate_terminal_fd(
	    slave_handle, flags, false, (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0, job_control
	);
	if (new_fd < 0) {
		_na_handle_close(slave_handle);
		_na_handle_close(job_control);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

uint64_t terminal_open_mode(int flags) {
	uint64_t mode = 0;
	switch (flags & O_ACCMODE) {
		case O_WRONLY:
			mode = 2;
			break;
		case O_RDWR:
			mode = 1 | 2;
			break;
		default:
			mode = 1;
			break;
	}
	if ((flags & O_NONBLOCK) != 0)
		mode |= 4;
	return mode;
}

int ttyd_open_console(int flags, int *fd) {
	if (fd == nullptr)
		return EFAULT;
	const int manager_error = ensure_ttyd_manager();
	if (manager_error != 0)
		return manager_error;

	auto transport = make_transport();
	auto client = naos::system::TerminalManager::TerminalManagerClient(
	    transport.async(), ttyd_manager_handle
	);
	naos::system::TerminalManager::open_console_request request{};
	request.mode = terminal_open_mode(flags);
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto status = client.submit_open_console(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(status);
	}
	int error = wait_service_invocation(invocation);
	if (error != 0) {
		invalidate_ttyd_manager_if_dead(static_cast<uint64_t>(error));
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::TerminalManager::open_console_response response{};
	na_handle_t resources[NA_CHANNEL_MAX_RESOURCES]{};
	na_result_frame_t result{};
	status = client.take_open_console(
	    invocation, response, wire, wire_capacity, resources, NA_CHANNEL_MAX_RESOURCES, result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (status != NA_STATUS_OK) {
		invalidate_ttyd_manager_if_dead(status);
		return status_errno(status);
	}
	error = result_errno(result);
	if (error != 0 || result.actual_resources != 2
	    || response.slave.value >= result.actual_resources
	    || response.job_control.value >= result.actual_resources
	    || response.slave.value == response.job_control.value) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(resources[i]);
		return error != 0 ? error : EIO;
	}
	const auto slave_handle = resources[response.slave.value];
	const auto job_control = resources[response.job_control.value];
	const int new_fd = allocate_terminal_fd(
	    slave_handle, flags, false, (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0, job_control
	);
	if (new_fd < 0) {
		_na_handle_close(slave_handle);
		_na_handle_close(job_control);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

fd_slot slot_for_fd(int fd) {
	if (fd < 0 || fd >= max_fds)
		return {};
	lock_fds();
	const auto result = fd_slots[fd];
	unlock_fds();
	return result;
}

bool is_controlling_terminal(const fd_slot &slot) {
	if (!slot.terminal || slot.job_control == NA_HANDLE_INVALID)
		return false;
	const auto wire_capacity = static_cast<std::uint64_t>(256);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return false;
	auto transport = make_transport();
	auto client = naos::system::TerminalJobControl::TerminalJobControlClient(
	    transport.async(), slot.job_control
	);
	naos::system::TerminalJobControl::query_request request{};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_status_t status = client.submit_query(request, nullptr, 0, &invocation, wire, wire_capacity);
	bool controlling = false;
	if (status == NA_STATUS_OK && wait_service_invocation(invocation) == 0) {
		naos::system::TerminalJobControl::query_response response{};
		na_result_frame_t result{};
		status = client.take_query(invocation, response, wire, wire_capacity, nullptr, 0, result);
		controlling = status == NA_STATUS_OK && result_errno(result) == 0
		              && response.state.has_controlling_terminal != 0;
	}
	if (invocation != NA_HANDLE_INVALID)
		_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	return controlling;
}

int terminal_check_io(const fd_slot &slot, bool input, bool tostop) {
	if (slot.master)
		return 0;
	if (slot.job_control == NA_HANDLE_INVALID)
		return EIO;
	std::uint8_t wire[256] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	auto transport = make_transport();
	auto client = naos::system::TerminalJobControl::TerminalJobControlClient(
	    transport.async(), slot.job_control
	);
	naos::system::TerminalJobControl::check_io_request request{};
	request.direction = input ? 1 : 2;
	request.tostop = tostop ? 1 : 0;
	auto status = client.submit_check_io(request, nullptr, 0, &invocation, wire, sizeof(wire));
	if (status != NA_STATUS_OK)
		return status_errno(status);
	const int wait_error = wait_service_invocation(invocation);
	if (wait_error != 0) {
		(void)_na_invocation_cancel(invocation);
		(void)_na_handle_close(invocation);
		return wait_error;
	}
	naos::system::TerminalJobControl::check_io_response response{};
	status = client.take_check_io(invocation, response, wire, sizeof(wire), nullptr, 0, result);
	(void)_na_handle_close(invocation);
	if (status != NA_STATUS_OK)
		return status_errno(status);
	return result_errno(result);
}

int terminal_read(const fd_slot &slot, void *buf, std::size_t count, ssize_t *bytes_read) {
	if (bytes_read == nullptr)
		return EFAULT;
	if ((slot.flags & O_ACCMODE) == O_WRONLY)
		return EBADF;
	if (count == 0) {
		*bytes_read = 0;
		return 0;
	}
	if (buf == nullptr)
		return EFAULT;
	if (const int error = terminal_check_io(slot, true, false); error != 0)
		return error;
	const bool nonblock = (slot.flags & O_NONBLOCK) != 0;
	na_resource_disposition_t disposition{};
	uint64_t window = 0;
	if (const int error = prepare_bulk_region(count, disposition, window); error != 0)
		return error;
	// Request and response are small control messages; the payload travels
	// through the thread's bulk region.
	std::uint8_t wire[256];
	auto transport = make_transport();
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	std::uint64_t data_size = 0;
	na_status_t status = NA_STATUS_OK;
	if (slot.master) {
		naos::system::TerminalMaster::read_request request{};
		request.size = count;
		request.flags = nonblock ? 1 : 0;
		request.buffer.value = 0;
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status = client.submit_read(request, &disposition, 1, &invocation, wire, sizeof(wire));
		if (status != NA_STATUS_OK)
			return status_errno(status);
		int error = wait_service_invocation(invocation);
		if (error != 0) {
			_na_handle_close(invocation);
			return error;
		}
		naos::system::TerminalMaster::read_response response{};
		status = client.take_read(invocation, response, wire, sizeof(wire), nullptr, 0, result);
		data_size = response.count;
	} else {
		naos::system::TerminalSlave::read_request request{};
		request.size = count;
		request.flags = nonblock ? 1 : 0;
		request.buffer.value = 0;
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status = client.submit_read(request, &disposition, 1, &invocation, wire, sizeof(wire));
		if (status != NA_STATUS_OK)
			return status_errno(status);
		int error = wait_service_invocation(invocation);
		if (error != 0) {
			_na_handle_close(invocation);
			return error;
		}
		naos::system::TerminalSlave::read_response response{};
		status = client.take_read(invocation, response, wire, sizeof(wire), nullptr, 0, result);
		data_size = response.count;
	}
	_na_handle_close(invocation);
	if (status != NA_STATUS_OK)
		return status_errno(status);
	if (result.execution_outcome != NA_EXECUTION_NONE || result.protocol_error != 0)
		return result_errno(result);
	if (nonblock && data_size == 0)
		return EAGAIN;
	if (data_size > count)
		return EIO;
	memcpy(buf, thread_bulk_region.address, data_size);
	*bytes_read = static_cast<ssize_t>(data_size);
	return 0;
}

int
terminal_write(const fd_slot &slot, const void *buf, std::size_t count, ssize_t *bytes_written) {
	if (bytes_written == nullptr)
		return EFAULT;
	if ((slot.flags & O_ACCMODE) == O_RDONLY)
		return EBADF;
	if (count == 0) {
		*bytes_written = 0;
		return 0;
	}
	if (buf == nullptr)
		return EFAULT;
	if (const int error = terminal_check_io(slot, false, slot.tostop); error != 0)
		return error;
	const bool nonblock = (slot.flags & O_NONBLOCK) != 0;
	na_resource_disposition_t disposition{};
	uint64_t window = 0;
	if (const int error = prepare_bulk_region(count, disposition, window); error != 0)
		return error;
	memcpy(thread_bulk_region.address, buf, count);
	std::uint8_t wire[256];
	auto transport = make_transport();
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	std::uint64_t written = 0;
	na_status_t status = NA_STATUS_OK;
	if (slot.master) {
		naos::system::TerminalMaster::write_request request{};
		request.size = count;
		request.flags = nonblock ? 1 : 0;
		request.buffer.value = 0;
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status = client.submit_write(request, &disposition, 1, &invocation, wire, sizeof(wire));
		if (status != NA_STATUS_OK)
			return status_errno(status);
		int error = wait_service_invocation(invocation);
		if (error != 0) {
			_na_handle_close(invocation);
			return error;
		}
		naos::system::TerminalMaster::write_response response{};
		status = client.take_write(invocation, response, wire, sizeof(wire), nullptr, 0, result);
		written = response.count;
	} else {
		naos::system::TerminalSlave::write_request request{};
		request.size = count;
		request.flags = nonblock ? 1 : 0;
		request.buffer.value = 0;
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status = client.submit_write(request, &disposition, 1, &invocation, wire, sizeof(wire));
		if (status != NA_STATUS_OK)
			return status_errno(status);
		int error = wait_service_invocation(invocation);
		if (error != 0) {
			_na_handle_close(invocation);
			return error;
		}
		naos::system::TerminalSlave::write_response response{};
		status = client.take_write(invocation, response, wire, sizeof(wire), nullptr, 0, result);
		written = response.count;
	}
	_na_handle_close(invocation);
	if (status != NA_STATUS_OK)
		return status_errno(status);
	if (result.execution_outcome != NA_EXECUTION_NONE || result.protocol_error != 0)
		return result_errno(result);
	*bytes_written = static_cast<ssize_t>(written);
	return 0;
}

void assign_termios(struct termios &target, const naos::system::TerminalMaster::Termios &value) {
	target = {};
	target.c_iflag = value.input_flags;
	target.c_oflag = value.output_flags;
	target.c_cflag = value.control_flags;
	target.c_lflag = value.local_flags;
	target.c_line = value.line;
	memcpy(target.c_cc, value.control_chars.data(), sizeof(target.c_cc));
	target.c_ibaud = value.input_baud;
	target.c_obaud = value.output_baud;
}

void assign_termios(struct termios &target, const naos::system::TerminalSlave::Termios &value) {
	target = {};
	target.c_iflag = value.input_flags;
	target.c_oflag = value.output_flags;
	target.c_cflag = value.control_flags;
	target.c_lflag = value.local_flags;
	target.c_line = value.line;
	memcpy(target.c_cc, value.control_chars.data(), sizeof(target.c_cc));
	target.c_ibaud = value.input_baud;
	target.c_obaud = value.output_baud;
}

naos::system::TerminalMaster::Termios wire_termios_master(const struct termios &value) {
	naos::system::TerminalMaster::Termios result{};
	result.input_flags = value.c_iflag;
	result.output_flags = value.c_oflag;
	result.control_flags = value.c_cflag;
	result.local_flags = value.c_lflag;
	result.line = value.c_line;
	memcpy(result.control_chars.data(), value.c_cc, sizeof(value.c_cc));
	result.input_baud = value.c_ibaud;
	result.output_baud = value.c_obaud;
	return result;
}

naos::system::TerminalSlave::Termios wire_termios_slave(const struct termios &value) {
	naos::system::TerminalSlave::Termios result{};
	result.input_flags = value.c_iflag;
	result.output_flags = value.c_oflag;
	result.control_flags = value.c_cflag;
	result.local_flags = value.c_lflag;
	result.line = value.c_line;
	memcpy(result.control_chars.data(), value.c_cc, sizeof(value.c_cc));
	result.input_baud = value.c_ibaud;
	result.output_baud = value.c_obaud;
	return result;
}

int terminal_ioctl(const fd_slot &slot, unsigned long request, void *argument, int *result) {
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	auto transport = make_transport();
	int error = 0;
	bool reply_result = false;

	if (request == FIONREAD || request == TIOCINQ) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		std::uint64_t count = 0;
		if (slot.master) {
			naos::system::TerminalMaster::get_input_count_request req{};
			auto client =
			    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
			status =
			    client.submit_get_input_count(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalMaster::get_input_count_response response{};
				status = client.take_get_input_count(
				    invocation, response, wire, wire_capacity, nullptr, 0, frame
				);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0)
					count = response.count;
			}
		} else {
			naos::system::TerminalSlave::get_input_count_request req{};
			auto client =
			    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
			status =
			    client.submit_get_input_count(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalSlave::get_input_count_response response{};
				status = client.take_get_input_count(
				    invocation, response, wire, wire_capacity, nullptr, 0, frame
				);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0)
					count = response.count;
			}
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && result_errno(frame) != 0)
			error = result_errno(frame);
		if (error == 0) {
			if (count > static_cast<std::uint64_t>(INT_MAX))
				error = EOVERFLOW;
			else
				*static_cast<int *>(argument) = static_cast<int>(count);
		}
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	} else if (request == TCGETS) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		if (slot.master) {
			naos::system::TerminalMaster::get_attributes_request req{};
			auto client =
			    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
			status =
			    client.submit_get_attributes(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalMaster::get_attributes_response resp{};
				status = client.take_get_attributes(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0)
					assign_termios(*static_cast<struct termios *>(argument), resp.attributes);
			}
		} else {
			naos::system::TerminalSlave::get_attributes_request req{};
			auto client =
			    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
			status =
			    client.submit_get_attributes(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalSlave::get_attributes_response resp{};
				status = client.take_get_attributes(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0)
					assign_termios(*static_cast<struct termios *>(argument), resp.attributes);
			}
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TCSETS || request == TCSETSW || request == TCSETSF) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		if (slot.master) {
			naos::system::TerminalMaster::set_attributes_request req{};
			req.attributes = wire_termios_master(*static_cast<const struct termios *>(argument));
			req.action = request == TCSETS ? 0 : (request == TCSETSW ? 1 : 2);
			auto client =
			    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
			status =
			    client.submit_set_attributes(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalMaster::set_attributes_response resp{};
				status = client.take_set_attributes(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
			}
		} else {
			naos::system::TerminalSlave::set_attributes_request req{};
			req.attributes = wire_termios_slave(*static_cast<const struct termios *>(argument));
			req.action = request == TCSETS ? 0 : (request == TCSETSW ? 1 : 2);
			auto client =
			    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
			status =
			    client.submit_set_attributes(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalSlave::set_attributes_response resp{};
				status = client.take_set_attributes(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
			}
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TCFLSH || request == TCXONC || request == TCSBRK || request == TCSBRKP) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		const int value = *static_cast<int *>(argument);
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		if (request == TCFLSH) {
			if (value < 0 || value > 2) {
				getAllocator().deallocate(wire, wire_capacity);
				return EINVAL;
			}
			if (slot.master) {
				naos::system::TerminalMaster::flush_request req{};
				req.queue = static_cast<std::uint64_t>(value);
				auto client = naos::system::TerminalMaster::TerminalMasterClient(
				    transport.async(), slot.handle
				);
				status = client.submit_flush(req, nullptr, 0, &invocation, wire, wire_capacity);
				if (status == NA_STATUS_OK)
					error = wait_service_invocation(invocation);
				if (error == 0) {
					naos::system::TerminalMaster::flush_response response{};
					status = client.take_flush(
					    invocation, response, wire, wire_capacity, nullptr, 0, frame
					);
				}
			} else {
				naos::system::TerminalSlave::flush_request req{};
				req.queue = static_cast<std::uint64_t>(value);
				auto client = naos::system::TerminalSlave::TerminalSlaveClient(
				    transport.async(), slot.handle
				);
				status = client.submit_flush(req, nullptr, 0, &invocation, wire, wire_capacity);
				if (status == NA_STATUS_OK)
					error = wait_service_invocation(invocation);
				if (error == 0) {
					naos::system::TerminalSlave::flush_response response{};
					status = client.take_flush(
					    invocation, response, wire, wire_capacity, nullptr, 0, frame
					);
				}
			}
		} else if (request == TCSBRK || request == TCSBRKP) {
			const auto duration_ms =
			    request == TCSBRK ? (value == 0 ? 250U : 0U) : static_cast<unsigned>(value) * 100U;
			if (slot.master) {
				naos::system::TerminalMaster::send_break_request req{};
				req.duration_ms = duration_ms;
				auto client = naos::system::TerminalMaster::TerminalMasterClient(
				    transport.async(), slot.handle
				);
				status =
				    client.submit_send_break(req, nullptr, 0, &invocation, wire, wire_capacity);
				if (status == NA_STATUS_OK)
					error = wait_service_invocation(invocation);
				if (error == 0) {
					naos::system::TerminalMaster::send_break_response response{};
					status = client.take_send_break(
					    invocation, response, wire, wire_capacity, nullptr, 0, frame
					);
				}
			} else {
				naos::system::TerminalSlave::send_break_request req{};
				req.duration_ms = duration_ms;
				auto client = naos::system::TerminalSlave::TerminalSlaveClient(
				    transport.async(), slot.handle
				);
				status =
				    client.submit_send_break(req, nullptr, 0, &invocation, wire, wire_capacity);
				if (status == NA_STATUS_OK)
					error = wait_service_invocation(invocation);
				if (error == 0) {
					naos::system::TerminalSlave::send_break_response response{};
					status = client.take_send_break(
					    invocation, response, wire, wire_capacity, nullptr, 0, frame
					);
				}
			}
		} else {
			std::uint64_t action = 0;
			switch (value) {
				case TCOOFF:
					action = 0;
					break;
				case TCOON:
					action = 1;
					break;
				case TCIOFF:
					action = 2;
					break;
				case TCION:
					action = 3;
					break;
				default:
					getAllocator().deallocate(wire, wire_capacity);
					return EINVAL;
			}
			if (slot.master) {
				naos::system::TerminalMaster::set_flow_request req{};
				req.action = action;
				auto client = naos::system::TerminalMaster::TerminalMasterClient(
				    transport.async(), slot.handle
				);
				status = client.submit_set_flow(req, nullptr, 0, &invocation, wire, wire_capacity);
				if (status == NA_STATUS_OK)
					error = wait_service_invocation(invocation);
				if (error == 0) {
					naos::system::TerminalMaster::set_flow_response response{};
					status = client.take_set_flow(
					    invocation, response, wire, wire_capacity, nullptr, 0, frame
					);
				}
			} else {
				naos::system::TerminalSlave::set_flow_request req{};
				req.action = action;
				auto client = naos::system::TerminalSlave::TerminalSlaveClient(
				    transport.async(), slot.handle
				);
				status = client.submit_set_flow(req, nullptr, 0, &invocation, wire, wire_capacity);
				if (status == NA_STATUS_OK)
					error = wait_service_invocation(invocation);
				if (error == 0) {
					naos::system::TerminalSlave::set_flow_response response{};
					status = client.take_set_flow(
					    invocation, response, wire, wire_capacity, nullptr, 0, frame
					);
				}
			}
		}
		if (invocation != NA_HANDLE_INVALID)
			_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TIOCGWINSZ) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		if (slot.master) {
			naos::system::TerminalMaster::get_winsize_request req{};
			auto client =
			    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
			status = client.submit_get_winsize(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalMaster::get_winsize_response resp{};
				status = client.take_get_winsize(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0) {
					auto *target = static_cast<struct winsize *>(argument);
					target->ws_row = resp.size.rows;
					target->ws_col = resp.size.columns;
					target->ws_xpixel = resp.size.x_pixels;
					target->ws_ypixel = resp.size.y_pixels;
				}
			}
		} else {
			naos::system::TerminalSlave::get_winsize_request req{};
			auto client =
			    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
			status = client.submit_get_winsize(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalSlave::get_winsize_response resp{};
				status = client.take_get_winsize(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0) {
					auto *target = static_cast<struct winsize *>(argument);
					target->ws_row = resp.size.rows;
					target->ws_col = resp.size.columns;
					target->ws_xpixel = resp.size.x_pixels;
					target->ws_ypixel = resp.size.y_pixels;
				}
			}
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TIOCSWINSZ) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		const auto *source = static_cast<const struct winsize *>(argument);
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		if (slot.master) {
			naos::system::TerminalMaster::set_winsize_request req{};
			req.size.rows = source->ws_row;
			req.size.columns = source->ws_col;
			req.size.x_pixels = source->ws_xpixel;
			req.size.y_pixels = source->ws_ypixel;
			auto client =
			    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
			status = client.submit_set_winsize(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalMaster::set_winsize_response resp{};
				status = client.take_set_winsize(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
			}
		} else {
			naos::system::TerminalSlave::set_winsize_request req{};
			req.size.rows = source->ws_row;
			req.size.columns = source->ws_col;
			req.size.x_pixels = source->ws_xpixel;
			req.size.y_pixels = source->ws_ypixel;
			auto client =
			    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
			status = client.submit_set_winsize(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalSlave::set_winsize_response resp{};
				status = client.take_set_winsize(
				    invocation, resp, wire, wire_capacity, nullptr, 0, frame
				);
			}
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TIOCGPTN && slot.master) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		naos::system::TerminalMaster::get_number_request req{};
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		auto status = client.submit_get_number(req, nullptr, 0, &invocation, wire, wire_capacity);
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::get_number_response resp{};
			status =
			    client.take_get_number(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
			if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
			    && frame.protocol_error == 0)
				*static_cast<int *>(argument) = static_cast<int>(resp.number);
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TIOCSPTLCK && slot.master) {
		if (argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		naos::system::TerminalMaster::unlock_request req{};
		req.locked = *static_cast<int *>(argument) != 0;
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		auto status = client.submit_unlock(req, nullptr, 0, &invocation, wire, wire_capacity);
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::unlock_response resp{};
			status = client.take_unlock(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (request == TIOCSPTLGRANT && slot.master) {
		naos::system::TerminalMaster::grant_slave_request req{};
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		auto status = client.submit_grant_slave(req, nullptr, 0, &invocation, wire, wire_capacity);
		if (status == NA_STATUS_OK)
			error = wait_service_invocation(invocation);
		if (error == 0) {
			naos::system::TerminalMaster::grant_slave_response resp{};
			status =
			    client.take_grant_slave(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
		}
		if (invocation != NA_HANDLE_INVALID)
			_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && frame.execution_outcome != NA_EXECUTION_NONE)
			error = result_errno(frame);
		reply_result = true;
	} else if (
	    request == TIOCGPGRP || request == TIOCSPGRP || request == TIOCSCTTY || request == TIOCGSID
	    || request == TIOCNOTTY
	) {
		if (slot.job_control == NA_HANDLE_INVALID) {
			getAllocator().deallocate(wire, wire_capacity);
			return ENOTTY;
		}
		if ((request == TIOCGPGRP || request == TIOCSPGRP || request == TIOCSCTTY
		     || request == TIOCGSID)
		    && argument == nullptr) {
			getAllocator().deallocate(wire, wire_capacity);
			return EFAULT;
		}
		auto client = naos::system::TerminalJobControl::TerminalJobControlClient(
		    transport.async(), slot.job_control
		);
		na_handle_t invocation = NA_HANDLE_INVALID;
		na_result_frame_t frame{};
		na_status_t status = NA_STATUS_OK;
		if (request == TIOCGPGRP) {
			naos::system::TerminalJobControl::get_pgrp_request req{};
			status = client.submit_get_pgrp(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalJobControl::get_pgrp_response resp{};
				status =
				    client.take_get_pgrp(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0)
					*static_cast<int *>(argument) = static_cast<int>(resp.group);
			}
		} else if (request == TIOCSPGRP) {
			naos::system::TerminalJobControl::set_pgrp_request req{};
			req.group = *static_cast<int *>(argument);
			status = client.submit_set_pgrp(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalJobControl::set_pgrp_response resp{};
				status =
				    client.take_set_pgrp(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
			}
		} else if (request == TIOCSCTTY) {
			naos::system::TerminalJobControl::attach_request req{};
			req.force = *static_cast<int *>(argument) != 0;
			status = client.submit_attach(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalJobControl::attach_response resp{};
				status =
				    client.take_attach(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
			}
		} else if (request == TIOCGSID) {
			naos::system::TerminalJobControl::get_sid_request req{};
			status = client.submit_get_sid(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalJobControl::get_sid_response resp{};
				status =
				    client.take_get_sid(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
				if (status == NA_STATUS_OK && frame.execution_outcome == NA_EXECUTION_NONE
				    && frame.protocol_error == 0)
					*static_cast<int *>(argument) = static_cast<int>(resp.session);
			}
		} else {
			naos::system::TerminalJobControl::detach_request req{};
			status = client.submit_detach(req, nullptr, 0, &invocation, wire, wire_capacity);
			if (status == NA_STATUS_OK)
				error = wait_service_invocation(invocation);
			if (error == 0) {
				naos::system::TerminalJobControl::detach_response resp{};
				status =
				    client.take_detach(invocation, resp, wire, wire_capacity, nullptr, 0, frame);
			}
		}
		_na_handle_close(invocation);
		if (error == 0 && status != NA_STATUS_OK)
			error = status_errno(status);
		if (error == 0 && result_errno(frame) != 0)
			error = result_errno(frame);
		reply_result = true;
	} else {
		getAllocator().deallocate(wire, wire_capacity);
		return ENOTTY;
	}

	getAllocator().deallocate(wire, wire_capacity);
	if (error == 0 && reply_result && result != nullptr)
		*result = 0;
	return error;
}

extern "C" int naos_service_register_handle(const char *uri, na_handle_t handle) {
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	std::uint32_t uri_size = 0;
	int error = service_uri(uri, uri_size);
	if (error != 0)
		return error;
	if (handle == NA_HANDLE_INVALID)
		return EBADF;

	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	naos::system::ServiceDirectory::register_request request{};
	request.service.value = 0;
	request.uri = {uri, uri_size};
	na_resource_disposition_t disposition{};
	disposition.handle = handle;
	disposition.operation = NA_RESOURCE_MOVE;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto transport = make_transport();
	auto client = naos::system::ServiceDirectory::ServiceDirectoryClient(
	    transport.async(), service_directory
	);
	const auto submit_status =
	    client.submit_register(request, &disposition, 1, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK) {
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(submit_status);
	}
	error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::ServiceDirectory::register_response response{};
	na_handle_t response_resources[NA_CHANNEL_MAX_RESOURCES] = {};
	na_result_frame_t result{};
	const auto take_status = client.take_register(
	    invocation,
	    response,
	    wire,
	    wire_capacity,
	    response_resources,
	    NA_CHANNEL_MAX_RESOURCES,
	    result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	return result_errno(result);
}

extern "C" int naos_service_register_fd(const char *uri, int fd) {
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	const auto source = handle_for_fd(fd);
	if (source == NA_HANDLE_INVALID)
		return EBADF;
	na_handle_t duplicate = NA_HANDLE_INVALID;
	if (_na_handle_duplicate(source, 0, &duplicate) != NA_STATUS_OK)
		return EBADF;
	const int error = naos_service_register_handle(uri, duplicate);
	if (error != 0)
		_na_handle_close(duplicate);
	return error;
}

extern "C" int naos_service_resolve(const char *uri, na_handle_t *handle) {
	if (handle == nullptr)
		return EFAULT;
	*handle = NA_HANDLE_INVALID;
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	std::uint32_t uri_size = 0;
	int error = service_uri(uri, uri_size);
	if (error != 0)
		return error;
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	naos::system::ServiceDirectory::resolve_request request{};
	request.uri = {uri, uri_size};
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto transport = make_transport();
	auto client = naos::system::ServiceDirectory::ServiceDirectoryClient(
	    transport.async(), service_directory
	);
	const auto submit_status =
	    client.submit_resolve(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK) {
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(submit_status);
	}
	error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::ServiceDirectory::resolve_response response{};
	na_handle_t response_resources[NA_CHANNEL_MAX_RESOURCES] = {};
	na_result_frame_t result{};
	const auto take_status = client.take_resolve(
	    invocation,
	    response,
	    wire,
	    wire_capacity,
	    response_resources,
	    NA_CHANNEL_MAX_RESOURCES,
	    result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (take_status != NA_STATUS_OK) {
		return status_errno(take_status);
	}
	error = result_errno(result);
	if (error != 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(response_resources[i]);
		return error;
	}
	if (result.actual_resources != 1 || response.service.value != 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(response_resources[i]);
		return EIO;
	}
	*handle = response_resources[0];
	return 0;
}

extern "C" int naos_system_status_open(na_handle_t *handle) {
	return naos_service_resolve(NAOS_SERVICE_SYSTEM_STATUS, handle);
}

extern "C" int naos_system_status_get(na_handle_t handle, na_system_status_t *status) {
	if (status == nullptr)
		return EFAULT;
	if (status->struct_size != sizeof(*status) || status->version != NA_SYSTEM_STATUS_API_VERSION)
		return EINVAL;

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr)
		return ENOMEM;
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::SystemStatus::get_request request{};
	native_heap_object<naos::system::SystemStatus::get_response> response;
	if (response.value == nullptr)
		return ENOMEM;
	auto transport = make_transport();
	const auto client = naos::system::SystemStatus::SystemStatusClient(transport.async(), handle);
	const auto submit_status =
	    client.submit_get(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK)
		return status_errno(submit_status);

	int error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		return error;
	}
	const auto take_status =
	    client.take_get(invocation, *response.value, wire, wire_capacity, nullptr, 0, result);
	_na_handle_close(invocation);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	if ((error = result_errno(result)) != 0)
		return error;
	if (result.actual_resources != 0)
		return EPROTO;

	const auto &value = response->value;
	status->sample_sequence = value.sample_sequence;
	status->sample_time_us = value.sample_time_us;
	status->page_size = value.page_size;
	status->physical_pages = value.physical_pages;
	status->usable_pages = value.usable_pages;
	status->reserved_pages = value.reserved_pages;
	status->free_pages = value.free_pages;
	status->available_pages = value.available_pages;
	status->anonymous_pages = value.anonymous_pages;
	status->file_cache_pages = value.file_cache_pages;
	status->shared_pages = value.shared_pages;
	status->reclaimable_pages = value.reclaimable_pages;
	status->kernel_reclaimable_pages = value.kernel_reclaimable_pages;
	status->kernel_unreclaimable_pages = value.kernel_unreclaimable_pages;
	status->kernel_pages = value.kernel_pages;
	status->user_resident_pages = value.user_resident_pages;
	status->user_committed_pages = value.user_committed_pages;
	status->committed_pages = value.committed_pages;
	status->commit_limit_pages = value.commit_limit_pages;
	status->swap_total_pages = value.swap_total_pages;
	status->swap_free_pages = value.swap_free_pages;
	status->swap_used_pages = value.swap_used_pages;
	status->process_count = value.process_count;
	status->thread_count = value.thread_count;
	status->vma_count = value.vma_count;
	status->page_faults = value.page_faults;
	status->allocation_failures = value.allocation_failures;
	status->flags = value.flags;
	status->sample_time_ns = value.sample_time_ns;
	status->clock_domain = value.clock_domain;
	status->allocation_requests = value.allocation_requests;
	status->requested_pages = value.requested_pages;
	status->buddy_max_order = value.buddy_max_order;
	for (std::uint32_t order = 0; order < NA_SYSTEM_BUDDY_ORDER_COUNT; ++order) {
		status->buddy_free_blocks[order] = value.buddy_free_blocks[order];
		status->buddy_allocations[order] = value.buddy_allocations[order];
		status->buddy_frees[order] = value.buddy_frees[order];
	}
	status->cpu_count = value.cpu_count;
	status->cow_faults = value.cow_faults;
	status->tlb_shootdowns = value.tlb_shootdowns;
	status->tlb_shootdown_cpus = value.tlb_shootdown_cpus;
	for (std::uint32_t order = 0; order < NA_SYSTEM_BUDDY_FAILURE_ORDER_COUNT; ++order)
		status->allocation_failures_by_order[order] = value.allocation_failures_by_order[order];
	status->slab_cache_count = value.slab_cache_count < NA_SYSTEM_SLAB_CACHE_CAPACITY
	                               ? value.slab_cache_count
	                               : NA_SYSTEM_SLAB_CACHE_CAPACITY;
	for (std::uint32_t index = 0; index < status->slab_cache_count; ++index) {
		const auto &source = value.slab_caches[index];
		auto &destination = status->slab_caches[index];
		for (std::uint32_t name_index = 0; name_index < sizeof(destination.name); ++name_index)
			destination.name[name_index] = static_cast<char>(source.name[name_index]);
		destination.object_size = source.object_size;
		destination.active_objects = source.active_objects;
		destination.total_objects = source.total_objects;
		destination.empty_slabs = source.empty_slabs;
		destination.allocations = source.allocations;
		destination.frees = source.frees;
		destination.validity = source.validity;
		destination.allocation_failures = source.allocation_failures;
		destination.per_cpu_cache_objects = source.per_cpu_cache_objects;
	}
	status->dma_mapped_pages = value.dma_mapped_pages;
	status->kernel_stack_pages = value.kernel_stack_pages;
	status->ipc_calls = value.ipc_calls;
	status->ipc_replies = value.ipc_replies;
	status->ipc_sends = value.ipc_sends;
	status->ipc_receives = value.ipc_receives;
	status->ipc_bytes_copied = value.ipc_bytes_copied;
	status->ipc_capabilities_transferred = value.ipc_capabilities_transferred;
	status->ipc_failures = value.ipc_failures;
	status->ipc_timeouts = value.ipc_timeouts;
	status->kernel_heap_pages = value.kernel_heap_pages;
	status->kernel_stack_owned_pages = value.kernel_stack_owned_pages;
	status->page_table_pages = value.page_table_pages;
	status->user_anonymous_owned_pages = value.user_anonymous_owned_pages;
	status->shared_memory_owned_pages = value.shared_memory_owned_pages;
	status->kernel_other_pages = value.kernel_other_pages;
	status->dma_unique_pinned_pages = value.dma_unique_pinned_pages;
	return 0;
}

extern "C" int naos_system_status_cpus_get(
    na_handle_t handle, na_handle_t buffer, uint64_t buffer_size, na_system_cpu_list_t *list
) {
	if (list == nullptr)
		return EFAULT;
	if (list->struct_size != sizeof(*list) || list->version != NA_SYSTEM_CPU_LIST_API_VERSION
	    || list->count != 0 || list->required_bytes != 0)
		return EINVAL;
	if (handle == NA_HANDLE_INVALID || buffer == NA_HANDLE_INVALID || buffer_size == 0)
		return EBADF;

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr)
		return ENOMEM;
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::SystemStatus::read_cpus_request request{};
	request.size = buffer_size;
	request.buffer.value = 0;
	naos::system::SystemStatus::read_cpus_response response{};
	na_resource_disposition_t disposition{};
	disposition.handle = buffer;
	disposition.operation = NA_RESOURCE_DUPLICATE;
	disposition.scope = NA_SCOPE_MEMORY_OBJECT;
	auto transport = make_transport();
	const auto client = naos::system::SystemStatus::SystemStatusClient(transport.async(), handle);
	const auto submit_status =
	    client.submit_read_cpus(request, &disposition, 1, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK)
		return status_errno(submit_status);

	int error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		return error;
	}
	const auto take_status =
	    client.take_read_cpus(invocation, response, wire, wire_capacity, nullptr, 0, result);
	_na_handle_close(invocation);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	if ((error = result_errno(result)) != 0)
		return error;
	if (result.actual_resources != 0 || response.required_bytes % sizeof(na_cpu_status_t) != 0
	    || response.count > buffer_size / sizeof(na_cpu_status_t))
		return EPROTO;

	list->count = response.count;
	list->required_bytes = response.required_bytes;
	list->sample_sequence = response.sample_sequence;
	list->sample_time_ns = response.sample_time_ns;
	list->clock_domain = response.clock_domain;
	if (response.required_bytes > buffer_size
	    || response.count * sizeof(na_cpu_status_t) != response.required_bytes)
		return EOVERFLOW;
	return 0;
}

extern "C" void naos_system_process_list_close(na_system_process_list_t *list) {
	if (list == nullptr)
		return;
	for (std::uint32_t i = 0; i < list->count && i < NA_SYSTEM_PROCESS_LIST_CAPACITY; i++) {
		if (list->entries[i].handle != NA_HANDLE_INVALID)
			(void)_na_handle_close(list->entries[i].handle);
		list->entries[i].handle = NA_HANDLE_INVALID;
	}
	list->count = 0;
}

extern "C" int
naos_system_status_list_processes(na_handle_t handle, na_system_process_list_t *list) {
	if (list == nullptr)
		return EFAULT;
	if (list->struct_size != sizeof(*list) || list->version != NA_SYSTEM_PROCESS_LIST_API_VERSION
	    || list->reserved0 != 0 || list->count != 0)
		return EINVAL;
	for (std::uint32_t i = 0; i < NA_SYSTEM_PROCESS_LIST_CAPACITY; i++) {
		if (list->entries[i].handle != NA_HANDLE_INVALID)
			return EINVAL;
	}

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr)
		return ENOMEM;
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::SystemStatus::list_processes_request request{};
	request.after_pid = list->after_pid;
	naos::system::SystemStatus::list_processes_response response{};
	na_handle_t response_resources[NA_SYSTEM_PROCESS_LIST_CAPACITY];
	for (auto &resource : response_resources)
		resource = NA_HANDLE_INVALID;
	auto transport = make_transport();
	const auto client = naos::system::SystemStatus::SystemStatusClient(transport.async(), handle);
	const auto submit_status =
	    client.submit_list_processes(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK)
		return status_errno(submit_status);

	int error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		return error;
	}
	const auto take_status = client.take_list_processes(
	    invocation,
	    response,
	    wire,
	    wire_capacity,
	    response_resources,
	    NA_SYSTEM_PROCESS_LIST_CAPACITY,
	    result
	);
	_na_handle_close(invocation);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	if ((error = result_errno(result)) != 0) {
		for (std::uint64_t i = 0;
		     i < result.actual_resources && i < NA_SYSTEM_PROCESS_LIST_CAPACITY;
		     i++)
			if (response_resources[i] != NA_HANDLE_INVALID)
				(void)_na_handle_close(response_resources[i]);
		return error;
	}
	if (response.processes.count != result.actual_resources
	    || response.processes.count > NA_SYSTEM_PROCESS_LIST_CAPACITY) {
		for (std::uint64_t i = 0;
		     i < result.actual_resources && i < NA_SYSTEM_PROCESS_LIST_CAPACITY;
		     i++)
			if (response_resources[i] != NA_HANDLE_INVALID)
				(void)_na_handle_close(response_resources[i]);
		return EPROTO;
	}

	for (std::uint32_t i = 0; i < response.processes.count; i++) {
		const auto slot = response.processes.data[i].process.value;
		if (slot >= result.actual_resources || response_resources[slot] == NA_HANDLE_INVALID) {
			for (std::uint64_t j = 0; j < result.actual_resources; j++)
				if (response_resources[j] != NA_HANDLE_INVALID)
					(void)_na_handle_close(response_resources[j]);
			return EPROTO;
		}
		list->entries[i].pid = response.processes.data[i].pid;
		list->entries[i].handle = response_resources[slot];
		response_resources[slot] = NA_HANDLE_INVALID;
	}
	for (std::uint64_t i = 0; i < result.actual_resources; i++)
		if (response_resources[i] != NA_HANDLE_INVALID)
			(void)_na_handle_close(response_resources[i]);
	list->count = response.processes.count;
	list->next_after_pid = response.next_after_pid;
	return 0;
}

extern "C" int naos_process_status_get(
    na_handle_t handle,
    na_process_status_t *status,
    na_handle_t name_buffer,
    void *name_address,
    uint64_t name_buffer_size
) {
	if (status == nullptr)
		return EFAULT;
	if (status->struct_size != sizeof(*status) || status->version != NA_PROCESS_STATUS_API_VERSION)
		return EINVAL;
	if (handle == NA_HANDLE_INVALID || name_buffer == NA_HANDLE_INVALID || name_address == nullptr
	    || name_buffer_size == 0)
		return EINVAL;
	status->name = nullptr;

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr)
		return ENOMEM;
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::Process::get_status_request request{};
	request.size = name_buffer_size;
	request.buffer.value = 0;
	naos::system::Process::get_status_response response{};
	na_resource_disposition_t disposition{};
	disposition.handle = name_buffer;
	disposition.operation = NA_RESOURCE_DUPLICATE;
	disposition.scope = NA_SCOPE_MEMORY_OBJECT;
	auto transport = make_transport();
	const auto client = naos::system::Process::ProcessClient(transport.async(), handle);
	const auto submit_status =
	    client.submit_get_status(request, &disposition, 1, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK)
		return status_errno(submit_status);

	int error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		return error;
	}
	const auto take_status =
	    client.take_get_status(invocation, response, wire, wire_capacity, nullptr, 0, result);
	_na_handle_close(invocation);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	if ((error = result_errno(result)) != 0)
		return error;
	if (result.actual_resources != 0)
		return EPROTO;

	const auto &value = response.value;
	status->sample_sequence = value.sample_sequence;
	status->sample_time_us = value.sample_time_us;
	status->sample_time_ns = value.sample_time_ns;
	status->clock_domain = value.clock_domain;
	status->page_size = value.page_size;
	status->pid = value.pid;
	status->parent_pid = value.parent_pid;
	status->thread_count = value.thread_count;
	status->live_thread_count = value.live_thread_count;
	status->vma_count = value.vma_count;
	status->virtual_pages = value.virtual_pages;
	status->mapped_pages = value.mapped_pages;
	status->rss_pages = value.rss_pages;
	status->private_pages = value.private_pages;
	status->shared_pages = value.shared_pages;
	status->committed_pages = value.committed_pages;
	status->anonymous_pages = value.anonymous_pages;
	status->file_cache_pages = value.file_cache_pages;
	status->kernel_stack_pages = value.kernel_stack_pages;
	status->user_stack_pages = value.user_stack_pages;
	status->page_faults = value.page_faults;
	status->peak_rss_pages = value.peak_rss_pages;
	status->user_time_us = value.user_time_us;
	status->system_time_us = value.system_time_us;
	status->instance_id = value.instance_id;
	status->start_time_ns = value.start_time_ns;
	status->capability_count = value.capability_count;
	status->context_switches = value.context_switches;
	status->voluntary_context_switches = value.voluntary_context_switches;
	status->involuntary_context_switches = value.involuntary_context_switches;
	status->ipc_calls = value.ipc_calls;
	status->validity = value.validity;
	status->name_bytes = value.name_bytes;
	status->name_required_bytes = value.name_required_bytes;
	if (value.name_required_bytes > name_buffer_size || value.name_bytes > name_buffer_size
	    || value.name_bytes != value.name_required_bytes)
		return EOVERFLOW;
	status->name = static_cast<const char *>(name_address);
	return 0;
}

extern "C" int naos_process_command_line_get(
    na_handle_t process,
    na_handle_t buffer,
    uint64_t buffer_size,
    uint64_t *actual_bytes,
    uint64_t *required_bytes
) {
	if (actual_bytes == nullptr || required_bytes == nullptr)
		return EFAULT;
	*actual_bytes = 0;
	*required_bytes = 0;
	if (process == NA_HANDLE_INVALID || buffer == NA_HANDLE_INVALID || buffer_size == 0)
		return EINVAL;

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr)
		return ENOMEM;
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::Process::get_command_line_request request{};
	request.size = buffer_size;
	request.buffer.value = 0;
	naos::system::Process::get_command_line_response response{};
	na_resource_disposition_t disposition{};
	disposition.handle = buffer;
	disposition.operation = NA_RESOURCE_DUPLICATE;
	disposition.scope = NA_SCOPE_MEMORY_OBJECT;
	auto transport = make_transport();
	const auto client = naos::system::Process::ProcessClient(transport.async(), process);
	const auto submit_status =
	    client.submit_get_command_line(request, &disposition, 1, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK)
		return status_errno(submit_status);

	int error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		return error;
	}
	const auto take_status =
	    client.take_get_command_line(invocation, response, wire, wire_capacity, nullptr, 0, result);
	_na_handle_close(invocation);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	if ((error = result_errno(result)) != 0)
		return error;
	if (result.actual_resources != 0)
		return EPROTO;

	*actual_bytes = response.actual_bytes;
	*required_bytes = response.required_bytes;
	if (response.required_bytes > buffer_size || response.actual_bytes > buffer_size
	    || response.actual_bytes != response.required_bytes)
		return EOVERFLOW;
	return 0;
}

extern "C" int naos_process_thread_list_get(
    na_handle_t process,
    na_handle_t name_buffer,
    void *name_address,
    uint64_t name_buffer_size,
    na_process_thread_list_t *list
) {
	if (list == nullptr)
		return EFAULT;
	if (list->struct_size != sizeof(*list) || list->version != NA_PROCESS_THREAD_LIST_API_VERSION
	    || list->reserved0 != 0 || list->count != 0)
		return EINVAL;
	if (process == NA_HANDLE_INVALID || name_buffer == NA_HANDLE_INVALID || name_address == nullptr
	    || name_buffer_size == 0)
		return EBADF;

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr)
		return ENOMEM;
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::Process::list_threads_request request{};
	request.after_tid = list->after_tid;
	request.size = name_buffer_size;
	request.buffer.value = 0;
	naos::system::Process::list_threads_response response{};
	na_resource_disposition_t disposition{};
	disposition.handle = name_buffer;
	disposition.operation = NA_RESOURCE_DUPLICATE;
	disposition.scope = NA_SCOPE_MEMORY_OBJECT;
	auto transport = make_transport();
	const auto client = naos::system::Process::ProcessClient(transport.async(), process);
	const auto submit_status =
	    client.submit_list_threads(request, &disposition, 1, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK)
		return status_errno(submit_status);
	int error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		return error;
	}
	const auto take_status =
	    client.take_list_threads(invocation, response, wire, wire_capacity, nullptr, 0, result);
	_na_handle_close(invocation);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	if ((error = result_errno(result)) != 0)
		return error;
	if (result.actual_resources != 0 || response.threads.count > NA_SYSTEM_THREAD_LIST_CAPACITY)
		return EPROTO;
	for (std::uint32_t i = 0; i < response.threads.count; i++) {
		const auto &value = response.threads.data[i];
		auto &entry = list->entries[i];
		entry.struct_size = sizeof(entry);
		entry.version = NA_THREAD_STATUS_API_VERSION;
		entry.tid = value.tid;
		entry.state = value.state;
		entry.attributes = value.attributes;
		entry.cpu_id = value.cpu_id;
		entry.static_priority = value.static_priority;
		entry.dynamic_priority = value.dynamic_priority;
		entry.user_time_us = value.user_time_us;
		entry.system_time_us = value.system_time_us;
		entry.cpu_affinity_mask = value.cpu_affinity_mask;
		entry.runnable_time_ns = value.runnable_time_ns;
		entry.blocked_time_ns = value.blocked_time_ns;
		entry.context_switches = value.context_switches;
		entry.voluntary_context_switches = value.voluntary_context_switches;
		entry.involuntary_context_switches = value.involuntary_context_switches;
		entry.wait_reason = value.wait_reason;
		entry.validity = value.validity;
		entry.page_faults = value.page_faults;
		entry.syscalls = value.syscalls;
		entry.ipc_calls = value.ipc_calls;
		entry.wakeups = value.wakeups;
		entry.preemptions = value.preemptions;
		entry.migrations_in = value.migrations_in;
		entry.migrations_out = value.migrations_out;
		entry.name = nullptr;
		entry.name_bytes = value.name_bytes;
		if (value.name_bytes != 0) {
			if (value.name_offset > name_buffer_size
			    || value.name_bytes > name_buffer_size - value.name_offset)
				return EPROTO;
			entry.name = static_cast<const char *>(name_address) + value.name_offset;
		}
	}
	list->count = response.threads.count;
	list->next_after_tid = response.next_after_tid;
	list->name_bytes = response.name_bytes;
	list->name_required_bytes = response.name_required_bytes;
	list->sample_sequence = response.sample_sequence;
	list->sample_time_ns = response.sample_time_ns;
	list->clock_domain = response.clock_domain;
	if (response.name_required_bytes > name_buffer_size || response.name_bytes > name_buffer_size
	    || response.name_bytes != response.name_required_bytes) {
		for (std::uint32_t i = 0; i < list->count; i++)
			list->entries[i].name = nullptr;
		return EOVERFLOW;
	}
	return 0;
}

extern "C" int naos_service_listen(
    const char *uri, na_handle_t listener, na_handle_t descriptor, uint64_t max_pending
) {
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	std::uint32_t uri_size = 0;
	int error = service_uri(uri, uri_size);
	if (error != 0)
		return error;
	if (listener == NA_HANDLE_INVALID || descriptor == NA_HANDLE_INVALID || max_pending == 0)
		return EINVAL;

	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	naos::system::ServiceDirectory::listen_request request{};
	request.max_pending = max_pending;
	request.listener.value = 0;
	request.descriptor.value = 1;
	request.uri = {uri, uri_size};
	na_resource_disposition_t dispositions[2]{};
	dispositions[0].handle = listener;
	dispositions[0].operation = NA_RESOURCE_MOVE;
	dispositions[0].rights = NA_RIGHT_TRANSFER;
	dispositions[1].handle = descriptor;
	dispositions[1].operation = NA_RESOURCE_MOVE;
	dispositions[1].rights = NA_RIGHT_TRANSFER;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto transport = make_transport();
	auto client = naos::system::ServiceDirectory::ServiceDirectoryClient(
	    transport.async(), service_directory
	);
	const auto submit_status =
	    client.submit_listen(request, dispositions, 2, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK) {
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(submit_status);
	}
	error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::ServiceDirectory::listen_response response{};
	na_handle_t response_resources[NA_CHANNEL_MAX_RESOURCES] = {};
	na_result_frame_t result{};
	const auto take_status = client.take_listen(
	    invocation,
	    response,
	    wire,
	    wire_capacity,
	    response_resources,
	    NA_CHANNEL_MAX_RESOURCES,
	    result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	return result_errno(result);
}

static int service_connect_versioned_with_deadline(
    const char *uri,
    const na_uuid_t *expected_uuid,
    uint64_t requested_rights,
    uint64_t requested_revision,
    uint64_t requested_features,
    na_handle_t *client,
    const struct timespec *deadline
) {
	if (client == nullptr || expected_uuid == nullptr)
		return EFAULT;
	*client = NA_HANDLE_INVALID;
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	std::uint32_t uri_size = 0;
	int error = service_uri(uri, uri_size);
	if (error != 0)
		return error;

	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	naos::system::ServiceDirectory::connect_request request{};
	memcpy(request.expected_uuid.data(), expected_uuid->bytes, sizeof(expected_uuid->bytes));
	request.requested_rights = requested_rights;
	request.uri = {uri, uri_size};
	request.requested_revision = requested_revision;
	request.requested_features = requested_features;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto transport = make_transport();
	auto service = naos::system::ServiceDirectory::ServiceDirectoryClient(
	    transport.async(), service_directory
	);
	const auto submit_status =
	    service.submit_connect(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK) {
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(submit_status);
	}
	error = wait_service_invocation(invocation, deadline);
	if (error != 0) {
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::ServiceDirectory::connect_response response{};
	na_handle_t response_resources[NA_CHANNEL_MAX_RESOURCES] = {};
	na_result_frame_t result{};
	const auto take_status = service.take_connect(
	    invocation,
	    response,
	    wire,
	    wire_capacity,
	    response_resources,
	    NA_CHANNEL_MAX_RESOURCES,
	    result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	error = result_errno(result);
	if (error != 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(response_resources[i]);
		return error;
	}
	if (result.actual_resources != 1 || response.client.value != 0) {
		for (std::uint64_t i = 0; i < result.actual_resources; i++)
			_na_handle_close(response_resources[i]);
		return EIO;
	}
	if ((requested_revision != 0 && response.revision != requested_revision)
	    || (response.features & requested_features) != requested_features) {
		_na_handle_close(response_resources[0]);
		return ENOTSUP;
	}
	*client = response_resources[0];
	return 0;
}

extern "C" int naos_service_connect_versioned(
    const char *uri,
    const na_uuid_t *expected_uuid,
    uint64_t requested_rights,
    uint64_t requested_revision,
    uint64_t requested_features,
    na_handle_t *client
) {
	return service_connect_versioned_with_deadline(
	    uri,
	    expected_uuid,
	    requested_rights,
	    requested_revision,
	    requested_features,
	    client,
	    nullptr
	);
}

extern "C" int naos_service_connect_versioned_timeout(
    const char *uri,
    const na_uuid_t *expected_uuid,
    uint64_t requested_rights,
    uint64_t requested_revision,
    uint64_t requested_features,
    uint64_t timeout_millis,
    na_handle_t *client
) {
	struct timespec deadline{};
	if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0)
		return errno != 0 ? errno : EIO;
	deadline.tv_sec += static_cast<time_t>(timeout_millis / 1000);
	deadline.tv_nsec += static_cast<long>((timeout_millis % 1000) * 1'000'000);
	if (deadline.tv_nsec >= 1'000'000'000L) {
		deadline.tv_sec++;
		deadline.tv_nsec -= 1'000'000'000L;
	}
	return service_connect_versioned_with_deadline(
	    uri,
	    expected_uuid,
	    requested_rights,
	    requested_revision,
	    requested_features,
	    client,
	    &deadline
	);
}

extern "C" int naos_service_connect(
    const char *uri, const na_uuid_t *expected_uuid, uint64_t requested_rights, na_handle_t *client
) {
	return naos_service_connect_versioned(uri, expected_uuid, requested_rights, 0, 0, client);
}

extern "C" int naos_service_unregister(const char *uri) {
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0)
		return bootstrap_error;
	std::uint32_t uri_size = 0;
	int error = service_uri(uri, uri_size);
	if (error != 0)
		return error;
	const auto wire_capacity = static_cast<std::uint64_t>(NA_CHANNEL_MAX_MESSAGE_BYTES);
	auto *wire = static_cast<std::uint8_t *>(getAllocator().allocate(wire_capacity));
	if (wire == nullptr)
		return ENOMEM;
	naos::system::ServiceDirectory::unregister_request request{};
	request.uri = {uri, uri_size};
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto transport = make_transport();
	auto client = naos::system::ServiceDirectory::ServiceDirectoryClient(
	    transport.async(), service_directory
	);
	const auto submit_status =
	    client.submit_unregister(request, nullptr, 0, &invocation, wire, wire_capacity);
	if (submit_status != NA_STATUS_OK) {
		getAllocator().deallocate(wire, wire_capacity);
		return status_errno(submit_status);
	}
	error = wait_service_invocation(invocation);
	if (error != 0) {
		_na_handle_close(invocation);
		getAllocator().deallocate(wire, wire_capacity);
		return error;
	}
	naos::system::ServiceDirectory::unregister_response response{};
	na_handle_t response_resources[NA_CHANNEL_MAX_RESOURCES] = {};
	na_result_frame_t result{};
	const auto take_status = client.take_unregister(
	    invocation,
	    response,
	    wire,
	    wire_capacity,
	    response_resources,
	    NA_CHANNEL_MAX_RESOURCES,
	    result
	);
	_na_handle_close(invocation);
	getAllocator().deallocate(wire, wire_capacity);
	if (take_status != NA_STATUS_OK)
		return status_errno(take_status);
	return result_errno(result);
}

extern "C" int naos_handle_close(na_handle_t handle) {
	return naos_syscall_error(_na_handle_close(handle));
}

int native_call_with_resources(
    na_handle_t target,
    uint64_t method,
    const void *request,
    uint64_t request_bytes,
    na_resource_disposition_t *dispositions,
    uint64_t disposition_count,
    call_result &result,
    const struct timespec *deadline
) {
	result = {};
	if (request_bytes > NA_CHANNEL_MAX_MESSAGE_BYTES)
		return EOVERFLOW;
	if (const int scratch_error = ensure_result_scratch(); scratch_error != 0)
		return scratch_error;

	if (deadline == nullptr) {
		na_invoke_call_frame_t call_frame{};
		call_frame.struct_size = sizeof(call_frame);
		call_frame.flags = NA_INVOKE_CALL_FLAG_MATERIALIZE_ON_SMALL;
		call_frame.method_id = method;
		call_frame.request_bytes_ptr = reinterpret_cast<uint64_t>(request);
		call_frame.request_bytes_len = request_bytes;
		call_frame.request_resources_ptr = reinterpret_cast<uint64_t>(dispositions);
		call_frame.request_resource_count = disposition_count;
		call_frame.response_bytes_ptr = reinterpret_cast<uint64_t>(result_scratch);
		call_frame.response_byte_capacity = result_scratch_capacity;
		call_frame.response_resources_ptr = reinterpret_cast<uint64_t>(result.resources);
		call_frame.response_resource_capacity = resource_capacity;

		auto status = _na_invoke_call(target, &call_frame);
		if (prepared_bulk_view != NA_HANDLE_INVALID) {
			(void)_na_handle_close(prepared_bulk_view);
			prepared_bulk_view = NA_HANDLE_INVALID;
		}
		if (status == NA_STATUS_BUFFER_TOO_SMALL
		    && call_frame.materialized_invocation != NA_HANDLE_INVALID) {
			na_handle_t invocation = call_frame.materialized_invocation;
			result.bytes = result_scratch;
			result.frame.struct_size = sizeof(result.frame);
			result.frame.bytes = reinterpret_cast<uint64_t>(result_scratch);
			result.frame.byte_capacity = result_scratch_capacity;
			result.frame.resources = reinterpret_cast<uint64_t>(result.resources);
			result.frame.resource_capacity = resource_capacity;
			result.frame.required_bytes = call_frame.required_bytes;
			result.frame.required_resources = call_frame.required_resources;
			int claim_error = 0;
			for (;;) {
				if (status == NA_STATUS_BUFFER_TOO_SMALL
				    && result.frame.required_bytes > result_scratch_capacity) {
					claim_error = grow_call_buffer(
					    result_scratch, result_scratch_capacity, result.frame.required_bytes
					);
					if (claim_error != 0)
						break;
					result.bytes = result_scratch;
					result.frame.bytes = reinterpret_cast<uint64_t>(result_scratch);
					result.frame.byte_capacity = result_scratch_capacity;
				}
				status = _na_invocation_take_result(invocation, &result.frame);
				if (status != NA_STATUS_BUFFER_TOO_SMALL
				    || result.frame.required_bytes <= result_scratch_capacity)
					break;
			}
			(void)_na_handle_close(invocation);
			if (claim_error != 0) {
				destroy_result(result);
				return claim_error;
			}
			if (status != NA_STATUS_OK) {
				destroy_result(result);
				return status_errno(status);
			}
			result.byte_count = result.frame.actual_bytes;
			result.resource_count = result.frame.actual_resources;
			const int error = result_errno(result.frame);
			if (error != 0) {
				destroy_result(result);
				return error;
			}
			return 0;
		}
		if (status != NA_STATUS_OK) {
			if (call_frame.materialized_invocation != NA_HANDLE_INVALID)
				(void)_na_handle_close(call_frame.materialized_invocation);
			destroy_result(result);
			return status_errno(status);
		}
		result.bytes = result_scratch;
		result.frame.struct_size = sizeof(result.frame);
		result.frame.method_id = method;
		result.frame.bytes = reinterpret_cast<uint64_t>(result_scratch);
		result.frame.byte_capacity = result_scratch_capacity;
		result.frame.resources = reinterpret_cast<uint64_t>(result.resources);
		result.frame.resource_capacity = resource_capacity;
		result.frame.actual_bytes = call_frame.actual_bytes;
		result.frame.actual_resources = call_frame.actual_resources;
		result.frame.required_bytes = call_frame.required_bytes;
		result.frame.required_resources = call_frame.required_resources;
		result.frame.execution_outcome = call_frame.execution_outcome;
		result.frame.outcome_reason = call_frame.outcome_reason;
		result.frame.protocol_error = call_frame.protocol_error;
		result.byte_count = call_frame.actual_bytes;
		result.resource_count = call_frame.actual_resources;
		const int error = result_errno(result.frame);
		if (error != 0) {
			destroy_result(result);
			return error;
		}
		return 0;
	}

	na_submit_frame_t submit{};
	submit.struct_size = sizeof(submit);
	submit.method_id = method;
	submit.request = reinterpret_cast<uint64_t>(request);
	submit.request_bytes = request_bytes;
	submit.resources = reinterpret_cast<uint64_t>(dispositions);
	submit.resource_count = disposition_count;
	na_handle_t invocation = NA_HANDLE_INVALID;
	auto status = _na_invoke_submit(target, &submit, &invocation);
	if (prepared_bulk_view != NA_HANDLE_INVALID) {
		(void)_na_handle_close(prepared_bulk_view);
		prepared_bulk_view = NA_HANDLE_INVALID;
	}
	if (status != NA_STATUS_OK)
		return status_errno(status);
	const int wait_error = wait_service_invocation(invocation, deadline);
	if (wait_error != 0) {
		(void)_na_invocation_cancel(invocation);
		(void)_na_handle_close(invocation);
		return wait_error;
	}
	result.bytes = result_scratch;
	result.frame.struct_size = sizeof(result.frame);
	result.frame.bytes = reinterpret_cast<uint64_t>(result_scratch);
	result.frame.byte_capacity = result_scratch_capacity;
	result.frame.resources = reinterpret_cast<uint64_t>(result.resources);
	result.frame.resource_capacity = resource_capacity;
	// A response that outgrows the thread scratch reports its size through the
	// frame; the result stays claimable, so grow and retry instead of failing.
	int claim_error = 0;
	for (;;) {
		status = _na_invocation_take_result(invocation, &result.frame);
		if (status != NA_STATUS_BUFFER_TOO_SMALL
		    || result.frame.required_bytes <= result_scratch_capacity)
			break;
		claim_error =
		    grow_call_buffer(result_scratch, result_scratch_capacity, result.frame.required_bytes);
		if (claim_error != 0)
			break;
		result.bytes = result_scratch;
		result.frame.bytes = reinterpret_cast<uint64_t>(result_scratch);
		result.frame.byte_capacity = result_scratch_capacity;
	}
	(void)_na_handle_close(invocation);
	if (claim_error != 0) {
		destroy_result(result);
		return claim_error;
	}
	if (status != NA_STATUS_OK) {
		destroy_result(result);
		return status_errno(status);
	}
	result.byte_count = result.frame.actual_bytes;
	result.resource_count = result.frame.actual_resources;
	const int error = result_errno(result.frame);
	if (error != 0) {
		destroy_result(result);
		return error;
	}
	return 0;
}

int native_call(
    na_handle_t target,
    uint64_t method,
    const void *request,
    uint64_t request_bytes,
    call_result &result
) {
	return native_call_with_resources(target, method, request, request_bytes, nullptr, 0, result);
}

void destroy_result(call_result &result) {
	const uint64_t count =
	    result.resource_count > resource_capacity ? resource_capacity : result.resource_count;
	for (uint64_t i = 0; i < count; i++) {
		if (result.resources[i] != NA_HANDLE_INVALID)
			_na_handle_close(result.resources[i]);
	}
	// The result bytes point into the thread's reusable scratch, which outlives
	// this call; only the received handles need closing.
	result = {};
}


void socket_buffer_retain(socket_stream_buffer *buffer) {
	if (buffer == nullptr)
		return;
	__atomic_fetch_add(&buffer->refs, 1, __ATOMIC_RELAXED);
}

void socket_buffer_release(socket_stream_buffer *buffer) {
	if (buffer == nullptr)
		return;
	if (__atomic_sub_fetch(&buffer->refs, 1, __ATOMIC_ACQ_REL) != 0)
		return;
	if (buffer->data != nullptr)
		getAllocator().deallocate(buffer->data, 65536);
	getAllocator().deallocate(buffer, sizeof(socket_stream_buffer));
}

int allocate_fd_with_kind(
    na_handle_t handle,
    int flags,
    int fd_flags,
    descriptor_kind kind,
    uint32_t aux,
    na_handle_t write_handle,
    bool fifo
) {
	const int fd = allocate_fd(handle, flags, fd_flags);
	if (fd < 0)
		return -1;
	lock_fds();
	fd_slots[fd].kind = kind;
	fd_slots[fd].aux = aux;
	fd_slots[fd].write_handle = write_handle;
	fd_slots[fd].fifo = fifo;
	unlock_fds();
	return fd;
}

static int connect_named_service(
    const char *uri,
    const na_uuid_t *uuid,
    uint64_t revision,
    uint64_t features,
    na_handle_t &handle
) {
	handle = NA_HANDLE_INVALID;
	return service_connect_versioned_with_deadline(
	    uri,
	    uuid,
	    NA_PROTOCOL_RIGHT_INVOKE,
	    revision,
	    features,
	    &handle,
	    nullptr
	);
}

static int pseudo_describe(na_handle_t handle, uint32_t &kind) {
	naos::system::PseudoDevice::describe_request request{};
	call_result result;
	const int error = encoded_native_call(
	    handle,
	    NA_METHOD_PSEUDO_DEVICE_DESCRIBE,
	    request,
	    naos::system::PseudoDevice::encode_describe_request,
	    result
	);
	if (error != 0)
		return error;
	naos::system::PseudoDevice::describe_response response{};
	const bool decoded = naos::system::PseudoDevice::decode_describe_response(
	    result.bytes, result.byte_count, response
	);
	destroy_result(result);
	if (!decoded || response.kind < 1 || response.kind > 3)
		return EIO;
	kind = response.kind;
	return 0;
}

int pseudo_ensure_kind(int fd, uint32_t &kind) {
	na_handle_t handle = NA_HANDLE_INVALID;
	uint32_t cached = 0;
	lock_fds();
	if (fd < 0 || fd >= max_fds || fd_slots[fd].kind != descriptor_kind::pseudo) {
		unlock_fds();
		return EBADF;
	}
	handle = fd_slots[fd].handle;
	cached = fd_slots[fd].aux;
	unlock_fds();
	if (cached != 0) {
		kind = cached;
		return 0;
	}
	uint32_t resolved = 0;
	const int error = pseudo_describe(handle, resolved);
	if (error != 0)
		return error;
	lock_fds();
	if (fd >= 0 && fd < max_fds && fd_slots[fd].kind == descriptor_kind::pseudo
	    && fd_slots[fd].handle == handle)
		fd_slots[fd].aux = resolved;
	unlock_fds();
	kind = resolved;
	return 0;
}

int pseudo_read_local(uint32_t kind, void *buf, size_t count, ssize_t *out) {
	if (out == nullptr)
		return EFAULT;
	if (kind == 1) { // null
		*out = 0;
		return 0;
	}
	if (count != 0 && buf == nullptr)
		return EFAULT;
	if (count != 0)
		memset(buf, 0, count);
	*out = static_cast<ssize_t>(count);
	return 0;
}

int pseudo_write_local(uint32_t kind, const void *buf, size_t count, ssize_t *out) {
	if (out == nullptr)
		return EFAULT;
	(void)buf;
	if (kind == 3) // full
		return count == 0 ? (*out = 0, 0) : ENOSPC;
	*out = static_cast<ssize_t>(count);
	return 0;
}

static uint8_t entropy_cache[4096];
static size_t entropy_cache_offset = 0;
static size_t entropy_cache_length = 0;
static int64_t entropy_cache_pid = -1;
static volatile uint32_t entropy_cache_lock = 0;

static void entropy_cache_lock_acquire() {
	while (__atomic_exchange_n(&entropy_cache_lock, 1, __ATOMIC_ACQUIRE))
		__asm__ volatile("pause");
}
static void entropy_cache_lock_release() {
	__atomic_store_n(&entropy_cache_lock, 0, __ATOMIC_RELEASE);
}

static int entropy_read_rpc(na_handle_t handle, void *dst, size_t count) {
	if (count > 65536)
		count = 65536;
	if (count == 0)
		return 0;
	naos::system::EntropySource::read_request request{};
	request.size = count;
	na_resource_disposition_t disposition{};
	uint64_t window = 0;
	const int region_error = prepare_bulk_region(count, disposition, window);
	if (region_error != 0)
		return region_error;
	request.buffer.value = 0;
	call_result result;
	const int error = encoded_native_call_with_resources(
	    handle,
	    NA_METHOD_ENTROPY_SOURCE_READ,
	    request,
	    naos::system::EntropySource::encode_read_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::EntropySource::read_response response{};
	if (!naos::system::EntropySource::decode_read_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.count > count) {
		destroy_result(result);
		return EIO;
	}
	if (response.count != 0)
		memcpy(dst, thread_bulk_region.address, response.count);
	destroy_result(result);
	return response.count == count ? 0 : EIO;
}

int entropy_fill(na_handle_t handle, void *buf, size_t count) {
	if (count == 0)
		return 0;
	if (buf == nullptr)
		return EFAULT;
	const int64_t pid = _s_current_pid();
	if (count >= 4096) {
		size_t done = 0;
		while (done < count) {
			const size_t chunk = (count - done > 65536) ? 65536 : (count - done);
			const int error =
			    entropy_read_rpc(handle, static_cast<uint8_t *>(buf) + done, chunk);
			if (error != 0)
				return error;
			done += chunk;
		}
		return 0;
	}
	entropy_cache_lock_acquire();
	if (entropy_cache_pid != pid) {
		entropy_cache_offset = 0;
		entropy_cache_length = 0;
		entropy_cache_pid = pid;
	}
	size_t done = 0;
	while (done < count) {
		if (entropy_cache_offset == entropy_cache_length) {
			const int error = entropy_read_rpc(
			    handle, entropy_cache, sizeof(entropy_cache)
			);
			if (error != 0) {
				entropy_cache_lock_release();
				return error;
			}
			entropy_cache_offset = 0;
			entropy_cache_length = sizeof(entropy_cache);
		}
		const size_t available = entropy_cache_length - entropy_cache_offset;
		const size_t take = available < (count - done) ? available : (count - done);
		memcpy(static_cast<uint8_t *>(buf) + done, entropy_cache + entropy_cache_offset, take);
		entropy_cache_offset += take;
		done += take;
	}
	entropy_cache_lock_release();
	return 0;
}

int rtc_ioctl_call(na_handle_t handle, unsigned long request, void *argument, int *result) {
	constexpr unsigned long rtc_rd_time = 0x80247009UL;
	constexpr unsigned long rtc_set_time = 0x4024700aUL;
	if (request != rtc_rd_time && request != rtc_set_time)
		return ENOTTY;
	if (argument == nullptr)
		return EFAULT;
	auto *tm = static_cast<struct tm *>(argument);
	if (request == rtc_rd_time) {
		naos::system::RtcClock::read_time_request req{};
		call_result call_result{};
		const int error = encoded_native_call(
		    handle,
		    NA_METHOD_RTC_CLOCK_READ_TIME,
		    req,
		    naos::system::RtcClock::encode_read_time_request,
		    call_result
		);
		if (error != 0)
			return error;
		naos::system::RtcClock::read_time_response response{};
		const bool decoded = naos::system::RtcClock::decode_read_time_response(
		    call_result.bytes, call_result.byte_count, response
		);
		destroy_result(call_result);
		if (!decoded)
			return EIO;
		(void)tm;
		tm->tm_year = response.time.year - 1900;
		tm->tm_mon = response.time.month - 1;
		tm->tm_mday = response.time.day;
		tm->tm_hour = response.time.hour;
		tm->tm_min = response.time.minute;
		tm->tm_sec = response.time.second;
		tm->tm_wday = response.time.weekday;
		tm->tm_yday = 0;
		tm->tm_isdst = 0;
		if (result)
			*result = 0;
		return 0;
	}
	naos::system::RtcClock::set_time_request req{};
	req.time.year = static_cast<uint16_t>(tm->tm_year + 1900);
	req.time.month = static_cast<uint8_t>(tm->tm_mon + 1);
	req.time.day = static_cast<uint8_t>(tm->tm_mday);
	req.time.hour = static_cast<uint8_t>(tm->tm_hour);
	req.time.minute = static_cast<uint8_t>(tm->tm_min);
	req.time.second = static_cast<uint8_t>(tm->tm_sec);
	req.time.weekday = static_cast<uint8_t>(tm->tm_wday < 0 ? 0 : tm->tm_wday);
	call_result call_result{};
	const int error = encoded_native_call(
	    handle,
	    NA_METHOD_RTC_CLOCK_SET_TIME,
	    req,
	    naos::system::RtcClock::encode_set_time_request,
	    call_result
	);
	destroy_result(call_result);
	if (error == 0 && result)
		*result = 0;
	return error;
}

int memory_object_fstat(na_handle_t handle, struct stat *st) {
	if (st == nullptr)
		return EFAULT;
	naos::system::MemoryObject::get_info_request request{};
	call_result result;
	const int error = encoded_native_call(
	    handle,
	    NA_METHOD_MEMORY_OBJECT_GET_INFO,
	    request,
	    naos::system::MemoryObject::encode_get_info_request,
	    result
	);
	if (error != 0)
		return error;
	naos::system::MemoryObject::get_info_response response{};
	const bool decoded = naos::system::MemoryObject::decode_get_info_response(
	    result.bytes, result.byte_count, response
	);
	destroy_result(result);
	if (!decoded)
		return EIO;
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	(void)_na_handle_get_info(handle, &info);
	*st = {};
	st->st_ino = static_cast<ino_t>(info.object_id);
	st->st_mode = S_IFREG | 0666;
	st->st_nlink = 1;
	st->st_size = static_cast<off_t>(response.size);
	st->st_blksize = 4096;
	st->st_blocks = static_cast<blkcnt_t>((response.size + 511) / 512);
	return 0;
}

int memory_object_truncate(na_handle_t handle, size_t size) {
	const auto status = _na_memory_resize(handle, static_cast<uint64_t>(size));
	return status_errno(status);
}

static int shm_open_handle(
    const char *name, int flags, uint32_t mode, na_handle_t &object, uint64_t &size
) {
	object = NA_HANDLE_INVALID;
	na_handle_t manager = NA_HANDLE_INVALID;
	int error = connect_named_service(
	    "naos://system/shm",
	    &naos::system::SharedMemoryManager::protocol_uuid,
	    naos::system::SharedMemoryManager::revision,
	    naos::system::SharedMemoryManager::features,
	    manager
	);
	if (error != 0)
		return error;
	naos::system::SharedMemoryManager::open_request request{};
	const size_t length = strlen(name);
	if (length > 256) {
		_na_handle_close(manager);
		return ENAMETOOLONG;
	}
	request.name = {reinterpret_cast<const uint8_t *>(name), static_cast<uint32_t>(length)};
	request.open_flags = static_cast<uint32_t>(flags) & (O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC);
	request.mode = mode;
	call_result result;
	error = encoded_native_call(
	    manager,
	    NA_METHOD_SHARED_MEMORY_MANAGER_OPEN,
	    request,
	    naos::system::SharedMemoryManager::encode_open_request,
	    result
	);
	(void)_na_handle_close(manager);
	if (error != 0)
		return error;
	naos::system::SharedMemoryManager::open_response response{};
	if (!naos::system::SharedMemoryManager::decode_open_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.object.value >= result.resource_count) {
		destroy_result(result);
		return EIO;
	}
	object = result.resources[response.object.value];
	result.resources[response.object.value] = NA_HANDLE_INVALID;
	size = response.size;
	destroy_result(result);
	return 0;
}

static int shm_unlink_handle(const char *name) {
	na_handle_t manager = NA_HANDLE_INVALID;
	int error = connect_named_service(
	    "naos://system/shm",
	    &naos::system::SharedMemoryManager::protocol_uuid,
	    naos::system::SharedMemoryManager::revision,
	    naos::system::SharedMemoryManager::features,
	    manager
	);
	if (error != 0)
		return error;
	naos::system::SharedMemoryManager::unlink_request request{};
	const size_t length = strlen(name);
	if (length > 256) {
		_na_handle_close(manager);
		return ENAMETOOLONG;
	}
	request.name = {reinterpret_cast<const uint8_t *>(name), static_cast<uint32_t>(length)};
	call_result result;
	error = encoded_native_call(
	    manager,
	    NA_METHOD_SHARED_MEMORY_MANAGER_UNLINK,
	    request,
	    naos::system::SharedMemoryManager::encode_unlink_request,
	    result
	);
	(void)_na_handle_close(manager);
	destroy_result(result);
	return error;
}

int shm_unlink_path(const char *name) { return shm_unlink_handle(name); }

static int fill_fd_stat(const fd_slot &slot, struct stat *st) {
	if (slot.handle == NA_HANDLE_INVALID) {
		if (slot.kind == descriptor_kind::socket) {
			*st = {};
			st->st_mode = S_IFSOCK | 0777;
			st->st_nlink = 1;
			st->st_blksize = 4096;
			return 0;
		}
		return EBADF;
	}
	if (slot.kind == descriptor_kind::memory)
		return memory_object_fstat(slot.handle, st);
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	const bool info_ok = _na_handle_get_info(slot.handle, &info) == NA_STATUS_OK;
	if (slot.kind == descriptor_kind::file
	    || (info_ok && info.scope == NA_SCOPE_FILE)) {
		naos::system::File::stat_request request{};
		call_result result;
		const int error = encoded_native_call(
		    slot.handle,
		    NA_METHOD_FILE_STAT,
		    request,
		    naos::system::File::encode_stat_request,
		    result
		);
		if (error != 0)
			return error;
		const bool decoded = decode_stat(result.bytes, result.byte_count, *st);
		destroy_result(result);
		return decoded ? 0 : EIO;
	}
	if (info_ok && info.scope == NA_SCOPE_DIRECTORY) {
		naos::system::Directory::stat_request request{};
		call_result result;
		const int error = encoded_native_call(
		    slot.handle,
		    NA_METHOD_DIRECTORY_STAT,
		    request,
		    naos::system::Directory::encode_stat_request,
		    result
		);
		if (error != 0)
			return error;
		const bool decoded =
		    decode_directory_stat(result.bytes, result.byte_count, *st);
		destroy_result(result);
		return decoded ? 0 : EIO;
	}
	*st = {};
	if (slot.kind == descriptor_kind::socket)
		st->st_mode = S_IFSOCK | 0777;
	else if (slot.fifo)
		st->st_mode = S_IFIFO | 0666;
	else if (slot.kind == descriptor_kind::rtc)
		st->st_mode = S_IFCHR | 0644;
	else if (slot.kind == descriptor_kind::pseudo || slot.kind == descriptor_kind::entropy)
		st->st_mode = S_IFCHR | 0666;
	else
		st->st_mode = S_IFCHR | 0666;
	st->st_nlink = 1;
	st->st_blksize = 4096;
	if (info_ok)
		st->st_ino = static_cast<ino_t>(info.object_id);
	return 0;
}

int fill_fd_stat_public(const fd_slot &slot, struct stat *st) {
	return fill_fd_stat(slot, st);
}

static int rtc_time_to_stat_name(const char *path, struct stat *st, bool &handled) {
	const bool is_rtc = strcmp(path, "/dev/rtc") == 0 || strcmp(path, "/dev/rtc0") == 0;
	if (is_rtc) {
		*st = {};
		st->st_mode = S_IFCHR | 0644;
		st->st_nlink = 1;
		st->st_blksize = 4096;
		handled = true;
		return 0;
	}
	handled = false;
	return 0;
}

int virtual_path_stat(const char *path, struct stat *st, bool &handled) {
	handled = false;
	if (path == nullptr || st == nullptr)
		return EFAULT;
	const bool char_dev =
	    strcmp(path, "/dev/null") == 0 || strcmp(path, "/dev/zero") == 0
	    || strcmp(path, "/dev/full") == 0 || strcmp(path, "/dev/urandom") == 0
	    || strcmp(path, "/dev/random") == 0 || strcmp(path, "/dev/rtc") == 0
	    || strcmp(path, "/dev/rtc0") == 0;
	if (char_dev) {
		rtc_time_to_stat_name(path, st, handled);
		if (!handled) {
			*st = {};
			st->st_mode = S_IFCHR | 0666;
			st->st_nlink = 1;
			st->st_blksize = 4096;
			handled = true;
		}
		return 0;
	}
	if (strncmp(path, "/dev/shm/", 9) == 0) {
		const char *name = path + 9;
		if (name[0] == 0 || strchr(name, '/') != nullptr) {
			handled = true;
			return ENOENT;
		}
		na_handle_t object = NA_HANDLE_INVALID;
		uint64_t size = 0;
		const int error = shm_open_handle(name, O_RDONLY, 0, object, size);
		handled = true;
		if (error != 0)
			return error;
		const int stat_error = memory_object_fstat(object, st);
		(void)_na_handle_close(object);
		return stat_error;
	}
	if (strncmp(path, "/dev/fd/", 8) == 0) {
		const char *cursor = path + 8;
		if (*cursor == 0)
			return ENOENT;
		unsigned long number = 0;
		for (; *cursor != 0; cursor++) {
			if (*cursor < '0' || *cursor > '9')
				return ENOENT;
			number = number * 10 + static_cast<unsigned long>(*cursor - '0');
			if (number >= static_cast<unsigned long>(max_fds))
				return ENOENT;
		}
		const auto slot = slot_for_fd(static_cast<int>(number));
		handled = true;
		if (slot.handle == NA_HANDLE_INVALID && slot.kind != descriptor_kind::socket)
			return EBADF;
		return fill_fd_stat(slot, st);
	}
	return 0;
}


int virtual_path_open(const char *path, int flags, mode_t mode, int *fd, bool &handled) {
	handled = false;
	if (path == nullptr || fd == nullptr)
		return EFAULT;
	const char *device_name = nullptr;
	const char *uri = nullptr;
	const na_uuid_t *uuid = nullptr;
	uint64_t revision = 0;
	uint64_t features = 0;
	descriptor_kind kind = descriptor_kind::pseudo;
	uint32_t aux = 0;
	if (strcmp(path, "/dev/null") == 0) {
		device_name = "naos://system/dev/null";
		uuid = &naos::system::PseudoDevice::protocol_uuid;
		revision = naos::system::PseudoDevice::revision;
		features = naos::system::PseudoDevice::features;
		kind = descriptor_kind::pseudo;
		aux = 1;
	} else if (strcmp(path, "/dev/zero") == 0) {
		device_name = "naos://system/dev/zero";
		uuid = &naos::system::PseudoDevice::protocol_uuid;
		revision = naos::system::PseudoDevice::revision;
		features = naos::system::PseudoDevice::features;
		kind = descriptor_kind::pseudo;
		aux = 2;
	} else if (strcmp(path, "/dev/full") == 0) {
		device_name = "naos://system/dev/full";
		uuid = &naos::system::PseudoDevice::protocol_uuid;
		revision = naos::system::PseudoDevice::revision;
		features = naos::system::PseudoDevice::features;
		kind = descriptor_kind::pseudo;
		aux = 3;
	} else if (strcmp(path, "/dev/urandom") == 0 || strcmp(path, "/dev/random") == 0) {
		device_name = "naos://system/dev/urandom";
		uuid = &naos::system::EntropySource::protocol_uuid;
		revision = naos::system::EntropySource::revision;
		features = naos::system::EntropySource::features;
		kind = descriptor_kind::entropy;
	} else if (strcmp(path, "/dev/rtc") == 0 || strcmp(path, "/dev/rtc0") == 0) {
		device_name = strcmp(path, "/dev/rtc") == 0
		                  ? "naos://system/dev/rtc"
		                  : "naos://system/dev/rtc0";
		uuid = &naos::system::RtcClock::protocol_uuid;
		revision = naos::system::RtcClock::revision;
		features = naos::system::RtcClock::features;
		kind = descriptor_kind::rtc;
	}
	if (device_name != nullptr) {
		handled = true;
		na_handle_t handle = NA_HANDLE_INVALID;
		int error = connect_named_service(device_name, uuid, revision, features, handle);
		if (error != 0) {
			return error;
		}
		if (kind == descriptor_kind::pseudo) {
			uint32_t described = 0;
			error = pseudo_describe(handle, described);
			if (error != 0) {
					_na_handle_close(handle);
				return error;
			}
			aux = described;
		}
		const int descriptor_flags = (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0;
		const int status_flags = (flags & (O_ACCMODE | O_NONBLOCK | O_APPEND));
		const int new_fd = allocate_fd_with_kind(
		    handle, status_flags, descriptor_flags, kind, aux
		);
		if (new_fd < 0) {
			_na_handle_close(handle);
			return EMFILE;
		}
		*fd = new_fd;
		return 0;
	}
	if (strncmp(path, "/dev/shm/", 9) == 0) {
		handled = true;
		const char *name = path + 9;
		if (name[0] == 0 || strchr(name, '/') != nullptr)
			return EINVAL;
		na_handle_t object = NA_HANDLE_INVALID;
		uint64_t size = 0;
		const int error = shm_open_handle(name, flags, mode, object, size);
		if (error != 0)
			return error;
		const int descriptor_flags = (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0;
		const int status_flags = (flags & (O_ACCMODE | O_NONBLOCK | O_APPEND));
		const int new_fd = allocate_fd_with_kind(
		    object, status_flags, descriptor_flags, descriptor_kind::memory
		);
		if (new_fd < 0) {
			_na_handle_close(object);
			return EMFILE;
		}
		*fd = new_fd;
		return 0;
	}
	if (strncmp(path, "/dev/fd/", 8) == 0) {
		handled = true;
		const char *cursor = path + 8;
		if (*cursor == 0)
			return ENOENT;
		unsigned long number = 0;
		for (; *cursor != 0; cursor++) {
			if (*cursor < '0' || *cursor > '9')
				return ENOENT;
			number = number * 10 + static_cast<unsigned long>(*cursor - '0');
			if (number >= static_cast<unsigned long>(max_fds))
				return ENOENT;
		}
		const int duplicate = duplicate_fd(
		    static_cast<int>(number), -1, (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0
		);
		if (duplicate < 0)
			return -duplicate;
		*fd = duplicate;
		return 0;
	}
	return 0;
}

static int fifo_resolve_path(const char *path, char *out, size_t capacity) {
	if (path == nullptr || out == nullptr || capacity == 0)
		return EFAULT;
	if (path[0] == '/') {
		if (strlen(path) >= capacity)
			return ENAMETOOLONG;
		strcpy(out, path);
		return 0;
	}
	na_handle_t cwd = current_directory();
	if (cwd == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Directory::path_request request{};
	call_result result;
	int error = encoded_native_call(
	    cwd,
	    NA_METHOD_DIRECTORY_PATH,
	    request,
	    naos::system::Directory::encode_path_request,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Directory::path_response response{};
	if (!naos::system::Directory::decode_path_response(
	        result.bytes, result.byte_count, response
	    )) {
		destroy_result(result);
		return EIO;
	}
	const size_t base_len = response.path.size;
	const size_t tail_len = strlen(path);
	const bool root = base_len == 1 && response.path.data[0] == '/';
	const size_t total = base_len + (root ? 0 : 1) + tail_len + 1;
	if (total > capacity) {
		destroy_result(result);
		return ENAMETOOLONG;
	}
	memcpy(out, response.path.data, base_len);
	if (!root) {
		out[base_len] = '/';
		memcpy(out + base_len + 1, path, tail_len);
		out[base_len + 1 + tail_len] = 0;
	} else {
		memcpy(out + base_len, path, tail_len);
		out[base_len + tail_len] = 0;
	}
	destroy_result(result);
	return 0;
}

static int fifo_get_stat(const char *path, uint32_t &mode, uint32_t &flags) {
	char resolved[4096];
	const int resolve_error = fifo_resolve_path(path, resolved, sizeof(resolved));
	if (resolve_error != 0)
		return resolve_error;
	na_handle_t manager = NA_HANDLE_INVALID;
	const int connect_error = connect_named_service(
	    "naos://system/fifo",
	    &naos::system::FifoManager::protocol_uuid,
	    naos::system::FifoManager::revision,
	    naos::system::FifoManager::features,
	    manager
	);
	if (connect_error != 0)
		return connect_error;
	naos::system::FifoManager::stat_request request{};
	const size_t length = strlen(resolved);
	if (length > 256) {
		_na_handle_close(manager);
		return ENAMETOOLONG;
	}
	request.name = {reinterpret_cast<const uint8_t *>(resolved), static_cast<uint32_t>(length)};
	call_result result;
	const int error = encoded_native_call(
	    manager,
	    NA_METHOD_FIFO_MANAGER_STAT,
	    request,
	    naos::system::FifoManager::encode_stat_request,
	    result
	);
	(void)_na_handle_close(manager);
	if (error != 0)
		return error;
	naos::system::FifoManager::stat_response response{};
	const bool decoded = naos::system::FifoManager::decode_stat_response(
	    result.bytes, result.byte_count, response
	);
	destroy_result(result);
	if (!decoded)
		return EIO;
	mode = response.mode;
	flags = response.flags;
	return 0;
}

int fifo_stat_path(const char *path, struct stat *st, bool &handled) {
	handled = false;
	uint32_t mode = 0;
	uint32_t flags = 0;
	const int error = fifo_get_stat(path, mode, flags);
	if (error == ENOENT || error == EFAULT || error == EBADF)
		return 0;
	if (error != 0)
		return 0;
	handled = true;
	*st = {};
	st->st_mode = S_IFIFO | (mode & 0777);
	st->st_nlink = 1;
	st->st_blksize = 4096;
	(void)flags;
	return 0;
}

int fifo_open_special(const char *path, int flags, int *fd, bool &handled) {
	handled = false;
	if (path == nullptr || fd == nullptr)
		return EFAULT;
	char resolved[4096];
	int error = fifo_resolve_path(path, resolved, sizeof(resolved));
	if (error != 0)
		return error;
	uint32_t mode = 0;
	uint32_t fifo_flags = 0;
	error = fifo_get_stat(resolved, mode, fifo_flags);
	if (error != 0)
		return error;
	handled = true;
	(void)mode;
	(void)fifo_flags;
	na_handle_t manager = NA_HANDLE_INVALID;
	error = connect_named_service(
	    "naos://system/fifo",
	    &naos::system::FifoManager::protocol_uuid,
	    naos::system::FifoManager::revision,
	    naos::system::FifoManager::features,
	    manager
	);
	if (error != 0)
		return error;
	naos::system::FifoManager::open_request request{};
	const size_t length = strlen(resolved);
	if (length > 256) {
		_na_handle_close(manager);
		return ENAMETOOLONG;
	}
	request.name = {reinterpret_cast<const uint8_t *>(resolved), static_cast<uint32_t>(length)};
	uint32_t protocol_flags = 0;
	const int access = flags & O_ACCMODE;
	if (access == O_RDONLY)
		protocol_flags |= 1;
	else if (access == O_WRONLY)
		protocol_flags |= 2;
	else
		protocol_flags |= 3;
	if ((flags & O_NONBLOCK) != 0)
		protocol_flags |= 4;
	request.flags = protocol_flags;
	call_result result;
	error = encoded_native_call(
	    manager,
	    NA_METHOD_FIFO_MANAGER_OPEN,
	    request,
	    naos::system::FifoManager::encode_open_request,
	    result
	);
	(void)_na_handle_close(manager);
	if (error != 0)
		return error;
	naos::system::FifoManager::open_response response{};
	if (!naos::system::FifoManager::decode_open_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.endpoint.value >= result.resource_count
	    || response.write_end.value >= result.resource_count) {
		destroy_result(result);
		return EIO;
	}
	const na_handle_t primary = result.resources[response.endpoint.value];
	result.resources[response.endpoint.value] = NA_HANDLE_INVALID;
	const na_handle_t secondary = result.resources[response.write_end.value];
	result.resources[response.write_end.value] = NA_HANDLE_INVALID;
	destroy_result(result);
	const int descriptor_flags = (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0;
	const int status_flags = flags & (O_ACCMODE | O_NONBLOCK);
	na_handle_t handle = primary;
	na_handle_t write_handle = NA_HANDLE_INVALID;
	if (access == O_RDWR)
		write_handle = secondary;
	else
		(void)_na_handle_close(secondary);
	const int new_fd = allocate_fd_with_kind(
	    handle,
	    status_flags,
	    descriptor_flags,
	    descriptor_kind::stream,
	    0,
	    write_handle,
	    true
	);
	if (new_fd < 0) {
		_na_handle_close(handle);
		if (write_handle != NA_HANDLE_INVALID)
			_na_handle_close(write_handle);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int fifo_mkfifo_path(int dirfd, const char *path, mode_t mode) {
	if (dirfd != AT_FDCWD)
		return ENOTSUP;
	char resolved[4096];
	const int resolve_error = fifo_resolve_path(path, resolved, sizeof(resolved));
	if (resolve_error != 0)
		return resolve_error;
	na_handle_t manager = NA_HANDLE_INVALID;
	int error = connect_named_service(
	    "naos://system/fifo",
	    &naos::system::FifoManager::protocol_uuid,
	    naos::system::FifoManager::revision,
	    naos::system::FifoManager::features,
	    manager
	);
	if (error != 0)
		return error;
	naos::system::FifoManager::mkfifo_request request{};
	const size_t length = strlen(resolved);
	if (length > 256) {
		_na_handle_close(manager);
		return ENAMETOOLONG;
	}
	request.name = {reinterpret_cast<const uint8_t *>(resolved), static_cast<uint32_t>(length)};
	request.mode = static_cast<uint32_t>(mode);
	call_result result;
	error = encoded_native_call(
	    manager,
	    NA_METHOD_FIFO_MANAGER_MKFIFO,
	    request,
	    naos::system::FifoManager::encode_mkfifo_request,
	    result
	);
	(void)_na_handle_close(manager);
	destroy_result(result);
	return error;
}

int fifo_unlink_path(int dirfd, const char *path, bool &handled) {
	handled = false;
	if (dirfd != AT_FDCWD)
		return 0;
	char resolved[4096];
	const int resolve_error = fifo_resolve_path(path, resolved, sizeof(resolved));
	if (resolve_error != 0)
		return 0;
	uint32_t mode = 0;
	uint32_t flags = 0;
	if (fifo_get_stat(resolved, mode, flags) != 0)
		return 0;
	na_handle_t manager = NA_HANDLE_INVALID;
	int error = connect_named_service(
	    "naos://system/fifo",
	    &naos::system::FifoManager::protocol_uuid,
	    naos::system::FifoManager::revision,
	    naos::system::FifoManager::features,
	    manager
	);
	if (error != 0)
		return 0;
	naos::system::FifoManager::unlink_request request{};
	const size_t length = strlen(resolved);
	if (length > 256) {
		_na_handle_close(manager);
		return ENAMETOOLONG;
	}
	request.name = {reinterpret_cast<const uint8_t *>(resolved), static_cast<uint32_t>(length)};
	call_result result;
	error = encoded_native_call(
	    manager,
	    NA_METHOD_FIFO_MANAGER_UNLINK,
	    request,
	    naos::system::FifoManager::encode_unlink_request,
	    result
	);
	(void)_na_handle_close(manager);
	destroy_result(result);
	handled = true;
	return error;
}

int file_flock_call(na_handle_t handle, uint32_t operation, uint32_t flags) {
	naos::system::File::flock_request request{};
	request.operation = operation;
	request.flags = flags;
	call_result result;
	const int error = encoded_native_call(
	    handle,
	    NA_METHOD_FILE_FLOCK,
	    request,
	    naos::system::File::encode_flock_request,
	    result
	);
	destroy_result(result);
	return error;
}

na_handle_t directory_for_fd(int dirfd) {
	if (dirfd == AT_FDCWD)
		return current_directory();
	const auto handle = handle_for_fd(dirfd);
	if (handle == NA_HANDLE_INVALID)
		return NA_HANDLE_INVALID;
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(handle, &info) != NA_STATUS_OK || info.scope != NA_SCOPE_DIRECTORY)
		return NA_HANDLE_INVALID;
	return handle;
}

int open_directory_handle(
    na_handle_t directory, const char *path, uint64_t extra_flags, na_handle_t &handle
) {
	handle = NA_HANDLE_INVALID;
	if (directory == NA_HANDLE_INVALID || path == nullptr)
		return path == nullptr ? EFAULT : EBADF;
	const size_t path_length = strlen(path);
	if (path_length >= 4095)
		return ENAMETOOLONG;
	naos::system::Directory::open_request request{};
	request.mode = 1;
	request.flags = 16 | extra_flags;
	request.path = {
	    reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(path_length + 1)
	};
	call_result result;
	const int error = encoded_native_call(
	    directory,
	    NA_METHOD_DIRECTORY_OPEN,
	    request,
	    naos::system::Directory::encode_open_request,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Directory::open_response response{};
	if (!naos::system::Directory::decode_open_response(result.bytes, result.byte_count, response)
	    || response.object.value != 0 || result.resource_count != 1) {
		for (uint64_t i = 0; i < result.resource_count; i++)
			_na_handle_close(result.resources[i]);
		destroy_result(result);
		return EIO;
	}
	handle = result.resources[0];
	result.resources[0] = NA_HANDLE_INVALID;
	destroy_result(result);
	return 0;
}

int ttyd_open_current_controlling(int flags, int *fd) {
	na_handle_t process = NA_HANDLE_INVALID;
	const auto process_status = _na_process_handle_open(0, &process);
	if (process_status != 0)
		return naos_syscall_error(process_status);
	naos::system::Process::get_controlling_terminal_request request{};
	call_result result{};
	const int error = encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_GET_CONTROLLING_TERMINAL,
	    request,
	    naos::system::Process::encode_get_controlling_terminal_request,
	    result
	);
	(void)_na_handle_close(process);
	if (error != 0)
		return error;
	naos::system::Process::get_controlling_terminal_response response{};
	if (!naos::system::Process::decode_get_controlling_terminal_response(
	        result.bytes, result.byte_count, response
	    )
	    || result.resource_count != 0) {
		destroy_result(result);
		return EIO;
	}
	na_terminal_locator_t locator{};
	locator.terminal_id = response.terminal_id;
	locator.generation = response.generation;
	for (std::size_t i = 0; i < sizeof(locator.token); i++)
		locator.token[i] = response.token[i];
	destroy_result(result);
	return ttyd_open_controlling(locator, flags, fd);
}

int open_path_at(na_handle_t directory, const char *path, int flags, mode_t mode, int *fd) {
	if (path == nullptr)
		return EFAULT;
	const size_t path_length = strlen(path);
	if (path_length >= 4095)
		return ENAMETOOLONG;

	if (strcmp(path, "/dev/ptmx") == 0)
		return ttyd_create_pty(flags, fd);
	if (strcmp(path, "/dev/console") == 0 || strcmp(path, "/dev/tty0") == 0)
		return ttyd_open_console(flags, fd);
	if (strcmp(path, "/dev/tty") == 0) {
		return ttyd_open_current_controlling(flags, fd);
	}
	if (strncmp(path, "/dev/pts/", 9) == 0) {
		const char *cursor = path + 9;
		if (*cursor == 0)
			return ENOENT;
		std::uint32_t number = 0;
		for (; *cursor != 0; cursor++) {
			if (*cursor < '0' || *cursor > '9')
				return ENOENT;
			const auto digit = static_cast<std::uint32_t>(*cursor - '0');
			if (number > (UINT32_MAX - digit) / 10)
				return ENOENT;
			number = number * 10 + digit;
			if (number == 0)
				return ENOENT;
		}
		return ttyd_open_pty_slave(number, flags, fd);
	}
	{
		bool handled = false;
		const int special = virtual_path_open(path, flags, mode, fd, handled);
		if (handled)
			return special;
	}

	// fifod owns named FIFOs independently of the VFS tree. Check it before
	// a mutating open so O_CREAT never creates a regular file over a FIFO.
	{
		uint32_t fifo_mode = 0;
		uint32_t fifo_flags = 0;
		if (fifo_get_stat(path, fifo_mode, fifo_flags) == 0) {
			bool handled = false;
			const int fifo_error = fifo_open_special(path, flags, fd, handled);
			if (handled)
				return fifo_error;
		}
	}

	// Open the parent directory before a mutating open. For a mounted
	// filesystem this obtains its native Directory endpoint, so namespace
	// mutation callbacks can run while the caller waits for the operation.
	if ((flags & (O_CREAT | O_TRUNC)) != 0 && path_length != 0 && path[path_length - 1] != '/') {
		const char *slash = strrchr(path, '/');
		if (slash != nullptr) {
			char parent[4096];
			const size_t parent_length = slash == path ? 1 : static_cast<size_t>(slash - path);
			memcpy(parent, path, parent_length);
			parent[parent_length] = 0;
			int parent_fd = -1;
			const int parent_error =
			    open_path_at(directory, parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, &parent_fd);
			if (parent_error != 0)
				return parent_error;
			const int open_error =
			    open_path_at(handle_for_fd(parent_fd), slash + 1, flags, mode, fd);
			const int close_error = close_fd(parent_fd);
			if (open_error == 0 && close_error != 0)
				close_fd(*fd);
			return open_error != 0 ? open_error : close_error;
		}
	}

	uint64_t open_mode = 0;
	switch (flags & O_ACCMODE) {
		case O_WRONLY:
			open_mode = 2;
			break;
		case O_RDWR:
			open_mode = 1 | 2;
			break;
		default:
			open_mode = 1;
			break;
	}
	uint64_t attributes = 0;
	if ((flags & O_DIRECTORY) != 0)
		attributes |= 16;
	else if (
	    (flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC | O_APPEND | O_EXCL)) != 0
	)
		attributes |= 32;
	if (flags & O_CREAT)
		attributes |= 1;
	if (flags & O_TRUNC)
		attributes |= 256;
	if (flags & O_APPEND)
		open_mode |= 8;
	if (flags & O_NONBLOCK)
		open_mode |= 16;
	if (flags & O_EXCL)
		open_mode |= 128;
	if (flags & O_APPEND)
		attributes |= 2048;
	if (flags & O_EXCL)
		attributes |= 4096;
	(void)mode;
	naos::system::Directory::open_request request{};
	request.mode = open_mode;
	request.flags = attributes;
	request.path = {
	    reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(path_length + 1)
	};

	call_result result;
	const int error = encoded_native_call(
	    directory,
	    NA_METHOD_DIRECTORY_OPEN,
	    request,
	    naos::system::Directory::encode_open_request,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Directory::open_response response{};
	if (!naos::system::Directory::decode_open_response(result.bytes, result.byte_count, response)
	    || response.object.value != 0 || result.resource_count != 1) {
		for (uint64_t i = 0; i < result.resource_count; i++)
			_na_handle_close(result.resources[i]);
		destroy_result(result);
		return EIO;
	}
	const auto handle = result.resources[0];
	result.resources[0] = NA_HANDLE_INVALID;
	destroy_result(result);
	const int new_fd = allocate_fd(handle, flags, (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0);
	if (new_fd < 0) {
		_na_handle_close(handle);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int open_path(const char *path, int flags, mode_t mode, int *fd) {
	return open_path_at(current_directory(), path, flags, mode, fd);
}

uint64_t count_startup_vector(char *const vector[]) {
	if (vector == nullptr)
		return 0;
	uint64_t count = 0;
	while (vector[count] != nullptr && count < 4096)
		count++;
	return count;
}

int start_process_capability(na_handle_t process) {
	if (process == NA_HANDLE_INVALID)
		return EINVAL;
	naos::system::Process::start_request request{};
	call_result result{};
	const int error = encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_START,
	    request,
	    naos::system::Process::encode_start_request,
	    result
	);
	if (error != 0)
		return error;
	if (result.byte_count != 0 || result.resource_count != 0) {
		destroy_result(result);
		return EIO;
	}
	destroy_result(result);
	return 0;
}

int loader_snapshot_path(
    const char *path, na_handle_t &image, naos_loader_source_identity_t &identity
) {
	if (const int bootstrap_error = ensure_bootstrap(); bootstrap_error)
		return bootstrap_error;
	if (path == nullptr)
		return EFAULT;
	identity = {};
	if (strchr(path, '/') == nullptr) {
		constexpr char prefix[] = "naos://service/boot/module/";
		constexpr size_t prefix_size = sizeof(prefix) - 1;
		constexpr size_t max_token_size = 15;
		// A bare SONAME may resolve to a boot-published system module.
		auto token_size = strnlen(path, NAOS_LOADER_MAX_NAME + 1);
		if (token_size == 0 || token_size > NAOS_LOADER_MAX_NAME)
			return EINVAL;
		if (token_size > 3 && memcmp(path + token_size - 3, ".so", 3) == 0)
			token_size -= 3;
		if (token_size == 0 || token_size > max_token_size)
			return ENOENT;
		char uri[prefix_size + max_token_size + 1];
		memcpy(uri, prefix, prefix_size);
		memcpy(uri + prefix_size, path, token_size);
		uri[prefix_size + token_size] = '\0';
		return naos_service_resolve(uri, &image);
	}
	int fd = -1;
	const int opened = open_path(path, O_RDONLY, 0, &fd);
	if (opened)
		return opened;
	const auto file = handle_for_fd(fd);
	naos_loader_source_identity_t source{};
	const int status = snapshot_file(file, image, &source);
	(void)close_fd(fd);
	if (status == 0)
		identity = source;
	return status;
}

int native_spawn_stdio_internal(
    pid_t *pid,
    const char *path,
    char *const argv[],
    char *const envp[],
    int stdin_fd,
    int stdout_fd,
    int stderr_fd,
    uint64_t service_rights,
    na_handle_t *deferred_process
) {
	if (deferred_process != nullptr)
		*deferred_process = NA_HANDLE_INVALID;
	if (pid == nullptr || path == nullptr) {
		return EFAULT;
	}
	const int bootstrap_error = ensure_bootstrap();
	if (bootstrap_error != 0) {
		return bootstrap_error;
	}

	int executable_fd = -1;
	int error = open_path(path, O_RDONLY, 0, &executable_fd);
	if (error != 0) {
		return error;
	}
	const auto source = handle_for_fd(executable_fd);
	na_handle_t executable = NA_HANDLE_INVALID;
	auto close_executable = [&] {
		if (executable_fd < 0)
			return 0;
		const int status = close_fd(executable_fd);
		executable_fd = -1;
		return status;
	};
	// The executable is an immutable snapshot; the kernel receives no path or pager.
	const int materialize_error = snapshot_file(source, executable);
	if (materialize_error != 0) {
		const int close_error = close_executable();
		if (close_error != 0)
			return close_error;
		return materialize_error;
	}

	const na_handle_t stdio_handles[3] = {
	    handle_for_fd(stdin_fd),
	    handle_for_fd(stdout_fd),
	    handle_for_fd(stderr_fd),
	};
	if (stdio_handles[0] == NA_HANDLE_INVALID || stdio_handles[1] == NA_HANDLE_INVALID
	    || stdio_handles[2] == NA_HANDLE_INVALID) {
		close_executable();
		_na_handle_close(executable);
		return EBADF;
	}
	na_handle_t stdio_duplicates[3] = {NA_HANDLE_INVALID, NA_HANDLE_INVALID, NA_HANDLE_INVALID};
	uint32_t stdio_resource_indices[3] = {};
	uint32_t stdio_resource_count = NA_BOOTSTRAP_RESOURCE_STDIN;
	bool stdio_terminal[3] = {};
	bool stdio_master[3] = {};
	for (uint32_t i = 0; i < 3; i++) {
		stdio_terminal[i] = terminal_handle_scope(stdio_handles[i], stdio_master[i]);
		bool shared_terminal_binding = false;
		for (uint32_t previous = 0; previous < i; previous++) {
			if (stdio_terminal[i] && stdio_terminal[previous]
			    && stdio_handles[i] == stdio_handles[previous]) {
				stdio_resource_indices[i] = stdio_resource_indices[previous];
				shared_terminal_binding = true;
				break;
			}
		}
		if (shared_terminal_binding)
			continue;
		const int duplicate_error =
		    stdio_terminal[i]
		        ? terminal_clone_binding(
		              stdio_handles[i], stdio_master[i], stdio_duplicates[i], true
		          )
		        : status_errno(_na_handle_duplicate(stdio_handles[i], 0, &stdio_duplicates[i]));
		if (duplicate_error != 0) {
			for (uint32_t j = 0; j < i; j++) {
				if (stdio_duplicates[j] != NA_HANDLE_INVALID)
					_na_handle_close(stdio_duplicates[j]);
			}
			_na_handle_close(executable);
			close_executable();
			return duplicate_error;
		}
		stdio_resource_indices[i] = stdio_resource_count++;
	}
	auto close_stdio_duplicates = [&] {
		for (uint32_t i = 0; i < 3; i++) {
			if (stdio_duplicates[i] != NA_HANDLE_INVALID)
				_na_handle_close(stdio_duplicates[i]);
		}
	};

	na_handle_t parent_endpoint = NA_HANDLE_INVALID;
	na_handle_t child_endpoint = NA_HANDLE_INVALID;
	uint64_t status = _na_channel_create(nullptr, &parent_endpoint, &child_endpoint);
	if (status != NA_STATUS_OK) {
		close_stdio_duplicates();
		_na_handle_close(executable);
		close_executable();
		return status_errno(status);
	}

	na_handle_t process = NA_HANDLE_INVALID;
	uint64_t native_pid = 0;
	na_process_spawn_frame_t spawn{};
	spawn.struct_size = sizeof(spawn);
	// Every native spawn is a two-phase transaction.  Starting a child before
	// its bootstrap message is queued lets it race into std initialization and
	// makes service startup depend on scheduler timing.  The caller-visible
	// deferred variant only controls whether the Process capability is returned;
	// it must not change the kernel handoff ordering.
	spawn.flags = NA_PROCESS_SPAWN_DEFERRED_START;
	spawn.executable = executable;
	spawn.bootstrap_endpoint = child_endpoint;
	spawn.path = reinterpret_cast<uint64_t>(path);
	spawn.argv = reinterpret_cast<uint64_t>(argv);
	spawn.envp = reinterpret_cast<uint64_t>(envp);
	spawn.process = reinterpret_cast<uint64_t>(&process);
	spawn.pid = reinterpret_cast<uint64_t>(&native_pid);
	const int64_t spawn_status = _na_process_spawn(&spawn);
	if (spawn_status != 0) {
		close_stdio_duplicates();
		_na_handle_close(executable);
		close_executable();
		_na_handle_close(child_endpoint);
		_na_handle_close(parent_endpoint);
		return naos_syscall_error(spawn_status);
	}
	(void)close_executable();

	// The registry capability is an independent bootstrap decision. Every
	// child receives a restricted view; a terminal service manager receives
	// only the system-namespace mutation right, never generic admin access.
	na_handle_t service_for_child = NA_HANDLE_INVALID;
	na_handle_t attenuated_service_source = NA_HANDLE_INVALID;
	if (_na_handle_duplicate(service_directory, 0, &attenuated_service_source) != NA_STATUS_OK) {
		_na_handle_close(parent_endpoint);
		(void)start_process_capability(process);
		_na_handle_close(process);
		_na_handle_close(executable);
		close_executable();
		close_stdio_duplicates();
		return EACCES;
	}
	na_handle_restriction_t restriction{};
	restriction.struct_size = sizeof(restriction);
	restriction.flags = NA_RESTRICTION_PROTOCOL_RIGHTS;
	restriction.protocol_rights = NA_PROTOCOL_RIGHT_INVOKE | service_rights;
	if (_na_handle_restrict(attenuated_service_source, &restriction, &service_for_child)
	    != NA_STATUS_OK) {
		_na_handle_close(attenuated_service_source);
		_na_handle_close(parent_endpoint);
		(void)start_process_capability(process);
		_na_handle_close(process);
		_na_handle_close(executable);
		close_executable();
		close_stdio_duplicates();
		return EACCES;
	}
	// Root/cwd for the child (PRD §5.2/§5.3 item 4): prefer fresh unique
	// endpoints obtained via Directory.clone_binding, transferred with MOVE
	// disposition. Transitional fallback: the peer lacks revision 2 (Phase-3
	// kernel VFS adapter), so send DUPLICATE copies of our own handles as
	// before; Phase 4 removes this fallback branch.
	na_handle_t child_root = NA_HANDLE_INVALID;
	na_handle_t child_current = NA_HANDLE_INVALID;
	bool move_directories = false;
	const bool has_directory_revision2 = directory_supports_revision2();
	if (has_directory_revision2) {
		const int root_clone_error = clone_directory_binding(root_directory(), child_root);
		const int current_clone_error =
		    root_clone_error == 0 ? clone_directory_binding(current_directory(), child_current) : 0;
		if (root_clone_error == 0 && current_clone_error == 0) {
			move_directories = true;
		} else {
			if (child_root != NA_HANDLE_INVALID)
				_na_handle_close(child_root);
			if (child_current != NA_HANDLE_INVALID)
				_na_handle_close(child_current);
			child_root = NA_HANDLE_INVALID;
			child_current = NA_HANDLE_INVALID;
		}
	}
	na_bootstrap_message_t message{};
	message.struct_size = sizeof(message);
	message.version = NA_BOOTSTRAP_MESSAGE_VERSION;
	message.resource_count = stdio_resource_count;
	message.root_directory = NA_BOOTSTRAP_RESOURCE_ROOT_DIRECTORY;
	message.current_directory = NA_BOOTSTRAP_RESOURCE_CURRENT_DIRECTORY;
	message.service_directory = NA_BOOTSTRAP_RESOURCE_SERVICE_DIRECTORY;
	message.stdin_stream = stdio_resource_indices[0];
	message.stdout_stream = stdio_resource_indices[1];
	message.stderr_stream = stdio_resource_indices[2];
	message.argc = count_startup_vector(argv);
	message.envc = count_startup_vector(envp);
	auto close_cloned_directories = [&]() {
		if (move_directories) {
			// Best effort: after a failed channel send the kernel may have
			// restored or discarded the moved handles; closing an already
			// consumed handle is a harmless no-op.
			_na_handle_close(child_root);
			_na_handle_close(child_current);
		}
	};
	na_resource_disposition_t dispositions[NA_BOOTSTRAP_RESOURCE_COUNT]{};
	na_handle_t resources[NA_BOOTSTRAP_RESOURCE_COUNT] = {
	    move_directories ? child_root : root_directory(),
	    move_directories ? child_current : current_directory(),
	    service_for_child,
	};
	for (uint32_t i = 0; i < 3; i++) {
		if (stdio_duplicates[i] != NA_HANDLE_INVALID)
			resources[stdio_resource_indices[i]] = stdio_duplicates[i];
	}
	for (uint32_t i = 0; i < message.resource_count; i++) {
		dispositions[i].handle = resources[i];
		dispositions[i].operation =
		    i < NA_BOOTSTRAP_RESOURCE_STDIN
		        ? (move_directories ? NA_RESOURCE_MOVE : NA_RESOURCE_DUPLICATE)
		        : NA_RESOURCE_MOVE;
	}
	na_channel_send_frame send{};
	send.struct_size = sizeof(send);
	send.bytes = reinterpret_cast<uint64_t>(&message);
	send.byte_count = sizeof(message);
	send.resources = reinterpret_cast<uint64_t>(dispositions);
	send.resource_count = message.resource_count;
	status = _na_channel_send(parent_endpoint, &send);
	_na_handle_close(parent_endpoint);
	if (service_for_child != NA_HANDLE_INVALID)
		_na_handle_close(service_for_child);
	if (attenuated_service_source != NA_HANDLE_INVALID)
		_na_handle_close(attenuated_service_source);
	if (status != NA_STATUS_OK) {
		close_cloned_directories();
		close_stdio_duplicates();
		(void)start_process_capability(process);
		close_executable();
		_na_handle_close(process);
		return status_errno(status);
	}
	if (deferred_process != nullptr) {
		*deferred_process = process;
	} else {
		const int start_error = start_process_capability(process);
		_na_handle_close(process);
		if (start_error != 0) {
			return start_error;
		}
	}
	*pid = static_cast<pid_t>(native_pid);
	// The pager is the original executable fd capability. It was retained by
	// the kernel's MemoryObject and the process-side fd is closed above after
	// the spawn handoff.
	return 0;
}

extern "C" int naos_native_spawn_stdio(
    pid_t *pid,
    const char *path,
    char *const argv[],
    char *const envp[],
    int stdin_fd,
    int stdout_fd,
    int stderr_fd
) {
	return native_spawn_stdio_internal(
	    pid, path, argv, envp, stdin_fd, stdout_fd, stderr_fd, 0, nullptr
	);
}

extern "C" int naos_native_spawn_stdio_deferred(
    pid_t *pid,
    na_handle_t *process,
    const char *path,
    char *const argv[],
    char *const envp[],
    int stdin_fd,
    int stdout_fd,
    int stderr_fd
) {
	return native_spawn_stdio_internal(
	    pid, path, argv, envp, stdin_fd, stdout_fd, stderr_fd, 0, process
	);
}

extern "C" int naos_native_start_process(na_handle_t process) {
	return start_process_capability(process);
}

extern "C" int naos_native_spawn_stdio_with_service_manager(
    pid_t *pid, const char *path, char *const argv[], char *const envp[]
) {
	return native_spawn_stdio_internal(
	    pid,
	    path,
	    argv,
	    envp,
	    STDIN,
	    STDOUT,
	    STDERR,
	    NA_SERVICE_DIRECTORY_RIGHT_SYSTEM_MANAGER,
	    nullptr
	);
}

extern "C" int
naos_native_spawn(pid_t *pid, const char *path, char *const argv[], char *const envp[]) {
	return naos_native_spawn_stdio(pid, path, argv, envp, STDIN, STDOUT, STDERR);
}

int directory_value_call(
    na_handle_t directory, uint64_t method, uint64_t value, const char *path, call_result &result
) {
	if (directory == NA_HANDLE_INVALID || path == nullptr)
		return path == nullptr ? EFAULT : EBADF;
	const size_t length = strlen(path);
	if (length >= 4095)
		return ENAMETOOLONG;
	if (method == NA_METHOD_DIRECTORY_ACCESS) {
		naos::system::Directory::access_request request{};
		request.mode = value;
		request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length + 1)};
		return encoded_native_call(
		    directory, method, request, naos::system::Directory::encode_access_request, result
		);
	}
	naos::system::Directory::create_request request{};
	request.mode = value;
	request.flags = 1;
	request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length + 1)};
	return encoded_native_call(
	    directory, method, request, naos::system::Directory::encode_create_request, result
	);
}

int directory_pair_call(
    na_handle_t directory,
    uint64_t method,
    const char *first,
    const char *second,
    call_result &result
) {
	if (directory == NA_HANDLE_INVALID || first == nullptr || second == nullptr)
		return first == nullptr || second == nullptr ? EFAULT : EBADF;
	const size_t first_length = strlen(first);
	const size_t second_length = strlen(second);
	if (first_length >= 4095 || second_length >= 4095
	    || first_length + second_length + 16 > NA_CHANNEL_MAX_MESSAGE_BYTES)
		return ENAMETOOLONG;
	if (method == NA_METHOD_DIRECTORY_RENAME) {
		naos::system::Directory::rename_request request{};
		request.first_size = first_length;
		request.second_size = second_length;
		request.first = {
		    reinterpret_cast<const uint8_t *>(first), static_cast<uint32_t>(first_length)
		};
		request.second = {
		    reinterpret_cast<const uint8_t *>(second), static_cast<uint32_t>(second_length)
		};
		return encoded_native_call(
		    directory, method, request, naos::system::Directory::encode_rename_request, result
		);
	}
	if (method == NA_METHOD_DIRECTORY_LINK) {
		naos::system::Directory::link_request request{};
		request.first_size = first_length;
		request.second_size = second_length;
		request.first = {
		    reinterpret_cast<const uint8_t *>(first), static_cast<uint32_t>(first_length)
		};
		request.second = {
		    reinterpret_cast<const uint8_t *>(second), static_cast<uint32_t>(second_length)
		};
		return encoded_native_call(
		    directory, method, request, naos::system::Directory::encode_link_request, result
		);
	}
	naos::system::Directory::symlink_request request{};
	request.first_size = first_length;
	request.second_size = second_length;
	request.first = {reinterpret_cast<const uint8_t *>(first), static_cast<uint32_t>(first_length)};
	request.second = {
	    reinterpret_cast<const uint8_t *>(second), static_cast<uint32_t>(second_length)
	};
	return encoded_native_call(
	    directory, method, request, naos::system::Directory::encode_symlink_request, result
	);
}

// Directory revision 2 (PRD §5.3 item 6): atomic rename/link across two
// dirfds. The new_parent endpoint is transferred with MOVE disposition per
// the PRD disposition rules: clone_binding produces a temporary copy of the
// target directory, the clone is MOVE'd into the request, and the caller's
// original handle is kept throughout. The extra clone RPC per call is an
// intentionally accepted v1 cost.
int directory_pair_at_call(
    na_handle_t old_directory,
    na_handle_t new_directory,
    uint64_t method,
    const char *first,
    const char *second,
    uint64_t flags,
    call_result &result
) {
	if (old_directory == NA_HANDLE_INVALID || new_directory == NA_HANDLE_INVALID || first == nullptr
	    || second == nullptr)
		return first == nullptr || second == nullptr ? EFAULT : EBADF;
	const size_t first_length = strlen(first);
	const size_t second_length = strlen(second);
	if (first_length >= 4095 || second_length >= 4095)
		return ENAMETOOLONG;

	na_handle_t new_parent = NA_HANDLE_INVALID;
	const int clone_error = clone_directory_binding(new_directory, new_parent);
	if (clone_error != 0)
		return clone_error;

	na_resource_disposition_t disposition{};
	disposition.handle = new_parent;
	disposition.operation = NA_RESOURCE_MOVE;
	int error;
	if (method == NA_METHOD_DIRECTORY_RENAME_AT) {
		naos::system::Directory::rename_at_request request{};
		request.flags = flags;
		request.new_parent.value = 0;
		request.first_size = first_length;
		request.second_size = second_length;
		request.first = {
		    reinterpret_cast<const uint8_t *>(first), static_cast<uint32_t>(first_length)
		};
		request.second = {
		    reinterpret_cast<const uint8_t *>(second), static_cast<uint32_t>(second_length)
		};
		error = encoded_native_call_with_resources(
		    old_directory,
		    method,
		    request,
		    naos::system::Directory::encode_rename_at_request,
		    &disposition,
		    1,
		    result
		);
	} else if (method == NA_METHOD_DIRECTORY_LINK_AT) {
		naos::system::Directory::link_at_request request{};
		request.flags = flags;
		request.new_parent.value = 0;
		request.first_size = first_length;
		request.second_size = second_length;
		request.first = {
		    reinterpret_cast<const uint8_t *>(first), static_cast<uint32_t>(first_length)
		};
		request.second = {
		    reinterpret_cast<const uint8_t *>(second), static_cast<uint32_t>(second_length)
		};
		error = encoded_native_call_with_resources(
		    old_directory,
		    method,
		    request,
		    naos::system::Directory::encode_link_at_request,
		    &disposition,
		    1,
		    result
		);
	} else {
		error = EINVAL;
	}
	if (error != 0) {
		// Best effort: on failure the kernel has either restored or discarded
		// the moved clone; closing an already consumed handle is a no-op.
		_na_handle_close(new_parent);
	}
	return error;
}

int directory_readlink_call(na_handle_t directory, const char *path, call_result &result) {
	if (directory == NA_HANDLE_INVALID || path == nullptr)
		return path == nullptr ? EFAULT : EBADF;
	const size_t length = strlen(path);
	if (length == 0 || length >= 4095)
		return ENAMETOOLONG;
	naos::system::Directory::readlink_request request{};
	request.size = length;
	request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length)};
	return encoded_native_call(
	    directory,
	    NA_METHOD_DIRECTORY_READLINK,
	    request,
	    naos::system::Directory::encode_readlink_request,
	    result
	);
}

int set_file_flags(na_handle_t file, int flags) {
	naos::system::File::set_flags_request request{};
	uint64_t wire_flags = 0;
	if ((flags & O_NONBLOCK) != 0)
		wire_flags |= NA_IO_FLAG_NONBLOCK;
	if ((flags & O_APPEND) != 0)
		wire_flags |= NA_IO_FLAG_APPEND;
	request.flags = wire_flags;
	call_result result;
	const int error = encoded_native_call(
	    file,
	    NA_METHOD_FILE_SET_FLAGS,
	    request,
	    naos::system::File::encode_set_flags_request,
	    result
	);
	destroy_result(result);
	return error;
}

int file_value_call(
    na_handle_t file,
    uint64_t method,
    uint64_t first,
    uint64_t second,
    bool two_values,
    bool empty_request = false
) {
	(void)two_values;
	(void)empty_request;
	call_result result;
	int error = 0;
	if (method == NA_METHOD_FILE_TRUNCATE) {
		naos::system::File::truncate_request request{first};
		error = encoded_native_call(
		    file, method, request, naos::system::File::encode_truncate_request, result
		);
	} else if (method == NA_METHOD_FILE_ALLOCATE) {
		naos::system::File::allocate_request request{first, second};
		error = encoded_native_call(
		    file, method, request, naos::system::File::encode_allocate_request, result
		);
	} else {
		naos::system::File::sync_request request{};
		error = encoded_native_call(
		    file, method, request, naos::system::File::encode_sync_request, result
		);
	}
	destroy_result(result);
	return error;
}

int file_seek_call(na_handle_t file, off_t offset, int whence, off_t *new_offset) {
	if (file == NA_HANDLE_INVALID || new_offset == nullptr)
		return new_offset == nullptr ? EFAULT : EBADF;

	uint64_t native_whence = 0;
	switch (whence) {
		case SEEK_SET:
			native_whence = LSEEK_MODE_BEGIN;
			break;
		case SEEK_CUR:
			native_whence = LSEEK_MODE_CURRENT;
			break;
		case SEEK_END:
			native_whence = LSEEK_MODE_END;
			break;
		default:
			return EINVAL;
	}

	naos::system::File::seek_request request{};
	request.offset = offset;
	request.whence = native_whence;
	call_result result;
	const int error = encoded_native_call(
	    file, NA_METHOD_FILE_SEEK, request, naos::system::File::encode_seek_request, result
	);
	if (error != 0)
		return error;
	naos::system::File::seek_response response{};
	if (!naos::system::File::decode_seek_response(result.bytes, result.byte_count, response)) {
		destroy_result(result);
		return EIO;
	}
	*new_offset = static_cast<off_t>(response.offset);
	destroy_result(result);
	return 0;
}

bool ensure_registered_file_region(na_handle_t file, uint64_t length, uint32_t &region_id) {
	if (length == 0 || length > NA_MEMORY_OBJECT_MAX_BYTES)
		return false;
	if (thread_bulk_region.registered_file == file && thread_bulk_region.registered_unsupported)
		return false;
	if (thread_bulk_region.handle != NA_HANDLE_INVALID
	    && thread_bulk_region.registered_file == file && thread_bulk_region.registered_id != 0
	    && length <= thread_bulk_region.registered_size) {
		region_id = thread_bulk_region.registered_id;
		return true;
	}
	na_resource_disposition_t disposition{};
	uint64_t window = 0;
	// Ensure thread_bulk_region is allocated & large enough, then register the whole region.
	const uint64_t target_len =
	    length > thread_bulk_region.size ? length : thread_bulk_region.size;
	if (prepare_bulk_region(target_len, disposition, window) != 0)
		return false;
	// Register the full page-aligned thread_bulk_region.size so subsequent calls up to size hit cache.
	if (prepared_bulk_view != NA_HANDLE_INVALID) {
		(void)_na_handle_close(prepared_bulk_view);
		prepared_bulk_view = NA_HANDLE_INVALID;
	}
	disposition = {};
	disposition.handle = thread_bulk_region.handle;
	disposition.operation = NA_RESOURCE_DUPLICATE;
	disposition.scope = NA_SCOPE_MEMORY_OBJECT;

	naos::system::File::register_region_request req{};
	req.size = thread_bulk_region.size;
	req.rights = NA_MEMORY_RIGHT_READ | NA_MEMORY_RIGHT_WRITE | NA_MEMORY_RIGHT_MAP;
	req.buffer.value = 0;
	call_result result;
	const int error = encoded_native_call_with_resources(
	    file,
	    NA_METHOD_FILE_REGISTER_REGION,
	    req,
	    naos::system::File::encode_register_region_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0) {
		thread_bulk_region.registered_file = file;
		thread_bulk_region.registered_id = 0;
		thread_bulk_region.registered_size = 0;
		thread_bulk_region.registered_unsupported = true;
		return false;
	}
	naos::system::File::register_region_response resp{};
	const bool ok =
	    naos::system::File::decode_register_region_response(result.bytes, result.byte_count, resp)
	    && resp.region_id != 0;
	destroy_result(result);
	if (!ok) {
		thread_bulk_region.registered_file = file;
		thread_bulk_region.registered_id = 0;
		thread_bulk_region.registered_size = 0;
		thread_bulk_region.registered_unsupported = true;
		return false;
	}
	thread_bulk_region.registered_file = file;
	thread_bulk_region.registered_id = resp.region_id;
	thread_bulk_region.registered_size = thread_bulk_region.size;
	thread_bulk_region.registered_unsupported = false;
	region_id = resp.region_id;
	return true;
}

int file_pread_call(na_handle_t file, void *buf, size_t n, off_t offset, ssize_t *bytes_read) {
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	uint32_t region_id = 0;
	if (n > 0 && ensure_registered_file_region(file, n, region_id)) {
		naos::system::File::pread_registered_request req{};
		req.offset = offset;
		req.size = n;
		req.region_id = region_id;
		req.region_offset = 0;
		req.flags = 0;
		call_result result;
		int error = encoded_native_call(
		    file,
		    NA_METHOD_FILE_PREAD_REGISTERED,
		    req,
		    naos::system::File::encode_pread_registered_request,
		    result
		);
		if (error == ENOENT) {
			thread_bulk_region.registered_file = NA_HANDLE_INVALID;
			thread_bulk_region.registered_id = 0;
			thread_bulk_region.registered_size = 0;
			if (ensure_registered_file_region(file, n, region_id)) {
				req.region_id = region_id;
				error = encoded_native_call(
				    file,
				    NA_METHOD_FILE_PREAD_REGISTERED,
				    req,
				    naos::system::File::encode_pread_registered_request,
				    result
				);
			}
		}
		if (error == 0) {
			naos::system::File::pread_registered_response response{};
			if (!naos::system::File::decode_pread_registered_response(
			        result.bytes, result.byte_count, response
			    )
			    || response.count > n) {
				destroy_result(result);
				return EIO;
			}
			memcpy(buf, thread_bulk_region.address, response.count);
			*bytes_read = static_cast<ssize_t>(response.count);
			destroy_result(result);
			return 0;
		}
		if (error != ENOSYS && error != EOPNOTSUPP && error != ENOENT)
			return error;
	}
	naos::system::File::pread_request request{};
	request.offset = offset;
	request.size = n;
	request.flags = 0;
	na_resource_disposition_t disposition{};
	const int region_error = attach_bulk_region(request, n, disposition);
	if (region_error != 0)
		return region_error;
	call_result result;
	const int error = encoded_native_call_with_resources(
	    file,
	    NA_METHOD_FILE_PREAD,
	    request,
	    naos::system::File::encode_pread_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::File::pread_response response{};
	if (!naos::system::File::decode_pread_response(result.bytes, result.byte_count, response)
	    || response.count > n) {
		destroy_result(result);
		return EIO;
	}
	memcpy(buf, thread_bulk_region.address, response.count);
	*bytes_read = static_cast<ssize_t>(response.count);
	destroy_result(result);
	return 0;
}

int file_pwrite_call(
    na_handle_t file, const void *buf, size_t n, off_t offset, ssize_t *bytes_written
) {
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	uint32_t region_id = 0;
	if (n > 0 && ensure_registered_file_region(file, n, region_id)) {
		memcpy(thread_bulk_region.address, buf, n);
		naos::system::File::pwrite_registered_request req{};
		req.offset = offset;
		req.size = n;
		req.region_id = region_id;
		req.region_offset = 0;
		req.flags = 0;
		call_result result;
		int error = encoded_native_call(
		    file,
		    NA_METHOD_FILE_PWRITE_REGISTERED,
		    req,
		    naos::system::File::encode_pwrite_registered_request,
		    result
		);
		if (error == ENOENT) {
			thread_bulk_region.registered_file = NA_HANDLE_INVALID;
			thread_bulk_region.registered_id = 0;
			thread_bulk_region.registered_size = 0;
			if (ensure_registered_file_region(file, n, region_id)) {
				memcpy(thread_bulk_region.address, buf, n);
				req.region_id = region_id;
				error = encoded_native_call(
				    file,
				    NA_METHOD_FILE_PWRITE_REGISTERED,
				    req,
				    naos::system::File::encode_pwrite_registered_request,
				    result
				);
			}
		}
		if (error == 0) {
			naos::system::File::pwrite_registered_response response{};
			if (!naos::system::File::decode_pwrite_registered_response(
			        result.bytes, result.byte_count, response
			    )
			    || response.count > n) {
				destroy_result(result);
				return EIO;
			}
			*bytes_written = static_cast<ssize_t>(response.count);
			destroy_result(result);
			return 0;
		}
		if (error != ENOSYS && error != EOPNOTSUPP && error != ENOENT)
			return error;
	}
	naos::system::File::pwrite_request request{};
	request.offset = offset;
	request.size = n;
	request.flags = 0;
	na_resource_disposition_t disposition{};
	const int region_error = attach_bulk_region(request, n, disposition);
	if (region_error != 0)
		return region_error;
	memcpy(thread_bulk_region.address, buf, n);
	call_result result;
	const int error = encoded_native_call_with_resources(
	    file,
	    NA_METHOD_FILE_PWRITE,
	    request,
	    naos::system::File::encode_pwrite_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::File::pwrite_response response{};
	if (!naos::system::File::decode_pwrite_response(result.bytes, result.byte_count, response)
	    || response.count > n) {
		destroy_result(result);
		return EIO;
	}
	*bytes_written = static_cast<ssize_t>(response.count);
	destroy_result(result);
	return 0;
}

int file_read_call(na_handle_t file, void *buf, size_t n, ssize_t *bytes_read) {
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	constexpr uint64_t kFileRegisteredUseCursor = 1ULL << 1;
	uint32_t region_id = 0;
	if (n > 0 && ensure_registered_file_region(file, n, region_id)) {
		naos::system::File::pread_registered_request req{};
		req.offset = 0;
		req.size = n;
		req.region_id = region_id;
		req.region_offset = 0;
		req.flags = kFileRegisteredUseCursor;
		call_result result;
		int error = encoded_native_call(
		    file,
		    NA_METHOD_FILE_PREAD_REGISTERED,
		    req,
		    naos::system::File::encode_pread_registered_request,
		    result
		);
		if (error == ENOENT) {
			thread_bulk_region.registered_file = NA_HANDLE_INVALID;
			thread_bulk_region.registered_id = 0;
			thread_bulk_region.registered_size = 0;
			if (ensure_registered_file_region(file, n, region_id)) {
				req.region_id = region_id;
				error = encoded_native_call(
				    file,
				    NA_METHOD_FILE_PREAD_REGISTERED,
				    req,
				    naos::system::File::encode_pread_registered_request,
				    result
				);
			}
		}
		if (error == 0) {
			naos::system::File::pread_registered_response response{};
			if (!naos::system::File::decode_pread_registered_response(
			        result.bytes, result.byte_count, response
			    )
			    || response.count > n) {
				destroy_result(result);
				return EIO;
			}
			memcpy(buf, thread_bulk_region.address, response.count);
			*bytes_read = static_cast<ssize_t>(response.count);
			destroy_result(result);
			return 0;
		}
		if (error != ENOSYS && error != EOPNOTSUPP && error != ENOENT)
			return error;
	}
	naos::system::File::read_request request{};
	request.size = n;
	na_resource_disposition_t disposition{};
	const int region_error = attach_bulk_region(request, n, disposition);
	if (region_error != 0)
		return region_error;
	call_result result;
	const int error = encoded_native_call_with_resources(
	    file,
	    NA_METHOD_FILE_READ,
	    request,
	    naos::system::File::encode_read_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::File::read_response response{};
	if (!naos::system::File::decode_read_response(result.bytes, result.byte_count, response)
	    || response.count > n) {
		destroy_result(result);
		return EIO;
	}
	memcpy(buf, thread_bulk_region.address, response.count);
	*bytes_read = static_cast<ssize_t>(response.count);
	destroy_result(result);
	return 0;
}

int
file_write_call(na_handle_t file, const void *buf, size_t n, int flags, ssize_t *bytes_written) {
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	constexpr uint64_t kFileRegisteredUseCursor = 1ULL << 1;
	uint32_t region_id = 0;
	if (n > 0 && ensure_registered_file_region(file, n, region_id)) {
		memcpy(thread_bulk_region.address, buf, n);
		naos::system::File::pwrite_registered_request req{};
		req.offset = 0;
		req.size = n;
		req.region_id = region_id;
		req.region_offset = 0;
		req.flags = kFileRegisteredUseCursor | ((flags & O_NONBLOCK) ? NA_IO_FLAG_NONBLOCK : 0);
		call_result result;
		int error = encoded_native_call(
		    file,
		    NA_METHOD_FILE_PWRITE_REGISTERED,
		    req,
		    naos::system::File::encode_pwrite_registered_request,
		    result
		);
		if (error == ENOENT) {
			thread_bulk_region.registered_file = NA_HANDLE_INVALID;
			thread_bulk_region.registered_id = 0;
			thread_bulk_region.registered_size = 0;
			if (ensure_registered_file_region(file, n, region_id)) {
				memcpy(thread_bulk_region.address, buf, n);
				req.region_id = region_id;
				error = encoded_native_call(
				    file,
				    NA_METHOD_FILE_PWRITE_REGISTERED,
				    req,
				    naos::system::File::encode_pwrite_registered_request,
				    result
				);
			}
		}
		if (error == 0) {
			naos::system::File::pwrite_registered_response response{};
			if (!naos::system::File::decode_pwrite_registered_response(
			        result.bytes, result.byte_count, response
			    )
			    || response.count > n) {
				destroy_result(result);
				return EIO;
			}
			*bytes_written = static_cast<ssize_t>(response.count);
			destroy_result(result);
			return 0;
		}
		if (error != ENOSYS && error != EOPNOTSUPP && error != ENOENT)
			return error;
	}
	naos::system::File::write_request request{};
	request.size = n;
	if ((flags & O_NONBLOCK) != 0)
		request.flags |= NA_IO_FLAG_NONBLOCK;
	na_resource_disposition_t disposition{};
	const int region_error = attach_bulk_region(request, n, disposition);
	if (region_error != 0)
		return region_error;
	memcpy(thread_bulk_region.address, buf, n);
	call_result result;
	const int error = encoded_native_call_with_resources(
	    file,
	    NA_METHOD_FILE_WRITE,
	    request,
	    naos::system::File::encode_write_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::File::write_response response{};
	if (!naos::system::File::decode_write_response(result.bytes, result.byte_count, response)
	    || response.count > n) {
		destroy_result(result);
		return EIO;
	}
	*bytes_written = static_cast<ssize_t>(response.count);
	destroy_result(result);
	return 0;
}

template <typename Layout>
int prepare_iovecs(const struct iovec *iovs, int iovc, Layout &layout, uint64_t &total) {
	if (iovc < 0 || iovc > static_cast<int>(layout.lengths.size()))
		return EINVAL;
	if (iovc != 0 && iovs == nullptr)
		return EFAULT;
	layout.segment_count = static_cast<uint64_t>(iovc);
	total = 0;
	for (int i = 0; i < iovc; i++) {
		if (iovs[i].iov_len != 0 && iovs[i].iov_base == nullptr)
			return EFAULT;
		if (iovs[i].iov_len > NA_MEMORY_OBJECT_MAX_BYTES
		    || total > NA_MEMORY_OBJECT_MAX_BYTES - iovs[i].iov_len)
			return EOVERFLOW;
		layout.lengths[static_cast<size_t>(i)] = iovs[i].iov_len;
		total += iovs[i].iov_len;
	}
	for (size_t i = static_cast<size_t>(iovc); i < layout.lengths.size(); i++)
		layout.lengths[i] = 0;
	return 0;
}

// Bulk payloads live in the thread region; a bounded view lets the existing
// scatter helper consume them exactly as it consumed the inline response bytes.
naoidl::bounded_bytes bulk_region_view(uint64_t count) {
	return naoidl::bounded_bytes{thread_bulk_region.address, static_cast<uint32_t>(count)};
}

void gather_iovecs(uint8_t *destination, const struct iovec *iovs, int iovc) {
	size_t cursor = 0;
	for (int i = 0; i < iovc; i++) {
		if (iovs[i].iov_len != 0) {
			memcpy(destination + cursor, iovs[i].iov_base, iovs[i].iov_len);
			cursor += iovs[i].iov_len;
		}
	}
}

template <typename BoundedBytes>
int scatter_iovecs(const BoundedBytes &data, const struct iovec *iovs, int iovc, ssize_t *bytes) {
	if (bytes == nullptr || iovc < 0 || (iovc != 0 && iovs == nullptr))
		return EFAULT;
	if (data.size > NA_MEMORY_OBJECT_MAX_BYTES)
		return EIO;
	size_t capacity = 0;
	for (int i = 0; i < iovc; i++) {
		if (capacity > SIZE_MAX - iovs[i].iov_len)
			return EIO;
		capacity += iovs[i].iov_len;
	}
	if (data.size > capacity)
		return EIO;
	size_t remaining = data.size;
	const uint8_t *source = data.data;
	for (int i = 0; i < iovc && remaining != 0; i++) {
		const size_t amount = remaining < iovs[i].iov_len ? remaining : iovs[i].iov_len;
		if (amount != 0)
			memcpy(iovs[i].iov_base, source, amount);
		source += amount;
		remaining -= amount;
	}
	*bytes = static_cast<ssize_t>(data.size);
	return 0;
}

int file_readv_call(
    na_handle_t file,
    const struct iovec *iovs,
    int iovc,
    bool positioned,
    off_t offset,
    ssize_t *bytes_read
) {
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::File::IOVLayout layout{};
	uint64_t total = 0;
	int error = prepare_iovecs(iovs, iovc, layout, total);
	if (error != 0)
		return error;
	na_resource_disposition_t disposition{};
	call_result result{};
	if (positioned) {
		naos::system::File::preadv_request request{};
		request.offset = offset;
		request.layout = layout;
		request.size = total;
		error = attach_bulk_region(request, total, disposition);
		if (error != 0)
			return error;
		error = encoded_native_call_with_resources(
		    file,
		    NA_METHOD_FILE_PREADV,
		    request,
		    naos::system::File::encode_preadv_request,
		    &disposition,
		    1,
		    result
		);
		if (error != 0)
			return error;
		naos::system::File::preadv_response response{};
		if (!naos::system::File::decode_preadv_response(result.bytes, result.byte_count, response)
		    || response.count > total) {
			destroy_result(result);
			return EIO;
		}
		error = scatter_iovecs(bulk_region_view(response.count), iovs, iovc, bytes_read);
	} else {
		naos::system::File::readv_request request{};
		request.layout = layout;
		request.size = total;
		error = attach_bulk_region(request, total, disposition);
		if (error != 0)
			return error;
		error = encoded_native_call_with_resources(
		    file,
		    NA_METHOD_FILE_READV,
		    request,
		    naos::system::File::encode_readv_request,
		    &disposition,
		    1,
		    result
		);
		if (error != 0)
			return error;
		naos::system::File::readv_response response{};
		if (!naos::system::File::decode_readv_response(result.bytes, result.byte_count, response)
		    || response.count > total) {
			destroy_result(result);
			return EIO;
		}
		error = scatter_iovecs(bulk_region_view(response.count), iovs, iovc, bytes_read);
	}
	destroy_result(result);
	return error;
}

int file_writev_call(
    na_handle_t file,
    const struct iovec *iovs,
    int iovc,
    bool positioned,
    off_t offset,
    int flags,
    ssize_t *bytes_written
) {
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::File::IOVLayout layout{};
	uint64_t total = 0;
	int error = prepare_iovecs(iovs, iovc, layout, total);
	if (error != 0)
		return error;
	na_resource_disposition_t disposition{};
	call_result result{};
	if (positioned) {
		naos::system::File::pwritev_request request{};
		request.offset = offset;
		request.layout = layout;
		request.size = total;
		request.flags = (flags & O_NONBLOCK) != 0 ? NA_IO_FLAG_NONBLOCK : 0;
		error = attach_bulk_region(request, total, disposition);
		if (error != 0)
			return error;
		gather_iovecs(thread_bulk_region.address, iovs, iovc);
		error = encoded_native_call_with_resources(
		    file,
		    NA_METHOD_FILE_PWRITEV,
		    request,
		    naos::system::File::encode_pwritev_request,
		    &disposition,
		    1,
		    result
		);
		if (error == 0) {
			naos::system::File::pwritev_response response{};
			if (!naos::system::File::decode_pwritev_response(
			        result.bytes, result.byte_count, response
			    )
			    || response.count > total)
				error = EIO;
			else
				*bytes_written = static_cast<ssize_t>(response.count);
		}
	} else {
		naos::system::File::writev_request request{};
		request.layout = layout;
		request.size = total;
		request.flags = (flags & O_NONBLOCK) != 0 ? NA_IO_FLAG_NONBLOCK : 0;
		error = attach_bulk_region(request, total, disposition);
		if (error != 0)
			return error;
		gather_iovecs(thread_bulk_region.address, iovs, iovc);
		error = encoded_native_call_with_resources(
		    file,
		    NA_METHOD_FILE_WRITEV,
		    request,
		    naos::system::File::encode_writev_request,
		    &disposition,
		    1,
		    result
		);
		if (error == 0) {
			naos::system::File::writev_response response{};
			if (!naos::system::File::decode_writev_response(
			        result.bytes, result.byte_count, response
			    )
			    || response.count > total)
				error = EIO;
			else
				*bytes_written = static_cast<ssize_t>(response.count);
		}
	}
	destroy_result(result);
	return error;
}

int stream_readv_call(
    na_handle_t stream, const struct iovec *iovs, int iovc, int flags, ssize_t *bytes_read
) {
	if (stream == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Stream::IOVLayout layout{};
	uint64_t total = 0;
	int error = prepare_iovecs(iovs, iovc, layout, total);
	if (error != 0)
		return error;
	naos::system::Stream::readv_request request{};
	request.layout = layout;
	request.size = total;
	request.flags = (flags & O_NONBLOCK) != 0 ? NA_IO_FLAG_NONBLOCK : 0;
	na_resource_disposition_t disposition{};
	error = attach_bulk_region(request, total, disposition);
	if (error != 0)
		return error;
	call_result result{};
	error = encoded_native_call_with_resources(
	    stream,
	    NA_METHOD_STREAM_READV,
	    request,
	    naos::system::Stream::encode_readv_request,
	    &disposition,
	    1,
	    result
	);
	if (error == 0) {
		naos::system::Stream::readv_response response{};
		if (!naos::system::Stream::decode_readv_response(result.bytes, result.byte_count, response)
		    || response.count > total)
			error = EIO;
		else
			error = scatter_iovecs(bulk_region_view(response.count), iovs, iovc, bytes_read);
	}
	destroy_result(result);
	return error;
}

int stream_writev_call(
    na_handle_t stream, const struct iovec *iovs, int iovc, int flags, ssize_t *bytes_written
) {
	if (stream == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Stream::IOVLayout layout{};
	uint64_t total = 0;
	int error = prepare_iovecs(iovs, iovc, layout, total);
	if (error != 0)
		return error;
	naos::system::Stream::writev_request request{};
	request.layout = layout;
	request.size = total;
	request.flags = (flags & O_NONBLOCK) != 0 ? NA_IO_FLAG_NONBLOCK : 0;
	na_resource_disposition_t disposition{};
	error = attach_bulk_region(request, total, disposition);
	if (error != 0)
		return error;
	gather_iovecs(thread_bulk_region.address, iovs, iovc);
	call_result result{};
	error = encoded_native_call_with_resources(
	    stream,
	    NA_METHOD_STREAM_WRITEV,
	    request,
	    naos::system::Stream::encode_writev_request,
	    &disposition,
	    1,
	    result
	);
	if (error == 0) {
		naos::system::Stream::writev_response response{};
		if (!naos::system::Stream::decode_writev_response(result.bytes, result.byte_count, response)
		    || response.count > total)
			error = EIO;
		else
			*bytes_written = static_cast<ssize_t>(response.count);
	}
	destroy_result(result);
	return error;
}

int query_process_io(na_handle_t process, uint64_t &read_bytes, uint64_t &write_bytes) {
	read_bytes = 0;
	write_bytes = 0;
	struct timespec deadline{};
	if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0)
		return errno != 0 ? errno : EIO;
	deadline.tv_sec++;
	constexpr uint64_t vfs_inspect_right = UINT64_C(1)
	                                       << 20; // Vfs.vfs_inspect from the IDL rights table.
	constexpr uint64_t process_io_accounted = UINT64_C(1); // ProcessIoMetricsValidity.ACCOUNTED.
	static constexpr na_uuid_t vfs_protocol_uuid = {
	    {148, 253, 75, 34, 82, 143, 73, 231, 144, 126, 66, 138, 217, 10, 234, 158}
	};
	na_handle_t vfs = NA_HANDLE_INVALID;
	int error = service_connect_versioned_with_deadline(
	    NAOS_SERVICE_VFS_ADMIN,
	    &vfs_protocol_uuid,
	    NA_PROTOCOL_RIGHT_INVOKE | vfs_inspect_right,
	    NAOIDL_VFS_REVISION,
	    0,
	    &vfs,
	    &deadline
	);
	if (error != 0)
		return error;

	uint8_t request_wire[sizeof(uint32_t)]{};
	naos::canonical::writer request_writer(request_wire, sizeof(request_wire));
	request_writer.put_u32(0);
	na_resource_disposition_t child{};
	child.handle = process;
	child.operation = NA_RESOURCE_DUPLICATE;
	child.scope = NA_SCOPE_PROCESS;
	call_result result{};
	error = native_call_with_resources(
	    vfs,
	    NA_METHOD_VFS_GET_PROCESS_IO,
	    request_wire,
	    sizeof(request_wire),
	    &child,
	    1,
	    result,
	    &deadline
	);
	(void)_na_handle_close(vfs);
	if (error != 0)
		return error;

	if (result.resource_count != 0 || result.byte_count != 3 * sizeof(uint64_t)
	    || result.bytes == nullptr) {
		destroy_result(result);
		return EIO;
	}
	naos::canonical::reader response_reader(result.bytes, result.byte_count);
	const uint64_t validity = response_reader.get_u64();
	const uint64_t received_read_bytes = response_reader.get_u64();
	const uint64_t received_write_bytes = response_reader.get_u64();
	if (!response_reader.good() || response_reader.offset() != result.byte_count
	    || (validity & process_io_accounted) == 0) {
		destroy_result(result);
		return EIO;
	}
	read_bytes = received_read_bytes;
	write_bytes = received_write_bytes;
	destroy_result(result);
	return 0;
}

} // namespace naos_native

extern "C" int
naos_native_preadv(int fd, const struct iovec *iovs, int iovc, off_t offset, ssize_t *bytes_read) {
	if (bytes_read == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::file)
		return ESPIPE;
	return naos_native::file_readv_call(slot.handle, iovs, iovc, true, offset, bytes_read);
}

extern "C" int naos_native_pwritev(
    int fd, const struct iovec *iovs, int iovc, off_t offset, ssize_t *bytes_written
) {
	if (bytes_written == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::file)
		return ESPIPE;
	return naos_native::file_writev_call(
	    slot.handle, iovs, iovc, true, offset, slot.flags, bytes_written
	);
}

void Sysdeps<LibcLog>::operator()(const char *message) { _s_log(message); }

[[noreturn]] void Sysdeps<LibcPanic>::operator()() {
	Sysdeps<LibcLog>::operator()("panic");
	while (true) {
		_s_exit(-1);
	}
}

[[noreturn]] void Sysdeps<Exit>::operator()(int status) { _s_exit(status); }
int Sysdeps<ClockGet>::operator()(int clock, time_t *secs, long *nanos) {
	na_time_clock_t c;
	if (int ret = _s_clock(clock, &c); ret != 0) {
		return naos_syscall_error(ret);
	}
	*secs = c.tv_sec;
	*nanos = c.tv_nsec;
	return 0;
}
int Sysdeps<GetEntropy>::operator()(void *buffer, size_t length) {
	return naos_syscall_error(_s_getrandom(buffer, length, 0));
}

int Sysdeps<TcbSet>::operator()(void *pointer) { return naos_syscall_error(_s_tcb_set(pointer)); }

pid_t Sysdeps<FutexTid>::operator()() { return 1; }
int Sysdeps<FutexWait>::operator()(int *pointer, int expected, const struct timespec *time) {
	na_time_clock_t c;
	if (time != nullptr) {
		c.tv_sec = time->tv_sec;
		c.tv_nsec = time->tv_nsec;
		return naos_syscall_error(_s_futex(pointer, FUTEX_WAIT, expected, &c));
	} else {
		return naos_syscall_error(_s_futex(pointer, FUTEX_WAIT, expected, nullptr));
	}
}
int Sysdeps<FutexWake>::operator()(int *pointer, bool all) {
	return naos_syscall_error(_s_futex(pointer, FUTEX_WAKE, all ? INT_MAX : 1, nullptr));
}

int Sysdeps<AnonAllocate>::operator()(size_t size, void **pointer) {
	na_memory_map_frame_t frame{};
	frame.struct_size = sizeof(frame);
	frame.flags = NA_MEMORY_MAP_READ | NA_MEMORY_MAP_WRITE;
	frame.object = NA_HANDLE_INVALID;
	frame.length = size;
	const auto status = _na_memory_map(&frame);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	*pointer = reinterpret_cast<void *>(frame.address);
	return 0;
}

int Sysdeps<AnonFree>::operator()(void *pointer, size_t size) {
	na_memory_unmap_frame_t frame{};
	frame.struct_size = sizeof(frame);
	frame.address = reinterpret_cast<uint64_t>(pointer);
	frame.length = size;
	return naos_native::status_errno(_na_memory_unmap(&frame));
}

int Sysdeps<Open>::operator()(const char *pathname, int flags, mode_t mode, int *fd) {
	return naos_native::open_path(pathname, flags, mode, fd);
}

int Sysdeps<Pipe>::operator()(int *fds, int flags) {
	if (fds == nullptr)
		return EFAULT;
	if ((flags & ~(O_CLOEXEC | O_NONBLOCK)) != 0)
		return EINVAL;

	na_pipe_create_frame_t frame{};
	const int error = naos_syscall_error(_na_pipe_create(&frame));
	if (error != 0)
		return error;

	const int status_flags = flags & O_NONBLOCK;
	const int descriptor_flags = (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0;
	const int read_fd =
	    naos_native::allocate_fd(frame.read_end, O_RDONLY | status_flags, descriptor_flags);
	if (read_fd < 0) {
		_na_handle_close(frame.read_end);
		_na_handle_close(frame.write_end);
		return EMFILE;
	}
	const int write_fd =
	    naos_native::allocate_fd(frame.write_end, O_WRONLY | status_flags, descriptor_flags);
	if (write_fd < 0) {
		naos_native::close_fd(read_fd);
		_na_handle_close(frame.write_end);
		return EMFILE;
	}

	fds[0] = read_fd;
	fds[1] = write_fd;
	return 0;
}

int Sysdeps<Read>::operator()(int fd, void *buf, size_t count, ssize_t *bytes_read) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (bytes_read == nullptr)
		return EFAULT;
	if ((slot.flags & O_ACCMODE) == O_WRONLY)
		return EBADF;
	if (count == 0) {
		*bytes_read = 0;
		return 0;
	}
	if (buf == nullptr)
		return EFAULT;
	int error;
	using naos_native::descriptor_kind;
	if (slot.kind == descriptor_kind::pseudo) {
		uint32_t kind = 0;
		error = naos_native::pseudo_ensure_kind(fd, kind);
		if (error != 0)
			return error;
		return naos_native::pseudo_read_local(kind, buf, count, bytes_read);
	}
	if (slot.kind == descriptor_kind::entropy) {
		error = naos_native::entropy_fill(slot.handle, buf, count);
		if (error != 0)
			return error;
		*bytes_read = static_cast<ssize_t>(count);
		return 0;
	}
	if (slot.kind == descriptor_kind::eventfd) {
		if (count < 8)
			return EINVAL;
		uint64_t value = 0;
		const auto status = _na_eventfd_read(slot.handle, &value);
		if (status != NA_STATUS_OK)
			return naos_native::status_errno(status);
		memcpy(buf, &value, 8);
		*bytes_read = 8;
		return 0;
	}
	if (slot.kind == descriptor_kind::timerfd) {
		if (count < 8)
			return EINVAL;
		uint64_t expirations = 0;
		const auto status = _na_timerfd_read(slot.handle, &expirations);
		if (status != NA_STATUS_OK)
			return naos_native::status_errno(status);
		memcpy(buf, &expirations, 8);
		*bytes_read = 8;
		return 0;
	}
	if (slot.kind == descriptor_kind::signalfd) {
		struct signalfd_siginfo siginfo{};
		if (count < sizeof(siginfo))
			return EINVAL;
		na_siginfo_t info{};
		const auto status = _na_signalfd_read(slot.handle, &info);
		if (status != NA_STATUS_OK)
			return naos_native::status_errno(status);
		siginfo.ssi_signo = static_cast<uint32_t>(info.number);
		siginfo.ssi_errno = static_cast<int32_t>(info.error);
		siginfo.ssi_code = static_cast<int32_t>(info.code);
		siginfo.ssi_pid = static_cast<uint32_t>(info.pid);
		siginfo.ssi_tid = static_cast<uint32_t>(info.tid);
		siginfo.ssi_status = static_cast<int32_t>(info.status);
		memcpy(buf, &siginfo, sizeof(siginfo));
		*bytes_read = sizeof(siginfo);
		return 0;
	}
	if (slot.kind == descriptor_kind::socket)
		return naos_native::socket_recv_impl(fd, slot, buf, count, 0, bytes_read);
	if (slot.kind == descriptor_kind::rtc || slot.kind == descriptor_kind::memory)
		return EBADF;
	if (slot.kind == descriptor_kind::terminal)
		return naos_native::terminal_read(slot, buf, count, bytes_read);
	const auto handle = slot.handle;
	if (slot.kind == descriptor_kind::file)
		return naos_native::file_read_call(handle, buf, count, bytes_read);
	naos::system::Stream::read_request request{};
	request.size = count;
	if ((slot.flags & O_NONBLOCK) != 0)
		request.flags = RWFLAGS_NO_BLOCK;
	na_resource_disposition_t disposition{};
	error = naos_native::attach_bulk_region(request, count, disposition);
	if (error != 0)
		return error;
	naos_native::call_result result;
	error = naos_native::encoded_native_call_with_resources(
	    handle,
	    NA_METHOD_STREAM_READ,
	    request,
	    naos::system::Stream::encode_read_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Stream::read_response response{};
	if (!naos::system::Stream::decode_read_response(result.bytes, result.byte_count, response)
	    || response.count > count) {
		naos_native::destroy_result(result);
		return EIO;
	}
	memcpy(buf, naos_native::thread_bulk_region.address, response.count);
	*bytes_read = static_cast<ssize_t>(response.count);
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<Readv>::operator()(int fd, const struct iovec *iovs, int iovc, ssize_t *bytes_read) {
	if (bytes_read == nullptr)
		return EFAULT;
	if (iovc < 0)
		return EINVAL;
	if (iovc != 0 && iovs == nullptr)
		return EFAULT;
	*bytes_read = 0;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if ((slot.flags & O_ACCMODE) == O_WRONLY)
		return EBADF;
	if (slot.kind == naos_native::descriptor_kind::terminal) {
		for (int i = 0; i < iovc; i++) {
			if (iovs[i].iov_len != 0 && iovs[i].iov_base == nullptr)
				return EFAULT;
			ssize_t current = 0;
			int error =
			    naos_native::terminal_read(slot, iovs[i].iov_base, iovs[i].iov_len, &current);
			if (error != 0)
				return error;
			*bytes_read += current;
			if (static_cast<size_t>(current) < iovs[i].iov_len)
				break;
		}
		return 0;
	}
	using naos_native::descriptor_kind;
	if (slot.kind == descriptor_kind::file)
		return naos_native::file_readv_call(slot.handle, iovs, iovc, false, 0, bytes_read);
	if (slot.kind == descriptor_kind::pseudo || slot.kind == descriptor_kind::entropy
	    || slot.kind == descriptor_kind::eventfd || slot.kind == descriptor_kind::timerfd
	    || slot.kind == descriptor_kind::signalfd || slot.kind == descriptor_kind::socket
	    || slot.kind == descriptor_kind::rtc || slot.kind == descriptor_kind::memory || slot.fifo) {
		for (int i = 0; i < iovc; i++) {
			if (iovs[i].iov_len == 0)
				continue;
			if (iovs[i].iov_base == nullptr)
				return EFAULT;
			ssize_t current = 0;
			int error = Sysdeps<Read>::operator()(
			    fd, iovs[i].iov_base, iovs[i].iov_len, &current
			);
			if (error != 0)
				return error;
			*bytes_read += current;
			if (static_cast<size_t>(current) < iovs[i].iov_len)
				break;
		}
		return 0;
	}
	return naos_native::stream_readv_call(slot.handle, iovs, iovc, slot.flags, bytes_read);
}

int Sysdeps<Write>::operator()(int fd, const void *buf, size_t count, ssize_t *bytes_written) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (bytes_written == nullptr)
		return EFAULT;
	if ((slot.flags & O_ACCMODE) == O_RDONLY)
		return EBADF;
	if (count == 0) {
		*bytes_written = 0;
		return 0;
	}
	if (buf == nullptr)
		return EFAULT;
	int error;
	using naos_native::descriptor_kind;
	if (slot.kind == descriptor_kind::pseudo) {
		uint32_t kind = 0;
		error = naos_native::pseudo_ensure_kind(fd, kind);
		if (error != 0) {
			return error;
		}
		error = naos_native::pseudo_write_local(kind, buf, count, bytes_written);
		return error;
	}
	if (slot.kind == descriptor_kind::eventfd) {
		if (count < 8)
			return EINVAL;
		uint64_t value = 0;
		memcpy(&value, buf, 8);
		const auto status = _na_eventfd_write(slot.handle, value);
		if (status != NA_STATUS_OK)
			return naos_native::status_errno(status);
		*bytes_written = 8;
		return 0;
	}
	if (slot.kind == descriptor_kind::socket)
		return naos_native::socket_send_impl(fd, slot, buf, count, 0, bytes_written);
	if (slot.kind == descriptor_kind::entropy || slot.kind == descriptor_kind::rtc
	    || slot.kind == descriptor_kind::memory)
		return EBADF;
	if (slot.kind == descriptor_kind::timerfd || slot.kind == descriptor_kind::signalfd)
		return EINVAL;
	if (slot.kind == descriptor_kind::terminal)
		return naos_native::terminal_write(slot, buf, count, bytes_written);
	const auto handle = (slot.fifo && slot.write_handle != NA_HANDLE_INVALID)
	                        ? slot.write_handle
	                        : slot.handle;
	if (slot.kind == descriptor_kind::file)
		return naos_native::file_write_call(handle, buf, count, slot.flags, bytes_written);
	naos::system::Stream::write_request request{};
	request.size = count;
	uint64_t flags = 0;
	if ((slot.flags & O_NONBLOCK) != 0)
		flags |= RWFLAGS_NO_BLOCK;
	request.flags = flags;
	na_resource_disposition_t disposition{};
	error = naos_native::attach_bulk_region(request, count, disposition);
	if (error != 0)
		return error;
	memcpy(naos_native::thread_bulk_region.address, buf, count);
	naos_native::call_result result;
	error = naos_native::encoded_native_call_with_resources(
	    handle,
	    NA_METHOD_STREAM_WRITE,
	    request,
	    naos::system::Stream::encode_write_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Stream::write_response response{};
	if (!naos::system::Stream::decode_write_response(result.bytes, result.byte_count, response)
	    || response.count > count) {
		naos_native::destroy_result(result);
		return EIO;
	}
	*bytes_written = static_cast<ssize_t>(response.count);
	naos_native::destroy_result(result);
	return 0;
}

int
Sysdeps<Writev>::operator()(int fd, const struct iovec *iovs, int iovc, ssize_t *bytes_written) {
	if (bytes_written == nullptr)
		return EFAULT;
	if (iovc < 0)
		return EINVAL;
	if (iovc != 0 && iovs == nullptr)
		return EFAULT;
	*bytes_written = 0;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if ((slot.flags & O_ACCMODE) == O_RDONLY)
		return EBADF;
	if (slot.kind == naos_native::descriptor_kind::terminal) {
		for (int i = 0; i < iovc; i++) {
			if (iovs[i].iov_len != 0 && iovs[i].iov_base == nullptr)
				return EFAULT;
			ssize_t current = 0;
			int error =
			    naos_native::terminal_write(slot, iovs[i].iov_base, iovs[i].iov_len, &current);
			if (error != 0)
				return error;
			*bytes_written += current;
			if (static_cast<size_t>(current) < iovs[i].iov_len)
				break;
		}
		return 0;
	}
	using naos_native::descriptor_kind;
	if (slot.kind == descriptor_kind::file)
		return naos_native::file_writev_call(
		    slot.handle, iovs, iovc, false, 0, slot.flags, bytes_written
		);
	if (slot.kind == descriptor_kind::pseudo || slot.kind == descriptor_kind::entropy
	    || slot.kind == descriptor_kind::entropy
	    || slot.kind == descriptor_kind::eventfd || slot.kind == descriptor_kind::timerfd
	    || slot.kind == descriptor_kind::signalfd || slot.kind == descriptor_kind::socket
	    || slot.kind == descriptor_kind::rtc || slot.kind == descriptor_kind::memory || slot.fifo) {
		for (int i = 0; i < iovc; i++) {
			if (iovs[i].iov_len == 0)
				continue;
			if (iovs[i].iov_base == nullptr)
				return EFAULT;
			ssize_t current = 0;
			int error = Sysdeps<Write>::operator()(
			    fd, iovs[i].iov_base, iovs[i].iov_len, &current
			);
			if (error != 0)
				return error;
			*bytes_written += current;
			if (static_cast<size_t>(current) < iovs[i].iov_len)
				break;
		}
		return 0;
	}
	return naos_native::stream_writev_call(slot.handle, iovs, iovc, slot.flags, bytes_written);
}

int Sysdeps<Seek>::operator()(int fd, off_t offset, int whence, off_t *new_offset) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (new_offset == nullptr)
		return EFAULT;
	if (slot.kind == naos_native::descriptor_kind::pseudo) {
		(void)offset;
		(void)whence;
		*new_offset = 0;
		return 0;
	}
	if (slot.kind != naos_native::descriptor_kind::file)
		return ESPIPE;
	return naos_native::file_seek_call(slot.handle, offset, whence, new_offset);
}

int Sysdeps<Pread>::operator()(int fd, void *buf, size_t n, off_t off, ssize_t *bytes_read) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::file)
		return ESPIPE;
	if (bytes_read == nullptr)
		return EFAULT;
	if ((slot.flags & O_ACCMODE) == O_WRONLY)
		return EBADF;
	if (n == 0) {
		*bytes_read = 0;
		return 0;
	}
	if (buf == nullptr)
		return EFAULT;
	return naos_native::file_pread_call(slot.handle, buf, n, off, bytes_read);
}

int
Sysdeps<Pwrite>::operator()(int fd, const void *buf, size_t n, off_t off, ssize_t *bytes_written) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::file)
		return ESPIPE;
	if (bytes_written == nullptr)
		return EFAULT;
	if ((slot.flags & O_ACCMODE) == O_RDONLY)
		return EBADF;
	if (n == 0) {
		*bytes_written = 0;
		return 0;
	}
	if (buf == nullptr)
		return EFAULT;
	return naos_native::file_pwrite_call(slot.handle, buf, n, off, bytes_written);
}

int Sysdeps<Close>::operator()(int fd) { return naos_native::close_fd(fd); }

int Sysdeps<Isatty>::operator()(int fd) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.terminal)
		return 0;
	return ENOTTY;
}

int Sysdeps<Ioctl>::operator()(int fd, unsigned long request, void *argument, int *result) {
	int error = 0;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	const auto stream = slot.handle;

	// These requests change POSIX descriptor-local policy. Terminal endpoints
	// are typed capabilities rather than File objects, so only regular files
	// receive a File.set_flags RPC.
	if (request == FIONBIO) {
		if (argument == nullptr)
			return EFAULT;
		int flags = naos_native::status_flags_for_fd(fd);
		if (*static_cast<int *>(argument) != 0)
			flags |= O_NONBLOCK;
		else
			flags &= ~O_NONBLOCK;
		if (!slot.terminal) {
			if (slot.kind == naos_native::descriptor_kind::file) {
				error = naos_native::set_file_flags(stream, flags);
				if (error != 0)
					return error;
			}
		} else {
			error = naos_native::terminal_set_status_flags(slot, flags);
			if (error != 0)
				return error;
		}
		error = naos_native::update_status_flags(fd, flags);
		if (error == 0 && result != nullptr)
			*result = 0;
		return error;
	}
	if (request == FIOCLEX || request == FIONCLEX) {
		const int flags = naos_native::descriptor_flags_for_fd(fd);
		if (flags < 0)
			return EBADF;
		error = naos_native::update_descriptor_flags(
		    fd, request == FIOCLEX ? flags | FD_CLOEXEC : flags & ~FD_CLOEXEC
		);
		if (error == 0 && result != nullptr)
			*result = 0;
		return error;
	}

	if (slot.kind == naos_native::descriptor_kind::rtc)
		return naos_native::rtc_ioctl_call(slot.handle, request, argument, result);
	if (slot.terminal) {
		const bool set_tostop =
		    (request == TCSETS || request == TCSETSW || request == TCSETSF) && argument != nullptr;
		const bool tostop =
		    set_tostop && (static_cast<const struct termios *>(argument)->c_lflag & TOSTOP) != 0;
		const int ioctl_error = naos_native::terminal_ioctl(slot, request, argument, result);
		if (ioctl_error != 0)
			return ioctl_error;
		if (set_tostop) {
			naos_native::lock_fds();
			if (fd >= 0 && fd < naos_native::max_fds && naos_native::fd_slots[fd].terminal) {
				const auto handle = naos_native::fd_slots[fd].handle;
				for (int candidate = 0; candidate < naos_native::max_fds; candidate++) {
					if (naos_native::fd_slots[candidate].terminal
					    && naos_native::fd_slots[candidate].handle == handle)
						naos_native::fd_slots[candidate].tostop = tostop;
				}
			}
			naos_native::unlock_fds();
		}
		return 0;
	}

	if (request == FBIOGET_FSCREENINFO || request == FBIOGET_VSCREENINFO) {
		if (argument == nullptr)
			return EFAULT;
		const auto expected =
		    request == FBIOGET_FSCREENINFO ? sizeof(fb_fix_screeninfo) : sizeof(fb_var_screeninfo);
		naos::system::File::device_control_request encoded_request{};
		encoded_request.request = request;
		encoded_request.argument_size = 0;
		na_resource_disposition_t disposition{};
		error = naos_native::attach_bulk_region(encoded_request, expected, disposition);
		if (error != 0)
			return error;
		naos_native::call_result call;
		error = naos_native::encoded_native_call_with_resources(
		    stream,
		    NA_METHOD_FILE_DEVICE_CONTROL,
		    encoded_request,
		    naos::system::File::encode_device_control_request,
		    &disposition,
		    1,
		    call
		);
		if (error != 0)
			return error;
		naos::system::File::device_control_response response{};
		if (!naos::system::File::decode_device_control_response(
		        call.bytes, call.byte_count, response
		    )
		    || response.result_size < expected) {
			naos_native::destroy_result(call);
			return EIO;
		}
		memcpy(argument, naos_native::thread_bulk_region.address, expected);
		naos_native::destroy_result(call);
		if (result != nullptr)
			*result = 0;
		return 0;
	}

	// Kernel no longer owns POSIX terminal state. Non-terminal streams do not
	// implement the legacy TtyControl ioctls.
	return ENOTTY;
}

int Sysdeps<Tcgetattr>::operator()(int fd, struct termios *attr) {
	int result = 0;
	return sysdep<Ioctl>(fd, TCGETS, attr, &result);
}

int Sysdeps<Tcsetattr>::operator()(int fd, int optional_action, const struct termios *attr) {
	int request = 0;
	switch (optional_action) {
		case TCSANOW:
			request = TCSETS;
			break;
		case TCSADRAIN:
			request = TCSETSW;
			break;
		case TCSAFLUSH:
			request = TCSETSF;
			break;
		default:
			return EINVAL;
	}

	int result = 0;
	return sysdep<Ioctl>(fd, request, const_cast<struct termios *>(attr), &result);
}

int Sysdeps<Tcgetwinsize>::operator()(int fd, struct winsize *winsz) {
	int result = 0;
	return sysdep<Ioctl>(fd, TIOCGWINSZ, winsz, &result);
}

int Sysdeps<Tcsetwinsize>::operator()(int fd, const struct winsize *winsz) {
	int result = 0;
	return sysdep<Ioctl>(fd, TIOCSWINSZ, const_cast<struct winsize *>(winsz), &result);
}

int Sysdeps<Ptsname>::operator()(int fd, char *buffer, size_t length) {
	int index = 0;
	int result = 0;
	if (int error = sysdep<Ioctl>(fd, TIOCGPTN, &index, &result); error != 0) {
		return error;
	}

	const int required = snprintf(buffer, length, "/dev/pts/%d", index);
	if (required < 0 || static_cast<size_t>(required) >= length) {
		return ERANGE;
	}
	return 0;
}

int Sysdeps<Unlockpt>::operator()(int fd) {
	int unlock = 0;
	int result = 0;
	return sysdep<Ioctl>(fd, TIOCSPTLCK, &unlock, &result);
}

namespace {

int open_process_capability(pid_t pid, na_handle_t &handle) {
	handle = NA_HANDLE_INVALID;
	const int64_t status =
	    _na_process_handle_open(pid == 0 ? 0 : static_cast<int64_t>(pid), &handle);
	return status == 0 ? 0 : naos_syscall_error(status);
}

} // namespace

int Sysdeps<SetSid>::operator()(pid_t *sid) {
	na_handle_t process = NA_HANDLE_INVALID;
	if (int error = open_process_capability(0, process); error != 0)
		return error;
	naos::system::Process::set_session_request request{};
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_SET_SESSION,
	    request,
	    naos::system::Process::encode_set_session_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return error;
	naos::system::Process::set_session_response response{};
	if (!naos::system::Process::decode_set_session_response(
	        result.bytes, result.byte_count, response
	    )
	    || result.resource_count != 0) {
		naos_native::destroy_result(result);
		return EIO;
	}
	*sid = static_cast<pid_t>(response.session);
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<GetPgid>::operator()(pid_t pid, pid_t *pgid) {
	na_handle_t process = NA_HANDLE_INVALID;
	if (int error = open_process_capability(pid, process); error != 0)
		return error;
	naos::system::Process::get_process_group_request request{};
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_GET_PROCESS_GROUP,
	    request,
	    naos::system::Process::encode_get_process_group_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return error;
	naos::system::Process::get_process_group_response response{};
	if (!naos::system::Process::decode_get_process_group_response(
	        result.bytes, result.byte_count, response
	    )
	    || result.resource_count != 0) {
		naos_native::destroy_result(result);
		return EIO;
	}
	*pgid = static_cast<pid_t>(response.process_group);
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<SetPgid>::operator()(pid_t pid, pid_t pgid) {
	na_handle_t process = NA_HANDLE_INVALID;
	if (int error = open_process_capability(pid, process); error != 0)
		return error;
	naos::system::Process::set_process_group_request request{};
	request.process_group = pgid;
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_SET_PROCESS_GROUP,
	    request,
	    naos::system::Process::encode_set_process_group_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return error;
	if (result.byte_count != 0 || result.resource_count != 0) {
		naos_native::destroy_result(result);
		return EIO;
	}
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<GetSid>::operator()(pid_t pid, pid_t *sid) {
	na_handle_t process = NA_HANDLE_INVALID;
	if (int error = open_process_capability(pid, process); error != 0)
		return error;
	naos::system::Process::get_session_request request{};
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_GET_SESSION,
	    request,
	    naos::system::Process::encode_get_session_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return error;
	naos::system::Process::get_session_response response{};
	if (!naos::system::Process::decode_get_session_response(
	        result.bytes, result.byte_count, response
	    )
	    || result.resource_count != 0) {
		naos_native::destroy_result(result);
		return EIO;
	}
	*sid = static_cast<pid_t>(response.session);
	naos_native::destroy_result(result);
	return 0;
}

namespace {

constexpr uint64_t terminal_readable_bit = 0x001;
constexpr uint64_t terminal_writable_bit = 0x004;
constexpr uint64_t terminal_error_bit = 0x008;
constexpr uint64_t terminal_hangup_bit = 0x010;

struct terminal_poll_entry {
	int fd = -1;
	bool master = false;
	na_handle_t invocation = NA_HANDLE_INVALID;
	uint8_t *wire = nullptr;
	uint32_t events = 0;
};

uint32_t terminal_poll_revents(uint64_t ready_mask, uint64_t hangup_mask, uint32_t events) {
	uint32_t revents = 0;
	if ((events & (POLLIN | POLLPRI)) != 0 && (ready_mask & terminal_readable_bit) != 0)
		revents |= POLLIN;
	if ((events & POLLOUT) != 0 && (ready_mask & terminal_writable_bit) != 0)
		revents |= POLLOUT;
	if ((ready_mask & terminal_hangup_bit) != 0 || (hangup_mask & terminal_hangup_bit) != 0)
		revents |= POLLHUP;
	if ((ready_mask & terminal_error_bit) != 0)
		revents |= POLLERR;
	return revents;
}

int terminal_submit_watch(
    const naos_native::fd_slot &slot,
    uint64_t mask,
    uint64_t generation,
    na_handle_t &invocation,
    uint8_t *wire
) {
	auto transport = naos_native::make_transport();
	na_status_t status = NA_STATUS_OK;
	if (slot.master) {
		naos::system::TerminalMaster::watch_request request{};
		request.mask = mask;
		request.observed_generation = generation;
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status = client.submit_watch(request, nullptr, 0, &invocation, wire, 256);
	} else {
		naos::system::TerminalSlave::watch_request request{};
		request.mask = mask;
		request.observed_generation = generation;
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status = client.submit_watch(request, nullptr, 0, &invocation, wire, 256);
	}
	return status == NA_STATUS_OK ? 0 : naos_native::status_errno(status);
}

int terminal_query(
    const naos_native::fd_slot &slot,
    uint64_t mask,
    uint32_t events,
    uint32_t &revents,
    uint64_t &generation,
    const struct timespec *deadline
) {
	revents = 0;
	generation = 0;
	std::uint8_t wire[256] = {};
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	auto transport = naos_native::make_transport();
	na_status_t status = NA_STATUS_OK;
	if (slot.master) {
		naos::system::TerminalMaster::query_request request{};
		request.mask = mask;
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status = client.submit_query(request, nullptr, 0, &invocation, wire, sizeof(wire));
		const int wait_error =
		    status == NA_STATUS_OK ? naos_native::wait_service_invocation(invocation, deadline) : 0;
		if (wait_error != 0) {
			(void)_na_invocation_cancel(invocation);
			(void)_na_handle_close(invocation);
			return wait_error;
		}
		if (status == NA_STATUS_OK) {
			naos::system::TerminalMaster::query_response response{};
			status =
			    client.take_query(invocation, response, wire, sizeof(wire), nullptr, 0, result);
			if (status == NA_STATUS_OK && naos::result_errno(result) == 0) {
				revents = terminal_poll_revents(
				    response.readiness.ready_mask, response.readiness.hangup_mask, events
				);
				generation = response.readiness.generation;
			}
		}
	} else {
		naos::system::TerminalSlave::query_request request{};
		request.mask = mask;
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status = client.submit_query(request, nullptr, 0, &invocation, wire, sizeof(wire));
		const int wait_error =
		    status == NA_STATUS_OK ? naos_native::wait_service_invocation(invocation, deadline) : 0;
		if (wait_error != 0) {
			(void)_na_invocation_cancel(invocation);
			(void)_na_handle_close(invocation);
			return wait_error;
		}
		if (status == NA_STATUS_OK) {
			naos::system::TerminalSlave::query_response response{};
			status =
			    client.take_query(invocation, response, wire, sizeof(wire), nullptr, 0, result);
			if (status == NA_STATUS_OK && naos::result_errno(result) == 0) {
				revents = terminal_poll_revents(
				    response.readiness.ready_mask, response.readiness.hangup_mask, events
				);
				generation = response.readiness.generation;
			}
		}
	}
	if (invocation != NA_HANDLE_INVALID)
		(void)_na_handle_close(invocation);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	return naos::result_errno(result);
}

int terminal_take_watch(
    const naos_native::fd_slot &slot,
    na_handle_t invocation,
    uint8_t *wire,
    uint32_t events,
    uint32_t &revents
) {
	revents = 0;
	auto transport = naos_native::make_transport();
	na_result_frame_t result{};
	na_status_t status = NA_STATUS_OK;
	if (slot.master) {
		naos::system::TerminalMaster::watch_response response{};
		auto client =
		    naos::system::TerminalMaster::TerminalMasterClient(transport.async(), slot.handle);
		status = client.take_watch(invocation, response, wire, 256, nullptr, 0, result);
		if (status == NA_STATUS_OK && result.execution_outcome == NA_EXECUTION_NONE
		    && result.protocol_error == 0)
			revents = terminal_poll_revents(
			    response.readiness.ready_mask, response.readiness.hangup_mask, events
			);
	} else {
		naos::system::TerminalSlave::watch_response response{};
		auto client =
		    naos::system::TerminalSlave::TerminalSlaveClient(transport.async(), slot.handle);
		status = client.take_watch(invocation, response, wire, 256, nullptr, 0, result);
		if (status == NA_STATUS_OK && result.execution_outcome == NA_EXECUTION_NONE
		    && result.protocol_error == 0)
			revents = terminal_poll_revents(
			    response.readiness.ready_mask, response.readiness.hangup_mask, events
			);
	}
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	return naos::result_errno(result);
}

void terminal_cancel_and_close(terminal_poll_entry &entry) {
	if (entry.invocation != NA_HANDLE_INVALID) {
		(void)_na_invocation_cancel(entry.invocation);
		(void)_na_handle_close(entry.invocation);
		entry.invocation = NA_HANDLE_INVALID;
	}
	if (entry.wire != nullptr) {
		getAllocator().deallocate(entry.wire, 256);
		entry.wire = nullptr;
	}
}

} // namespace

int Sysdeps<Poll>::operator()(struct pollfd *fds, nfds_t count, int timeout, int *num_events) {
	if (fds == nullptr && count != 0) {
		*num_events = 0;
		return EFAULT;
	}
	if (count > 1024)
		return EINVAL;
	const int requested_timeout = timeout;
	int64_t deadline_us = 0;
	if (requested_timeout > 0) {
		na_time_clock_t now{};
		if (_s_clock(1, &now) != 0) {
			*num_events = 0;
			return EIO;
		}
		deadline_us = now.tv_sec * 1000000 + now.tv_nsec / 1000
		              + static_cast<int64_t>(requested_timeout) * 1000;
	}

retry_terminal_watch:
	terminal_poll_entry *terminal_entries = nullptr;
	if (count != 0) {
		terminal_entries = static_cast<terminal_poll_entry *>(
		    getAllocator().allocate(sizeof(terminal_poll_entry) * static_cast<std::size_t>(count))
		);
		if (terminal_entries == nullptr)
			return ENOMEM;
		memset(terminal_entries, 0, sizeof(terminal_poll_entry) * static_cast<std::size_t>(count));
	}
	na_handle_t wait_handles[1024] = {};
	na_epoll_event_t wait_registrations[1024] = {};
	na_epoll_event_t returned_events[1024] = {};
	uint64_t wait_count = 0;
	auto append_wait = [&](na_handle_t handle, uint64_t events) {
		if (handle == NA_HANDLE_INVALID || events == 0)
			return;
		for (uint64_t index = 0; index < wait_count; index++) {
			if (wait_handles[index] == handle) {
				wait_registrations[index].events |= events;
				return;
			}
		}
		if (wait_count < 1024) {
			wait_handles[wait_count] = handle;
			wait_registrations[wait_count] = {events, wait_count};
			wait_count++;
		}
	};
	int ready = 0;
	struct timespec query_deadline{};
	const struct timespec *query_deadline_ptr = nullptr;
	if (requested_timeout == 0) {
		query_deadline_ptr = &query_deadline;
	} else if (requested_timeout > 0 && deadline_us > 0) {
		query_deadline.tv_sec = static_cast<time_t>(deadline_us / 1000000);
		query_deadline.tv_nsec = static_cast<long>((deadline_us % 1000000) * 1000);
		query_deadline_ptr = &query_deadline;
	} else if (requested_timeout > 0) {
		query_deadline_ptr = &query_deadline;
	}
	for (nfds_t i = 0; i < count; i++) {
		fds[i].revents = 0;
		terminal_entries[i] = {};
		const auto slot = naos_native::slot_for_fd(fds[i].fd);
		if (slot.handle == NA_HANDLE_INVALID) {
			fds[i].revents = POLLNVAL;
			ready++;
			continue;
		}
		if (slot.kind == naos_native::descriptor_kind::pseudo
		    || slot.kind == naos_native::descriptor_kind::entropy
		    || slot.kind == naos_native::descriptor_kind::memory
		    || slot.kind == naos_native::descriptor_kind::rtc) {
			fds[i].revents = fds[i].events & (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM);
			if (fds[i].revents != 0)
				ready++;
			continue;
		}
		if (!slot.terminal) {
			if (slot.kind == naos_native::descriptor_kind::socket
			    && (slot.sock_domain == AF_INET || slot.sock_domain == AF_INET6)) {
				if ((fds[i].events & (POLLIN | POLLPRI)) != 0
				    && slot.sock_rx_event != NA_HANDLE_INVALID) {
					na_handle_info_t rx_info{};
					rx_info.struct_size = sizeof(rx_info);
					if (_na_handle_get_info(slot.sock_rx_event, &rx_info) == NA_STATUS_OK
					    && (rx_info.signals & NA_SIGNAL_READABLE) != 0)
						fds[i].revents |= POLLIN;
					else
						append_wait(slot.sock_rx_event, NA_EPOLL_EVENT_READABLE);
				}
				if ((fds[i].events & POLLOUT) != 0 && slot.sock_tx_event != NA_HANDLE_INVALID) {
					na_handle_info_t tx_info{};
					tx_info.struct_size = sizeof(tx_info);
					if (_na_handle_get_info(slot.sock_tx_event, &tx_info) == NA_STATUS_OK
					    && (tx_info.signals & NA_SIGNAL_READABLE) != 0)
						fds[i].revents |= POLLOUT;
					else
						append_wait(slot.sock_tx_event, NA_EPOLL_EVENT_READABLE);
				}
				if (fds[i].revents != 0)
					ready++;
				continue;
			}
			na_handle_info_t info{};
			info.struct_size = sizeof(info);
			const auto status = _na_handle_get_info(slot.handle, &info);
			if (status != NA_STATUS_OK) {
				fds[i].revents = POLLNVAL;
				ready++;
				continue;
			}
			if (slot.kind == naos_native::descriptor_kind::pidfd) {
				if ((info.signals & (NA_SIGNAL_COMPLETED | NA_SIGNAL_OBJECT_REVOKED)) != 0) {
					if ((fds[i].events & (POLLIN | POLLPRI)) != 0)
						fds[i].revents |= POLLIN;
					if (fds[i].revents != 0)
						ready++;
				} else if ((fds[i].events & (POLLIN | POLLPRI)) != 0) {
					append_wait(slot.handle, NA_EPOLL_EVENT_READABLE);
				}
				continue;
			}
			if (info.binding == NA_BINDING_CLIENT_END
			    && (info.scope == NA_SCOPE_FILE || info.scope == NA_SCOPE_DIRECTORY)) {
				// A regular file remains readable at EOF. The endpoint's
				// readiness describes protocol traffic, not file data.
				if (info.signals & NA_SIGNAL_OBJECT_REVOKED)
					fds[i].revents = POLLERR;
				else if (info.signals & NA_SIGNAL_PEER_CLOSED)
					fds[i].revents = POLLHUP;
				else
					fds[i].revents = fds[i].events & (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM);
				if (fds[i].revents != 0)
					ready++;
				continue;
			}
			na_signal_t signals = NA_SIGNAL_PEER_CLOSED;
			if ((fds[i].events & (POLLIN | POLLPRI)) != 0)
				signals |= NA_SIGNAL_READABLE;
			if ((fds[i].events & POLLOUT) != 0)
				signals |= NA_SIGNAL_WRITABLE;
			uint64_t event_mask = NA_EPOLL_EVENT_HANGUP;
			if ((fds[i].events & (POLLIN | POLLPRI)) != 0)
				event_mask |= NA_EPOLL_EVENT_READABLE;
			if ((fds[i].events & POLLOUT) != 0)
				event_mask |= NA_EPOLL_EVENT_WRITABLE;
			append_wait(slot.handle, event_mask);
			if ((info.signals & signals) != 0) {
				if ((info.signals & NA_SIGNAL_READABLE) != 0
				    && (fds[i].events & (POLLIN | POLLPRI)) != 0)
					fds[i].revents |= POLLIN;
				if ((info.signals & NA_SIGNAL_WRITABLE) != 0 && (fds[i].events & POLLOUT) != 0)
					fds[i].revents |= POLLOUT;
				if ((info.signals & NA_SIGNAL_PEER_CLOSED) != 0)
					fds[i].revents |= POLLHUP;
				if (fds[i].revents != 0)
					ready++;
			}
			continue;
		}

		uint64_t mask = 0;
		if ((fds[i].events & (POLLIN | POLLPRI)) != 0)
			mask |= terminal_readable_bit;
		if ((fds[i].events & POLLOUT) != 0)
			mask |= terminal_writable_bit;
		uint32_t initial_revents = 0;
		uint64_t generation = 0;
		const int query_error = terminal_query(
		    slot, mask, fds[i].events, initial_revents, generation, query_deadline_ptr
		);
		if (query_error == ETIMEDOUT) {
			// The terminal service did not answer within the poll deadline.
			// Report no readiness for this descriptor instead of blocking
			// past the caller's timeout; the descriptor remains valid.
			continue;
		}
		if (query_error != 0) {
			fds[i].revents = POLLNVAL;
			ready++;
			continue;
		}
		if (initial_revents != 0) {
			fds[i].revents = initial_revents;
			ready++;
			continue;
		}
		terminal_entries[i].fd = fds[i].fd;
		terminal_entries[i].master = slot.master;
		terminal_entries[i].events = fds[i].events;
		auto *wire = static_cast<uint8_t *>(getAllocator().allocate(256));
		if (wire == nullptr) {
			fds[i].revents = POLLNVAL;
			ready++;
			continue;
		}
		terminal_entries[i].wire = wire;
		const int watch_error =
		    terminal_submit_watch(slot, mask, generation, terminal_entries[i].invocation, wire);
		if (watch_error != 0) {
			getAllocator().deallocate(wire, 256);
			terminal_entries[i].wire = nullptr;
			fds[i].revents = POLLNVAL;
			ready++;
			continue;
		}
		append_wait(
		    terminal_entries[i].invocation, NA_EPOLL_EVENT_READABLE | NA_EPOLL_EVENT_HANGUP
		);
	}

	auto wait_registered = [&](const struct timespec *deadline) -> na_status_t {
		if (wait_count == 0)
			return NA_STATUS_OK;
		na_handle_t epoll = NA_HANDLE_INVALID;
		na_status_t status = nao::event_loop::create(epoll);
		if (status == NA_STATUS_OK) {
			for (uint64_t index = 0; index < wait_count; index++) {
				status = nao::event_loop::control(
				    epoll, NA_EPOLL_CTL_ADD, wait_handles[index], &wait_registrations[index]
				);
				if (status != NA_STATUS_OK)
					break;
			}
		}
		if (status == NA_STATUS_OK) {
			uint64_t actual = 0;
			status = nao::event_loop::wait(epoll, returned_events, wait_count, actual, deadline);
		}
		if (epoll != NA_HANDLE_INVALID)
			(void)_na_handle_close(epoll);
		return status;
	};

	bool retry_terminal_watch = false;
	if (ready == 0 && (wait_count != 0 || timeout != 0)) {
		if (timeout < 0) {
			if (wait_count != 0) {
				const auto status = wait_registered(nullptr);
				if (status != NA_STATUS_OK && status != NA_STATUS_WAIT_TIMED_OUT) {
					for (nfds_t i = 0; i < count; i++)
						terminal_cancel_and_close(terminal_entries[i]);
					getAllocator().deallocate(
					    terminal_entries,
					    sizeof(terminal_poll_entry) * static_cast<std::size_t>(count)
					);
					*num_events = 0;
					return naos_native::status_errno(status);
				}
			} else {
				while (true) {
					na_time_clock_t delay{};
					delay.tv_sec = 1;
					const int sleep_error = _s_sleep(&delay);
					if (sleep_error != 0) {
						for (nfds_t i = 0; i < count; i++)
							terminal_cancel_and_close(terminal_entries[i]);
						if (terminal_entries != nullptr)
							getAllocator().deallocate(
							    terminal_entries,
							    sizeof(terminal_poll_entry) * static_cast<std::size_t>(count)
							);
						*num_events = 0;
						return naos_syscall_error(sleep_error);
					}
				}
			}
		} else {
			na_time_clock_t now{};
			if (_s_clock(1, &now) != 0) {
				for (nfds_t i = 0; i < count; i++)
					terminal_cancel_and_close(terminal_entries[i]);
				if (terminal_entries != nullptr)
					getAllocator().deallocate(
					    terminal_entries,
					    sizeof(terminal_poll_entry) * static_cast<std::size_t>(count)
					);
				*num_events = 0;
				return EIO;
			}
			const int64_t now_us = now.tv_sec * 1000000 + now.tv_nsec / 1000;
			const int64_t remaining_us = deadline_us - now_us;
			if (remaining_us > 0) {
				na_time_clock_t remaining{};
				remaining.tv_sec = static_cast<time_t>(remaining_us / 1000000);
				remaining.tv_nsec = static_cast<int64_t>((remaining_us % 1000000) * 1000);
				if (wait_count != 0) {
					struct timespec deadline{};
					deadline.tv_sec = static_cast<time_t>(deadline_us / 1000000);
					deadline.tv_nsec = static_cast<long>((deadline_us % 1000000) * 1000);
					const auto status = wait_registered(&deadline);
					if (status != NA_STATUS_OK && status != NA_STATUS_WAIT_TIMED_OUT) {
						for (nfds_t i = 0; i < count; i++)
							terminal_cancel_and_close(terminal_entries[i]);
						getAllocator().deallocate(
						    terminal_entries,
						    sizeof(terminal_poll_entry) * static_cast<std::size_t>(count)
						);
						*num_events = 0;
						return naos_native::status_errno(status);
					}
				} else {
					const int sleep_error = _s_sleep(&remaining);
					if (sleep_error != 0) {
						for (nfds_t i = 0; i < count; i++)
							terminal_cancel_and_close(terminal_entries[i]);
						if (terminal_entries != nullptr)
							getAllocator().deallocate(
							    terminal_entries,
							    sizeof(terminal_poll_entry) * static_cast<std::size_t>(count)
							);
						*num_events = 0;
						return naos_syscall_error(sleep_error);
					}
				}
			}
		}

		ready = 0;
		for (nfds_t i = 0; i < count; i++) {
			if (fds[i].revents & POLLNVAL)
				continue;
			const auto slot = naos_native::slot_for_fd(fds[i].fd);
			if (slot.handle == NA_HANDLE_INVALID) {
				fds[i].revents = POLLNVAL;
				ready++;
				continue;
			}
			if (slot.terminal) {
				auto &entry = terminal_entries[i];
				if (entry.invocation == NA_HANDLE_INVALID)
					continue;
				na_handle_info_t invocation_info{};
				invocation_info.struct_size = sizeof(invocation_info);
				if (_na_handle_get_info(entry.invocation, &invocation_info) != NA_STATUS_OK
				    || (invocation_info.signals & (NA_SIGNAL_COMPLETED | NA_SIGNAL_PEER_CLOSED))
				           == 0) {
					terminal_cancel_and_close(entry);
					continue;
				}
				uint32_t revents = 0;
				const int take_error =
				    terminal_take_watch(slot, entry.invocation, entry.wire, entry.events, revents);
				if (take_error != 0) {
					fds[i].revents = POLLNVAL;
					ready++;
				} else if (revents != 0) {
					fds[i].revents = revents;
					ready++;
				} else
					retry_terminal_watch = true;
				terminal_cancel_and_close(entry);
				continue;
			}
			if (slot.kind == naos_native::descriptor_kind::socket
			    && (slot.sock_domain == AF_INET || slot.sock_domain == AF_INET6)) {
				if ((fds[i].events & (POLLIN | POLLPRI)) != 0
				    && slot.sock_rx_event != NA_HANDLE_INVALID) {
					na_handle_info_t rx_info{};
					rx_info.struct_size = sizeof(rx_info);
					if (_na_handle_get_info(slot.sock_rx_event, &rx_info) == NA_STATUS_OK
					    && (rx_info.signals & NA_SIGNAL_READABLE) != 0)
						fds[i].revents |= POLLIN;
				}
				if ((fds[i].events & POLLOUT) != 0 && slot.sock_tx_event != NA_HANDLE_INVALID) {
					na_handle_info_t tx_info{};
					tx_info.struct_size = sizeof(tx_info);
					if (_na_handle_get_info(slot.sock_tx_event, &tx_info) == NA_STATUS_OK
					    && (tx_info.signals & NA_SIGNAL_READABLE) != 0)
						fds[i].revents |= POLLOUT;
				}
				if (fds[i].revents != 0)
					ready++;
				continue;
			}
			na_handle_info_t info{};
			info.struct_size = sizeof(info);
			if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK) {
				fds[i].revents = POLLNVAL;
				ready++;
				continue;
			}
			if ((info.signals & (NA_SIGNAL_READABLE | NA_SIGNAL_COMPLETED)) != 0
			    && (fds[i].events & (POLLIN | POLLPRI)) != 0)
				fds[i].revents |= POLLIN;
			if ((info.signals & NA_SIGNAL_WRITABLE) != 0 && (fds[i].events & POLLOUT) != 0)
				fds[i].revents |= POLLOUT;
			if ((info.signals & (NA_SIGNAL_PEER_CLOSED | NA_SIGNAL_OBJECT_REVOKED)) != 0)
				fds[i].revents |= POLLHUP;
			if (fds[i].revents != 0)
				ready++;
		}
	}

	for (nfds_t i = 0; i < count; i++) {
		terminal_cancel_and_close(terminal_entries[i]);
	}
	if (terminal_entries != nullptr)
		getAllocator().deallocate(
		    terminal_entries, sizeof(terminal_poll_entry) * static_cast<std::size_t>(count)
		);
	if (ready == 0 && retry_terminal_watch) {
		if (requested_timeout < 0)
			goto retry_terminal_watch;
		if (requested_timeout > 0) {
			na_time_clock_t now{};
			if (_s_clock(1, &now) != 0) {
				*num_events = 0;
				return EIO;
			}
			const int64_t remaining_us = deadline_us - (now.tv_sec * 1000000 + now.tv_nsec / 1000);
			if (remaining_us > 0) {
				timeout = static_cast<int>((remaining_us + 999) / 1000);
				goto retry_terminal_watch;
			}
		}
	}
	*num_events = ready;
	return 0;
}

int Sysdeps<Pselect>::operator()(
    int num_fds,
    fd_set *read_set,
    fd_set *write_set,
    fd_set *except_set,
    const struct timespec *timeout,
    const sigset_t *sigmask,
    int *num_events
) {
	if (num_fds < 0 || num_fds > FD_SETSIZE || num_events == nullptr)
		return EINVAL;
	if (timeout != nullptr
	    && (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000L))
		return EINVAL;

	// NaOS currently has no signal-mask trampoline. Polling the descriptors is
	// still useful and preserves the readiness/timeout contract; the mask is
	// intentionally ignored until the signal ABI can apply it atomically.
	(void)sigmask;

	int timeout_ms = -1;
	if (timeout != nullptr) {
		const uint64_t seconds = static_cast<uint64_t>(timeout->tv_sec);
		const uint64_t milliseconds =
		    static_cast<uint64_t>((timeout->tv_nsec + 999999L) / 1000000L);
		if (seconds > static_cast<uint64_t>(INT_MAX) / 1000
		    || seconds * 1000 > static_cast<uint64_t>(INT_MAX) - milliseconds) {
			timeout_ms = INT_MAX;
		} else {
			timeout_ms = static_cast<int>(seconds * 1000 + milliseconds);
		}
	}

	struct pollfd *pollfds = nullptr;
	if (num_fds != 0) {
		pollfds = static_cast<struct pollfd *>(
		    getAllocator().allocate(sizeof(struct pollfd) * static_cast<std::size_t>(num_fds))
		);
		if (pollfds == nullptr)
			return ENOMEM;
	}
	for (int fd = 0; fd < num_fds; fd++) {
		short events = 0;
		if (read_set != nullptr && FD_ISSET(fd, read_set))
			events |= POLLIN;
		if (write_set != nullptr && FD_ISSET(fd, write_set))
			events |= POLLOUT;
		if (except_set != nullptr && FD_ISSET(fd, except_set))
			events |= POLLPRI;
		pollfds[fd] = {fd, events, 0};
	}

	int poll_events = 0;
	const int error =
	    Sysdeps<Poll>{}(pollfds, static_cast<nfds_t>(num_fds), timeout_ms, &poll_events);
	if (error != 0) {
		if (pollfds != nullptr)
			getAllocator().deallocate(
			    pollfds, sizeof(struct pollfd) * static_cast<std::size_t>(num_fds)
			);
		return error;
	}

	if (read_set != nullptr)
		FD_ZERO(read_set);
	if (write_set != nullptr)
		FD_ZERO(write_set);
	if (except_set != nullptr)
		FD_ZERO(except_set);

	int ready = 0;
	for (int fd = 0; fd < num_fds; fd++) {
		const short revents = pollfds[fd].revents;
		if ((revents & POLLNVAL) != 0) {
			if (pollfds != nullptr)
				getAllocator().deallocate(
				    pollfds, sizeof(struct pollfd) * static_cast<std::size_t>(num_fds)
				);
			return EBADF;
		}
		bool selected = false;
		if (read_set != nullptr && (revents & (POLLIN | POLLHUP | POLLERR)) != 0
		    && (pollfds[fd].events & POLLIN) != 0) {
			FD_SET(fd, read_set);
			selected = true;
		}
		if (write_set != nullptr && (revents & (POLLOUT | POLLHUP | POLLERR)) != 0
		    && (pollfds[fd].events & POLLOUT) != 0) {
			FD_SET(fd, write_set);
			selected = true;
		}
		if (except_set != nullptr && (revents & POLLPRI) != 0
		    && (pollfds[fd].events & POLLPRI) != 0) {
			FD_SET(fd, except_set);
			selected = true;
		}
		if (selected)
			ready++;
	}
	if (pollfds != nullptr)
		getAllocator().deallocate(
		    pollfds, sizeof(struct pollfd) * static_cast<std::size_t>(num_fds)
		);
	*num_events = ready;
	return 0;
}

// mlibc assumes that anonymous memory returned by sys_vm_map() is zeroed by the kernel / whatever
// is behind the sysdeps
int Sysdeps<VmMap>::operator()(
    void *hint, size_t size, int prot, int flags, int fd, off_t offset, void **window
) {
	if (offset < 0)
		return EINVAL;
	uint32_t mmap_flags = 0;
	if (prot & PROT_READ) {
		mmap_flags |= NA_MEMORY_MAP_READ;
	}
	if (prot & PROT_WRITE) {
		mmap_flags |= NA_MEMORY_MAP_WRITE;
	}
	if (prot & PROT_EXEC) {
		mmap_flags |= NA_MEMORY_MAP_EXEC;
	}
	if (flags & MAP_SHARED) {
		mmap_flags |= NA_MEMORY_MAP_SHARED;
	}
	na_memory_map_frame_t frame{};
	frame.struct_size = sizeof(frame);
	frame.flags = mmap_flags;
	frame.hint = reinterpret_cast<uint64_t>(hint);
	frame.object = NA_HANDLE_INVALID;
	na_handle_t materialized_object = NA_HANDLE_INVALID;
	if (!(flags & MAP_ANONYMOUS)) {
		frame.object = naos_native::handle_for_fd(fd);
		if (frame.object == NA_HANDLE_INVALID)
			return EBADF;
		// MAP_PRIVATE regular-file mapping: obtain only the file size, create a
		// read-only MemoryObject, and let the kernel page it through the File
		// capability one page at a time. MAP_SHARED and anonymous mappings are
		// untouched.
		if (!(flags & MAP_SHARED)
		    && naos_native::file_materialize_state
		           != naos_native::file_materialize_support::unavailable) {
			na_handle_info_t info{};
			info.struct_size = sizeof(info);
			if (_na_handle_get_info(frame.object, &info) == NA_STATUS_OK
			    && info.scope == NA_SCOPE_FILE) {
				const na_handle_t file_pager = frame.object;
				const int materialize_error =
				    naos_native::materialize_file(frame.object, materialized_object);
				if (materialize_error == 0) {
					frame.object = materialized_object;
					frame.pager = file_pager;
					naos_native::file_materialize_state =
					    naos_native::file_materialize_support::available;
				} else if (materialize_error == ENOTSUP || materialize_error == EPROTO) {
					// Transitional fallback: the peer does not implement
					// materialize (Phase-3 kernel VFS adapter); remember it and
					// use the legacy in-kernel file mapping below.
					naos_native::file_materialize_state =
					    naos_native::file_materialize_support::unavailable;
				} else if (
				    naos_native::file_materialize_state
				    == naos_native::file_materialize_support::unknown
				) {
					// Unknown support and a non-support error: retry the probe
					// on the next mapping rather than mis-reporting a failure.
					materialized_object = NA_HANDLE_INVALID;
				} else {
					return materialize_error;
				}
			}
		}
	}
	frame.offset = offset;
	frame.length = size;
	const auto status = _na_memory_map(&frame);
	if (materialized_object != NA_HANDLE_INVALID)
		_na_handle_close(materialized_object);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	*window = reinterpret_cast<void *>(frame.address);
	return 0;
}
int Sysdeps<VmProtect>::operator()(void *pointer, size_t size, int prot) {
	if (prot & ~(PROT_READ | PROT_WRITE | PROT_EXEC))
		return EINVAL;
	na_memory_protect_frame_t frame{};
	frame.struct_size = sizeof(frame);
	if (prot & PROT_READ)
		frame.flags |= NA_MEMORY_PROTECT_READ;
	if (prot & PROT_WRITE)
		frame.flags |= NA_MEMORY_PROTECT_WRITE;
	if (prot & PROT_EXEC)
		frame.flags |= NA_MEMORY_PROTECT_EXEC;
	frame.address = reinterpret_cast<uint64_t>(pointer);
	frame.length = size;
	return naos_native::status_errno(_na_memory_protect(&frame));
}

int Sysdeps<VmUnmap>::operator()(void *pointer, size_t size) {
	na_memory_unmap_frame_t frame{};
	frame.struct_size = sizeof(frame);
	frame.address = reinterpret_cast<uint64_t>(pointer);
	frame.length = size;
	return naos_native::status_errno(_na_memory_unmap(&frame));
}

void Sysdeps<Yield>::operator()() { _s_yield(); }

int Sysdeps<Sleep>::operator()(time_t *secs, long *nanos) {
	na_time_clock_t c;
	memset(&c, 0, sizeof(c));
	if (secs != nullptr) {
		c.tv_sec = *secs;
	}
	if (nanos != nullptr) {
		c.tv_nsec = *nanos;
	}
	return naos_syscall_error(_s_sleep(&c));
}

int Sysdeps<Fork>::operator()(pid_t *child) {
	if (!naos_native::loader_begin_fork())
		return EBUSY;
	int ret = _s_fork();
	naos_native::loader_finish_fork(ret == 0);
	*child = ret;
	if (ret < 0) {
		return naos_syscall_error(ret);
	}
	if (ret == 0)
		naos_native::reset_after_fork();
	return 0;
}

int Sysdeps<PrepareStack>::operator()(
    void **stack,
    void *entry,
    void *user_arg,
    void *tcb,
    size_t *stack_size,
    size_t *guard_size,
    void **stack_base
) {
	(void)stack_size;
	(void)guard_size;

	auto context =
	    static_cast<NaosThreadContext *>(getAllocator().allocate(sizeof(NaosThreadContext)));
	if (!context)
		return ENOMEM;

	context->entry = entry;
	context->user_arg = user_arg;
	context->tcb = tcb;
	*stack = context;
	*stack_base = nullptr;
	*stack_size = 0;
	*guard_size = 0;
	return 0;
}

void Sysdeps<PrepareStackCleanup>::operator()(
    void *stack, size_t stack_size, void *stack_base, size_t guard_size
) {
	(void)stack_size;
	(void)stack_base;
	(void)guard_size;
	if (stack)
		getAllocator().deallocate(stack, sizeof(NaosThreadContext));
}

[[noreturn]] void Sysdeps<ThreadExit>::operator()() {
	Tcb *retired_tcb = naos_native::pending_thread_exit_tcb;
	naos_native::pending_thread_exit_tcb = nullptr;
	auto self = mlibc::get_current_tcb();
	naos_native::loader_thread_event(NAOS_RUNTIME_THREAD_EXIT, self);

	// Generic pthread exit publishes didExit before its last use of the TCB.
	// A joiner on another CPU must wait until the loader slot and FS have both
	// been retired. Switch to a stack-backed TCB before permitting reclamation.
	Tcb exit_tcb{};
	exit_tcb.selfPointer = &exit_tcb;
	exit_tcb.tid = self->tid;
	__ensure(mlibc::sysdep<::TcbSet>(&exit_tcb) == 0);
	if (retired_tcb != nullptr) {
		destroyTcb(retired_tcb);
	} else {
		__atomic_store_n(&self->didExit, 2, __ATOMIC_RELEASE);
		mlibc::sysdep<::FutexWake>(&self->didExit, true);
	}
	_s_exit_thread(0);
	__builtin_unreachable();
}

int Sysdeps<Clone>::operator()(void *tcb, pid_t *pid_out, void *stack) {
	if (!naos_native::loader_thread_event(NAOS_RUNTIME_THREAD_PREPARE, tcb))
		return EAGAIN;
	int ret = _s_clone(reinterpret_cast<void *>(__mlibc_naos_thread_entry), stack, tcb);
	if (ret < 0) {
		naos_native::loader_thread_event(NAOS_RUNTIME_THREAD_CANCEL, tcb);
		return naos_syscall_error(ret);
	}

	*pid_out = ret;
	return 0;
}

void Sysdeps<TcbDestroy>::operator()(void *tcb) {
	if (__builtin_thread_pointer() == tcb) {
		if (!naos_native::loader_thread_event(NAOS_RUNTIME_THREAD_EXIT, tcb))
			return;
		naos_native::pending_thread_exit_tcb = static_cast<Tcb *>(tcb);
		return;
	}
	auto target = static_cast<Tcb *>(tcb);
	// didExit=1 is the generic pthread notification; didExit=2 is the NaOS
	// exit handshake after the terminating thread has switched away from FS.
	while (__atomic_load_n(&target->didExit, __ATOMIC_ACQUIRE) == 1)
		mlibc::sysdep<::FutexWait>(&target->didExit, 1, nullptr);
	destroyTcb(target);
}

int Sysdeps<Execve>::operator()(const char *path, char *const argv[], char *const envp[]) {
	int executable_fd = -1;
	int error = naos_native::open_path(path, O_RDONLY, 0, &executable_fd);
	if (error != 0)
		return error;

	const auto source = naos_native::handle_for_fd(executable_fd);
	na_handle_t executable = NA_HANDLE_INVALID;
	auto close_executable = [&] {
		if (executable_fd < 0)
			return 0;
		const int status = naos_native::close_fd(executable_fd);
		executable_fd = -1;
		return status;
	};
	const int materialize_error = naos_native::snapshot_file(source, executable);
	if (materialize_error != 0) {
		const int close_error = close_executable();
		if (close_error != 0)
			return close_error;
		return materialize_error;
	}

	na_process_exec_frame_t frame{};
	frame.struct_size = sizeof(frame);
	frame.executable = executable;
	frame.path = reinterpret_cast<uint64_t>(path);
	frame.argv = reinterpret_cast<uint64_t>(argv);
	frame.envp = reinterpret_cast<uint64_t>(envp);
	// The new image has fresh mlibc globals and must receive the existing
	// namespace capabilities from the kernel on its first bootstrap call.
	frame.root_directory = naos_native::root_directory();
	frame.current_directory = naos_native::current_directory();
	frame.service_directory = naos_native::service_directory;
	frame.inherited_fds = reinterpret_cast<uint64_t>(naos_native::exec_inherited_fd_buffer);
	frame.inherited_fd_count = naos_native::capture_exec_inherited_fds(executable_fd);
	frame.close_on_exec_handles =
	    reinterpret_cast<uint64_t>(naos_native::exec_close_on_exec_handle_buffer);
	frame.close_on_exec_count = naos_native::capture_exec_close_on_exec_handles(
	    executable_fd, frame.root_directory, frame.current_directory, frame.service_directory
	);
	const int64_t status = _na_process_exec(&frame);
	_na_handle_close(executable);
	(void)close_executable();
	// The exec syscall returns a NaOS status value. Preserve the POSIX
	// executable-format error used by execve/posix_spawn instead of exposing
	// NA_STATUS_NOT_SUPPORTED's numeric value as an unrelated errno.
	return status == NA_STATUS_NOT_SUPPORTED ? ENOEXEC : naos_native::status_errno(status);
}

int
Sysdeps<Waitpid>::operator()(pid_t pid, int *status, int flags, struct rusage *ru, pid_t *ret_pid) {
	na_handle_t process = NA_HANDLE_INVALID;
	const int64_t open_status =
	    _na_process_handle_open(pid > 0 ? static_cast<int64_t>(pid) : 0, &process);
	if (open_status != 0)
		return naos_syscall_error(open_status);

	naos_native::call_result result;
	int error = 0;
	const bool needs_waited_io_handle = pid <= 0 && ru != nullptr;
	if (pid > 0) {
		naos::system::Process::wait_request request{};
		request.flags = flags;
		error = naos_native::encoded_native_call(
		    process,
		    NA_METHOD_PROCESS_WAIT,
		    request,
		    naos::system::Process::encode_wait_request,
		    result
		);
	} else if (needs_waited_io_handle) {
		naos::system::Process::wait_children_with_process_io_request request{};
		request.pid = pid;
		request.flags = flags;
		error = naos_native::encoded_native_call(
		    process,
		    NA_METHOD_PROCESS_WAIT_CHILDREN_WITH_PROCESS_IO,
		    request,
		    naos::system::Process::encode_wait_children_with_process_io_request,
		    result
		);
	} else {
		naos::system::Process::wait_children_request request{};
		request.pid = pid;
		request.flags = flags;
		error = naos_native::encoded_native_call(
		    process,
		    NA_METHOD_PROCESS_WAIT_CHILDREN,
		    request,
		    naos::system::Process::encode_wait_children_request,
		    result
		);
	}
	if (error != 0) {
		(void)_na_handle_close(process);
		return error;
	}
	naos::system::Process::wait_response response{};
	bool decoded = false;
	uint64_t waited_process_resource = 0;
	auto copy_children_response = [&](const auto &children) {
		response.status = children.status;
		response.pid = children.pid;
		response.user_time_us = children.user_time_us;
		response.system_time_us = children.system_time_us;
		response.page_faults = children.page_faults;
		response.peak_rss_pages = children.peak_rss_pages;
		response.page_size = children.page_size;
		response.user_stack_pages = children.user_stack_pages;
		response.signals_delivered = children.signals_delivered;
		response.voluntary_context_switches = children.voluntary_context_switches;
		response.involuntary_context_switches = children.involuntary_context_switches;
		response.text_pages = children.text_pages;
		response.resident_pages = children.resident_pages;
	};
	if (pid > 0) {
		decoded =
		    naos::system::Process::decode_wait_response(result.bytes, result.byte_count, response);
	} else if (needs_waited_io_handle) {
		naos::system::Process::wait_children_with_process_io_response children{};
		decoded = naos::system::Process::decode_wait_children_with_process_io_response(
		    result.bytes, result.byte_count, children
		);
		if (decoded) {
			copy_children_response(children);
			waited_process_resource = children.waited_process.value;
		}
	} else {
		naos::system::Process::wait_children_response children{};
		decoded = naos::system::Process::decode_wait_children_response(
		    result.bytes, result.byte_count, children
		);
		if (decoded)
			copy_children_response(children);
	}
	const bool expects_waited_process_resource = needs_waited_io_handle;
	if (!decoded
	    || (expects_waited_process_resource
	            ? result.resource_count != 1 || waited_process_resource >= result.resource_count
				: result.resource_count != 0)) {
		naos_native::destroy_result(result);
		(void)_na_handle_close(process);
		return EIO;
	}
	uint64_t file_input_bytes = 0;
	uint64_t file_output_bytes = 0;
	const na_handle_t io_process =
	    expects_waited_process_resource ? result.resources[waited_process_resource] : process;
	if (response.pid > 0 && ru != nullptr)
		(void)naos_native::query_process_io(io_process, file_input_bytes, file_output_bytes);
	(void)_na_handle_close(process);
	if (status)
		*status = static_cast<int>(response.status);
	if (ret_pid)
		*ret_pid = static_cast<pid_t>(response.pid);
	if (ru) {
		memset(ru, 0, sizeof(*ru));
		ru->ru_utime.tv_sec = response.user_time_us / 1'000'000;
		ru->ru_utime.tv_usec = response.user_time_us % 1'000'000;
		ru->ru_stime.tv_sec = response.system_time_us / 1'000'000;
		ru->ru_stime.tv_usec = response.system_time_us % 1'000'000;
		// NaOS currently exposes one aggregate VM fault counter.  Report it as
		// minor faults; major-vs-minor classification will be added when the
		// pager/block path exposes physical-I/O fault attribution.
		ru->ru_minflt = static_cast<long>(response.page_faults);
		ru->ru_majflt = 0;
		if (response.page_size != 0)
			ru->ru_maxrss =
			    static_cast<long>((response.peak_rss_pages * response.page_size) / 1024);
		if (response.page_size != 0) {
			ru->ru_isrss =
			    static_cast<long>((response.user_stack_pages * response.page_size) / 1024);
			ru->ru_ixrss = static_cast<long>((response.text_pages * response.page_size) / 1024);
			ru->ru_idrss = static_cast<long>((response.resident_pages * response.page_size) / 1024);
		}
		const uint64_t input_blocks = file_input_bytes / 512;
		const uint64_t output_blocks = file_output_bytes / 512;
		ru->ru_inblock = input_blocks > static_cast<uint64_t>(LONG_MAX)
		                     ? LONG_MAX
		                     : static_cast<long>(input_blocks);
		ru->ru_oublock = output_blocks > static_cast<uint64_t>(LONG_MAX)
		                     ? LONG_MAX
		                     : static_cast<long>(output_blocks);
		ru->ru_nsignals = static_cast<long>(response.signals_delivered);
		ru->ru_nvcsw = static_cast<long>(response.voluntary_context_switches);
		ru->ru_nivcsw = static_cast<long>(response.involuntary_context_switches);
	}
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<Access>::operator()(const char *path, int mode) {
	return sysdep<Faccessat>(AT_FDCWD, path, mode, 0);
}

int Sysdeps<GetCwd>::operator()(char *buffer, size_t size) {
	if (buffer == nullptr || size == 0)
		return EINVAL;
	naos_native::call_result result;
	naos::system::Directory::path_request request{};
	const int error = naos_native::encoded_native_call(
	    naos_native::current_directory(),
	    NA_METHOD_DIRECTORY_PATH,
	    request,
	    naos::system::Directory::encode_path_request,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Directory::path_response response{};
	if (!naos::system::Directory::decode_path_response(result.bytes, result.byte_count, response)
	    || response.path.size + 1 > size) {
		naos_native::destroy_result(result);
		return result.byte_count == 0 ? EIO : ERANGE;
	}
	memcpy(buffer, response.path.data, response.path.size);
	buffer[response.path.size] = 0;
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<Chdir>::operator()(const char *path) {
	na_handle_t directory = NA_HANDLE_INVALID;
	int error =
	    naos_native::open_directory_handle(naos_native::current_directory(), path, 0, directory);
	if (error != 0)
		return error;
	// Runtime binding swap only: the peer's SET_CURRENT is a frozen no-op
	// (PRD §5.3 item 4) and process directory state stays userland-owned.
	naos_native::directory_binding *binding = naos_native::binding_acquire(directory, false);
	if (binding == nullptr) {
		_na_handle_close(directory);
		return ENOMEM;
	}
	naos_native::set_current_binding(binding);
	return 0;
}

int Sysdeps<Fchdir>::operator()(int fd) {
	const auto source = naos_native::directory_for_fd(fd);
	if (source == NA_HANDLE_INVALID)
		return EBADF;
	// PRD §5.2 rule: fchdir shares the descriptor's native handle via a
	// counted claim; never duplicates a Directory handle.
	naos_native::directory_binding *binding = naos_native::binding_acquire(source, true);
	if (binding == nullptr)
		return ENOMEM;
	naos_native::set_current_binding(binding);
	return 0;
}

int Sysdeps<Chroot>::operator()(const char *path) {
	na_handle_t directory = NA_HANDLE_INVALID;
	int error = naos_native::open_directory_handle(
	    naos_native::current_directory(), path, NA_DIRECTORY_OPEN_FLAG_CHROOT, directory
	);
	if (error != 0)
		return error;
	// The CHROOT open flag yields an endpoint with the target as its visible
	// root; root and cwd attach to that SAME binding (PRD §6.3).
	naos_native::directory_binding *binding = naos_native::binding_acquire(directory, false);
	if (binding == nullptr) {
		_na_handle_close(directory);
		return ENOMEM;
	}
	naos_native::set_root_and_current_binding(binding);
	return 0;
}
int Sysdeps<OpenDir>::operator()(const char *path, int *handle) {
	return naos_native::open_path(path, O_RDONLY | O_DIRECTORY, 0, handle);
}

int Sysdeps<Openat>::operator()(int dirfd, const char *path, int flags, mode_t mode, int *fd) {
	const auto directory = naos_native::directory_for_fd(dirfd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	return naos_native::open_path_at(directory, path, flags, mode, fd);
}

int
Sysdeps<ReadEntries>::operator()(int handle, void *buffer, size_t max_size, size_t *bytes_read) {
	if (buffer == nullptr || max_size < sizeof(dirent) || bytes_read == nullptr)
		return EINVAL;
	*bytes_read = 0;
	auto directory = naos_native::handle_for_fd(handle);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Directory::list_request request{};
	dirent *output = static_cast<dirent *>(buffer);
	const uint64_t offset = static_cast<uint64_t>(output->d_off);
	// The caller's buffer is the record budget: the service fills the region up
	// to that and reports how many bytes it wrote.
	uint64_t budget = max_size;
	if (budget > NA_CHANNEL_MAX_MESSAGE_BYTES)
		budget = NA_CHANNEL_MAX_MESSAGE_BYTES;
	request.offset = offset;
	request.requested_bytes = budget;
	na_resource_disposition_t disposition{};
	uint64_t window = 0;
	int error = naos_native::prepare_bulk_region(budget, disposition, window);
	if (error != 0)
		return error;
	request.buffer.value = 0;
	naos_native::call_result result;
	error = naos_native::encoded_native_call_with_resources(
	    directory,
	    NA_METHOD_DIRECTORY_LIST,
	    request,
	    naos::system::Directory::encode_list_request,
	    &disposition,
	    1,
	    result
	);
	if (error != 0)
		return error;
	naos::system::Directory::list_response response{};
	if (!naos::system::Directory::decode_list_response(result.bytes, result.byte_count, response)) {
		naos_native::destroy_result(result);
		return EIO;
	}
	const uint64_t count = response.count;
	if (count == 0) {
		if (response.bytes != 0) {
			naos_native::destroy_result(result);
			return EIO;
		}
		naos_native::destroy_result(result);
		return 0;
	}
	const uint8_t *records = naos_native::thread_bulk_region.address;
	if (records == nullptr || response.bytes > budget
	    || response.bytes > naos_native::thread_bulk_region.size) {
		naos_native::destroy_result(result);
		return EIO;
	}
	const size_t entry_capacity = max_size / sizeof(dirent);
	uint64_t record_offset = 0;
	size_t entry_count = 0;
	while (entry_count < entry_capacity && entry_count < count) {
		if (response.bytes - record_offset < 16) {
			naos_native::destroy_result(result);
			return EIO;
		}
		const uint8_t *record = records + record_offset;
		const uint64_t inode = naos_native::get_u64(record);
		const uint32_t type = naos_native::get_u32(record + 8);
		const uint32_t name_bytes = naos_native::get_u32(record + 12);
		if (name_bytes == 0 || name_bytes > sizeof(output->d_name)
		    || static_cast<uint64_t>(16) + name_bytes > response.bytes - record_offset
		    || record[16 + name_bytes - 1] != 0) {
			naos_native::destroy_result(result);
			return EIO;
		}

		auto *entry = reinterpret_cast<dirent *>(
		    static_cast<uint8_t *>(buffer) + entry_count * sizeof(dirent)
		);
		memset(entry, 0, sizeof(*entry));
		entry->d_ino = inode;
		entry->d_off = static_cast<off_t>(offset + entry_count + 1);
		entry->d_reclen = sizeof(dirent);
		switch (type) {
			case 1:
				entry->d_type = DT_DIR;
				break;
			case 2:
				entry->d_type = DT_LNK;
				break;
			case 5:
				entry->d_type = DT_FIFO;
				break;
			case 4:
				entry->d_type = DT_CHR;
				break;
			default:
				entry->d_type = DT_REG;
				break;
		}
		memcpy(entry->d_name, record + 16, name_bytes);
		record_offset += 16 + name_bytes;
		entry_count++;
	}
	if (entry_count == 0) {
		naos_native::destroy_result(result);
		return EIO;
	}
	*bytes_read = entry_count * sizeof(dirent);
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<Rmdir>::operator()(const char *path) {
	if (path == nullptr)
		return EFAULT;
	int error;
	const size_t length = strlen(path);
	if (length >= 4095)
		return ENAMETOOLONG;
	naos::system::Directory::remove_request request{};
	request.mode = 0;
	request.flags = 1;
	request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length + 1)};
	naos_native::call_result result;
	error = naos_native::encoded_native_call(
	    naos_native::current_directory(),
	    NA_METHOD_DIRECTORY_REMOVE,
	    request,
	    naos::system::Directory::encode_remove_request,
	    result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Mkdir>::operator()(const char *path, mode_t mode) {
	if (path == nullptr)
		return EFAULT;
	int error;
	const size_t length = strlen(path);
	if (length >= 4095)
		return ENAMETOOLONG;
	naos::system::Directory::create_request request{};
	request.mode = mode;
	request.flags = 1;
	request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length + 1)};
	naos_native::call_result result;
	error = naos_native::encoded_native_call(
	    naos_native::current_directory(),
	    NA_METHOD_DIRECTORY_CREATE,
	    request,
	    naos::system::Directory::encode_create_request,
	    result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Unlinkat>::operator()(int fd, const char *path, int flags) {
	if (path == nullptr)
		return EFAULT;
	if (strncmp(path, "/dev/shm/", 9) == 0) {
		const char *name = path + 9;
		if (name[0] == 0 || strchr(name, '/') != nullptr)
			return EINVAL;
		return naos_native::shm_unlink_path(name);
	}
	{
		bool handled = false;
		const int fifo_error = naos_native::fifo_unlink_path(fd, path, handled);
		if (handled)
			return fifo_error;
	}
	int error;
	const size_t length = strlen(path);
	if (length >= 4095)
		return ENAMETOOLONG;
	const auto directory = naos_native::directory_for_fd(fd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Directory::remove_request request{};
	request.mode = 0;
	request.flags = (flags & AT_REMOVEDIR) != 0 ? 1 : 0;
	request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length + 1)};
	naos_native::call_result result;
	error = naos_native::encoded_native_call(
	    directory,
	    NA_METHOD_DIRECTORY_REMOVE,
	    request,
	    naos::system::Directory::encode_remove_request,
	    result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Faccessat>::operator()(int dirfd, const char *pathname, int mode, int flags) {
	if ((flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW)) != 0)
		return EINVAL;
	{
		struct stat virtual_stat{};
		bool handled = false;
		int virtual_error = naos_native::virtual_path_stat(pathname, &virtual_stat, handled);
		if (handled)
			return virtual_error;
		virtual_error = naos_native::fifo_stat_path(pathname, &virtual_stat, handled);
		if (handled)
			return virtual_error;
	}
	int error;
	const auto directory = naos_native::directory_for_fd(dirfd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos_native::call_result result;
	error = naos_native::directory_value_call(
	    directory, NA_METHOD_DIRECTORY_ACCESS, static_cast<uint64_t>(mode), pathname, result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Mkdirat>::operator()(int dirfd, const char *path, mode_t mode) {
	const auto directory = naos_native::directory_for_fd(dirfd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos_native::call_result result;
	const int error = naos_native::directory_value_call(
	    directory, NA_METHOD_DIRECTORY_CREATE, mode | 1, path, result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Mkfifoat>::operator()(int dirfd, const char *path, mode_t mode) {
	if (path == nullptr)
		return EFAULT;
	return naos_native::fifo_mkfifo_path(dirfd, path, mode);
}

int
Sysdeps<Readlink>::operator()(const char *path, void *buffer, size_t max_size, ssize_t *length) {
	return sysdep<Readlinkat>(AT_FDCWD, path, buffer, max_size, length);
}

int Sysdeps<Readlinkat>::operator()(
    int dirfd, const char *path, void *buffer, size_t max_size, ssize_t *length
) {
	if (buffer == nullptr || length == nullptr)
		return EFAULT;
	const auto directory = naos_native::directory_for_fd(dirfd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos_native::call_result result;
	const int error = naos_native::directory_readlink_call(directory, path, result);
	if (error != 0)
		return error;
	naos::system::Directory::readlink_response response{};
	if (!naos::system::Directory::decode_readlink_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.target.size > max_size) {
		naos_native::destroy_result(result);
		return result.byte_count == 0 ? EIO : EOVERFLOW;
	}
	memcpy(buffer, response.target.data, response.target.size);
	*length = static_cast<ssize_t>(response.target.size);
	naos_native::destroy_result(result);
	return 0;
}

int Sysdeps<Renameat>::operator()(
    int olddirfd, const char *old_path, int newdirfd, const char *new_path
) {
	const auto old_directory = naos_native::directory_for_fd(olddirfd);
	const auto new_directory = naos_native::directory_for_fd(newdirfd);
	if (old_directory == NA_HANDLE_INVALID || new_directory == NA_HANDLE_INVALID)
		return EBADF;
	naos_native::call_result result;
	int error;
	if (naos_native::directory_supports_revision2()) {
		error = naos_native::directory_pair_at_call(
		    old_directory,
		    new_directory,
		    NA_METHOD_DIRECTORY_RENAME_AT,
		    old_path,
		    new_path,
		    0,
		    result
		);
	} else {
		// Transitional fallback (Phase-4 removal): legacy single-directory
		// RENAME with the "different dirfd handles means EXDEV" shortcut.
		if (old_directory != new_directory)
			return EXDEV;
		error = naos_native::directory_pair_call(
		    old_directory, NA_METHOD_DIRECTORY_RENAME, old_path, new_path, result
		);
	}
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Rename>::operator()(const char *path, const char *new_path) {
	// rename(2) always uses the process cwd for both sides. Keep it on the
	// single-directory protocol method so vfsd can route an absolute path into
	// an external mount; renameat(2) uses revision-2 for explicit dirfd pairs.
	if (path == nullptr || new_path == nullptr)
		return EFAULT;
	naos_native::call_result result;
	const int error = naos_native::directory_pair_call(
	    naos_native::current_directory(), NA_METHOD_DIRECTORY_RENAME, path, new_path, result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Link>::operator()(const char *old_path, const char *new_path) {
	return sysdep<Linkat>(AT_FDCWD, old_path, AT_FDCWD, new_path, 0);
}

int Sysdeps<Linkat>::operator()(
    int olddirfd, const char *old_path, int newdirfd, const char *new_path, int flags
) {
	if ((flags & ~AT_SYMLINK_FOLLOW) != 0)
		return EINVAL;
	const auto old_directory = naos_native::directory_for_fd(olddirfd);
	const auto new_directory = naos_native::directory_for_fd(newdirfd);
	if (old_directory == NA_HANDLE_INVALID || new_directory == NA_HANDLE_INVALID)
		return EBADF;
	naos_native::call_result result;
	int error;
	if (naos_native::directory_supports_revision2()) {
		// link_at flags bit0 = AT_SYMLINK_FOLLOW semantics (frozen UAPI).
		const uint64_t wire_flags = (flags & AT_SYMLINK_FOLLOW) != 0 ? 1 : 0;
		error = naos_native::directory_pair_at_call(
		    old_directory,
		    new_directory,
		    NA_METHOD_DIRECTORY_LINK_AT,
		    old_path,
		    new_path,
		    wire_flags,
		    result
		);
	} else {
		// Transitional fallback (Phase-4 removal): legacy single-directory
		// LINK with the "different dirfd handles means EXDEV" shortcut.
		if (old_directory != new_directory)
			return EXDEV;
		error = naos_native::directory_pair_call(
		    old_directory, NA_METHOD_DIRECTORY_LINK, old_path, new_path, result
		);
	}
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Symlink>::operator()(const char *target_path, const char *link_path) {
	return sysdep<Symlinkat>(target_path, AT_FDCWD, link_path);
}

int Sysdeps<Symlinkat>::operator()(const char *target_path, int dirfd, const char *link_path) {
	const auto directory = naos_native::directory_for_fd(dirfd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos_native::call_result result;
	const int error = naos_native::directory_pair_call(
	    directory, NA_METHOD_DIRECTORY_SYMLINK, target_path, link_path, result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Truncate>::operator()(const char *path, off_t length) {
	int fd = -1;
	int error = naos_native::open_path(path, O_WRONLY, 0, &fd);
	if (error != 0)
		return error;
	error = sysdep<Ftruncate>(fd, static_cast<size_t>(length));
	const int close_error = naos_native::close_fd(fd);
	return error != 0 ? error : close_error;
}

int Sysdeps<Ftruncate>::operator()(int fd, size_t size) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind == naos_native::descriptor_kind::memory)
		return naos_native::memory_object_truncate(slot.handle, size);
	if (slot.kind != naos_native::descriptor_kind::file)
		return EINVAL;
	return naos_native::file_value_call(slot.handle, NA_METHOD_FILE_TRUNCATE, size, 0, false);
}

int Sysdeps<Fallocate>::operator()(int fd, off_t offset, size_t size) {
	const auto file = naos_native::handle_for_fd(fd);
	if (file == NA_HANDLE_INVALID)
		return EBADF;
	return naos_native::file_value_call(
	    file, NA_METHOD_FILE_ALLOCATE, static_cast<uint64_t>(offset), size, true
	);
}

int Sysdeps<Fsync>::operator()(int fd) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind == naos_native::descriptor_kind::memory
	    || slot.kind == naos_native::descriptor_kind::pseudo
	    || slot.kind == naos_native::descriptor_kind::entropy
	    || slot.kind == naos_native::descriptor_kind::rtc)
		return 0;
	if (slot.kind == naos_native::descriptor_kind::socket || slot.fifo)
		return EINVAL;
	const auto handle = slot.handle;
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(handle, &info) == NA_STATUS_OK && info.scope == NA_SCOPE_DIRECTORY) {
		// fsync(dirfd) maps to Directory.sync (PRD §5.3 item 6); the old
		// behavior sent FILE_SYNC to a directory endpoint and failed.
		if (naos_native::directory_supports_revision2()) {
			naos::system::Directory::sync_request request{};
			naos_native::call_result result;
			const int error = naos_native::encoded_native_call(
			    handle,
			    NA_METHOD_DIRECTORY_SYNC,
			    request,
			    naos::system::Directory::encode_sync_request,
			    result
			);
			naos_native::destroy_result(result);
			return error;
		}
		// Transitional fallback (Phase-4 removal): legacy mis-mapped FILE sync.
	}
	return naos_native::file_value_call(handle, NA_METHOD_FILE_SYNC, 0, 0, false, true);
}

int Sysdeps<Fdatasync>::operator()(int fd) { return sysdep<Fsync>(fd); }

int Sysdeps<Flock>::operator()(int fd, int opt) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::file)
		return EINVAL;
	uint32_t operation = 0;
	if ((opt & LOCK_SH) != 0 && (opt & LOCK_EX) == 0)
		operation = 1;
	else if ((opt & LOCK_EX) != 0)
		operation = 2;
	else if ((opt & LOCK_UN) != 0)
		operation = 3;
	else
		return EINVAL;
	const bool nonblock = (opt & LOCK_NB) != 0;
	for (;;) {
		const int error = naos_native::file_flock_call(
		    slot.handle, operation, nonblock ? 1u : 0u
		);
		if (error != EAGAIN || nonblock)
			return error;
		na_time_clock_t delay{};
		delay.tv_sec = 0;
		delay.tv_nsec = 1000000;
		(void)_s_sleep(&delay);
	}
}

int Sysdeps<EventfdCreate>::operator()(unsigned int initval, int flags, int *fd) {
	if (fd == nullptr)
		return EFAULT;
	if ((flags & ~(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC)) != 0)
		return EINVAL;
	uint32_t native_flags = 0;
	if ((flags & EFD_SEMAPHORE) != 0)
		native_flags |= NA_EVENTFD_FLAG_SEMAPHORE;
	if ((flags & O_NONBLOCK) != 0)
		native_flags |= NA_EVENTFD_FLAG_NONBLOCK;
	if ((flags & O_CLOEXEC) != 0)
		native_flags |= NA_EVENTFD_FLAG_CLOEXEC;
	na_handle_t handle = NA_HANDLE_INVALID;
	const auto status = _na_eventfd_create(initval, native_flags, &handle);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	const int new_fd = naos_native::allocate_fd_with_kind(
	    handle,
	    O_RDWR | (flags & O_NONBLOCK),
	    (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
	    naos_native::descriptor_kind::eventfd
	);
	if (new_fd < 0) {
		_na_handle_close(handle);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int Sysdeps<TimerfdCreate>::operator()(int clockid, int flags, int *fd) {
	if (fd == nullptr)
		return EFAULT;
	if ((flags & ~(O_NONBLOCK | O_CLOEXEC)) != 0)
		return EINVAL;
	uint32_t native_flags = 0;
	if ((flags & O_NONBLOCK) != 0)
		native_flags |= NA_TIMERFD_FLAG_NONBLOCK;
	if ((flags & O_CLOEXEC) != 0)
		native_flags |= NA_TIMERFD_FLAG_CLOEXEC;
	na_handle_t handle = NA_HANDLE_INVALID;
	const auto status = _na_timerfd_create(static_cast<uint32_t>(clockid), native_flags, &handle);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	const int new_fd = naos_native::allocate_fd_with_kind(
	    handle,
	    O_RDONLY | (flags & O_NONBLOCK),
	    (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
	    naos_native::descriptor_kind::timerfd
	);
	if (new_fd < 0) {
		_na_handle_close(handle);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int Sysdeps<TimerfdSettime>::operator()(
    int fd, int flags, const struct itimerspec *value, struct itimerspec *oldvalue
) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::timerfd)
		return EINVAL;
	if (value == nullptr)
		return EFAULT;
	uint32_t native_flags = 0;
	if ((flags & TFD_TIMER_ABSTIME) != 0)
		native_flags |= NA_TIMERFD_FLAG_ABSTIME;
	if ((flags & TFD_TIMER_CANCEL_ON_SET) != 0)
		native_flags |= NA_TIMERFD_FLAG_CANCEL_ON_SET;
	if ((flags & ~(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0)
		return EINVAL;
	na_itimerspec_t native{};
	native.interval.tv_sec = value->it_interval.tv_sec;
	native.interval.tv_nsec = value->it_interval.tv_nsec;
	native.value.tv_sec = value->it_value.tv_sec;
	native.value.tv_nsec = value->it_value.tv_nsec;
	na_itimerspec_t previous{};
	const auto status = _na_timerfd_settime(slot.handle, native_flags, &native, &previous);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	if (oldvalue != nullptr) {
		oldvalue->it_interval.tv_sec = previous.interval.tv_sec;
		oldvalue->it_interval.tv_nsec = previous.interval.tv_nsec;
		oldvalue->it_value.tv_sec = previous.value.tv_sec;
		oldvalue->it_value.tv_nsec = previous.value.tv_nsec;
	}
	return 0;
}

int Sysdeps<TimerfdGettime>::operator()(int fd, struct itimerspec *its) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID)
		return EBADF;
	if (slot.kind != naos_native::descriptor_kind::timerfd)
		return EINVAL;
	if (its == nullptr)
		return EFAULT;
	na_itimerspec_t current{};
	const auto status = _na_timerfd_gettime(slot.handle, &current);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	its->it_interval.tv_sec = current.interval.tv_sec;
	its->it_interval.tv_nsec = current.interval.tv_nsec;
	its->it_value.tv_sec = current.value.tv_sec;
	its->it_value.tv_nsec = current.value.tv_nsec;
	return 0;
}

int Sysdeps<SignalfdCreate>::operator()(const sigset_t *mask, int flags, int *fd) {
	if (mask == nullptr || fd == nullptr)
		return EFAULT;
	if ((flags & ~(O_NONBLOCK | O_CLOEXEC)) != 0)
		return EINVAL;
	uint64_t native_mask = static_cast<uint64_t>(*mask) << 1;
	uint32_t native_flags = 0;
	if ((flags & O_NONBLOCK) != 0)
		native_flags |= NA_SIGNALFD_FLAG_NONBLOCK;
	if ((flags & O_CLOEXEC) != 0)
		native_flags |= NA_SIGNALFD_FLAG_CLOEXEC;
	const int input = *fd;
	if (input >= 0) {
		const auto slot = naos_native::slot_for_fd(input);
		if (slot.handle == NA_HANDLE_INVALID
		    || slot.kind != naos_native::descriptor_kind::signalfd)
			return EBADF;
		na_handle_t output = NA_HANDLE_INVALID;
		const auto status = _na_signalfd_create(slot.handle, &native_mask, native_flags, &output);
		if (status != NA_STATUS_OK)
			return naos_native::status_errno(status);
		*fd = input;
		return 0;
	}
	na_handle_t handle = NA_HANDLE_INVALID;
	const auto status = _na_signalfd_create(
	    NA_HANDLE_INVALID, &native_mask, native_flags, &handle
	);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	const int new_fd = naos_native::allocate_fd_with_kind(
	    handle,
	    O_RDONLY | (flags & O_NONBLOCK),
	    (flags & O_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
	    naos_native::descriptor_kind::signalfd
	);
	if (new_fd < 0) {
		_na_handle_close(handle);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int Sysdeps<Fcntl>::operator()(int fd, int request, va_list args, int *result) {
	if (result == nullptr)
		return EFAULT;
	int error = 0;
	switch (request) {
		case F_DUPFD:
		case F_DUPFD_CLOEXEC: {
			const int minimum = va_arg(args, int);
			const int new_fd = naos_native::duplicate_fd_min(
			    fd, minimum, request == F_DUPFD_CLOEXEC ? FD_CLOEXEC : 0
			);
			if (new_fd < 0)
				return -new_fd;
			*result = new_fd;
			return 0;
		}
		case F_GETFD: {
			const int flags = naos_native::descriptor_flags_for_fd(fd);
			if (flags < 0)
				return EBADF;
			*result = flags;
			return 0;
		}
		case F_SETFD:
			if (const int e = naos_native::update_descriptor_flags(fd, va_arg(args, int)); e != 0)
				return e;
			*result = 0;
			return 0;
		case F_GETFL: {
			const auto handle = naos_native::handle_for_fd(fd);
			if (handle == NA_HANDLE_INVALID)
				return EBADF;
			*result = naos_native::status_flags_for_fd(fd);
			return 0;
		}
		case F_SETFL: {
			const auto slot = naos_native::slot_for_fd(fd);
			if (slot.handle == NA_HANDLE_INVALID)
				return EBADF;
			const int flags = va_arg(args, int);
			if (slot.terminal) {
				if (const int e = naos_native::terminal_set_status_flags(slot, flags); e != 0)
					return e;
				if (const int e = naos_native::update_status_flags(fd, flags); e != 0)
					return e;
				*result = 0;
				return 0;
			}
			const auto handle = slot.handle;
			if (slot.kind == naos_native::descriptor_kind::file) {
				error = naos_native::set_file_flags(handle, flags);
				if (error != 0)
					return error;
			}
			if (const int e = naos_native::update_status_flags(fd, flags); e != 0)
				return e;
			*result = 0;
			return 0;
		}
		default:
			return ENOTSUP;
	}
}

int Sysdeps<Stat>::operator()(
    fsfd_target fsfdt, int fd, const char *path, int flags, struct stat *statbuf
) {
	if (statbuf == nullptr)
		return EFAULT;
	int temporary_fd = -1;
	if (fsfdt != fsfd_target::fd) {
		bool virtual_handled = false;
		const int virtual_error =
		    naos_native::virtual_path_stat(path, statbuf, virtual_handled);
		if (virtual_handled)
			return virtual_error;
		// Path-form query: prefer Directory.stat_node (revision 2), which
		// honors AT_SYMLINK_NOFOLLOW on the final component and returns
		// ENOENT for missing paths without opening anything.
		if (path != nullptr && naos_native::directory_supports_revision2()) {
			const size_t length = strlen(path);
			if (length >= 4095)
				return ENAMETOOLONG;
			const na_handle_t directory = fsfdt == fsfd_target::fd_path
			                                  ? naos_native::directory_for_fd(fd)
			                                  : naos_native::current_directory();
			if (directory == NA_HANDLE_INVALID)
				return EBADF;
			naos::system::Directory::stat_node_request request{};
			request.flags =
			    (flags & AT_SYMLINK_NOFOLLOW) != 0 ? NA_DIRECTORY_LOOKUP_FLAG_NOFOLLOW : 0;
			request.path_size = length;
			request.path = {reinterpret_cast<const uint8_t *>(path), static_cast<uint32_t>(length)};
			naos_native::call_result result;
			int error = naos_native::encoded_native_call(
			    directory,
			    NA_METHOD_DIRECTORY_STAT_NODE,
			    request,
			    naos::system::Directory::encode_stat_node_request,
			    result
			);
			if (error == 0) {
				naos::system::Directory::stat_node_response response{};
				if (!naos::system::Directory::decode_stat_node_response(
				        result.bytes, result.byte_count, response
				    )) {
					error = EIO;
				} else {
					naos_native::assign_stat(response.value, *statbuf);
				}
			}
			naos_native::destroy_result(result);
			if (error == ENOENT) {
				bool fifo_handled = false;
				const int fifo_error =
				    naos_native::fifo_stat_path(path, statbuf, fifo_handled);
				if (fifo_handled)
					error = fifo_error;
			}
			return error;
		}
		// Transitional fallback (Phase-4 removal): open+stat simulation; it
		// follows symlinks unconditionally and resolves relative to cwd only.
		int error = naos_native::open_path(path, O_RDONLY, 0, &temporary_fd);
		if (error != 0)
			return error;
		fd = temporary_fd;
	}
	if (fsfdt == fsfd_target::fd) {
		const auto slot = naos_native::slot_for_fd(fd);
		if (slot.handle == NA_HANDLE_INVALID && slot.kind != naos_native::descriptor_kind::socket)
			return EBADF;
		if (slot.kind == naos_native::descriptor_kind::memory)
			return naos_native::memory_object_fstat(slot.handle, statbuf);
		if (slot.kind != naos_native::descriptor_kind::stream || slot.fifo) {
			const int fd_stat = naos_native::fill_fd_stat_public(slot, statbuf);
			if (fd_stat != EOPNOTSUPP)
				return fd_stat;
		}
	}
	const auto target = naos_native::handle_for_fd(fd);
	if (target == NA_HANDLE_INVALID) {
		if (temporary_fd >= 0)
			naos_native::close_fd(temporary_fd);
		return EBADF;
	}
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	uint64_t status = _na_handle_get_info(target, &info);
	if (status != NA_STATUS_OK) {
		if (temporary_fd >= 0)
			naos_native::close_fd(temporary_fd);
		return naos_native::status_errno(status);
	}
	const uint64_t method =
	    info.scope == NA_SCOPE_DIRECTORY ? NA_METHOD_DIRECTORY_STAT : NA_METHOD_FILE_STAT;
	naos_native::call_result result;
	int error = 0;
	if (info.scope == NA_SCOPE_DIRECTORY) {
		naos::system::Directory::stat_request request{};
		error = naos_native::encoded_native_call(
		    target, method, request, naos::system::Directory::encode_stat_request, result
		);
	} else {
		naos::system::File::stat_request request{};
		error = naos_native::encoded_native_call(
		    target, method, request, naos::system::File::encode_stat_request, result
		);
	}
	if (error == 0) {
		const bool decoded =
		    info.scope == NA_SCOPE_DIRECTORY
		        ? naos_native::decode_directory_stat(result.bytes, result.byte_count, *statbuf)
		        : naos_native::decode_stat(result.bytes, result.byte_count, *statbuf);
		if (!decoded)
			error = EIO;
	}
	naos_native::destroy_result(result);
	if (temporary_fd >= 0)
		naos_native::close_fd(temporary_fd);
	return error;
}

int Sysdeps<Dup>::operator()(int fd, int flags, int *newfd) {
	const int nfd =
	    naos_native::duplicate_fd(fd, -1, (flags & F_DUPFD_CLOEXEC) != 0 ? FD_CLOEXEC : 0);
	if (nfd < 0)
		return -nfd;
	*newfd = nfd;
	return 0;
}

int Sysdeps<Dup2>::operator()(int fd, int flags, int newfd) {
	const int result =
	    naos_native::duplicate_fd(fd, newfd, (flags & F_DUPFD_CLOEXEC) != 0 ? FD_CLOEXEC : 0);
	return result < 0 ? -result : 0;
}

int Sysdeps<Sigprocmask>::operator()(int how, const sigset_t *set, sigset_t *retrieve) {
	constexpr int sigopt_get = 1;
	constexpr int sigopt_set = 2;
	constexpr int sigopt_or = 3;
	constexpr int sigopt_and = 4;
	uint64_t block = set ? static_cast<uint64_t>(*set) << 1 : 0;
	uint64_t old_block = 0;
	int option = sigopt_get;
	if (set) {
		switch (how) {
			case SIG_SETMASK:
				option = sigopt_set;
				break;
			case SIG_BLOCK:
				option = sigopt_or;
				break;
			case SIG_UNBLOCK:
				option = sigopt_and;
				block = ~block;
				break;
			default:
				return EINVAL;
		}
	}
	if (retrieve && set) {
		int get_ret = _s_sigmask(sigopt_get, nullptr, &old_block, nullptr);
		if (get_ret != 0)
			return naos_syscall_error(get_ret);
	}
	int ret = _s_sigmask(option, nullptr, &block, nullptr);
	if (ret == 0 && retrieve)
		*retrieve = static_cast<sigset_t>((set ? old_block : block) >> 1);
	return naos_syscall_error(ret);
}

int
Sysdeps<Sigaction>::operator()(int signum, const struct sigaction *act, struct sigaction *oldact) {
	if (signum <= 0 || signum >= NSIG || signum >= 64 || signum == SIGKILL || signum == SIGSTOP)
		return EINVAL;

	na_signal_action_t native_action{};
	na_signal_action_t native_old_action{};
	if (act) {
		native_action.handler = reinterpret_cast<uintptr_t>(act->sa_handler);
		native_action.restorer = reinterpret_cast<uintptr_t>(act->sa_restorer);
		if (native_action.handler > 1 && native_action.restorer == 0)
			native_action.restorer = reinterpret_cast<uintptr_t>(&__mlibc_signal_restore);
		native_action.mask = static_cast<uint64_t>(act->sa_mask) << 1;
		native_action.flags = static_cast<uint32_t>(act->sa_flags | SA_RESTORER);
	}
	const int error =
	    _s_sigaction(signum, act ? &native_action : nullptr, oldact ? &native_old_action : nullptr);
	if (error != 0)
		return naos_syscall_error(error);
	if (oldact) {
		oldact->sa_handler = reinterpret_cast<__sighandler>(native_old_action.handler);
		oldact->sa_restorer = reinterpret_cast<void (*)(void)>(native_old_action.restorer);
		oldact->sa_mask = static_cast<sigset_t>(native_old_action.mask >> 1);
		oldact->sa_flags = static_cast<int>(native_old_action.flags);
	}
	return 0;
}

namespace {
int query_self_credentials(naos::system::Process::get_credentials_response &out) {
	na_handle_t process = NA_HANDLE_INVALID;
	int open_err = open_process_capability(0, process);
	if (open_err != 0)
		return open_err;
	naos::system::Process::get_credentials_request request{};
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_GET_CREDENTIALS,
	    request,
	    naos::system::Process::encode_get_credentials_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return error;
	const bool decoded = result.resource_count == 0
	                     && naos::system::Process::decode_get_credentials_response(
	                         result.bytes, result.byte_count, out
	                     );
	naos_native::destroy_result(result);
	return decoded ? 0 : EIO;
}

int update_self_credentials(const naos::system::Process::set_credentials_request &request) {
	na_handle_t process = NA_HANDLE_INVALID;
	int open_err = open_process_capability(0, process);
	if (open_err != 0)
		return open_err;
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_SET_CREDENTIALS,
	    request,
	    naos::system::Process::encode_set_credentials_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return error;
	naos::system::Process::set_credentials_response response{};
	const bool decoded = result.resource_count == 0
	                     && naos::system::Process::decode_set_credentials_response(
	                         result.bytes, result.byte_count, response
	                     );
	naos_native::destroy_result(result);
	return decoded ? 0 : EIO;
}
} // namespace

uid_t Sysdeps<GetUid>::operator()() {
	naos::system::Process::get_credentials_response cred{};
	return query_self_credentials(cred) == 0 ? static_cast<uid_t>(cred.ruid) : 0;
}
uid_t Sysdeps<GetEuid>::operator()() {
	naos::system::Process::get_credentials_response cred{};
	return query_self_credentials(cred) == 0 ? static_cast<uid_t>(cred.euid) : 0;
}
gid_t Sysdeps<GetGid>::operator()() {
	naos::system::Process::get_credentials_response cred{};
	return query_self_credentials(cred) == 0 ? static_cast<gid_t>(cred.rgid) : 0;
}
gid_t Sysdeps<GetEgid>::operator()() {
	naos::system::Process::get_credentials_response cred{};
	return query_self_credentials(cred) == 0 ? static_cast<gid_t>(cred.egid) : 0;
}
int Sysdeps<GetResuid>::operator()(uid_t *ruid, uid_t *euid, uid_t *suid) {
	naos::system::Process::get_credentials_response cred{};
	int err = query_self_credentials(cred);
	if (err != 0)
		return err;
	if (ruid) *ruid = static_cast<uid_t>(cred.ruid);
	if (euid) *euid = static_cast<uid_t>(cred.euid);
	if (suid) *suid = static_cast<uid_t>(cred.suid);
	return 0;
}
int Sysdeps<GetResgid>::operator()(gid_t *rgid, gid_t *egid, gid_t *sgid) {
	naos::system::Process::get_credentials_response cred{};
	int err = query_self_credentials(cred);
	if (err != 0)
		return err;
	if (rgid) *rgid = static_cast<gid_t>(cred.rgid);
	if (egid) *egid = static_cast<gid_t>(cred.egid);
	if (sgid) *sgid = static_cast<gid_t>(cred.sgid);
	return 0;
}
int Sysdeps<SetUid>::operator()(uid_t uid) {
	naos::system::Process::get_credentials_response cur{};
	int err = query_self_credentials(cur);
	if (err != 0)
		return err;
	naos::system::Process::set_credentials_request req{};
	if (cur.euid == 0) {
		req.mask = NA_PROCESS_CRED_MASK_RUID | NA_PROCESS_CRED_MASK_EUID | NA_PROCESS_CRED_MASK_SUID;
		req.ruid = static_cast<uint32_t>(uid);
		req.euid = static_cast<uint32_t>(uid);
		req.suid = static_cast<uint32_t>(uid);
	} else {
		req.mask = NA_PROCESS_CRED_MASK_EUID;
		req.euid = static_cast<uint32_t>(uid);
	}
	return update_self_credentials(req);
}
int Sysdeps<SetEuid>::operator()(uid_t euid) {
	naos::system::Process::set_credentials_request req{};
	req.mask = NA_PROCESS_CRED_MASK_EUID;
	req.euid = static_cast<uint32_t>(euid);
	return update_self_credentials(req);
}
int Sysdeps<SetReuid>::operator()(uid_t ruid, uid_t euid) {
	naos::system::Process::set_credentials_request req{};
	if (ruid != static_cast<uid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_RUID;
		req.ruid = static_cast<uint32_t>(ruid);
	}
	if (euid != static_cast<uid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_EUID;
		req.euid = static_cast<uint32_t>(euid);
	}
	return update_self_credentials(req);
}
int Sysdeps<SetResuid>::operator()(uid_t ruid, uid_t euid, uid_t suid) {
	naos::system::Process::set_credentials_request req{};
	if (ruid != static_cast<uid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_RUID;
		req.ruid = static_cast<uint32_t>(ruid);
	}
	if (euid != static_cast<uid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_EUID;
		req.euid = static_cast<uint32_t>(euid);
	}
	if (suid != static_cast<uid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_SUID;
		req.suid = static_cast<uint32_t>(suid);
	}
	return update_self_credentials(req);
}
int Sysdeps<SetGid>::operator()(gid_t gid) {
	naos::system::Process::get_credentials_response cur{};
	int err = query_self_credentials(cur);
	if (err != 0)
		return err;
	naos::system::Process::set_credentials_request req{};
	if (cur.euid == 0) {
		req.mask = NA_PROCESS_CRED_MASK_RGID | NA_PROCESS_CRED_MASK_EGID | NA_PROCESS_CRED_MASK_SGID;
		req.rgid = static_cast<uint32_t>(gid);
		req.egid = static_cast<uint32_t>(gid);
		req.sgid = static_cast<uint32_t>(gid);
	} else {
		req.mask = NA_PROCESS_CRED_MASK_EGID;
		req.egid = static_cast<uint32_t>(gid);
	}
	return update_self_credentials(req);
}
int Sysdeps<SetEgid>::operator()(gid_t egid) {
	naos::system::Process::set_credentials_request req{};
	req.mask = NA_PROCESS_CRED_MASK_EGID;
	req.egid = static_cast<uint32_t>(egid);
	return update_self_credentials(req);
}
int Sysdeps<SetRegid>::operator()(gid_t rgid, gid_t egid) {
	naos::system::Process::set_credentials_request req{};
	if (rgid != static_cast<gid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_RGID;
		req.rgid = static_cast<uint32_t>(rgid);
	}
	if (egid != static_cast<gid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_EGID;
		req.egid = static_cast<uint32_t>(egid);
	}
	return update_self_credentials(req);
}
int Sysdeps<SetResgid>::operator()(gid_t rgid, gid_t egid, gid_t sgid) {
	naos::system::Process::set_credentials_request req{};
	if (rgid != static_cast<gid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_RGID;
		req.rgid = static_cast<uint32_t>(rgid);
	}
	if (egid != static_cast<gid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_EGID;
		req.egid = static_cast<uint32_t>(egid);
	}
	if (sgid != static_cast<gid_t>(-1)) {
		req.mask |= NA_PROCESS_CRED_MASK_SGID;
		req.sgid = static_cast<uint32_t>(sgid);
	}
	return update_self_credentials(req);
}
int Sysdeps<GetGroups>::operator()(size_t size, gid_t *list, int *ret) {
	naos::system::Process::get_credentials_response cred{};
	int err = query_self_credentials(cred);
	if (err != 0)
		return err;
	if (size == 0) {
		*ret = static_cast<int>(cred.groups.count);
		return 0;
	}
	if (size < cred.groups.count)
		return EINVAL;
	for (uint32_t i = 0; i < cred.groups.count; ++i)
		list[i] = static_cast<gid_t>(cred.groups.data[i]);
	*ret = static_cast<int>(cred.groups.count);
	return 0;
}
int Sysdeps<SetGroups>::operator()(size_t size, const gid_t *list) {
	if (size > NA_PROCESS_MAX_GROUPS)
		return EINVAL;
	naos::system::Process::set_credentials_request req{};
	req.mask = NA_PROCESS_CRED_MASK_GROUPS;
	for (size_t i = 0; i < size; ++i)
		req.groups_storage[i] = static_cast<uint32_t>(list[i]);
	req.groups.data = req.groups_storage.data();
	req.groups.count = static_cast<uint32_t>(size);
	return update_self_credentials(req);
}

namespace {
std::atomic<mode_t> g_process_umask{0022};

int directory_set_metadata_at(
    int dirfd, const char *pathname, int flags, const naos::system::Directory::MetadataUpdate &update
) {
	if (pathname == nullptr)
		return EFAULT;
	const size_t length = strlen(pathname);
	if (length >= 4095)
		return ENAMETOOLONG;
	const na_handle_t directory =
	    dirfd == AT_FDCWD ? naos_native::current_directory() : naos_native::directory_for_fd(dirfd);
	if (directory == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::Directory::set_metadata_request request{};
	request.flags = (flags & AT_SYMLINK_NOFOLLOW) != 0 ? NA_DIRECTORY_LOOKUP_FLAG_NOFOLLOW : 0;
	request.update = update;
	request.path_size = length;
	request.path = {reinterpret_cast<const uint8_t *>(pathname), static_cast<uint32_t>(length)};
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    directory,
	    NA_METHOD_DIRECTORY_SET_METADATA,
	    request,
	    naos::system::Directory::encode_set_metadata_request,
	    result
	);
	naos_native::destroy_result(result);
	return error;
}
} // namespace

int Sysdeps<Umask>::operator()(mode_t mode, mode_t *old) {
	mode_t prev = g_process_umask.exchange(mode & 0777, std::memory_order_acq_rel);
	if (old != nullptr)
		*old = prev;
	return 0;
}

int Sysdeps<Chmod>::operator()(const char *pathname, mode_t mode) {
	naos::system::Directory::MetadataUpdate update{};
	update.mask = 1;
	update.mode = static_cast<uint32_t>(mode & 07777);
	return directory_set_metadata_at(AT_FDCWD, pathname, 0, update);
}

int Sysdeps<Fchmodat>::operator()(int dirfd, const char *pathname, mode_t mode, int flags) {
	naos::system::Directory::MetadataUpdate update{};
	update.mask = 1;
	update.mode = static_cast<uint32_t>(mode & 07777);
	return directory_set_metadata_at(dirfd, pathname, flags, update);
}
int Sysdeps<Fchmod>::operator()(int fd, mode_t mode) {
	const auto target = naos_native::handle_for_fd(fd);
	if (target == NA_HANDLE_INVALID)
		return EBADF;
	naos::system::File::set_metadata_request request{};
	request.update.mask = 1;
	request.update.mode = static_cast<uint32_t>(mode & 07777);
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    target,
	    NA_METHOD_FILE_SET_METADATA,
	    request,
	    naos::system::File::encode_set_metadata_request,
	    result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Fchownat>::operator()(
    int dirfd, const char *pathname, uid_t owner, gid_t group, int flags
) {
	if ((flags & AT_EMPTY_PATH) != 0 && pathname != nullptr && pathname[0] == '\0') {
		const auto target = naos_native::handle_for_fd(dirfd);
		if (target == NA_HANDLE_INVALID)
			return EBADF;
		naos::system::File::set_metadata_request request{};
		if (owner != static_cast<uid_t>(-1)) {
			request.update.mask |= 8;
			request.update.uid = static_cast<uint32_t>(owner);
		}
		if (group != static_cast<gid_t>(-1)) {
			request.update.mask |= 16;
			request.update.gid = static_cast<uint32_t>(group);
		}
		naos_native::call_result result;
		const int error = naos_native::encoded_native_call(
		    target,
		    NA_METHOD_FILE_SET_METADATA,
		    request,
		    naos::system::File::encode_set_metadata_request,
		    result
		);
		naos_native::destroy_result(result);
		return error;
	}
	naos::system::Directory::MetadataUpdate update{};
	if (owner != static_cast<uid_t>(-1)) {
		update.mask |= 8;
		update.uid = static_cast<uint32_t>(owner);
	}
	if (group != static_cast<gid_t>(-1)) {
		update.mask |= 16;
		update.gid = static_cast<uint32_t>(group);
	}
	return directory_set_metadata_at(dirfd, pathname, flags, update);
}

extern "C" bool naos_user_dir_lookup_uid(
    uid_t uid,
    char *name_buf,
    size_t name_cap,
    gid_t *gid_out,
    char *home_buf,
    size_t home_cap,
    char *shell_buf,
    size_t shell_cap
) {
	auto fill = [&](const char *n, gid_t g, const char *h, const char *s) {
		if (name_buf && name_cap) {
			strncpy(name_buf, n, name_cap - 1);
			name_buf[name_cap - 1] = '\0';
		}
		if (gid_out)
			*gid_out = g;
		if (home_buf && home_cap) {
			strncpy(home_buf, h, home_cap - 1);
			home_buf[home_cap - 1] = '\0';
		}
		if (shell_buf && shell_cap) {
			strncpy(shell_buf, s, shell_cap - 1);
			shell_buf[shell_cap - 1] = '\0';
		}
	};
	na_handle_t client = NA_HANDLE_INVALID;
	if (naos_service_connect(
	        "naos://system/user-dir",
	        &naos::system::UserDirectory::protocol_uuid,
	        NA_PROTOCOL_RIGHT_INVOKE,
	        &client
	    )
	    == 0) {
		naos::system::UserDirectory::lookup_user_by_uid_request req{};
		req.uid = static_cast<uint32_t>(uid);
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    client,
		    NA_METHOD_USER_DIRECTORY_LOOKUP_USER_BY_UID,
		    req,
		    naos::system::UserDirectory::encode_lookup_user_by_uid_request,
		    result
		);
		_na_handle_close(client);
		if (err == 0) {
			naos::system::UserDirectory::lookup_user_by_uid_response resp{};
			const bool ok = naos::system::UserDirectory::decode_lookup_user_by_uid_response(
			    result.bytes, result.byte_count, resp
			);
			naos_native::destroy_result(result);
			if (ok) {
				char nb[65]{}, hb[257]{}, sb[257]{};
				size_t nl = resp.user.name_len < 64 ? resp.user.name_len : 64;
				size_t hl = resp.user.home_len < 256 ? resp.user.home_len : 256;
				size_t sl = resp.user.shell_len < 256 ? resp.user.shell_len : 256;
				memcpy(nb, resp.user.name.data(), nl);
				memcpy(hb, resp.user.home.data(), hl);
				memcpy(sb, resp.user.shell.data(), sl);
				fill(nb, static_cast<gid_t>(resp.user.primary_gid), hb, sb);
				return true;
			}
		} else {
			naos_native::destroy_result(result);
		}
	}
	if (uid == 0) {
		fill("root", 0, "/root", "/bin/sh");
		return true;
	}
	return false;
}

extern "C" bool naos_user_dir_lookup_name(
    const char *name,
    uid_t *uid_out,
    gid_t *gid_out,
    char *home_buf,
    size_t home_cap,
    char *shell_buf,
    size_t shell_cap
) {
	if (!name || !name[0])
		return false;
	na_handle_t client = NA_HANDLE_INVALID;
	if (naos_service_connect(
	        "naos://system/user-dir",
	        &naos::system::UserDirectory::protocol_uuid,
	        NA_PROTOCOL_RIGHT_INVOKE,
	        &client
	    )
	    == 0) {
		naos::system::UserDirectory::lookup_user_by_name_request req{};
		size_t len = strlen(name);
		if (len > 64)
			len = 64;
		req.name_len = static_cast<uint32_t>(len);
		memcpy(req.name.data(), name, len);
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    client,
		    NA_METHOD_USER_DIRECTORY_LOOKUP_USER_BY_NAME,
		    req,
		    naos::system::UserDirectory::encode_lookup_user_by_name_request,
		    result
		);
		_na_handle_close(client);
		if (err == 0) {
			naos::system::UserDirectory::lookup_user_by_name_response resp{};
			const bool ok = naos::system::UserDirectory::decode_lookup_user_by_name_response(
			    result.bytes, result.byte_count, resp
			);
			naos_native::destroy_result(result);
			if (ok) {
				if (uid_out)
					*uid_out = static_cast<uid_t>(resp.user.uid);
				if (gid_out)
					*gid_out = static_cast<gid_t>(resp.user.primary_gid);
				if (home_buf && home_cap) {
					size_t hl = resp.user.home_len < home_cap - 1 ? resp.user.home_len : home_cap - 1;
					memcpy(home_buf, resp.user.home.data(), hl);
					home_buf[hl] = '\0';
				}
				if (shell_buf && shell_cap) {
					size_t sl = resp.user.shell_len < shell_cap - 1 ? resp.user.shell_len : shell_cap - 1;
					memcpy(shell_buf, resp.user.shell.data(), sl);
					shell_buf[sl] = '\0';
				}
				return true;
			}
		} else {
			naos_native::destroy_result(result);
		}
	}
	if (strcmp(name, "root") == 0) {
		if (uid_out) *uid_out = 0;
		if (gid_out) *gid_out = 0;
		if (home_buf && home_cap) { strncpy(home_buf, "/root", home_cap - 1); home_buf[home_cap - 1] = '\0'; }
		if (shell_buf && shell_cap) { strncpy(shell_buf, "/bin/sh", shell_cap - 1); shell_buf[shell_cap - 1] = '\0'; }
		return true;
	}
	return false;
}

extern "C" bool naos_user_dir_lookup_gid(gid_t gid, char *name_buf, size_t name_cap) {
	na_handle_t client = NA_HANDLE_INVALID;
	if (naos_service_connect(
	        "naos://system/user-dir",
	        &naos::system::UserDirectory::protocol_uuid,
	        NA_PROTOCOL_RIGHT_INVOKE,
	        &client
	    )
	    == 0) {
		naos::system::UserDirectory::lookup_group_by_gid_request req{};
		req.gid = static_cast<uint32_t>(gid);
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    client,
		    NA_METHOD_USER_DIRECTORY_LOOKUP_GROUP_BY_GID,
		    req,
		    naos::system::UserDirectory::encode_lookup_group_by_gid_request,
		    result
		);
		_na_handle_close(client);
		if (err == 0) {
			naos::system::UserDirectory::lookup_group_by_gid_response resp{};
			const bool ok = naos::system::UserDirectory::decode_lookup_group_by_gid_response(
			    result.bytes, result.byte_count, resp
			);
			naos_native::destroy_result(result);
			if (ok) {
				if (name_buf && name_cap) {
					size_t nl = resp.group.name_len < name_cap - 1 ? resp.group.name_len : name_cap - 1;
					memcpy(name_buf, resp.group.name.data(), nl);
					name_buf[nl] = '\0';
				}
				return true;
			}
		} else {
			naos_native::destroy_result(result);
		}
	}
	if (gid == 0 && name_buf && name_cap) {
		strncpy(name_buf, "root", name_cap - 1);
		name_buf[name_cap - 1] = '\0';
		return true;
	}
	return false;
}

extern "C" bool naos_user_dir_lookup_group_name(const char *name, gid_t *gid_out) {
	if (!name || !name[0])
		return false;
	na_handle_t client = NA_HANDLE_INVALID;
	if (naos_service_connect(
	        "naos://system/user-dir",
	        &naos::system::UserDirectory::protocol_uuid,
	        NA_PROTOCOL_RIGHT_INVOKE,
	        &client
	    )
	    == 0) {
		naos::system::UserDirectory::lookup_group_by_name_request req{};
		size_t len = strlen(name);
		if (len > 64)
			len = 64;
		req.name_len = static_cast<uint32_t>(len);
		memcpy(req.name.data(), name, len);
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    client,
		    NA_METHOD_USER_DIRECTORY_LOOKUP_GROUP_BY_NAME,
		    req,
		    naos::system::UserDirectory::encode_lookup_group_by_name_request,
		    result
		);
		_na_handle_close(client);
		if (err == 0) {
			naos::system::UserDirectory::lookup_group_by_name_response resp{};
			const bool ok = naos::system::UserDirectory::decode_lookup_group_by_name_response(
			    result.bytes, result.byte_count, resp
			);
			naos_native::destroy_result(result);
			if (ok) {
				if (gid_out)
					*gid_out = static_cast<gid_t>(resp.group.gid);
				return true;
			}
		} else {
			naos_native::destroy_result(result);
		}
	}
	if (strcmp(name, "root") == 0) {
		if (gid_out) *gid_out = 0;
		return true;
	}
	return false;
}
pid_t Sysdeps<GetPpid>::operator()() {
	na_handle_t process = NA_HANDLE_INVALID;
	if (open_process_capability(0, process) != 0)
		return 0;
	naos::system::Process::get_info_request request{};
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    process,
	    NA_METHOD_PROCESS_GET_INFO,
	    request,
	    naos::system::Process::encode_get_info_request,
	    result
	);
	_na_handle_close(process);
	if (error != 0)
		return 0;
	naos::system::Process::get_info_response response{};
	const bool decoded = result.resource_count == 0
	                     && naos::system::Process::decode_get_info_response(
	                         result.bytes, result.byte_count, response
	                     );
	naos_native::destroy_result(result);
	return decoded ? static_cast<pid_t>(response.parent_pid) : 0;
}

int Sysdeps<Kill>::operator()(int pid, int sig) {
	na_signal_target_t target{};
	if (pid > 0) {
		target.id = pid;
		target.flags = SIGTGT_PROC;
	} else if (pid == 0) {
		target.id = 0;
		target.flags = SIGTGT_GROUP;
	} else if (pid < -1) {
		target.id = -static_cast<int64_t>(pid);
		target.flags = SIGTGT_GROUP;
	} else {
		// Sending to every process is not implemented by the NaOS kernel.
		return ENOTSUP;
	}
	return naos_syscall_error(_s_sigsend(&target, sig, nullptr));
}


namespace naos_native {

static int socket_sleep_tick() {
	na_time_clock_t delay{};
	delay.tv_sec = 0;
	delay.tv_nsec = 1000000;
	const int status = _s_sleep(&delay);
	return status == 0 ? 0 : naos_syscall_error(status);
}

static int socket_unix_address(
    const struct sockaddr *addr,
    socklen_t len,
    uint32_t &addr_kind,
    const uint8_t *&bytes,
    size_t &bytes_len
) {
	if (addr == nullptr)
		return EFAULT;
	if (len < static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path)))
		return EINVAL;
	if (addr->sa_family != AF_UNIX)
		return EAFNOSUPPORT;
	const auto *un = reinterpret_cast<const struct sockaddr_un *>(addr);
	const size_t path_offset = offsetof(struct sockaddr_un, sun_path);
	const size_t supplied = static_cast<size_t>(len) - path_offset;
	const size_t max_len = sizeof(un->sun_path);
	if (supplied > max_len)
		return EINVAL;
	if (supplied == 0)
		return EINVAL;
	if (un->sun_path[0] == 0) {
		addr_kind = 2;
		bytes = reinterpret_cast<const uint8_t *>(un->sun_path);
		bytes_len = supplied;
		return 0;
	}
	size_t length = 0;
	while (length < supplied && un->sun_path[length] != 0)
		length++;
	if (length == 0)
		return EINVAL;
	addr_kind = 1;
	bytes = reinterpret_cast<const uint8_t *>(un->sun_path);
	bytes_len = length;
	return 0;
}

static uint32_t socket_type_to_protocol(uint32_t socket_type) {
	switch (socket_type) {
		case SOCK_STREAM:
			return 1;
		case SOCK_DGRAM:
			return 2;
		case SOCK_SEQPACKET:
			return 3;
		default:
			return 0;
	}
}

static socket_stream_buffer *socket_buffer_new() {
	auto *buffer = static_cast<socket_stream_buffer *>(
	    getAllocator().allocate(sizeof(socket_stream_buffer))
	);
	if (buffer == nullptr)
		return nullptr;
	buffer->data = static_cast<uint8_t *>(getAllocator().allocate(65536));
	if (buffer->data == nullptr) {
		getAllocator().deallocate(buffer, sizeof(socket_stream_buffer));
		return nullptr;
	}
	buffer->length = 0;
	buffer->offset = 0;
	buffer->refs = 1;
	return buffer;
}

static socket_stream_buffer *socket_buffer_for_fd(int fd, const fd_slot &slot) {
	if (slot.socket_buffer != nullptr)
		return slot.socket_buffer;
	auto *candidate = socket_buffer_new();
	if (candidate == nullptr)
		return nullptr;
	lock_fds();
	auto *existing = (fd >= 0 && fd < max_fds) ? fd_slots[fd].socket_buffer : nullptr;
	if (existing != nullptr) {
		unlock_fds();
		socket_buffer_release(candidate);
		return existing;
	}
	if (fd >= 0 && fd < max_fds)
		fd_slots[fd].socket_buffer = candidate;
	unlock_fds();
	if (fd < 0 || fd >= max_fds) {
		socket_buffer_release(candidate);
		return nullptr;
	}
	return candidate;
}

static void socket_close_resources(na_handle_t *resources, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (resources[i] != NA_HANDLE_INVALID)
			(void)_na_handle_close(resources[i]);
	}
}

static int socket_deliver_resources(
    na_handle_t *resources, size_t count, struct msghdr *hdr, size_t capacity
) {
	if (count == 0) {
		if (hdr != nullptr)
			hdr->msg_controllen = 0;
		return 0;
	}
	if (hdr == nullptr || hdr->msg_control == nullptr) {
		socket_close_resources(resources, count);
		return 0;
	}
	const size_t required = CMSG_SPACE(count * sizeof(int));
	if (capacity < required) {
		socket_close_resources(resources, count);
		hdr->msg_controllen = 0;
		hdr->msg_flags |= MSG_CTRUNC;
		return 0;
	}
	int fds[NA_CHANNEL_MAX_RESOURCES] = {};
	for (size_t i = 0; i < count; i++) {
		bool master = false;
		const bool terminal = terminal_handle_scope(resources[i], master);
		auto kind = descriptor_kind_for_handle(resources[i], terminal);
		const uint32_t aux = kind == descriptor_kind::socket ? 1 : 0;
		const int new_fd = allocate_fd_with_kind(resources[i], O_RDWR, 0, kind, aux);
		if (new_fd < 0) {
			for (size_t closed = 0; closed < i; closed++)
				(void)close_fd(fds[closed]);
			socket_close_resources(resources + i, count - i);
			if (hdr != nullptr)
				hdr->msg_controllen = 0;
			return EMFILE;
		}
		if (terminal) {
			lock_fds();
			if (new_fd >= 0 && new_fd < max_fds) {
				fd_slots[new_fd].terminal = true;
				fd_slots[new_fd].master = master;
			}
			unlock_fds();
		}
		resources[i] = NA_HANDLE_INVALID;
		fds[i] = new_fd;
	}
	auto *cmsg = reinterpret_cast<struct cmsghdr *>(hdr->msg_control);
	memset(hdr->msg_control, 0, required);
	cmsg->cmsg_len = CMSG_LEN(count * sizeof(int));
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	memcpy(CMSG_DATA(cmsg), fds, count * sizeof(int));
	hdr->msg_controllen = required;
	return 0;
}

static int socket_channel_send_prepared(
    const fd_slot &slot,
    const uint8_t *data,
    size_t count,
    na_resource_disposition_t *dispositions,
    size_t disposition_count,
    bool nonblock,
    ssize_t *written
) {
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
	    || info.binding != NA_BINDING_RAW_CHANNEL_END)
		return ENOTCONN;
	uint32_t protocol_type = 1;
	if (slot.aux == SOCK_DGRAM)
		protocol_type = 2;
	else if (slot.aux == SOCK_SEQPACKET)
		protocol_type = 3;
	if (protocol_type != 1 && count > NA_CHANNEL_MAX_MESSAGE_BYTES)
		return EMSGSIZE;
	size_t sent = 0;
	bool resources_sent = false;
	do {
		const size_t remaining = count - sent;
		const size_t chunk =
		    remaining > NA_CHANNEL_MAX_MESSAGE_BYTES ? NA_CHANNEL_MAX_MESSAGE_BYTES : remaining;
		na_channel_send_frame_t frame{};
		frame.struct_size = sizeof(frame);
		frame.bytes = chunk == 0 ? 0 : reinterpret_cast<uint64_t>(data + sent);
		frame.byte_count = chunk;
		if (!resources_sent && disposition_count != 0) {
			frame.resources = reinterpret_cast<uint64_t>(dispositions);
			frame.resource_count = disposition_count;
		}
		na_status_t status = NA_STATUS_WOULD_BLOCK;
		for (;;) {
			status = _na_channel_send(slot.handle, &frame);
			if (status != NA_STATUS_WOULD_BLOCK || nonblock)
				break;
			const int sleep_error = socket_sleep_tick();
			if (sleep_error != 0) {
				socket_close_resources(
				    nullptr, 0
				);
				for (size_t i = 0; i < disposition_count; i++)
					if (dispositions[i].handle != NA_HANDLE_INVALID)
						(void)_na_handle_close(dispositions[i].handle);
				return sleep_error;
			}
		}
		if (status != NA_STATUS_OK)
			return status_errno(status);
		resources_sent = true;
		sent += chunk;
		if (protocol_type != 1)
			break;
		if (chunk == 0 && count == 0)
			break;
	} while (sent < count);
	*written = static_cast<ssize_t>(sent);
	return 0;
}

static int socket_send_core(
    const fd_slot &slot,
    const void *buf,
    size_t count,
    int flags,
    const struct msghdr *hdr,
    ssize_t *written
) {
	if (written == nullptr)
		return EFAULT;
	const bool nonblock =
	    (slot.flags & O_NONBLOCK) != 0 || (flags & MSG_DONTWAIT) != 0;
	na_resource_disposition_t dispositions[NA_CHANNEL_MAX_RESOURCES] = {};
	size_t disposition_count = 0;
	auto cleanup_dispositions = [&]() {
		for (size_t i = 0; i < disposition_count; i++) {
			if (dispositions[i].handle != NA_HANDLE_INVALID)
				(void)_na_handle_close(dispositions[i].handle);
		}
		disposition_count = 0;
	};
	uint8_t *gathered = nullptr;
	const uint8_t *send_data = static_cast<const uint8_t *>(buf);
	size_t send_count = count;
	if (hdr != nullptr) {
		size_t total = 0;
		const size_t iov_count = hdr->msg_iovlen;
		if (iov_count > 1024)
			return EMSGSIZE;
		for (size_t i = 0; i < iov_count; i++) {
			if (hdr->msg_iov[i].iov_len > SIZE_MAX - total)
				return EMSGSIZE;
			total += hdr->msg_iov[i].iov_len;
		}
		if (total > 65536)
			return EMSGSIZE;
		if (total != 0) {
			gathered = static_cast<uint8_t *>(getAllocator().allocate(total));
			if (gathered == nullptr)
				return ENOMEM;
			size_t offset = 0;
			for (size_t i = 0; i < iov_count; i++) {
				if (hdr->msg_iov[i].iov_len != 0) {
					if (hdr->msg_iov[i].iov_base == nullptr) {
						getAllocator().deallocate(gathered, total);
						return EFAULT;
					}
					memcpy(gathered + offset, hdr->msg_iov[i].iov_base, hdr->msg_iov[i].iov_len);
					offset += hdr->msg_iov[i].iov_len;
				}
			}
		}
		send_data = gathered;
		send_count = total;
		const size_t capacity = hdr->msg_controllen;
		if (capacity >= sizeof(struct cmsghdr) && hdr->msg_control != nullptr) {
			struct msghdr scan = *hdr;
			scan.msg_controllen = capacity;
			for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&scan); cmsg != nullptr;
			     cmsg = CMSG_NXTHDR(&scan, cmsg)) {
				if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS)
					continue;
				if (cmsg->cmsg_len < CMSG_LEN(0))
					continue;
				const size_t payload = static_cast<size_t>(cmsg->cmsg_len) - CMSG_LEN(0);
				const size_t count_fds = payload / sizeof(int);
				const auto *fds = reinterpret_cast<const int *>(CMSG_DATA(cmsg));
				for (size_t index = 0; index < count_fds; index++) {
					if (disposition_count >= NA_CHANNEL_MAX_RESOURCES) {
						cleanup_dispositions();
						if (gathered != nullptr)
							getAllocator().deallocate(gathered, send_count);
						return EINVAL;
					}
					const auto fd_slot_target = slot_for_fd(fds[index]);
					if (fd_slot_target.handle == NA_HANDLE_INVALID) {
						cleanup_dispositions();
						if (gathered != nullptr)
							getAllocator().deallocate(gathered, send_count);
						return EBADF;
					}
					na_handle_t duplicate = NA_HANDLE_INVALID;
					const auto status =
					    _na_handle_duplicate(fd_slot_target.handle, 0, &duplicate);
					if (status != NA_STATUS_OK) {
						cleanup_dispositions();
						if (gathered != nullptr)
							getAllocator().deallocate(gathered, send_count);
						return status_errno(status);
					}
					dispositions[disposition_count].handle = duplicate;
					dispositions[disposition_count].operation = NA_RESOURCE_MOVE;
					dispositions[disposition_count].flags = 0;
					dispositions[disposition_count].scope = 0;
					disposition_count++;
				}
			}
		}
	}
	int result = socket_channel_send_prepared(
	    slot, send_data, send_count, dispositions, disposition_count, nonblock, written
	);
	if (result == 0 && disposition_count != 0)
		disposition_count = 0; // kernel consumed transferred handles
	if (result != 0)
		cleanup_dispositions();
	if (gathered != nullptr)
		getAllocator().deallocate(gathered, send_count);
	return result;
}

static int inet_connect_net_stack(na_handle_t &out_handle) {
	return connect_named_service(
	    "naos://system/net",
	    &naos::system::NetStack::protocol_uuid,
	    naos::system::NetStack::revision,
	    naos::system::NetStack::features,
	    out_handle
	);
}

static inline bool is_inet_domain(int domain) {
	return domain == AF_INET || domain == AF_INET6;
}

template <typename AddrT>
static int inet_sockaddr_to_naos(const struct sockaddr *addr, socklen_t len, AddrT &out) {
	out = {};
	if (addr == nullptr)
		return EFAULT;
	if (len < static_cast<socklen_t>(sizeof(sa_family_t)))
		return EINVAL;
	if (addr->sa_family == AF_INET) {
		if (len < static_cast<socklen_t>(sizeof(struct sockaddr_in)))
			return EINVAL;
		const auto *in = reinterpret_cast<const struct sockaddr_in *>(addr);
		out.ip.family = 4;
		memcpy(out.ip.bytes.data(), &in->sin_addr.s_addr, 4);
		out.port = ntohs(in->sin_port);
		out.scope_id = 0;
		return 0;
	}
	if (addr->sa_family == AF_INET6) {
		if (len < static_cast<socklen_t>(sizeof(struct sockaddr_in6)))
			return EINVAL;
		const auto *in6 = reinterpret_cast<const struct sockaddr_in6 *>(addr);
		out.ip.family = 6;
		memcpy(out.ip.bytes.data(), &in6->sin6_addr.s6_addr, 16);
		out.port = ntohs(in6->sin6_port);
		out.scope_id = static_cast<uint16_t>(in6->sin6_scope_id);
		return 0;
	}
	return EAFNOSUPPORT;
}

template <typename AddrT>
static void inet_naos_to_sockaddr(
    const AddrT &in, struct sockaddr *addr, socklen_t max_len, socklen_t *actual_len
) {
	if (in.ip.family == 6) {
		struct sockaddr_in6 sin6{};
		sin6.sin6_family = AF_INET6;
		sin6.sin6_port = htons(in.port);
		sin6.sin6_scope_id = in.scope_id;
		memcpy(&sin6.sin6_addr.s6_addr, in.ip.bytes.data(), 16);
		if (addr != nullptr && max_len > 0) {
			const size_t copy = max_len < static_cast<socklen_t>(sizeof(sin6))
			    ? static_cast<size_t>(max_len)
			    : sizeof(sin6);
			memcpy(addr, &sin6, copy);
		}
		if (actual_len != nullptr)
			*actual_len = static_cast<socklen_t>(sizeof(sin6));
		return;
	}
	struct sockaddr_in sin{};
	sin.sin_family = AF_INET;
	sin.sin_port = htons(in.port);
	if (in.ip.family == 4)
		memcpy(&sin.sin_addr.s_addr, in.ip.bytes.data(), 4);
	if (addr != nullptr && max_len > 0) {
		const size_t copy =
		    max_len < static_cast<socklen_t>(sizeof(sin)) ? static_cast<size_t>(max_len) : sizeof(sin);
		memcpy(addr, &sin, copy);
	}
	if (actual_len != nullptr)
		*actual_len = static_cast<socklen_t>(sizeof(sin));
}

static int inet_open_typed_socket(
    uint64_t method,
    uint32_t family,
    na_handle_t &out_sock,
    na_handle_t &out_rx,
    na_handle_t &out_tx
) {
	out_sock = NA_HANDLE_INVALID;
	out_rx = NA_HANDLE_INVALID;
	out_tx = NA_HANDLE_INVALID;
	na_handle_t stack = NA_HANDLE_INVALID;
	int error = inet_connect_net_stack(stack);
	if (error != 0)
		return error;
	call_result result;
	if (method == NAOIDL_NET_STACK_METHOD_OPEN_TCP_STREAM) {
		naos::system::NetStack::open_tcp_stream_request req{};
		req.family = family;
		error = encoded_native_call(
		    stack, method, req, naos::system::NetStack::encode_open_tcp_stream_request, result
		);
		(void)_na_handle_close(stack);
		if (error != 0)
			return error;
		naos::system::NetStack::open_tcp_stream_response resp{};
		if (!naos::system::NetStack::decode_open_tcp_stream_response(
		        result.bytes, result.byte_count, resp
		    )
		    || resp.stream.value >= result.resource_count
		    || resp.rx_event.value >= result.resource_count
		    || resp.tx_event.value >= result.resource_count) {
			destroy_result(result);
			return EIO;
		}
		out_sock = result.resources[resp.stream.value];
		result.resources[resp.stream.value] = NA_HANDLE_INVALID;
		out_rx = result.resources[resp.rx_event.value];
		result.resources[resp.rx_event.value] = NA_HANDLE_INVALID;
		out_tx = result.resources[resp.tx_event.value];
		result.resources[resp.tx_event.value] = NA_HANDLE_INVALID;
		destroy_result(result);
		return 0;
	}
	if (method == NAOIDL_NET_STACK_METHOD_OPEN_TCP_LISTENER) {
		naos::system::NetStack::open_tcp_listener_request req{};
		req.family = family;
		error = encoded_native_call(
		    stack, method, req, naos::system::NetStack::encode_open_tcp_listener_request, result
		);
		(void)_na_handle_close(stack);
		if (error != 0)
			return error;
		naos::system::NetStack::open_tcp_listener_response resp{};
		if (!naos::system::NetStack::decode_open_tcp_listener_response(
		        result.bytes, result.byte_count, resp
		    )
		    || resp.listener.value >= result.resource_count
		    || resp.rx_event.value >= result.resource_count) {
			destroy_result(result);
			return EIO;
		}
		out_sock = result.resources[resp.listener.value];
		result.resources[resp.listener.value] = NA_HANDLE_INVALID;
		out_rx = result.resources[resp.rx_event.value];
		result.resources[resp.rx_event.value] = NA_HANDLE_INVALID;
		destroy_result(result);
		return 0;
	}
	naos::system::NetStack::open_udp_socket_request req{};
	req.family = family;
	error = encoded_native_call(
	    stack, method, req, naos::system::NetStack::encode_open_udp_socket_request, result
	);
	(void)_na_handle_close(stack);
	if (error != 0)
		return error;
	naos::system::NetStack::open_udp_socket_response resp{};
	if (!naos::system::NetStack::decode_open_udp_socket_response(
	        result.bytes, result.byte_count, resp
	    )
	    || resp.socket.value >= result.resource_count
	    || resp.rx_event.value >= result.resource_count
	    || resp.tx_event.value >= result.resource_count) {
		destroy_result(result);
		return EIO;
	}
	out_sock = result.resources[resp.socket.value];
	result.resources[resp.socket.value] = NA_HANDLE_INVALID;
	out_rx = result.resources[resp.rx_event.value];
	result.resources[resp.rx_event.value] = NA_HANDLE_INVALID;
	out_tx = result.resources[resp.tx_event.value];
	result.resources[resp.tx_event.value] = NA_HANDLE_INVALID;
	destroy_result(result);
	return 0;
}

static void inet_apply_pending_opts(int fd, na_handle_t handle, uint32_t scope) {
	lock_fds();
	if (fd < 0 || fd >= max_fds) {
		unlock_fds();
		return;
	}
	const uint8_t pending = fd_slots[fd].sock_pending_opts;
	const uint8_t flags = fd_slots[fd].sock_opt_flags;
	const uint64_t rcv_ms = fd_slots[fd].sock_rcvtimeo_ms;
	const uint64_t snd_ms = fd_slots[fd].sock_sndtimeo_ms;
	fd_slots[fd].sock_pending_opts = 0;
	unlock_fds();
	if (pending == 0)
		return;
	if (scope == NAOIDL_TCP_LISTENER_SCOPE) {
		if ((pending & (1u << 0)) != 0) {
			naos::system::TcpListener::set_option_request req{1, (flags & (1u << 0)) != 0 ? 1ULL : 0ULL};
			call_result r;
			(void)encoded_native_call(
			    handle, NAOIDL_TCP_LISTENER_METHOD_SET_OPTION, req,
			    naos::system::TcpListener::encode_set_option_request, r
			);
			destroy_result(r);
		}
		if ((pending & (1u << 1)) != 0) {
			naos::system::TcpListener::set_option_request req{2, (flags & (1u << 1)) != 0 ? 1ULL : 0ULL};
			call_result r;
			(void)encoded_native_call(
			    handle, NAOIDL_TCP_LISTENER_METHOD_SET_OPTION, req,
			    naos::system::TcpListener::encode_set_option_request, r
			);
			destroy_result(r);
		}
	} else if (scope == NAOIDL_TCP_STREAM_SCOPE) {
		if ((pending & (1u << 2)) != 0) {
			naos::system::TcpStream::set_option_request req{1, (flags & (1u << 2)) != 0 ? 1ULL : 0ULL};
			call_result r;
			(void)encoded_native_call(
			    handle, NAOIDL_TCP_STREAM_METHOD_SET_OPTION, req,
			    naos::system::TcpStream::encode_set_option_request, r
			);
			destroy_result(r);
		}
		if ((pending & (1u << 3)) != 0) {
			naos::system::TcpStream::set_option_request req{3, rcv_ms};
			call_result r;
			(void)encoded_native_call(
			    handle, NAOIDL_TCP_STREAM_METHOD_SET_OPTION, req,
			    naos::system::TcpStream::encode_set_option_request, r
			);
			destroy_result(r);
		}
		if ((pending & (1u << 4)) != 0) {
			naos::system::TcpStream::set_option_request req{4, snd_ms};
			call_result r;
			(void)encoded_native_call(
			    handle, NAOIDL_TCP_STREAM_METHOD_SET_OPTION, req,
			    naos::system::TcpStream::encode_set_option_request, r
			);
			destroy_result(r);
		}
	}
}

static int inet_replace_fd_handles(
    int fd, na_handle_t new_handle, na_handle_t new_rx, na_handle_t new_tx
) {
	lock_fds();
	if (fd < 0 || fd >= max_fds || fd_slots[fd].kind != descriptor_kind::socket) {
		unlock_fds();
		if (new_handle != NA_HANDLE_INVALID)
			(void)_na_handle_close(new_handle);
		if (new_rx != NA_HANDLE_INVALID)
			(void)_na_handle_close(new_rx);
		if (new_tx != NA_HANDLE_INVALID)
			(void)_na_handle_close(new_tx);
		return EBADF;
	}
	const na_handle_t old_h = fd_slots[fd].handle;
	const na_handle_t old_rx = fd_slots[fd].sock_rx_event;
	const na_handle_t old_tx = fd_slots[fd].sock_tx_event;
	fd_slots[fd].handle = new_handle;
	fd_slots[fd].sock_rx_event = new_rx;
	fd_slots[fd].sock_tx_event = new_tx;
	unlock_fds();
	if (old_h != NA_HANDLE_INVALID && old_h != new_handle)
		(void)_na_handle_close(old_h);
	if (old_rx != NA_HANDLE_INVALID && old_rx != new_rx)
		(void)_na_handle_close(old_rx);
	if (old_tx != NA_HANDLE_INVALID && old_tx != new_tx)
		(void)_na_handle_close(old_tx);
	return 0;
}

static int inet_socket_send(
    const fd_slot &slot,
    const void *buf,
    size_t count,
    int flags,
    const struct msghdr *hdr,
    ssize_t *written_out
) {
	*written_out = 0;
	const uint32_t net_flags =
	    ((slot.flags & O_NONBLOCK) != 0 || (flags & MSG_DONTWAIT) != 0) ? 1u : 0u;
	size_t total_len = count;
	if (hdr != nullptr) {
		total_len = 0;
		for (size_t i = 0; i < hdr->msg_iovlen; i++)
			total_len += hdr->msg_iov[i].iov_len;
	}
	const size_t chunk = total_len > 65536 ? 65536 : total_len;

	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK)
		return EBADF;

	if (info.scope == NAOIDL_TCP_STREAM_SCOPE) {
		naos::system::TcpStream::write_request req{};
		req.size = chunk;
		req.flags = net_flags;
		na_resource_disposition_t disp{};
		int error = attach_bulk_region(req, chunk == 0 ? 1 : chunk, disp);
		if (error != 0)
			return error;
		if (hdr != nullptr) {
			size_t copied = 0;
			for (size_t i = 0; i < hdr->msg_iovlen && copied < chunk; i++) {
				const size_t take =
				    hdr->msg_iov[i].iov_len < (chunk - copied) ? hdr->msg_iov[i].iov_len : (chunk - copied);
				if (take > 0) {
					memcpy(static_cast<uint8_t *>(thread_bulk_region.address) + copied, hdr->msg_iov[i].iov_base, take);
					copied += take;
				}
			}
		} else if (chunk > 0) {
			memcpy(thread_bulk_region.address, buf, chunk);
		}
		call_result result;
		error = encoded_native_call_with_resources(
		    slot.handle,
		    NAOIDL_TCP_STREAM_METHOD_WRITE,
		    req,
		    naos::system::TcpStream::encode_write_request,
		    &disp,
		    1,
		    result
		);
		if (error != 0)
			return error;
		naos::system::TcpStream::write_response resp{};
		if (!naos::system::TcpStream::decode_write_response(result.bytes, result.byte_count, resp)) {
			destroy_result(result);
			return EIO;
		}
		destroy_result(result);
		*written_out = static_cast<ssize_t>(resp.count);
		return 0;
	}

	if (info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
		naos::system::UdpSocket::send_to_request req{};
		if (hdr != nullptr && hdr->msg_name != nullptr && hdr->msg_namelen > 0) {
			int aerr = inet_sockaddr_to_naos(
			    static_cast<const struct sockaddr *>(hdr->msg_name), hdr->msg_namelen, req.remote_addr
			);
			if (aerr != 0)
				return aerr;
		}
		req.size = chunk;
		req.flags = net_flags;
		na_resource_disposition_t disp{};
		int error = attach_bulk_region(req, chunk == 0 ? 1 : chunk, disp);
		if (error != 0)
			return error;
		if (hdr != nullptr) {
			size_t copied = 0;
			for (size_t i = 0; i < hdr->msg_iovlen && copied < chunk; i++) {
				const size_t take =
				    hdr->msg_iov[i].iov_len < (chunk - copied) ? hdr->msg_iov[i].iov_len : (chunk - copied);
				if (take > 0) {
					memcpy(static_cast<uint8_t *>(thread_bulk_region.address) + copied, hdr->msg_iov[i].iov_base, take);
					copied += take;
				}
			}
		} else if (chunk > 0) {
			memcpy(thread_bulk_region.address, buf, chunk);
		}
		call_result result;
		error = encoded_native_call_with_resources(
		    slot.handle,
		    NAOIDL_UDP_SOCKET_METHOD_SEND_TO,
		    req,
		    naos::system::UdpSocket::encode_send_to_request,
		    &disp,
		    1,
		    result
		);
		if (error != 0)
			return error;
		naos::system::UdpSocket::send_to_response resp{};
		if (!naos::system::UdpSocket::decode_send_to_response(result.bytes, result.byte_count, resp)) {
			destroy_result(result);
			return EIO;
		}
		destroy_result(result);
		*written_out = static_cast<ssize_t>(resp.count);
		return 0;
	}
	return ENOTCONN;
}

static int inet_socket_recv(
    const fd_slot &slot,
    void *buf,
    size_t count,
    int flags,
    struct msghdr *hdr,
    ssize_t *read_out
) {
	*read_out = 0;
	uint32_t net_flags = 0;
	if ((slot.flags & O_NONBLOCK) != 0 || (flags & MSG_DONTWAIT) != 0)
		net_flags |= 1u;
	if ((flags & MSG_PEEK) != 0)
		net_flags |= 2u;
	size_t total_len = count;
	if (hdr != nullptr) {
		total_len = 0;
		for (size_t i = 0; i < hdr->msg_iovlen; i++)
			total_len += hdr->msg_iov[i].iov_len;
	}
	const size_t chunk = total_len > 65536 ? 65536 : total_len;

	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK)
		return EBADF;

	auto scatter_to_user = [&](size_t n) {
		if (hdr != nullptr) {
			size_t off = 0;
			for (size_t i = 0; i < hdr->msg_iovlen && off < n; i++) {
				const size_t take =
				    hdr->msg_iov[i].iov_len < (n - off) ? hdr->msg_iov[i].iov_len : (n - off);
				if (take > 0) {
					memcpy(hdr->msg_iov[i].iov_base, static_cast<const uint8_t *>(thread_bulk_region.address) + off, take);
					off += take;
				}
			}
		} else if (n > 0) {
			memcpy(buf, thread_bulk_region.address, n);
		}
	};

	if (info.scope == NAOIDL_TCP_STREAM_SCOPE) {
		naos::system::TcpStream::read_request req{};
		req.size = chunk;
		req.flags = net_flags;
		na_resource_disposition_t disp{};
		int error = attach_bulk_region(req, chunk == 0 ? 1 : chunk, disp);
		if (error != 0)
			return error;
		call_result result;
		error = encoded_native_call_with_resources(
		    slot.handle,
		    NAOIDL_TCP_STREAM_METHOD_READ,
		    req,
		    naos::system::TcpStream::encode_read_request,
		    &disp,
		    1,
		    result
		);
		if (error != 0)
			return error;
		naos::system::TcpStream::read_response resp{};
		if (!naos::system::TcpStream::decode_read_response(result.bytes, result.byte_count, resp)
		    || resp.count > chunk) {
			destroy_result(result);
			return EIO;
		}
		scatter_to_user(static_cast<size_t>(resp.count));
		destroy_result(result);
		*read_out = static_cast<ssize_t>(resp.count);
		return 0;
	}

	if (info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
		naos::system::UdpSocket::recv_from_request req{};
		req.size = chunk;
		req.flags = net_flags;
		na_resource_disposition_t disp{};
		int error = attach_bulk_region(req, chunk == 0 ? 1 : chunk, disp);
		if (error != 0)
			return error;
		call_result result;
		error = encoded_native_call_with_resources(
		    slot.handle,
		    NAOIDL_UDP_SOCKET_METHOD_RECV_FROM,
		    req,
		    naos::system::UdpSocket::encode_recv_from_request,
		    &disp,
		    1,
		    result
		);
		if (error != 0)
			return error;
		naos::system::UdpSocket::recv_from_response resp{};
		if (!naos::system::UdpSocket::decode_recv_from_response(
		        result.bytes, result.byte_count, resp
		    )
		    || resp.count > chunk) {
			destroy_result(result);
			return EIO;
		}
		scatter_to_user(static_cast<size_t>(resp.count));
		if (hdr != nullptr && hdr->msg_name != nullptr) {
			socklen_t actual = 0;
			inet_naos_to_sockaddr(
			    resp.peer_addr,
			    static_cast<struct sockaddr *>(hdr->msg_name),
			    hdr->msg_namelen,
			    &actual
			);
			hdr->msg_namelen = actual;
		}
		destroy_result(result);
		*read_out = static_cast<ssize_t>(resp.count);
		return 0;
	}
	return ENOTCONN;
}

int socket_send_impl(
    int fd, const fd_slot &slot, const void *buf, size_t count, int flags, ssize_t *written
) {
	(void)fd;
	if (is_inet_domain(slot.sock_domain))
		return inet_socket_send(slot, buf, count, flags, nullptr, written);
	return socket_send_core(slot, buf, count, flags, nullptr, written);
}

static size_t socket_copy_scatter(
    void *buf, struct msghdr *hdr, const uint8_t *source, size_t length, size_t limit
) {
	size_t copy = length < limit ? length : limit;
	if (hdr == nullptr) {
		if (copy != 0)
			memcpy(buf, source, copy);
		return copy;
	}
	size_t remaining = copy;
	size_t offset = 0;
	for (size_t i = 0; i < hdr->msg_iovlen && remaining != 0; i++) {
		const size_t take = hdr->msg_iov[i].iov_len < remaining ? hdr->msg_iov[i].iov_len : remaining;
		if (take != 0)
			memcpy(hdr->msg_iov[i].iov_base, source + offset, take);
		offset += take;
		remaining -= take;
	}
	return copy;
}

static size_t socket_user_capacity(void *buf, struct msghdr *hdr, size_t fallback) {
	if (hdr == nullptr)
		return fallback;
	size_t total = 0;
	for (size_t i = 0; i < hdr->msg_iovlen; i++) {
		if (hdr->msg_iov[i].iov_len > SIZE_MAX - total)
			return SIZE_MAX;
		total += hdr->msg_iov[i].iov_len;
	}
	return total;
}

static int socket_recv_core(
    int fd,
    const fd_slot &slot,
    void *buf,
    size_t count,
    int flags,
    struct msghdr *hdr,
    ssize_t *read_out
) {
	if (read_out == nullptr)
		return EFAULT;
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
	    || info.binding != NA_BINDING_RAW_CHANNEL_END)
		return ENOTCONN;
	size_t control_capacity = 0;
	if (hdr != nullptr) {
		control_capacity = hdr->msg_controllen;
		hdr->msg_controllen = 0;
		hdr->msg_flags = 0;
		hdr->msg_namelen = 0;
	}
	const bool nonblock =
	    (slot.flags & O_NONBLOCK) != 0 || (flags & MSG_DONTWAIT) != 0 || (flags & MSG_PEEK) != 0;
	const size_t user_capacity = socket_user_capacity(buf, hdr, count);
	const bool stream = slot.aux == SOCK_STREAM;
	na_handle_t resources[NA_CHANNEL_MAX_RESOURCES] = {};
	size_t resource_count = 0;

	if (stream) {
		auto *buffer = socket_buffer_for_fd(fd, slot);
		if (buffer == nullptr)
			return ENOMEM;
		if (buffer->offset == buffer->length) {
			buffer->offset = 0;
			buffer->length = 0;
		}
		if (buffer->offset < buffer->length) {
			const size_t available = buffer->length - buffer->offset;
			const size_t copied = socket_copy_scatter(
			    buf, hdr, buffer->data + buffer->offset, available, user_capacity
			);
			if ((flags & MSG_PEEK) == 0)
				buffer->offset += copied;
			if (buffer->offset == buffer->length) {
				buffer->offset = 0;
				buffer->length = 0;
			}
			if (hdr != nullptr)
				hdr->msg_controllen = 0;
			*read_out = static_cast<ssize_t>(copied);
			return 0;
		}
		uint8_t *message = static_cast<uint8_t *>(getAllocator().allocate(65536));
		if (message == nullptr)
			return ENOMEM;
		size_t actual = 0;
		na_status_t status = NA_STATUS_WOULD_BLOCK;
		na_channel_receive_frame_t frame{};
		for (;;) {
			frame = {};
			frame.struct_size = sizeof(frame);
			frame.bytes = reinterpret_cast<uint64_t>(message);
			frame.byte_capacity = 65536;
			frame.resources = reinterpret_cast<uint64_t>(resources);
			frame.resource_capacity = NA_CHANNEL_MAX_RESOURCES;
			status = _na_channel_receive(slot.handle, &frame);
			if (status != NA_STATUS_WOULD_BLOCK || nonblock)
				break;
			const int sleep_error = socket_sleep_tick();
			if (sleep_error != 0) {
				getAllocator().deallocate(message, 65536);
				return sleep_error;
			}
		}
		if (status == NA_STATUS_PEER_CLOSED) {
			getAllocator().deallocate(message, 65536);
			*read_out = 0;
			return 0;
		}
		if (status == NA_STATUS_WOULD_BLOCK) {
			getAllocator().deallocate(message, 65536);
			return EAGAIN;
		}
		if (status != NA_STATUS_OK) {
			getAllocator().deallocate(message, 65536);
			return status_errno(status);
		}
		actual = static_cast<size_t>(frame.actual_bytes);
		resource_count = static_cast<size_t>(frame.actual_resources);
		if (actual > 65536) {
			getAllocator().deallocate(message, 65536);
			socket_close_resources(resources, resource_count);
			return EIO;
		}
		if ((flags & MSG_PEEK) == 0) {
			memcpy(buffer->data, message, actual);
			buffer->offset = 0;
			buffer->length = actual;
			const size_t copied =
			    socket_copy_scatter(buf, hdr, buffer->data, actual, user_capacity);
			buffer->offset = copied;
			if (buffer->offset == buffer->length) {
				buffer->offset = 0;
				buffer->length = 0;
			}
			getAllocator().deallocate(message, 65536);
			const int deliver_error =
			    socket_deliver_resources(resources, resource_count, hdr, control_capacity);
			*read_out = deliver_error == 0 ? static_cast<ssize_t>(copied) : 0;
			return deliver_error;
		}
		const size_t copied = socket_copy_scatter(buf, hdr, message, actual, user_capacity);
		if (actual != 0) {
			memcpy(buffer->data, message, actual);
			buffer->offset = 0;
			buffer->length = actual;
		}
		getAllocator().deallocate(message, 65536);
		const int deliver_error = socket_deliver_resources(resources, resource_count, hdr, control_capacity);
		*read_out = deliver_error == 0 ? static_cast<ssize_t>(copied) : 0;
		return deliver_error;
	}

	uint8_t *message = static_cast<uint8_t *>(getAllocator().allocate(65536));
	if (message == nullptr)
		return ENOMEM;
	na_channel_receive_frame_t frame{};
	size_t actual = 0;
	na_status_t status = NA_STATUS_WOULD_BLOCK;
	for (;;) {
		frame = na_channel_receive_frame_t{};
		frame.struct_size = sizeof(frame);
		frame.bytes = reinterpret_cast<uint64_t>(message);
		frame.byte_capacity = 65536;
		frame.resources = reinterpret_cast<uint64_t>(resources);
		frame.resource_capacity = NA_CHANNEL_MAX_RESOURCES;
		status = _na_channel_receive(slot.handle, &frame);
		if (status != NA_STATUS_WOULD_BLOCK || nonblock)
			break;
		const int sleep_error = socket_sleep_tick();
		if (sleep_error != 0) {
			getAllocator().deallocate(message, 65536);
			return sleep_error;
		}
	}
	if (status == NA_STATUS_PEER_CLOSED) {
		getAllocator().deallocate(message, 65536);
		*read_out = 0;
		return 0;
	}
	if (status == NA_STATUS_WOULD_BLOCK) {
		getAllocator().deallocate(message, 65536);
		return EAGAIN;
	}
	if (status != NA_STATUS_OK) {
		getAllocator().deallocate(message, 65536);
		return status_errno(status);
	}
	actual = static_cast<size_t>(frame.actual_bytes);
	resource_count = static_cast<size_t>(frame.actual_resources);
	if (actual > 65536) {
		getAllocator().deallocate(message, 65536);
		socket_close_resources(resources, resource_count);
		return EIO;
	}
	const size_t copied = socket_copy_scatter(buf, hdr, message, actual, user_capacity);
	getAllocator().deallocate(message, 65536);
	const int deliver_error = socket_deliver_resources(resources, resource_count, hdr, control_capacity);
	*read_out = deliver_error == 0 ? static_cast<ssize_t>(copied) : 0;
	return deliver_error;
}

int socket_recv_impl(
    int fd, const fd_slot &slot, void *buf, size_t count, int flags, ssize_t *read_out
) {
	if (is_inet_domain(slot.sock_domain))
		return inet_socket_recv(slot, buf, count, flags, nullptr, read_out);
	return socket_recv_core(fd, slot, buf, count, flags, nullptr, read_out);
}

} // namespace naos_native

int Sysdeps<Socket>::operator()(int family, int type, int protocol, int *fd) {
	if (fd == nullptr)
		return EFAULT;
	const int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
	if (naos_native::is_inet_domain(family)) {
		if (base_type != SOCK_STREAM && base_type != SOCK_DGRAM)
			return ESOCKTNOSUPPORT;
		if (protocol != 0
		    && !(base_type == SOCK_STREAM && protocol == IPPROTO_TCP)
		    && !(base_type == SOCK_DGRAM && protocol == IPPROTO_UDP))
			return EPROTONOSUPPORT;
		na_handle_t sock_h = NA_HANDLE_INVALID;
		na_handle_t rx_ev = NA_HANDLE_INVALID;
		na_handle_t tx_ev = NA_HANDLE_INVALID;
		const uint32_t net_family = (family == AF_INET6) ? 6u : 4u;
		if (base_type == SOCK_DGRAM) {
			const int err = naos_native::inet_open_typed_socket(
			    NAOIDL_NET_STACK_METHOD_OPEN_UDP_SOCKET, net_family, sock_h, rx_ev, tx_ev
			);
			if (err != 0)
				return err;
		} else {
			const auto st = _na_eventfd_create(0, 0, &sock_h);
			if (st != NA_STATUS_OK)
				return naos_native::status_errno(st);
		}
		const int new_fd = naos_native::allocate_fd_with_kind(
		    sock_h,
		    O_RDWR | ((type & SOCK_NONBLOCK) != 0 ? O_NONBLOCK : 0),
		    (type & SOCK_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
		    naos_native::descriptor_kind::socket,
		    static_cast<uint32_t>(base_type)
		);
		if (new_fd < 0) {
			(void)_na_handle_close(sock_h);
			if (rx_ev != NA_HANDLE_INVALID)
				(void)_na_handle_close(rx_ev);
			if (tx_ev != NA_HANDLE_INVALID)
				(void)_na_handle_close(tx_ev);
			return EMFILE;
		}
		naos_native::lock_fds();
		naos_native::fd_slots[new_fd].sock_domain = family;
		naos_native::fd_slots[new_fd].sock_rx_event = rx_ev;
		naos_native::fd_slots[new_fd].sock_tx_event = tx_ev;
		naos_native::unlock_fds();
		*fd = new_fd;
		return 0;
	}
	if (family != AF_UNIX)
		return EAFNOSUPPORT;
	if (base_type != SOCK_STREAM && base_type != SOCK_DGRAM && base_type != SOCK_SEQPACKET)
		return ESOCKTNOSUPPORT;
	if (protocol != 0)
		return EPROTONOSUPPORT;
	na_handle_t dummy = NA_HANDLE_INVALID;
	const auto status = _na_eventfd_create(0, 0, &dummy);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	const int new_fd = naos_native::allocate_fd_with_kind(
	    dummy,
	    O_RDWR | ((type & SOCK_NONBLOCK) != 0 ? O_NONBLOCK : 0),
	    (type & SOCK_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
	    naos_native::descriptor_kind::socket,
	    static_cast<uint32_t>(base_type)
	);
	if (new_fd < 0) {
		_na_handle_close(dummy);
		return EMFILE;
	}
	*fd = new_fd;
	return 0;
}

int Sysdeps<Socketpair>::operator()(int domain, int type_and_flags, int proto, int *fds) {
	if (fds == nullptr)
		return EFAULT;
	if (domain != AF_UNIX)
		return EAFNOSUPPORT;
	const int base_type = type_and_flags & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
	if (base_type != SOCK_STREAM && base_type != SOCK_DGRAM && base_type != SOCK_SEQPACKET)
		return ESOCKTNOSUPPORT;
	if (proto != 0)
		return EPROTONOSUPPORT;
	na_handle_t left = NA_HANDLE_INVALID;
	na_handle_t right = NA_HANDLE_INVALID;
	const auto status = _na_channel_create(nullptr, &left, &right);
	if (status != NA_STATUS_OK)
		return naos_native::status_errno(status);
	const int flags = O_RDWR | ((type_and_flags & SOCK_NONBLOCK) != 0 ? O_NONBLOCK : 0);
	const int fd_flags = (type_and_flags & SOCK_CLOEXEC) != 0 ? FD_CLOEXEC : 0;
	const int first = naos_native::allocate_fd_with_kind(
	    left, flags, fd_flags, naos_native::descriptor_kind::socket,
	    static_cast<uint32_t>(base_type)
	);
	if (first < 0) {
		_na_handle_close(left);
		_na_handle_close(right);
		return EMFILE;
	}
	const int second = naos_native::allocate_fd_with_kind(
	    right, flags, fd_flags, naos_native::descriptor_kind::socket,
	    static_cast<uint32_t>(base_type)
	);
	if (second < 0) {
		(void)naos_native::close_fd(first);
		_na_handle_close(right);
		return EMFILE;
	}
	fds[0] = first;
	fds[1] = second;
	return 0;
}

int Sysdeps<Bind>::operator()(int fd, const struct sockaddr *addr_ptr, socklen_t addr_length) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		const uint32_t net_family = (slot.sock_domain == AF_INET6) ? 6u : 4u;
		if (slot.aux == SOCK_STREAM) {
			naos::system::TcpListener::bind_request req{};
			int err = naos_native::inet_sockaddr_to_naos(addr_ptr, addr_length, req.addr);
			if (err != 0)
				return err;
			na_handle_t h = slot.handle;
			na_handle_info_t info{};
			info.struct_size = sizeof(info);
			if (_na_handle_get_info(h, &info) != NA_STATUS_OK
			    || info.scope != NAOIDL_TCP_LISTENER_SCOPE) {
				na_handle_t l_h = NA_HANDLE_INVALID, rx_ev = NA_HANDLE_INVALID, tx_ev = NA_HANDLE_INVALID;
				err = naos_native::inet_open_typed_socket(
				    NAOIDL_NET_STACK_METHOD_OPEN_TCP_LISTENER, net_family, l_h, rx_ev, tx_ev
				);
				if (err != 0)
					return err;
				err = naos_native::inet_replace_fd_handles(fd, l_h, rx_ev, tx_ev);
				if (err != 0)
					return err;
				naos_native::inet_apply_pending_opts(fd, l_h, NAOIDL_TCP_LISTENER_SCOPE);
				h = l_h;
			}
			naos_native::call_result result;
			err = naos_native::encoded_native_call(
			    h, NAOIDL_TCP_LISTENER_METHOD_BIND, req,
			    naos::system::TcpListener::encode_bind_request, result
			);
			naos_native::destroy_result(result);
			return err;
		}
		if (slot.aux == SOCK_DGRAM) {
			naos::system::UdpSocket::bind_request req{};
			int err = naos_native::inet_sockaddr_to_naos(addr_ptr, addr_length, req.addr);
			if (err != 0)
				return err;
			naos_native::call_result result;
			err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_UDP_SOCKET_METHOD_BIND, req,
			    naos::system::UdpSocket::encode_bind_request, result
			);
			naos_native::destroy_result(result);
			return err;
		}
		return EINVAL;
	}
	uint32_t addr_kind = 0;
	const uint8_t *address = nullptr;
	size_t address_length = 0;
	int error = naos_native::socket_unix_address(
	    addr_ptr, addr_length, addr_kind, address, address_length
	);
	if (error != 0)
		return error;
	const uint32_t sock_type = naos_native::socket_type_to_protocol(slot.aux);
	if (sock_type == 0)
		return EINVAL;
	na_handle_t manager = NA_HANDLE_INVALID;
	error = naos_native::connect_named_service(
	    "naos://system/uds",
	    &naos::system::UnixSocketManager::protocol_uuid,
	    naos::system::UnixSocketManager::revision,
	    naos::system::UnixSocketManager::features,
	    manager
	);
	if (error != 0)
		return error;
	naos::system::UnixSocketManager::bind_request request{};
	request.sock_type = sock_type;
	request.addr_kind = addr_kind;
	request.address = {address, static_cast<uint32_t>(address_length)};
	naos_native::call_result result;
	error = naos_native::encoded_native_call(
	    manager,
	    NA_METHOD_UNIX_SOCKET_MANAGER_BIND,
	    request,
	    naos::system::UnixSocketManager::encode_bind_request,
	    result
	);
	(void)_na_handle_close(manager);
	if (error != 0)
		return error;
	naos::system::UnixSocketManager::bind_response response{};
	if (!naos::system::UnixSocketManager::decode_bind_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.listener.value >= result.resource_count) {
		naos_native::destroy_result(result);
		return EIO;
	}
	const na_handle_t listener = result.resources[response.listener.value];
	result.resources[response.listener.value] = NA_HANDLE_INVALID;
	naos_native::destroy_result(result);
	const na_handle_t old_handle = slot.handle;
	naos_native::lock_fds();
	if (fd >= 0 && fd < naos_native::max_fds
	    && naos_native::fd_slots[fd].kind == naos_native::descriptor_kind::socket) {
		naos_native::fd_slots[fd].handle = listener;
		naos_native::unlock_fds();
		if (old_handle != NA_HANDLE_INVALID && old_handle != listener)
			(void)_na_handle_close(old_handle);
		return 0;
	}
	naos_native::unlock_fds();
	_na_handle_close(listener);
	return EBADF;
}

int Sysdeps<Listen>::operator()(int fd, int backlog) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		na_handle_info_t info{};
		info.struct_size = sizeof(info);
		if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
		    || info.scope != NAOIDL_TCP_LISTENER_SCOPE)
			return EINVAL;
		naos::system::TcpListener::listen_request req{};
		req.backlog = backlog <= 0 ? 1 : static_cast<uint32_t>(backlog);
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    slot.handle, NAOIDL_TCP_LISTENER_METHOD_LISTEN, req,
		    naos::system::TcpListener::encode_listen_request, result
		);
		naos_native::destroy_result(result);
		return err;
	}
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
	    || info.scope != NA_SCOPE_UNIX_SOCKET_LISTENER)
		return EINVAL;
	naos::system::UnixSocketListener::listen_request request{};
	request.backlog = backlog <= 0 ? 0 : static_cast<uint32_t>(backlog);
	naos_native::call_result result;
	const int error = naos_native::encoded_native_call(
	    slot.handle,
	    NA_METHOD_UNIX_SOCKET_LISTENER_LISTEN,
	    request,
	    naos::system::UnixSocketListener::encode_listen_request,
	    result
	);
	naos_native::destroy_result(result);
	return error;
}

int Sysdeps<Connect>::operator()(int fd, const struct sockaddr *addr_ptr, socklen_t addr_length) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		const uint32_t net_family = (slot.sock_domain == AF_INET6) ? 6u : 4u;
		if (slot.aux == SOCK_STREAM) {
			naos::system::TcpStream::connect_request req{};
			int err = naos_native::inet_sockaddr_to_naos(addr_ptr, addr_length, req.remote_addr);
			if (err != 0)
				return err;
			req.flags = (slot.flags & O_NONBLOCK) != 0 ? 1u : 0u;
			na_handle_t h = slot.handle;
			na_handle_info_t info{};
			info.struct_size = sizeof(info);
			if (_na_handle_get_info(h, &info) != NA_STATUS_OK
			    || info.scope != NAOIDL_TCP_STREAM_SCOPE) {
				na_handle_t s_h = NA_HANDLE_INVALID, rx_ev = NA_HANDLE_INVALID, tx_ev = NA_HANDLE_INVALID;
				err = naos_native::inet_open_typed_socket(
				    NAOIDL_NET_STACK_METHOD_OPEN_TCP_STREAM, net_family, s_h, rx_ev, tx_ev
				);
				if (err != 0)
					return err;
				err = naos_native::inet_replace_fd_handles(fd, s_h, rx_ev, tx_ev);
				if (err != 0)
					return err;
				naos_native::inet_apply_pending_opts(fd, s_h, NAOIDL_TCP_STREAM_SCOPE);
				h = s_h;
			}
			naos_native::call_result result;
			err = naos_native::encoded_native_call(
			    h, NAOIDL_TCP_STREAM_METHOD_CONNECT, req,
			    naos::system::TcpStream::encode_connect_request, result
			);
			naos_native::destroy_result(result);
			return err;
		}
		if (slot.aux == SOCK_DGRAM) {
			naos::system::UdpSocket::connect_request req{};
			int err = naos_native::inet_sockaddr_to_naos(addr_ptr, addr_length, req.remote_addr);
			if (err != 0)
				return err;
			naos_native::call_result result;
			err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_UDP_SOCKET_METHOD_CONNECT, req,
			    naos::system::UdpSocket::encode_connect_request, result
			);
			naos_native::destroy_result(result);
			return err;
		}
		return EINVAL;
	}
	uint32_t addr_kind = 0;
	const uint8_t *address = nullptr;
	size_t address_length = 0;
	int error = naos_native::socket_unix_address(
	    addr_ptr, addr_length, addr_kind, address, address_length
	);
	if (error != 0)
		return error;
	const uint32_t sock_type = naos_native::socket_type_to_protocol(slot.aux);
	if (sock_type == 0)
		return EINVAL;
	na_handle_t manager = NA_HANDLE_INVALID;
	error = naos_native::connect_named_service(
	    "naos://system/uds",
	    &naos::system::UnixSocketManager::protocol_uuid,
	    naos::system::UnixSocketManager::revision,
	    naos::system::UnixSocketManager::features,
	    manager
	);
	if (error != 0)
		return error;
	naos::system::UnixSocketManager::connect_request request{};
	request.sock_type = sock_type;
	request.addr_kind = addr_kind;
	request.address = {address, static_cast<uint32_t>(address_length)};
	request.flags = (slot.flags & O_NONBLOCK) != 0 ? 1 : 0;
	naos_native::call_result result;
	error = naos_native::encoded_native_call(
	    manager,
	    NA_METHOD_UNIX_SOCKET_MANAGER_CONNECT,
	    request,
	    naos::system::UnixSocketManager::encode_connect_request,
	    result
	);
	(void)_na_handle_close(manager);
	if (error != 0)
		return error;
	naos::system::UnixSocketManager::connect_response response{};
	if (!naos::system::UnixSocketManager::decode_connect_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.peer_channel.value >= result.resource_count) {
		naos_native::destroy_result(result);
		return EIO;
	}
	const na_handle_t peer = result.resources[response.peer_channel.value];
	result.resources[response.peer_channel.value] = NA_HANDLE_INVALID;
	naos_native::destroy_result(result);
	const na_handle_t old_handle = slot.handle;
	naos_native::lock_fds();
	if (fd >= 0 && fd < naos_native::max_fds
	    && naos_native::fd_slots[fd].kind == naos_native::descriptor_kind::socket) {
		naos_native::fd_slots[fd].handle = peer;
		naos_native::fd_slots[fd].has_peer_cred = true;
		naos_native::fd_slots[fd].peer_pid = response.peer_pid;
		naos_native::fd_slots[fd].peer_uid = response.peer_uid;
		naos_native::fd_slots[fd].peer_gid = response.peer_gid;
		naos_native::unlock_fds();
		if (old_handle != NA_HANDLE_INVALID && old_handle != peer)
			(void)_na_handle_close(old_handle);
		return 0;
	}
	naos_native::unlock_fds();
	_na_handle_close(peer);
	return EBADF;
}

int Sysdeps<Accept>::operator()(
    int fd,
    int *newfd,
    struct sockaddr *addr_ptr,
    socklen_t *addr_length,
    int flags
) {
	if (newfd == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		na_handle_info_t info{};
		info.struct_size = sizeof(info);
		if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
		    || info.scope != NAOIDL_TCP_LISTENER_SCOPE)
			return EINVAL;
		const bool nonblock = (slot.flags & O_NONBLOCK) != 0 || (flags & SOCK_NONBLOCK) != 0;
		naos::system::TcpListener::accept_request req{};
		req.flags = nonblock ? 1u : 0u;
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    slot.handle, NAOIDL_TCP_LISTENER_METHOD_ACCEPT, req,
		    naos::system::TcpListener::encode_accept_request, result
		);
		if (err != 0)
			return err;
		naos::system::TcpListener::accept_response resp{};
		if (!naos::system::TcpListener::decode_accept_response(
		        result.bytes, result.byte_count, resp
		    )
		    || resp.stream.value >= result.resource_count
		    || resp.rx_event.value >= result.resource_count
		    || resp.tx_event.value >= result.resource_count) {
			naos_native::destroy_result(result);
			return EIO;
		}
		const na_handle_t s_h = result.resources[resp.stream.value];
		result.resources[resp.stream.value] = NA_HANDLE_INVALID;
		const na_handle_t rx_ev = result.resources[resp.rx_event.value];
		result.resources[resp.rx_event.value] = NA_HANDLE_INVALID;
		const na_handle_t tx_ev = result.resources[resp.tx_event.value];
		result.resources[resp.tx_event.value] = NA_HANDLE_INVALID;
		naos_native::destroy_result(result);
		const int out_fd = naos_native::allocate_fd_with_kind(
		    s_h,
		    O_RDWR | ((flags & SOCK_NONBLOCK) != 0 ? O_NONBLOCK : 0),
		    (flags & SOCK_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
		    naos_native::descriptor_kind::socket,
		    static_cast<uint32_t>(SOCK_STREAM)
		);
		if (out_fd < 0) {
			(void)_na_handle_close(s_h);
			(void)_na_handle_close(rx_ev);
			(void)_na_handle_close(tx_ev);
			return EMFILE;
		}
		naos_native::lock_fds();
		naos_native::fd_slots[out_fd].sock_domain = slot.sock_domain;
		naos_native::fd_slots[out_fd].sock_rx_event = rx_ev;
		naos_native::fd_slots[out_fd].sock_tx_event = tx_ev;
		naos_native::unlock_fds();
		if (addr_ptr != nullptr && addr_length != nullptr) {
			naos_native::inet_naos_to_sockaddr(resp.peer_addr, addr_ptr, *addr_length, addr_length);
		}
		*newfd = out_fd;
		return 0;
	}
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
	    || info.scope != NA_SCOPE_UNIX_SOCKET_LISTENER)
		return EINVAL;
	const bool listener_nonblock = (slot.flags & O_NONBLOCK) != 0;
	const bool requested_nonblock = (flags & SOCK_NONBLOCK) != 0;
	naos::system::UnixSocketListener::accept_request request{};
	request.flags = (listener_nonblock || requested_nonblock) ? 1 : 0;
	naos_native::call_result result;
	int error = 0;
	for (;;) {
		error = naos_native::encoded_native_call(
		    slot.handle,
		    NA_METHOD_UNIX_SOCKET_LISTENER_ACCEPT,
		    request,
		    naos::system::UnixSocketListener::encode_accept_request,
		    result
		);
		if (error != EAGAIN || listener_nonblock)
			break;
		const int sleep_error = naos_native::socket_sleep_tick();
		if (sleep_error != 0)
			return sleep_error;
	}
	if (error != 0)
		return error;
	naos::system::UnixSocketListener::accept_response response{};
	if (!naos::system::UnixSocketListener::decode_accept_response(
	        result.bytes, result.byte_count, response
	    )
	    || response.peer_channel.value >= result.resource_count) {
		naos_native::destroy_result(result);
		return EIO;
	}
	const na_handle_t channel = result.resources[response.peer_channel.value];
	result.resources[response.peer_channel.value] = NA_HANDLE_INVALID;
	naos_native::destroy_result(result);
	const int new_fd = naos_native::allocate_fd_with_kind(
	    channel,
	    O_RDWR | (requested_nonblock ? O_NONBLOCK : 0),
	    (flags & SOCK_CLOEXEC) != 0 ? FD_CLOEXEC : 0,
	    naos_native::descriptor_kind::socket,
	    slot.aux
	);
	if (new_fd < 0) {
		_na_handle_close(channel);
		return EMFILE;
	}
	naos_native::lock_fds();
	naos_native::fd_slots[new_fd].sock_domain = AF_UNIX;
	naos_native::fd_slots[new_fd].has_peer_cred = true;
	naos_native::fd_slots[new_fd].peer_pid = response.peer_pid;
	naos_native::fd_slots[new_fd].peer_uid = response.peer_uid;
	naos_native::fd_slots[new_fd].peer_gid = response.peer_gid;
	naos_native::unlock_fds();
	if (addr_ptr != nullptr && addr_length != nullptr) {
		const socklen_t capacity = *addr_length;
		memset(addr_ptr, 0, capacity);
		if (capacity >= static_cast<socklen_t>(sizeof(sa_family_t)))
			addr_ptr->sa_family = AF_UNIX;
		*addr_length = static_cast<socklen_t>(sizeof(sa_family_t));
	}
	*newfd = new_fd;
	return 0;
}

int Sysdeps<MsgSend>::operator()(int fd, const struct msghdr *hdr, int flags, ssize_t *length) {
	if (length == nullptr || hdr == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain))
		return naos_native::inet_socket_send(slot, nullptr, 0, flags, hdr, length);
	return naos_native::socket_send_core(slot, nullptr, 0, flags, hdr, length);
}

int Sysdeps<MsgRecv>::operator()(int fd, struct msghdr *hdr, int flags, ssize_t *length) {
	if (length == nullptr || hdr == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain))
		return naos_native::inet_socket_recv(slot, nullptr, 0, flags, hdr, length);
	return naos_native::socket_recv_core(fd, slot, nullptr, 0, flags, hdr, length);
}

int Sysdeps<Sockname>::operator()(
    int fd, struct sockaddr *addr_ptr, socklen_t max_addr_length, socklen_t *actual_length
) {
	if (actual_length == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		na_handle_info_t info{};
		info.struct_size = sizeof(info);
		if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK)
			return EBADF;
		naos_native::call_result result;
		if (info.scope == NAOIDL_TCP_LISTENER_SCOPE) {
			naos::system::TcpListener::local_addr_request req{};
			int err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_TCP_LISTENER_METHOD_LOCAL_ADDR, req,
			    naos::system::TcpListener::encode_local_addr_request, result
			);
			if (err != 0)
				return err;
			naos::system::TcpListener::local_addr_response resp{};
			if (!naos::system::TcpListener::decode_local_addr_response(
			        result.bytes, result.byte_count, resp
			    )) {
				naos_native::destroy_result(result);
				return EIO;
			}
			naos_native::destroy_result(result);
			naos_native::inet_naos_to_sockaddr(resp.addr, addr_ptr, max_addr_length, actual_length);
			return 0;
		}
		if (info.scope == NAOIDL_TCP_STREAM_SCOPE) {
			naos::system::TcpStream::local_addr_request req{};
			int err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_TCP_STREAM_METHOD_LOCAL_ADDR, req,
			    naos::system::TcpStream::encode_local_addr_request, result
			);
			if (err != 0)
				return err;
			naos::system::TcpStream::local_addr_response resp{};
			if (!naos::system::TcpStream::decode_local_addr_response(
			        result.bytes, result.byte_count, resp
			    )) {
				naos_native::destroy_result(result);
				return EIO;
			}
			naos_native::destroy_result(result);
			naos_native::inet_naos_to_sockaddr(resp.addr, addr_ptr, max_addr_length, actual_length);
			return 0;
		}
		if (info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
			naos::system::UdpSocket::local_addr_request req{};
			int err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_UDP_SOCKET_METHOD_LOCAL_ADDR, req,
			    naos::system::UdpSocket::encode_local_addr_request, result
			);
			if (err != 0)
				return err;
			naos::system::UdpSocket::local_addr_response resp{};
			if (!naos::system::UdpSocket::decode_local_addr_response(
			        result.bytes, result.byte_count, resp
			    )) {
				naos_native::destroy_result(result);
				return EIO;
			}
			naos_native::destroy_result(result);
			naos_native::inet_naos_to_sockaddr(resp.addr, addr_ptr, max_addr_length, actual_length);
			return 0;
		}
		naos::system::TcpStream::NetSocketAddr empty{};
		empty.ip.family = (slot.sock_domain == AF_INET6) ? 6u : 4u;
		naos_native::inet_naos_to_sockaddr(empty, addr_ptr, max_addr_length, actual_length);
		return 0;
	}
	if (addr_ptr != nullptr) {
		memset(addr_ptr, 0, max_addr_length);
		if (max_addr_length >= static_cast<socklen_t>(sizeof(sa_family_t)))
			addr_ptr->sa_family = AF_UNIX;
	}
	*actual_length = static_cast<socklen_t>(sizeof(sa_family_t));
	return 0;
}

int Sysdeps<Peername>::operator()(
    int fd, struct sockaddr *addr_ptr, socklen_t max_addr_length, socklen_t *actual_length
) {
	if (actual_length == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		na_handle_info_t info{};
		info.struct_size = sizeof(info);
		if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK)
			return EBADF;
		naos_native::call_result result;
		if (info.scope == NAOIDL_TCP_STREAM_SCOPE) {
			naos::system::TcpStream::peer_addr_request req{};
			int err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_TCP_STREAM_METHOD_PEER_ADDR, req,
			    naos::system::TcpStream::encode_peer_addr_request, result
			);
			if (err != 0)
				return err;
			naos::system::TcpStream::peer_addr_response resp{};
			if (!naos::system::TcpStream::decode_peer_addr_response(
			        result.bytes, result.byte_count, resp
			    )) {
				naos_native::destroy_result(result);
				return EIO;
			}
			naos_native::destroy_result(result);
			naos_native::inet_naos_to_sockaddr(resp.addr, addr_ptr, max_addr_length, actual_length);
			return 0;
		}
		if (info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
			naos::system::UdpSocket::peer_addr_request req{};
			int err = naos_native::encoded_native_call(
			    slot.handle, NAOIDL_UDP_SOCKET_METHOD_PEER_ADDR, req,
			    naos::system::UdpSocket::encode_peer_addr_request, result
			);
			if (err != 0)
				return err;
			naos::system::UdpSocket::peer_addr_response resp{};
			if (!naos::system::UdpSocket::decode_peer_addr_response(
			        result.bytes, result.byte_count, resp
			    )) {
				naos_native::destroy_result(result);
				return EIO;
			}
			naos_native::destroy_result(result);
			naos_native::inet_naos_to_sockaddr(resp.addr, addr_ptr, max_addr_length, actual_length);
			return 0;
		}
		return ENOTCONN;
	}
	return sysdep<Sockname>(fd, addr_ptr, max_addr_length, actual_length);
}

int Sysdeps<Shutdown>::operator()(int fd, int how) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (how < SHUT_RD || how > SHUT_RDWR)
		return EINVAL;
	if (naos_native::is_inet_domain(slot.sock_domain)) {
		na_handle_info_t info{};
		info.struct_size = sizeof(info);
		if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK
		    || info.scope != NAOIDL_TCP_STREAM_SCOPE)
			return ENOTCONN;
		naos::system::TcpStream::shutdown_request req{};
		req.how = static_cast<uint32_t>(how);
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    slot.handle, NAOIDL_TCP_STREAM_METHOD_SHUTDOWN, req,
		    naos::system::TcpStream::encode_shutdown_request, result
		);
		naos_native::destroy_result(result);
		return err;
	}
	return 0;
}

int Sysdeps<GetSockopt>::operator()(
    int fd, int layer, int number, void *__restrict buffer, socklen_t *__restrict size
) {
	if (buffer == nullptr || size == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (layer == SOL_SOCKET && number == SO_TYPE) {
		if (*size < static_cast<socklen_t>(sizeof(int)))
			return EINVAL;
		int val = static_cast<int>(slot.aux);
		memcpy(buffer, &val, sizeof(val));
		*size = sizeof(val);
		return 0;
	}
	if (layer == SOL_SOCKET && number == SO_PEERCRED) {
		struct ucred cred{};
		if (*size < static_cast<socklen_t>(sizeof(cred)))
			return EINVAL;
		if (!slot.has_peer_cred)
			return ENOTCONN;
		cred.pid = static_cast<pid_t>(slot.peer_pid);
		cred.uid = static_cast<uid_t>(slot.peer_uid);
		cred.gid = static_cast<gid_t>(slot.peer_gid);
		memcpy(buffer, &cred, sizeof(cred));
		*size = sizeof(cred);
		return 0;
	}
	if (layer == SOL_SOCKET && number == SO_ERROR) {
		if (*size < static_cast<socklen_t>(sizeof(int)))
			return EINVAL;
		int val = 0;
		if (naos_native::is_inet_domain(slot.sock_domain)) {
			na_handle_info_t info{};
			info.struct_size = sizeof(info);
			if (_na_handle_get_info(slot.handle, &info) == NA_STATUS_OK
			    && info.scope == NAOIDL_TCP_STREAM_SCOPE) {
				naos::system::TcpStream::get_error_request req{};
				naos_native::call_result result;
				if (naos_native::encoded_native_call(
				        slot.handle, NAOIDL_TCP_STREAM_METHOD_GET_ERROR, req,
				        naos::system::TcpStream::encode_get_error_request, result
				    )
				    == 0) {
					naos::system::TcpStream::get_error_response resp{};
					if (naos::system::TcpStream::decode_get_error_response(
					        result.bytes, result.byte_count, resp
					    ))
						val = resp.error_code < 0 ? static_cast<int>(-resp.error_code)
						                          : static_cast<int>(resp.error_code);
					naos_native::destroy_result(result);
				}
			}
		}
		memcpy(buffer, &val, sizeof(val));
		*size = sizeof(val);
		return 0;
	}
	return ENOPROTOOPT;
}

int Sysdeps<SetSockopt>::operator()(
    int fd, int layer, int number, const void *buffer, socklen_t size
) {
	if (buffer == nullptr)
		return EFAULT;
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID || slot.kind != naos_native::descriptor_kind::socket)
		return EBADF;
	if (!naos_native::is_inet_domain(slot.sock_domain))
		return 0;
	na_handle_info_t info{};
	info.struct_size = sizeof(info);
	if (_na_handle_get_info(slot.handle, &info) != NA_STATUS_OK)
		return EBADF;
	const bool is_unmaterialized_stream = slot.aux == SOCK_STREAM
	    && info.scope != NAOIDL_TCP_LISTENER_SCOPE && info.scope != NAOIDL_TCP_STREAM_SCOPE;
	uint64_t opt_val = 0;
	uint32_t opt_id = 0;
	uint32_t target_scope = 0;
	if (layer == SOL_SOCKET && number == SO_REUSEADDR) {
		if (size < static_cast<socklen_t>(sizeof(int)))
			return EINVAL;
		int v = 0;
		memcpy(&v, buffer, sizeof(v));
		opt_val = v != 0 ? 1 : 0;
		if (is_unmaterialized_stream) {
			naos_native::lock_fds();
			naos_native::fd_slots[fd].sock_pending_opts |= (1u << 0);
			if (opt_val != 0)
				naos_native::fd_slots[fd].sock_opt_flags |= (1u << 0);
			else
				naos_native::fd_slots[fd].sock_opt_flags &= static_cast<uint8_t>(~(1u << 0));
			naos_native::unlock_fds();
			return 0;
		}
		if (info.scope == NAOIDL_TCP_LISTENER_SCOPE || info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
			target_scope = info.scope;
			opt_id = 1;
		} else {
			return 0;
		}
	} else if (layer == IPPROTO_IPV6 && number == IPV6_V6ONLY) {
		if (size < static_cast<socklen_t>(sizeof(int)))
			return EINVAL;
		int v = 0;
		memcpy(&v, buffer, sizeof(v));
		opt_val = v != 0 ? 1 : 0;
		if (is_unmaterialized_stream) {
			naos_native::lock_fds();
			naos_native::fd_slots[fd].sock_pending_opts |= (1u << 1);
			if (opt_val != 0)
				naos_native::fd_slots[fd].sock_opt_flags |= (1u << 1);
			else
				naos_native::fd_slots[fd].sock_opt_flags &= static_cast<uint8_t>(~(1u << 1));
			naos_native::unlock_fds();
			return 0;
		}
		if (info.scope == NAOIDL_TCP_LISTENER_SCOPE) {
			target_scope = NAOIDL_TCP_LISTENER_SCOPE;
			opt_id = 2;
		} else if (info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
			target_scope = NAOIDL_UDP_SOCKET_SCOPE;
			opt_id = 4;
		} else {
			return 0;
		}
	} else if (layer == IPPROTO_TCP && number == TCP_NODELAY) {
		if (size < static_cast<socklen_t>(sizeof(int)))
			return EINVAL;
		int v = 0;
		memcpy(&v, buffer, sizeof(v));
		opt_val = v != 0 ? 1 : 0;
		if (is_unmaterialized_stream) {
			naos_native::lock_fds();
			naos_native::fd_slots[fd].sock_pending_opts |= (1u << 2);
			if (opt_val != 0)
				naos_native::fd_slots[fd].sock_opt_flags |= (1u << 2);
			else
				naos_native::fd_slots[fd].sock_opt_flags &= static_cast<uint8_t>(~(1u << 2));
			naos_native::unlock_fds();
			return 0;
		}
		if (info.scope == NAOIDL_TCP_STREAM_SCOPE) {
			target_scope = NAOIDL_TCP_STREAM_SCOPE;
			opt_id = 1;
		} else {
			return 0;
		}
	} else if (layer == SOL_SOCKET && (number == SO_RCVTIMEO || number == SO_SNDTIMEO)) {
		if (size < static_cast<socklen_t>(sizeof(struct timeval)))
			return EINVAL;
		struct timeval tv{};
		memcpy(&tv, buffer, sizeof(tv));
		opt_val = static_cast<uint64_t>(tv.tv_sec) * 1000ULL + static_cast<uint64_t>(tv.tv_usec) / 1000ULL;
		if (is_unmaterialized_stream) {
			naos_native::lock_fds();
			if (number == SO_RCVTIMEO) {
				naos_native::fd_slots[fd].sock_pending_opts |= (1u << 3);
				naos_native::fd_slots[fd].sock_rcvtimeo_ms = opt_val;
			} else {
				naos_native::fd_slots[fd].sock_pending_opts |= (1u << 4);
				naos_native::fd_slots[fd].sock_sndtimeo_ms = opt_val;
			}
			naos_native::unlock_fds();
			return 0;
		}
		if (info.scope == NAOIDL_TCP_STREAM_SCOPE) {
			target_scope = NAOIDL_TCP_STREAM_SCOPE;
			opt_id = (number == SO_RCVTIMEO) ? 3 : 4;
		} else if (info.scope == NAOIDL_UDP_SOCKET_SCOPE) {
			target_scope = NAOIDL_UDP_SOCKET_SCOPE;
			opt_id = (number == SO_RCVTIMEO) ? 2 : 3;
		} else {
			return 0;
		}
	} else {
		return 0;
	}
	if (target_scope == NAOIDL_TCP_LISTENER_SCOPE && opt_id != 0) {
		naos::system::TcpListener::set_option_request req{};
		req.option_id = opt_id;
		req.value = opt_val;
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    slot.handle, NAOIDL_TCP_LISTENER_METHOD_SET_OPTION, req,
		    naos::system::TcpListener::encode_set_option_request, result
		);
		naos_native::destroy_result(result);
		return err;
	}
	if (target_scope == NAOIDL_TCP_STREAM_SCOPE && opt_id != 0) {
		naos::system::TcpStream::set_option_request req{};
		req.option_id = opt_id;
		req.value = opt_val;
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    slot.handle, NAOIDL_TCP_STREAM_METHOD_SET_OPTION, req,
		    naos::system::TcpStream::encode_set_option_request, result
		);
		naos_native::destroy_result(result);
		return err;
	}
	if (target_scope == NAOIDL_UDP_SOCKET_SCOPE && opt_id != 0) {
		naos::system::UdpSocket::set_option_request req{};
		req.option_id = opt_id;
		req.value = opt_val;
		naos_native::call_result result;
		const int err = naos_native::encoded_native_call(
		    slot.handle, NAOIDL_UDP_SOCKET_METHOD_SET_OPTION, req,
		    naos::system::UdpSocket::encode_set_option_request, result
		);
		naos_native::destroy_result(result);
		return err;
	}
	return 0;
}

int Sysdeps<InetConfigured>::operator()(bool *ipv4, bool *ipv6) {
	if (ipv4 != nullptr)
		*ipv4 = true;
	if (ipv6 != nullptr)
		*ipv6 = true;
	return 0;
}


extern "C" int pidfd_open(pid_t pid, unsigned int flags) {
	if (flags != 0) {
		errno = EINVAL;
		return -1;
	}
	na_handle_t handle = NA_HANDLE_INVALID;
	const auto status = _na_process_handle_open(pid, &handle);
	if (status != NA_STATUS_OK) {
		errno = naos_native::status_errno(status);
		return -1;
	}
	const int fd = naos_native::allocate_fd_with_kind(
	    handle,
	    O_RDONLY,
	    0,
	    naos_native::descriptor_kind::pidfd,
	    static_cast<uint32_t>(pid > 0 ? pid : _s_current_pid())
	);
	if (fd < 0) {
		_na_handle_close(handle);
		errno = EMFILE;
		return -1;
	}
	return fd;
}

extern "C" pid_t pidfd_getpid(int fd) {
	const auto slot = naos_native::slot_for_fd(fd);
	if (slot.handle == NA_HANDLE_INVALID
	    || slot.kind != naos_native::descriptor_kind::pidfd) {
		errno = EBADF;
		return -1;
	}
	return static_cast<pid_t>(slot.aux);
}

extern "C" int pidfd_send_signal(
    int pidfd, int sig, siginfo_t *info, unsigned int flags
) {
	(void)info;
	if (flags != 0) {
		errno = EINVAL;
		return -1;
	}
	const auto slot = naos_native::slot_for_fd(pidfd);
	if (slot.handle == NA_HANDLE_INVALID
	    || slot.kind != naos_native::descriptor_kind::pidfd) {
		errno = EBADF;
		return -1;
	}
	na_signal_target_t target{};
	target.id = slot.aux;
	target.flags = SIGTGT_PROC;
	const int status = _s_sigsend(&target, sig, nullptr);
	if (status != 0) {
		errno = naos_syscall_error(status);
		return -1;
	}
	return 0;
}

pid_t Sysdeps<GetPid>::operator()() { return _s_current_pid(); }

int Sysdeps<GetAffinity>::operator()(pid_t pid, size_t cpusetsize, cpu_set_t *mask) {
	using namespace mlibc::naos_native;
	if (mask == nullptr || cpusetsize == 0)
		return EINVAL;
	na_handle_t proc_handle = NA_HANDLE_INVALID;
	const auto open_status = _na_process_handle_open(pid, &proc_handle);
	if (open_status != NA_STATUS_OK)
		return status_errno(open_status);

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr) {
		_na_handle_close(proc_handle);
		return ENOMEM;
	}
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::Process::get_cpu_affinity_request request{};
	request.tid = 0;
	naos::system::Process::get_cpu_affinity_response response{};
	auto transport = make_transport();
	const auto client = naos::system::Process::ProcessClient(transport.async(), proc_handle);
	const auto submit_status =
	    client.submit_get_cpu_affinity(request, nullptr, 0, &invocation, wire, wire_capacity, 0);
	if (submit_status != NA_STATUS_OK) {
		_na_handle_close(proc_handle);
		return status_errno(submit_status);
	}
	int error = wait_service_invocation(invocation);
	if (error == 0) {
		const auto take_status =
		    client.take_get_cpu_affinity(invocation, response, wire, wire_capacity, nullptr, 0, result);
		if (take_status != NA_STATUS_OK)
			error = status_errno(take_status);
		else
			error = result_errno(result);
	}
	_na_handle_close(invocation);
	_na_handle_close(proc_handle);
	if (error != 0)
		return error;

	memset(mask, 0, cpusetsize);
	const size_t copy_bytes = cpusetsize < sizeof(uint64_t) ? cpusetsize : sizeof(uint64_t);
	memcpy(mask, &response.cpu_mask, copy_bytes);
	return 0;
}

int Sysdeps<SetAffinity>::operator()(pid_t pid, size_t cpusetsize, const cpu_set_t *mask) {
	using namespace mlibc::naos_native;
	if (mask == nullptr || cpusetsize == 0)
		return EINVAL;
	uint64_t cpu_mask = 0;
	const size_t copy_bytes = cpusetsize < sizeof(uint64_t) ? cpusetsize : sizeof(uint64_t);
	memcpy(&cpu_mask, mask, copy_bytes);
	if (cpu_mask == 0)
		return EINVAL;

	na_handle_t proc_handle = NA_HANDLE_INVALID;
	const auto open_status = _na_process_handle_open(pid, &proc_handle);
	if (open_status != NA_STATUS_OK)
		return status_errno(open_status);

	native_wire_buffer wire_buffer;
	if (wire_buffer.bytes == nullptr) {
		_na_handle_close(proc_handle);
		return ENOMEM;
	}
	auto *wire = wire_buffer.bytes;
	constexpr auto wire_capacity = native_wire_buffer::capacity;
	na_handle_t invocation = NA_HANDLE_INVALID;
	na_result_frame_t result{};
	naos::system::Process::set_cpu_affinity_request request{};
	request.tid = 0;
	request.cpu_mask = cpu_mask;
	naos::system::Process::set_cpu_affinity_response response{};
	auto transport = make_transport();
	const auto client = naos::system::Process::ProcessClient(transport.async(), proc_handle);
	const auto submit_status =
	    client.submit_set_cpu_affinity(request, nullptr, 0, &invocation, wire, wire_capacity, 0);
	if (submit_status != NA_STATUS_OK) {
		_na_handle_close(proc_handle);
		return status_errno(submit_status);
	}
	int error = wait_service_invocation(invocation);
	if (error == 0) {
		const auto take_status =
		    client.take_set_cpu_affinity(invocation, response, wire, wire_capacity, nullptr, 0, result);
		if (take_status != NA_STATUS_OK)
			error = status_errno(take_status);
		else
			error = result_errno(result);
	}
	_na_handle_close(invocation);
	_na_handle_close(proc_handle);
	return error;
}

// The NaOS mlibc profile does not enable the optional glibc surface, but
// BusyBox and a few POSIX consumers still use the standard variadic ioctl
// entry point. Keep that ABI shim here and route it through the typed TTY
// adapter above; no legacy kernel ioctl syscall is involved.
extern "C" int ioctl(int fd, unsigned long request, ...) {
	va_list args;
	va_start(args, request);
	// Linux-compatible TTY requests with scalar arguments pass those values
	// through varargs, while mlibc's typed sysdep receives a pointer to a
	// stable argument object. Materialize the scalar for the duration of the
	// call and avoid reading a missing vararg for no-argument requests.
	int scalar_argument = 0;
	const bool no_argument = request == TIOCNOTTY || request == FIOCLEX || request == FIONCLEX;
	const bool scalar_request = request == TIOCSCTTY || request == TCSBRK || request == TCXONC
	                            || request == TCFLSH || request == TCSBRKP;
	void *argument = nullptr;
	if (scalar_request) {
		scalar_argument = static_cast<int>(va_arg(args, uintptr_t));
		argument = &scalar_argument;
	} else if (!no_argument) {
		argument = va_arg(args, void *);
	}
	va_end(args);

	int result = 0;
	if (int error = sysdep<Ioctl>(fd, request, argument, &result); error != 0) {
		errno = error;
		return -1;
	}
	return result;
}

} // namespace mlibc

extern "C" [[noreturn]] void __mlibc_naos_thread_entry(void *raw_context) {
	auto context = static_cast<NaosThreadContext *>(raw_context);
	auto entry = context->entry;
	auto user_arg = context->user_arg;
	auto tcb = static_cast<Tcb *>(context->tcb);
	getAllocator().deallocate(context, sizeof(NaosThreadContext));

	mlibc::sysdep<::TcbSet>(tcb);
	while (!__atomic_load_n(&tcb->tid, __ATOMIC_RELAXED))
		mlibc::sysdep<::FutexWait>(&tcb->tid, 0, nullptr);

	if (!mlibc::naos_native::loader_thread_event(NAOS_RUNTIME_THREAD_START, tcb))
		mlibc::thread_exit({.voidPtr = nullptr});
	__atomic_fetch_or(&tcb->cancelBits, 1, __ATOMIC_RELAXED);
	tcb->invokeThreadFunc(entry, user_arg);
	mlibc::thread_exit(tcb->returnValue);
}
