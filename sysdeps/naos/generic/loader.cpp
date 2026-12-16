#include <abi-bits/auxv.h>
#include <bits/ensure.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <naos/abi.h>
#include <naos/loader.h>
#include <stdint.h>
#include <string.h>

extern "C" int __cxa_thread_atexit_impl(void (*)(void *), void *, void *);

namespace mlibc::naos_native {
int loader_snapshot_path(const char *, na_handle_t &, naos_loader_source_identity_t &);
}

namespace {
const naos_loader_api_v1_t *loader;
const naos_runtime_lifecycle_v1_t *loader_lifecycle;
const na_process_start_v1_t *process_start;
thread_local const char *local_error;
thread_local char error_text[256];

constexpr const char *unsupported = "unsupported loader runtime";
constexpr const char *unsupported_feature = "unsupported loader feature";

bool loader_entry(uintptr_t base, uintptr_t address) {
	if (base == 0 || address < base)
		return false;
	auto header = reinterpret_cast<const Elf64_Ehdr *>(base);
	if (memcmp(header->e_ident, ELFMAG, SELFMAG) != 0 || header->e_ident[EI_CLASS] != ELFCLASS64
	    || header->e_ident[EI_DATA] != ELFDATA2LSB || header->e_machine != EM_X86_64
	    || header->e_type != ET_DYN || header->e_phentsize != sizeof(Elf64_Phdr)
	    || header->e_phoff < sizeof(Elf64_Ehdr) || header->e_phoff > 4096
	    || header->e_phnum > (4096 - header->e_phoff) / sizeof(Elf64_Phdr))
		return false;

	auto headers = reinterpret_cast<const Elf64_Phdr *>(base + header->e_phoff);
	auto offset = address - base;
	for (size_t i = 0; i < header->e_phnum; ++i) {
		const auto &phdr = headers[i];
		if (phdr.p_type == PT_LOAD && (phdr.p_flags & (PF_X | PF_W)) == PF_X
		    && offset >= phdr.p_vaddr && offset - phdr.p_vaddr < phdr.p_filesz)
			return true;
	}
	return false;
}

bool name_length(const char *name, size_t &length) {
	if (!name) {
		local_error = "missing loader name";
		return false;
	}
	length = strnlen(name, NAOS_LOADER_MAX_NAME + 1);
	if (!length || length > NAOS_LOADER_MAX_NAME) {
		local_error = "invalid loader name length";
		return false;
	}
	return true;
}

naos_loader_result_t snapshot_path(
    const uint8_t *name, size_t length, uint64_t *view, naos_loader_source_identity_t *identity
) {
	if (!view || !identity)
		return {NAOS_LOADER_INVALID_ARGUMENT, NAOS_LOADER_STAGE_SOURCE, 0, 0};
	char path[NAOS_LOADER_MAX_NAME + 1];
	memcpy(path, name, length);
	path[length] = 0;
	const auto status = mlibc::naos_native::loader_snapshot_path(path, *view, *identity);
	if (status == 0)
		return {};
	const auto error = status == ENOENT                      ? NAOS_LOADER_MISSING_DEPENDENCY
	                   : status == EFBIG                     ? NAOS_LOADER_LIMIT_EXCEEDED
	                   : status == ENOMEM                    ? NAOS_LOADER_OUT_OF_MEMORY
	                   : status == EACCES || status == EPERM ? NAOS_LOADER_ACCESS_DENIED
	                                                         : NAOS_LOADER_SYSTEM_ERROR;
	return {
	    static_cast<uint32_t>(error), NAOS_LOADER_STAGE_SOURCE, 0, static_cast<uint32_t>(status)
	};
}

bool succeeded(naos_loader_result_t outcome) {
	if (outcome.error == NAOS_LOADER_OK)
		return true;
	// The provider retains its diagnostics, including when the consumer's
	// first buffer is too small.
	local_error = nullptr;
	return false;
}

struct TlsModuleLookup {
	uintptr_t load_bias;
	uint64_t module;
	bool found;
};

int32_t find_tls_module(const naos_loader_phdr_t *image, void *context) {
	if (!image || !context || image->struct_size < sizeof(*image))
		return 0;
	auto lookup = static_cast<TlsModuleLookup *>(context);
	if (image->load_bias != lookup->load_bias)
		return 0;
	lookup->module = image->tls_module;
	lookup->found = true;
	return 1;
}
} // namespace

namespace mlibc::naos_native {
bool initialize_loader(const uintptr_t *stack) {
	// This is a freshly constructed kernel or loader startup stack. The
	// entries are the provenance for the readonly descriptor and ELF header.
	if (*stack > 4096)
		return false;
	auto cursor = stack + *stack + 2;
	for (size_t envc = 0; *cursor; ++envc, ++cursor)
		if (envc == 4096)
			return false;
	++cursor;

	const naos_runtime_descriptor_v1_t *runtime = nullptr;
	const na_process_start_v1_t *start = nullptr;
	uintptr_t base = 0;
	for (size_t i = 0; i < 64 && cursor[0] != 0; ++i, cursor += 2) {
		if (cursor[0] == AT_NAOS_RUNTIME)
			runtime = reinterpret_cast<const naos_runtime_descriptor_v1_t *>(cursor[1]);
		else if (cursor[0] == AT_NAOS_PROCESS_START)
			start = reinterpret_cast<const na_process_start_v1_t *>(cursor[1]);
		else if (cursor[0] == AT_BASE)
			base = cursor[1];
	}
	if (!start || start->struct_size < sizeof(*start)
	    || start->version != NA_PROCESS_START_V1_VERSION || start->loader_generation == 0)
		return false;
	process_start = start;
	if (!runtime || !base || reinterpret_cast<uintptr_t>(runtime) % alignof(*runtime)
	    || runtime->struct_size < sizeof(*runtime) || runtime->required_features != 0
	    || runtime->runtime_set_id != NAOS_BASE_RUNTIME_SET_ID
	    || runtime->exec_generation != start->loader_generation || start->reserved0 != 0
	    || (start->flags != 0 && start->flags != NA_PROCESS_START_FLAG_EXEC
	        && start->flags != NA_PROCESS_START_FLAG_EARLY_SERVICE))
		return false;

	auto api = runtime->loader_api;
	if (!api || reinterpret_cast<uintptr_t>(api) % alignof(*api) || api->struct_size < sizeof(*api)
	    || (api->features & ~runtime->supported_features) || !api->context)
		return false;
	if ((api->features & NAOS_LOADER_FEATURE_DYNAMIC_TLS)
	    && (!api->tls_get_addr || !api->dso_retain || !api->dso_release || !api->iterate_phdr))
		return false;
	const uintptr_t required_entries[] = {
	    reinterpret_cast<uintptr_t>(api->open_main),
	    reinterpret_cast<uintptr_t>(api->lookup),
	    reinterpret_cast<uintptr_t>(api->close),
	    reinterpret_cast<uintptr_t>(api->take_error),
	};
	for (auto entry : required_entries)
		if (!loader_entry(base, entry))
			return false;
	const uintptr_t optional_entries[] = {
	    reinterpret_cast<uintptr_t>(api->open_name),
	    reinterpret_cast<uintptr_t>(api->open_image),
	    reinterpret_cast<uintptr_t>(api->address_info),
	    reinterpret_cast<uintptr_t>(api->iterate_phdr),
	    reinterpret_cast<uintptr_t>(api->tls_get_addr),
	    reinterpret_cast<uintptr_t>(api->dso_retain),
	    reinterpret_cast<uintptr_t>(api->dso_release),
	    reinterpret_cast<uintptr_t>(api->diagnostics),
	};
	for (auto entry : optional_entries)
		if (entry && !loader_entry(base, entry))
			return false;
	auto lifecycle = runtime->lifecycle_api;
	if (!lifecycle || reinterpret_cast<uintptr_t>(lifecycle) % alignof(*lifecycle)
	    || lifecycle->header.struct_size < sizeof(*lifecycle))
		return false;
	const uintptr_t lifecycle_entries[] = {
	    reinterpret_cast<uintptr_t>(lifecycle->install_path_resolver),
	    reinterpret_cast<uintptr_t>(lifecycle->thread_event),
	    reinterpret_cast<uintptr_t>(lifecycle->begin_fork),
	    reinterpret_cast<uintptr_t>(lifecycle->finish_fork),
	    reinterpret_cast<uintptr_t>(lifecycle->install_thread_exit),
	};
	for (auto entry : lifecycle_entries)
		if (!loader_entry(base, entry))
			return false;
	loader_lifecycle = lifecycle;
	loader = api;
	if (loader_lifecycle->install_thread_exit(loader->context, __cxa_thread_atexit_impl).error
	        != NAOS_LOADER_OK
	    || loader_lifecycle->install_path_resolver(loader->context, snapshot_path).error
	           != NAOS_LOADER_OK)
		return false;
	return true;
}
bool loader_thread_event(uint32_t operation, void *tp) {
	if (!loader_lifecycle)
		return true;
	if (loader_lifecycle->thread_event(loader->context, operation, reinterpret_cast<uintptr_t>(tp))
	        .error
	    != NAOS_LOADER_OK)
		return false;
	return true;
}

bool loader_begin_fork() {
	return !loader_lifecycle
	       || loader_lifecycle->begin_fork(loader->context).error == NAOS_LOADER_OK;
}

void loader_finish_fork(bool child) {
	if (loader_lifecycle)
		loader_lifecycle->finish_fork(loader->context, child);
}

const na_process_start_v1_t *process_start_snapshot() { return process_start; }
} // namespace mlibc::naos_native

extern "C" void __naos_loader_process_exit() {
	if (loader_lifecycle)
		loader_lifecycle->thread_event(loader->context, NAOS_RUNTIME_PROCESS_EXIT, 0);
}

extern "C" bool __naos_loader_get_tls(uint64_t image_base, uint64_t offset, void **output) {
	if (!output)
		return false;
	*output = nullptr;
	// NaOS owns every dynamic TLS block. Treat lookup failure as a handled
	// error so mlibc cannot fall back to an uninitialized static DTV.
	if (!loader || !(loader->features & NAOS_LOADER_FEATURE_DYNAMIC_TLS) || !loader->tls_get_addr)
		return true;
	uintptr_t thread_pointer;
	asm volatile("movq %%fs:0, %0" : "=r"(thread_pointer));
	TlsModuleLookup lookup{static_cast<uintptr_t>(image_base), 0, false};
	int32_t callback_result = 0;
	const auto iterated = loader->iterate_phdr(loader->context, find_tls_module, &lookup, &callback_result);
	if (iterated.error != NAOS_LOADER_OK || !lookup.found || !lookup.module) {
		local_error = unsupported_feature;
		return true;
	}
	uintptr_t address = 0;
	const auto outcome = loader->tls_get_addr(loader->context, lookup.module, offset, thread_pointer, &address);
	if (outcome.error != NAOS_LOADER_OK || address == 0) {
		local_error = unsupported_feature;
		return true;
	}
	*output = reinterpret_cast<void *>(address);
	return true;
}

extern "C" bool __naos_loader_retain_dso(void *dso, uintptr_t *cookie) {
	if (!loader || !(loader->features & NAOS_LOADER_FEATURE_DYNAMIC_TLS) || !loader->dso_retain) {
		*cookie = 0;
		return true;
	}
	uint64_t retained = 0;
	const auto outcome =
	    loader->dso_retain(loader->context, reinterpret_cast<uintptr_t>(dso), &retained);
	if (outcome.error != NAOS_LOADER_OK)
		return false;
	*cookie = static_cast<uintptr_t>(retained);
	return true;
}

extern "C" void __naos_loader_release_dso(uintptr_t cookie) {
	if (!cookie || !loader || !(loader->features & NAOS_LOADER_FEATURE_DYNAMIC_TLS)
	    || !loader->dso_release)
		return;
	const auto outcome = loader->dso_release(loader->context, static_cast<uint64_t>(cookie));
	if (outcome.error != NAOS_LOADER_OK)
		local_error = unsupported_feature;
}

void *dlopen(const char *file, int flags) {
	if (!loader) {
		local_error = unsupported;
		return nullptr;
	}
	if (flags != RTLD_NOW) {
		local_error = "unsupported dlopen flags";
		return nullptr;
	}
	naos_loader_module_t module = 0;
	if (!file)
		return succeeded(loader->open_main(loader->context, flags, &module))
		           ? reinterpret_cast<void *>(module)
				   : nullptr;

	size_t length = 0;
	if (!name_length(file, length))
		return nullptr;
	if (!loader->open_name) {
		local_error = unsupported_feature;
		return nullptr;
	}
	return succeeded(loader->open_name(
	           loader->context, reinterpret_cast<const uint8_t *>(file), length, flags, &module
	       ))
	           ? reinterpret_cast<void *>(module)
			   : nullptr;
}

void *dlsym(void *__restrict handle, const char *__restrict symbol) {
	if (!loader) {
		local_error = unsupported;
		return nullptr;
	}
	size_t length = 0;
	if (!name_length(symbol, length))
		return nullptr;
	if (handle == RTLD_DEFAULT || handle == RTLD_NEXT) {
		local_error = unsupported_feature;
		return nullptr;
	}
	uintptr_t address = 0;
	return succeeded(loader->lookup(
	           loader->context,
	           reinterpret_cast<uintptr_t>(handle),
	           reinterpret_cast<const uint8_t *>(symbol),
	           length,
	           &address
	       ))
	           ? reinterpret_cast<void *>(address)
			   : nullptr;
}

void *dlvsym(void *__restrict, const char *__restrict, const char *__restrict) {
	local_error = unsupported_feature;
	return nullptr;
}

int dlclose(void *handle) {
	if (!loader) {
		local_error = unsupported;
		return -1;
	}
	return succeeded(loader->close(loader->context, reinterpret_cast<uintptr_t>(handle))) ? 0 : -1;
}

char *dlerror() {
	size_t needed = 0;
	if (local_error) {
		auto length = strlen(local_error) + 1;
		memcpy(error_text, local_error, length);
		local_error = nullptr;
		// The adapter error is newer than any pending provider error.
		if (loader) {
			uint8_t discarded[sizeof(error_text)];
			loader->take_error(loader->context, discarded, sizeof(discarded), &needed);
		}
		return error_text;
	}
	if (!loader)
		return nullptr;
	auto result = loader->take_error(
	    loader->context, reinterpret_cast<uint8_t *>(error_text), sizeof(error_text), &needed
	);
	if (result.error != NAOS_LOADER_OK || !needed)
		return nullptr;
	return error_text;
}

int dladdr(const void *address, Dl_info *out) {
	if (!loader || !loader->address_info) {
		local_error = loader ? unsupported_feature : unsupported;
		return 0;
	}
	if (!out)
		return 0;
	naos_loader_address_t result{};
	result.struct_size = sizeof(result);
	if (!succeeded(
	        loader->address_info(loader->context, reinterpret_cast<uintptr_t>(address), &result)
	    ))
		return 0;
	if (!result.image_name)
		return 0;
	*out = {
	    result.image_name,
	    reinterpret_cast<void *>(result.image_base),
	    result.symbol_name,
	    reinterpret_cast<void *>(result.symbol_address)
	};
	return 1;
}

int dl_iterate_phdr(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data) {
	if (!loader || !loader->iterate_phdr || !callback) {
		local_error = loader ? unsupported_feature : unsupported;
		return -1;
	}
	struct Arguments {
		decltype(callback) function;
		void *data;
	} arguments{callback, data};
	auto invoke = [](const naos_loader_phdr_t *item, void *data) -> int32_t {
		dl_phdr_info info{
		    .dlpi_addr = item->load_bias,
		    .dlpi_name = item->name,
		    .dlpi_phdr = static_cast<const Elf64_Phdr *>(item->phdr),
		    .dlpi_phnum = static_cast<Elf64_Half>(item->phnum),
		    .dlpi_adds = item->adds,
		    .dlpi_subs = item->subs,
		    .dlpi_tls_modid = item->tls_module,
		    .dlpi_tls_data = item->tls_address,
		};
		auto args = static_cast<Arguments *>(data);
		return args->function(&info, sizeof(info), args->data);
	};
	int32_t result = 0;
	return succeeded(loader->iterate_phdr(loader->context, invoke, &arguments, &result)) ? result
	                                                                                     : -1;
}
