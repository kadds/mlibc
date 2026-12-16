libc_sources += files(
	'generic/startup.cpp',
)

if not no_headers
	install_headers(
		'include/elf.h',
		'include/link.h',
	)
endif

if host_machine.system() != 'naos'
	libc_sources += files('generic/phdr.cpp')
endif
