#define _GNU_SOURCE
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
/* sys/types.h, but working around musl's paren-light style */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wparentheses"
#include <sys/types.h>
#pragma GCC diagnostic pop

#include <sys/stat.h>
#include <fcntl.h>
#include <link.h>
#include <alloca.h>
#ifndef assert
// HACK to avoid including assert.h
#if 0 /* musl already gives us this... ho hum */
extern void
__assert_fail (const char *assertion, const char *file,
        unsigned int line, const char *function) __attribute__((__noreturn__));
#endif
#define stringify(cond) #cond
#define assert(cond) \
        do { ((cond) ? ((void) 0) : (__assert_fail("Assertion failed: \"" stringify((cond)) "\"", __FILE__, __LINE__, __func__ ))); }  while (0)
#endif
#include <librunt.h> /* from librunt */
#include <dso-meta.h> /* from librunt */
#include <vas.h> /* from librunt */
#include <maps.h> /* from librunt */
#include <relf.h> /* from librunt */
#include "systrap.h"
#include "syscall-names.h"
#include "raw-syscalls-defs.h"
#include "trace-syscalls.h"

#ifdef CHAIN_LOADER
#include "chain-ext.h"
#endif

#ifndef OUR_LDSO_DIR
#error "No OUR_LDSO_DIR defined"
#endif
#ifndef DONALD_NAME
#error "No DONALD_NAME defined"
#endif

/* HACK: x86-specific, and hard-codes installation paths */
const char *ldso_names[] = {
	[ELFCLASS32] = OUR_LDSO_DIR "../i386/" DONALD_NAME ".so",
	[ELFCLASS64] = OUR_LDSO_DIR "../x86_64/" DONALD_NAME ".so"
};

int raw_open(const char *pathname, int flags, int mode);
int raw_close(int fd);
extern int etext;

/* We are a preloaded library whose constructor
 * calls libsystrap to divert all syscalls
 * into the generic syscall emulation path; we provide
 * pre_handler and post_handler to print stuff. */

void *traces_out __attribute__((visibility("hidden"))) /* really FILE* */;
int trace_fd __attribute__((visibility("hidden")));
int debug_level __attribute__((visibility("hidden")));
FILE **p_err_stream __attribute__((visibility("hidden")));
FILE *our_fake_stderr __attribute__((visibility("hidden"))); // will fdopen stderr if necessary

/* FIXME: use a librunt API for doing this. */
static int process_mapping_cb(struct maps_entry *ent, char *linebuf, void *include_ld_so)
{
	/* Skip ourselves, but remember our load address. */
	void *expected_mapping_end = ROUND_UP_PTR_TO_PAGE((uintptr_t) &etext);
	if ((const unsigned char *) ent->second >= (const unsigned char *) expected_mapping_end
		 && (const unsigned char *) ent->first < (const unsigned char *) expected_mapping_end)
	{
		// it's our own mapping; skip and keep going
		return 0;
	}

	struct link_map *range_l = get_highest_loaded_object_below((void*) ent->first);
	if (!include_ld_so && addr_is_in_ld_so((const void*) ent->first, range_l)) return 0;

	if (ent->x == 'x')
	{
		/* Sometimes our own code will need to call into the dynamic
		 * linker, e.g. to call __tls_get_addr. So if we're walking the
		 * dynamic linker, leave it executable.
		 *
		 * If we are a preload library, this isn't really an extra
		 * security weakness because our own code is in the same boat.
		 *
		 * If we *are* the dynamic linker, this problem goes away, because
		 * we never take away our own permissions (see above). */
		struct set_default_trap_args args = (struct set_default_trap_args) {
			.limit = (void*) ent->second,
			.load_addr = (void*) range_l->l_addr,
			.has_bumpers = 0, /* for now, never use bumpers in this eager mode, because we can't figure out where the upper bumper starts  */
				// /* not the ld.so (above), so just check for executable */
				// l->l_name[0] != '\0',
			.bumper_start_addr = NULL
		};
		trap_one_executable_region((unsigned char *) ent->first, (unsigned char *) ent->second,
			 ent->rest[0] ? ent->rest : NULL,
			ent->w == 'w', ent->r == 'r',
			/* preserve_exec */ 0 /* ld.so handled above */, set_default_trap, &args);
	}
	
	return 0; // keep going
}

void trap_all_mappings(_Bool include_ld_so)
{
	/* When we process mappings, we do mprotect()s, which can change the memory map, 
	 * including removing/adding lines. So there's a race condition unless we eagerly
	 * snapshot the map. Do that here. */
	int fd = raw_open("/proc/self/maps", O_RDONLY, 0);
	if (fd >= 0)
	{
	#define MAX_LINES 1024
	#define MAX_ALLBUF 81920 // 80kB
		static char *lines[MAX_LINES];
		static char allbuf[MAX_ALLBUF];
		char linebuf[8192];
		int nlines_read = read_all_maps_lines_from_fd(fd,
			linebuf, sizeof linebuf, lines, MAX_LINES, allbuf, sizeof allbuf);
		/* We run during startup, so the number of distinct /proc lines should be small. */
		assert(nlines_read > 0);

		/* Now we have an array containing the lines. */
		struct maps_entry entry;
		for (int i = 0; i < nlines_read; ++i)
		{
			int ret = process_one_maps_line(lines[i], &entry, process_mapping_cb,
				include_ld_so ? (void*)-1 : (void*)0);
			if (ret) break;
		}

		raw_close(fd);
	} else debug_printf(0, "Could not open /proc/self/maps");
}

void init_fds(void)
{
	debug_printf(0, "Tracing in pid %d\n", (int) getpid());
	if (getenv("TRACE_SYSCALLS_DELAY_STARTUP"))
	{
		sleep(atoi(getenv("TRACE_SYSCALLS_DELAY_STARTUP")));
	}
	
	char *trace_fd_str = getenv("TRACE_SYSCALLS_TRACE_FD");
	if (trace_fd_str) trace_fd = atoi(trace_fd_str);
	debug_printf(0, "TRACE_SYSCALLS_TRACE_FD is %s, ", trace_fd_str ?: "(none)");
	if (!trace_fd_str || trace_fd == 2)
	{
		//debug_printf(0, "dup'ing stderr, ");
		trace_fd = 2; // dup(2); // FIXME: some other defence against the process closing stderr
		/* XXX: we avoid the dup because it helps to have fd numbers aligned
		 * between tracing and non-tracing runs. That way, we can diff the strace output
		 * and not get too much noise. */
	}
	/* The user is allowed to ask for traces on a particular fd, which must
	 * be open at process start. We fdopen it to get a FILE object. */
	if (trace_fd >= 0)
	{
		if (fcntl(trace_fd, F_GETFD) != -1)
		{
			debug_printf(0, "fd %d is open; outputting traces there.\n", trace_fd);
			traces_out = fdopen(trace_fd, "a");
			if (!traces_out)
			{
				debug_printf(0, "Could not open traces output stream for writing!\n");
			}
		}
		else
		{
			debug_printf(0, "fd %d is closed; not outputting traces.\n", trace_fd);
		}
	}
	else debug_printf(0, "not outputting traces.\n");
}

void __init_libc(char **envp, char *pn); // musl-internal API
/* The preload lib needs to refrain from clobbering the TLS pointer,
 * as the 'real' C library has already set it up. Confusingly perhaps,
 * donald defines __wrap___init_tp(), so we put our even faker version
 * in a separate file (fake-tls.o). */
// void __wrap___init_tp() {}

void __attribute__((visibility("protected")))
__trace_syscalls_pre_handling(struct generic_syscall *gsp);
void __attribute__((visibility("protected")))
__trace_syscalls_post_handling(struct generic_syscall *gsp, long ret);
long __attribute__((visibility("protected")))
__raw___trace_syscalls_pre_handling();
long __attribute__((visibility("protected")))
__raw___trace_syscalls_post_handling();
long __attribute__((visibility("protected")))
__withfxsave___raw___trace_syscalls_pre_handling();
long __attribute__((visibility("protected")))
__withfxsave___raw___trace_syscalls_post_handling();

__attribute__((visibility("hidden")))
void start_tracing(ElfW(auxv_t) *p_auxv_start, _Bool apply_replacements, void *arg)
{
	extern uintptr_t __start___replaced_syscalls[] __attribute__((unused));
	extern uintptr_t __stop___replaced_syscalls[] __attribute__((unused));
	if (apply_replacements)
	{
		/* Install replacements. Recall that these are used for bootstrapping,
		 * since unlike the preload library case, most text is not loaded yet.
		 *
		 * Why not just initialize the replaced_syscalls array itself?
		 * Well, it can't be split across multiple files, unlike this approach.
		 * This is a bit nasty though.
		 */
		unsigned nreplacements = (__stop___replaced_syscalls - __start___replaced_syscalls) / 2;
		for (unsigned n = 0; n < nreplacements; ++n)
		{
			uintptr_t syscall_n = __start___replaced_syscalls[2*n];
			assert(syscall_n < SYSCALL_MAX);
			long (*replacement)(struct generic_syscall *s/*, post_handler *post*/)
			 = (void*)__start___replaced_syscalls[2*n + 1];
			replaced_syscalls[syscall_n] = replacement;
		}
	}

	init_fds();
#if !defined(NOOP_SYSCALL_ACTION) && defined(__x86_64__) // FIXME: i386 version
	__systrap_pre_handling = __withfxsave___raw___trace_syscalls_pre_handling;
	__systrap_post_handling = __withfxsave___raw___trace_syscalls_post_handling;
#endif

	/* We can create the fake vDSO, but how can we make the program use it?
	 * In the chain-loader case, we modify the AT_SYSINFO_EHDR auxv entry
	 * before the inferior ld.so sees it. As a plain old preload library, do
	 * we have any influence? We could still update the auxv but presumably
	 * we are too late. How does the vDSO get plumbed in? Does it live in a
	 * TLS slot perhaps? I spy a call *%gs:0x10 in 32-bit __timerfd_gettime64.
	 * So perhaps I can just clobber the TLS slot? Well durr. no. It links to
	 * it! The VDSO is a shared object after all. Still I do vaguely remember
	 * something about TLS.
	 */
	create_fake_vdso((ElfW(auxv_t) *) p_auxv_start); // creates in already-trapped form
	/* XXX: for chain loading, perhaps I don't want this, but instead:
	 *   install_sigsegv_handler();
	 *   trap_ldso_text();
	 * ... and then do all other trapping lazily?
	 * We should have librunt metadata for all mapped libraries, including shdrs.
	 * Ideally we'd also take the segv from the ld.so, but baby steps.
	 */
#define LAZY_TRAPPING
#if defined(CHAIN_LOADER) && defined(LAZY_TRAPPING)
	/* Any executable memory mapping will initially get "deferred", meaning it
	 * is made without executable permission. We wait for a SIGSEGV to come in
	 * and then do our decode-and-trap handling.  */
	install_sigsegv_handler();
	//trap_ldso_text();
	// at this stage, the only mappings we've made are the ld.so's and ours, so this works
	trap_all_mappings(
#ifdef CHAIN_LOADER
			/* include ld.so? */ 1
#else
			/* include ld.so? */ 0
#endif
			); // XXX: use this to trap the fake vdso too; have just "copy_vdso(...)"?
	// or to do it more precisely, how do we get the inferior text segment?
	// we need an extra arg threaded through...
#if 0
	struct chain_load_ctxt *cc = arg;
	assert(cc);
	ElfW(Phdr) *loader_phdrs = (void*) cc->load->loadee_info->phdrs_addr;
	for (unsigned i = 0; i < cc->load.ehdr->e_phnum; ++i)
	{
		// if this is executable, then...
		trap_one_executable_region_given_shdrs(
			cc->load->loadee_info->load_addr + loader_phdrs[i].p_vaddr,
			cc->load->loadee_info->load_addr + loader_phdrs[i].p_vaddr + loader_phdrs[i].p_memsz,
			/* filename */ cc->load->loadee_path, /* is_writable */ 0, /* is_readable */ 1, /* preserve_exec */ 1,
			// XXX: getting section headers is tricky and why I have not finished this bit of code yet
			fm ? fm->shdrs : NULL, fm ? fm->ehdr->e_shnum : 0, fm ? fm->l->l_addr : 0,
			/* set_trap */ set_default_trap, /*set_trap_arg*/ NULL);
	}
#endif

#else
	trap_all_mappings(); // XXX: use this to trap the fake vdso too; have just "copy_vdso(...)"?
#endif
#ifdef __x86_64__
#define USE_LCALL     /* FIXME: more configurable please */
#endif
#if defined(USE_LCALL) && defined(CHAIN_LOADER)
	install_lcall_flipper();
#endif
	/* If we are not a chain loader, we don't get a flipper but also we shouldn't
	 * get lcalls happening. Or, hmm, maybe we should? */

	/* All configurations have a handler for SIGILL. */
	install_sigill_handler();
#if defined(__i386__)
	/* There is a TLS slot reserved for AT_SYSINFO a.k.a. the __kernel_vsyscall
	 * entry point in the vdso. Assuming we got AT_SYSINFO or could find the
	 * entry point by symname, fake the TLS entry. Note that on each trap we
	 * will swap the fake and real TLS slots, so that our own syscalls use the
	 * real one. See handle_sigill(). What about the return? I think we just let
	 * sigreturn do the restore. */
	if (fake_sysinfo)
	{
		unsigned char *tls;
		__asm__("mov %%gs:0x0,%0" : "=r"(tls));
		*(void**)(tls+16) = fake_sysinfo; // FIXME: need a reference for this please
		/* musl has in arch/i386/syscall_arch.h:
		
		#if SYSCALL_NO_TLS
		#define SYSCALL_INSNS "int $128"
		#else
		#define SYSCALL_INSNS "call *%%gs:16"
		#endif

		and pthread_impl.h:

			struct pthread {
				// Part 1 -- these fields may be external or
				// internal (accessed via asm) ABI. Do not change. 
				struct pthread *self;
				uintptr_t *dtv;
				struct pthread *prev, *next; // non-ABI 
				uintptr_t sysinfo;
				uintptr_t canary, canary2;
			...

		which on 32-bit x86 does indeed leave sysinfo at offset 16.

		Other implementations indeed differ on the 'non-ABI' parts only,
		e.g. glibc/NPTL has:

			typedef struct
			{
			  void *tcb;            // Pointer to the TCB.  Not necessarily the
                        			// thread descriptor used by libpthread.
			  dtv_t *dtv;
			  void *self;           // Pointer to the thread descriptor.
			  int multiple_threads;
			  int gscope_flag;
			  uintptr_t sysinfo;
			  uintptr_t stack_guard;
			  uintptr_t pointer_guard;
			  ...

		XXX: see if I can dig up the LKML post where vDSO / linux-gate was
		first introduced, in case that helps. And/or prior to NPTL, what was
		the ABI in the predecessor thread library? If it even had TLS...
 */
	}
#endif
}

/* This constructor is used only by the preload library. For the
 * chain loader, the equivalent code is in chain-ext.c (which is called
 * from donald, as a wrapper of donald's enter() function). In fact
 * we need this constructor to do nothing when linked in to the chain
 * loader. We don't build two separate (with--DCHAIN_LOADER and without-).
 * So for now a HACK: use the _begin symbol. */
static void startup(int argc, char **argv, char **environ) __attribute__((constructor(101)));
static void startup(int argc, char **argv, char **environ)
{
	extern char _begin[] __attribute__((weak));
	if (&_begin) return;
	/* We use musl as our libc. That means there are (up to) two libc instances
	 * in the process! Before we do any libc calls, make sure musl's state
	 * is initialized. We use librunt to get the env/arg values. */
	const char **p_argv_0 = NULL, **p_argv_end = NULL;
	const char **p_envv_0 = NULL, **p_envv_end = NULL;
	__runt_auxv_init();
	__runt_auxv_get_argv(&p_argv_0, &p_argv_end);
	__runt_auxv_get_env(&p_envv_0, &p_envv_end);
	const ElfW(auxv_t) *p_auxv_start = NULL;
	ElfW(auxv_t) *p_auxv_terminator = NULL;
	__runt_auxv_get_auxv(&p_auxv_start, &p_auxv_terminator);
	__init_libc((char**) p_envv_0, (char*) *p_argv_0);
	start_tracing((ElfW(auxv_t)*) p_auxv_start, /* apply replacements from asm block? */ 0, /* extra arg */ NULL);
}

/* Lightweight, async-signal-safe trace formatting.
 *
 * These functions run in the syscall-trap signal-handler context, on whatever
 * stack the trapped thread happens to be using. A thread cloned by the guest
 * may have only a few kilobytes of stack, and musl's stdio needs several kilobytes in a single call
 */
static char *trace_put_str(char *p, char *end, const char *s)
{
	if (!s) s = "(null)";
	while (*s && p < end) *p++ = *s++;
	return p;
}
static char *trace_put_hex(char *p, char *end, unsigned long v)
{
	static const char digits[] = "0123456789abcdef";
	char tmp[2 * sizeof v];
	int n = 0;
	if (p < end) *p++ = '0';
	if (p < end) *p++ = 'x';
	do { tmp[n++] = digits[v & 0xf]; v >>= 4; } while (v);
	while (n > 0 && p < end) *p++ = tmp[--n];
	return p;
}
static char *trace_put_dec(char *p, char *end, long sv)
{
	char tmp[3 * sizeof sv];
	int n = 0;
	unsigned long v;
	if (sv < 0) { if (p < end) *p++ = '-'; v = -(unsigned long) sv; }
	else v = (unsigned long) sv;
	do { tmp[n++] = '0' + (char) (v % 10); v /= 10; } while (v);
	while (n > 0 && p < end) *p++ = tmp[--n];
	return p;
}

void print_pre_syscall(void *stream, struct generic_syscall *gsp, void *calling_addr, struct link_map *calling_object, void *ret)
			__attribute__((visibility("protected")));
void print_pre_syscall(void *stream, struct generic_syscall *gsp, void *calling_addr, struct link_map *calling_object, void *ret) {
	if (!stream) return; /* tracing not enabled */
	const char *name = syscall_names[gsp->syscall_number];
	char buf[512];
	char *p = buf, *end = buf + sizeof buf;
	p = trace_put_str(p, end, "== ");
	p = trace_put_dec(p, end, raw_gettid());
	p = trace_put_str(p, end, " == > ");
	if (name) p = trace_put_str(p, end, name);
	else p = trace_put_dec(p, end, gsp->syscall_number);
	p = trace_put_str(p, end, "(");
	for (int i = 0; i < 6; ++i)
	{
		if (i) p = trace_put_str(p, end, ", ");
		p = trace_put_hex(p, end, (unsigned long) gsp->args[i]);
	}
	p = trace_put_str(p, end, ") @");
	p = trace_put_hex(p, end, (unsigned long) calling_addr);
	p = trace_put_str(p, end, " (");
	p = trace_put_str(p, end, calling_object ? calling_object->l_name : "(unknown)");
	p = trace_put_str(p, end, "+");
	p = trace_put_hex(p, end, calling_object
		? (unsigned long) ((char*) calling_addr - (char*) calling_object->l_addr) : 0UL);
	p = trace_put_str(p, end, ")\n");
	raw_write(trace_fd, buf, p - buf);
}

void print_post_syscall(void *stream, struct generic_syscall *gsp, void *return_addr, struct link_map *calling_object, long int ret)
			__attribute__((visibility("protected")));
void print_post_syscall(void *stream, struct generic_syscall *gsp, void *return_addr, struct link_map *calling_object, long int ret)
{
	if (!stream) return; /* tracing not enabled */
	char buf[256];
	char *p = buf, *end = buf + sizeof buf;
	p = trace_put_str(p, end, "== ");
	p = trace_put_dec(p, end, raw_gettid());
	p = trace_put_str(p, end, " == < ");
	p = trace_put_hex(p, end, (unsigned long) ret);
	p = trace_put_str(p, end, " (from ");
	if (syscall_names[gsp->syscall_number]) p = trace_put_str(p, end, syscall_names[gsp->syscall_number]);
	else                                    p = trace_put_dec(p, end, gsp->syscall_number);
	p = trace_put_str(p, end, " @");
	p = trace_put_hex(p, end, (unsigned long) return_addr - 2);
	p = trace_put_str(p, end, ")\n");
	raw_write(trace_fd, buf, p - buf);
}


void __attribute__((visibility("protected")))
__trace_syscalls_pre_handling(struct generic_syscall *gsp)
{
	void *calling_addr = generic_syscall_get_ip(gsp);
	struct link_map *calling_object = get_highest_loaded_object_below(calling_addr);
	print_pre_syscall(traces_out, gsp, calling_addr, calling_object, NULL);
}
WRAP_GENERIC_AS_RAW(__trace_syscalls_pre_handling);
WRAP_IN_FXSAVE(__raw___trace_syscalls_pre_handling);
void __attribute__((visibility("protected")))
__trace_syscalls_post_handling(struct generic_syscall *gsp, long ret)
{
	void *return_addr = generic_syscall_get_ip(gsp) + 2 /* FIXME: inverse traplen hack */;
	struct link_map *calling_object = get_highest_loaded_object_below(return_addr - 2);
	print_post_syscall(traces_out, gsp, return_addr, calling_object, ret);
}
WRAP_GENERIC_AS_RAW(__trace_syscalls_post_handling);
WRAP_IN_FXSAVE(__raw___trace_syscalls_post_handling);
