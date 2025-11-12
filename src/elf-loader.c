// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/random.h>
#include <time.h>

static const size_t STACK_SIZE_BYTES = (8 * 1024 * 1024);

static inline unsigned long align_down(unsigned long addr, unsigned long page_size)
{
	return addr & ~(page_size - 1);
}

static inline unsigned long align_up(unsigned long addr, unsigned long page_size)
{
	return (addr + page_size - 1) & ~(page_size - 1);
}

static inline void add_auxv_entry(Elf64_auxv_t *auxv_array, int *count, unsigned long type, unsigned long value)
{
	auxv_array[*count].a_type = (Elf64_Word)type;
	auxv_array[*count].a_un.a_val = value;
	(*count)++;
}

void *map_elf(const char *filename, size_t *file_size)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd = open(filename, O_RDONLY);

	if (fd < 0) {
		perror("open");
		exit(1);
	}
	if (fstat(fd, &st) < 0) {
		perror("fstat");
		close(fd);
		exit(1);
	}

	*file_size = (size_t)st.st_size;

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	close(fd);
	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	size_t elf_file_size;
	void *elf_contents = map_elf(filename, &elf_file_size);

	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf_contents;
	Elf64_Phdr *phdr = (Elf64_Phdr *)((char *)elf_contents + ehdr->e_phoff);
	unsigned long page_size = (unsigned long)sysconf(_SC_PAGE_SIZE);
	unsigned long load_base = 0;
	Elf64_Phdr *pt_phdr = NULL;

	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}
	if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN) {
		fprintf(stderr, "Unsupported ELF type (not EXEC or DYN)\n");
		exit(5);
	}
	if (ehdr->e_machine != EM_X86_64) {
		fprintf(stderr, "Unsupported architecture\n");
		exit(6);
	}

	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type == PT_PHDR) {
			pt_phdr = &phdr[i];
			break;
		}
	}

	if (ehdr->e_type == ET_DYN) {
		unsigned long min_vaddr = (unsigned long)-1;
		unsigned long max_vaddr = 0;

		for (int i = 0; i < ehdr->e_phnum; ++i) {
			if (phdr[i].p_type != PT_LOAD)
				continue;
			if (phdr[i].p_vaddr < min_vaddr)
				min_vaddr = phdr[i].p_vaddr;
			if (phdr[i].p_vaddr + phdr[i].p_memsz > max_vaddr)
				max_vaddr = phdr[i].p_vaddr + phdr[i].p_memsz;
		}

		if (min_vaddr == (unsigned long)-1) {
			fprintf(stderr, "No PT_LOAD segments\n");
			exit(7);
		}

		size_t total = align_up(max_vaddr - align_down(min_vaddr, page_size), page_size);
		void *reserved = mmap(NULL, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (reserved == MAP_FAILED) {
			perror("mmap reserve");
			exit(8);
		}

		load_base = (unsigned long)reserved - align_down(min_vaddr, page_size);
	}

	for (int i = 0; i < ehdr->e_phnum; ++i) {
		if (phdr[i].p_type != PT_LOAD)
			continue;

		Elf64_Phdr *p = &phdr[i];
		unsigned long vaddr_page_start = align_down((unsigned long)p->p_vaddr, page_size);
		unsigned long vaddr_offset = (unsigned long)p->p_vaddr - vaddr_page_start;
		unsigned long map_size = align_up((unsigned long)p->p_memsz + vaddr_offset, page_size);

		void *target = ehdr->e_type == ET_EXEC ? (void *)vaddr_page_start : (void *)(load_base + vaddr_page_start);

		void *map_start = mmap(target, map_size, PROT_READ | PROT_WRITE,
							MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

		if (map_start == MAP_FAILED) {
			perror("mmap segment (fixed)");
			exit(9);
		}

		if (p->p_filesz > 0)
			memcpy((void *)((unsigned long)map_start + vaddr_offset),
			(char *)elf_contents + p->p_offset, (size_t)p->p_filesz);

		if (p->p_memsz > p->p_filesz) {
			unsigned long bss_start = (unsigned long)map_start + vaddr_offset + p->p_filesz;
			unsigned long bss_len = p->p_memsz - p->p_filesz;

			memset((void *)bss_start, 0, bss_len);
		}

		int prot = 0;

		if (p->p_flags & PF_R)
			prot |= PROT_READ;
		if (p->p_flags & PF_W)
			prot |= PROT_WRITE;
		if (p->p_flags & PF_X)
			prot |= PROT_EXEC;
		if (mprotect(map_start, map_size, prot) < 0) {
			perror("mprotect");
			exit(10);
		}
	}

	unsigned long phdr_in_mem = 0;

	if (pt_phdr) {
		phdr_in_mem = load_base + (unsigned long)pt_phdr->p_vaddr;
	} else {
		for (int i = 0; i < ehdr->e_phnum; ++i) {
			if (phdr[i].p_type != PT_LOAD)
				continue;

			if (ehdr->e_phoff >= phdr[i].p_offset &&
			    ehdr->e_phoff < phdr[i].p_offset + phdr[i].p_filesz) {
				unsigned long delta = (unsigned long)ehdr->e_phoff - phdr[i].p_offset;

				phdr_in_mem = load_base + phdr[i].p_vaddr + delta;
				break;
			}
		}
		if (!phdr_in_mem)
			phdr_in_mem = load_base + (unsigned long)ehdr->e_phoff;
	}

	void *stack_top = mmap(NULL, STACK_SIZE_BYTES, PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);

	if (stack_top == MAP_FAILED) {
		perror("mmap stack");
		exit(11);
	}

	void *sp = (char *)stack_top + STACK_SIZE_BYTES;

	unsigned char random_bytes[16];

	if (getrandom(random_bytes, sizeof(random_bytes), 0) != (ssize_t)sizeof(random_bytes)) {
		uint64_t t = (uint64_t)time(NULL);

		memcpy(random_bytes, &t, sizeof(t));
		memset(random_bytes + sizeof(t), 0, sizeof(random_bytes) - sizeof(t));
	}

	sp = (char *)sp - 16;
	memcpy(sp, random_bytes, 16);
	unsigned long at_random_ptr = (unsigned long)sp;

	size_t filename_len = strlen(filename) + 1;

	sp = (char *)sp - filename_len;
	memcpy(sp, filename, filename_len);
	unsigned long at_execfn_ptr = (unsigned long)sp;

	int envc = 0;

	while (envp[envc])
		envc++;

	unsigned long *envp_ptrs = malloc(sizeof(unsigned long) * (envc + 1));

	if (!envp_ptrs) {
		perror("malloc envp_ptrs");
		exit(12);
	}

	for (int i = envc - 1; i >= 0; --i) {
		size_t len = strlen(envp[i]) + 1;

		sp = (char *)sp - len;
		memcpy(sp, envp[i], len);
		envp_ptrs[i] = (unsigned long)sp;
	}
	envp_ptrs[envc] = 0;

	unsigned long *argv_ptrs = malloc(sizeof(unsigned long) * (argc + 1));

	if (!argv_ptrs) {
		perror("malloc argv_ptrs");
		exit(13);
	}

	for (int i = argc - 1; i >= 0; --i) {
		size_t len = strlen(argv[i]) + 1;

		sp = (char *)sp - len;
		memcpy(sp, argv[i], len);
		argv_ptrs[i] = (unsigned long)sp;
	}
	argv_ptrs[argc] = 0;

	Elf64_auxv_t auxv[32];
	int auxv_count = 0;

	add_auxv_entry(auxv, &auxv_count, AT_RANDOM, at_random_ptr);
	add_auxv_entry(auxv, &auxv_count, AT_EXECFN, at_execfn_ptr);
	add_auxv_entry(auxv, &auxv_count, AT_PAGESZ, page_size);
	add_auxv_entry(auxv, &auxv_count, AT_CLKTCK, (unsigned long)sysconf(_SC_CLK_TCK));
	add_auxv_entry(auxv, &auxv_count, AT_UID, (unsigned long)getuid());
	add_auxv_entry(auxv, &auxv_count, AT_EUID, (unsigned long)geteuid());
	add_auxv_entry(auxv, &auxv_count, AT_GID, (unsigned long)getgid());
	add_auxv_entry(auxv, &auxv_count, AT_EGID, (unsigned long)getegid());
	add_auxv_entry(auxv, &auxv_count, AT_ENTRY, load_base + (unsigned long)ehdr->e_entry);
	add_auxv_entry(auxv, &auxv_count, AT_BASE, 0);
	add_auxv_entry(auxv, &auxv_count, AT_FLAGS, 0);
	add_auxv_entry(auxv, &auxv_count, AT_PHDR, phdr_in_mem);
	add_auxv_entry(auxv, &auxv_count, AT_PHENT, (unsigned long)ehdr->e_phentsize);
	add_auxv_entry(auxv, &auxv_count, AT_PHNUM, (unsigned long)ehdr->e_phnum);
	add_auxv_entry(auxv, &auxv_count, AT_HWCAP, (unsigned long)getauxval(AT_HWCAP));
	add_auxv_entry(auxv, &auxv_count, AT_HWCAP2, (unsigned long)getauxval(AT_HWCAP2));
	add_auxv_entry(auxv, &auxv_count, AT_SECURE, (unsigned long)getauxval(AT_SECURE));
	add_auxv_entry(auxv, &auxv_count, AT_NULL, 0);

	sp = (void *)align_down((unsigned long)sp, 16);

	size_t auxv_size = sizeof(Elf64_auxv_t) * auxv_count;

	sp = (char *)sp - auxv_size;
	memcpy(sp, auxv, auxv_size);

	size_t envp_size = sizeof(unsigned long) * (envc + 1);

	sp = (char *)sp - envp_size;
	memcpy(sp, envp_ptrs, envp_size);

	size_t argv_size = sizeof(unsigned long) * (argc + 1);

	sp = (char *)sp - argv_size;
	memcpy(sp, argv_ptrs, argv_size);

	sp = (char *)sp - sizeof(unsigned long);
	*(unsigned long *)sp = (unsigned long)argc;

	void (*entry) = (void *)(load_base + (unsigned long)ehdr->e_entry);

	free(argv_ptrs);
	free(envp_ptrs);
	munmap(elf_contents, elf_file_size);

	// Transfer control
	__asm__ __volatile__(
		"mov %0, %%rsp\n"
		"xor %%rbp, %%rbp\n"
		"xor %%rdx, %%rdx\n"
		"jmp *%1\n"
		:
		: "r"(sp), "r"(entry)
		: "memory", "rdx"
	);

	__builtin_unreachable();
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
