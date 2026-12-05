/* Dependency-free AArch64 SD-module compatibility profile, NOT a sandbox.
 *
 * PT_DYNAMIC and its hashes are authoritative; section headers are ignored,
 * exactly as they are for dlopen. Require a bounded SysV hash and validate GNU
 * hash as well when present (glibc prefers it). Both must reach our own exports.
 * No NEEDED (even stock-named), constructors/finalizers, audit/filter objects,
 * TLS, IFUNC/IRELATIVE, version-need tables, or writable loader tables.
 *
 * Only stock default GLIBC_2.17 ordinary-function imports are admitted:
 * dlsym: libdl-2.25.so SHA256
 * 6dde01ab92843eaf8c330f4cbd9b47186b14843c4e1de9f7c68ecacb3414403b
 * dl_iterate_phdr: libc-2.25.so SHA256
 * f9104526eb7e5d2ea533c1a209bb0b83e69367f569e4c966895c8e106e6382c9
 * Tests verify these exports against the stock sysroot. New imports/features
 * require an explicit profile update. Pilot itself is not an admitted module.
 *
 * The caller must protect staged files until dlopen: checking a pathname and
 * loading it later is not atomic. A trusted stock global namespace is assumed;
 * this gate does not attest the runtime provider or constrain module init code.
 */
#define _GNU_SOURCE
#include "pilot_internal.h"
#include <elf.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

#define MODULE_FILE_MAX (2u * 1024u * 1024u)
#define MODULE_IMAGE_MAX (64u * 1024u * 1024u)
#define MODULE_SYMBOL_MAX 8192u
#define MODULE_PHDR_MAX 32u
/* Disjoint at every Linux AArch64 page granularity, including 64 KiB. */
#define MODULE_PAGE 65536u

enum dyn_field {
    D_HASH, D_GNU_HASH, D_STRTAB, D_STRSZ, D_SYMTAB, D_SYMENT,
    D_RELA, D_RELASZ, D_RELAENT, D_RELACOUNT,
    D_JMPREL, D_PLTRELSZ, D_PLTREL, D_PLTGOT,
    D_SONAME, D_FLAGS, D_FLAGS1, D_BIND_NOW, D_COUNT
};

struct module_view {
    const unsigned char *data;
    size_t size;
    Elf64_Phdr loads[MODULE_PHDR_MAX], dynamic;
    unsigned load_count;
    uint64_t fields[D_COUNT], present;
    uint64_t symoff, stroff, dynoff;
    uint32_t symbols, tag_index, init_index, ready_index, completion_index;
};

static int span(size_t size, uint64_t off, uint64_t len)
{ return off <= size && len <= size - off; }

static int contains(uint64_t base, uint64_t size, uint64_t at, uint64_t len)
{ return at >= base && at - base <= size && len <= size - (at - base); }

static int intersects(uint64_t a, uint64_t an, uint64_t b, uint64_t bn)
{ return an && bn && (a <= b ? b - a < an : a - b < bn); }

/* LOAD ranges are disjoint. Never translate addresses through section headers. */
static int mapped(const struct module_view *v, uint64_t at, uint64_t len,
                  unsigned require, unsigned forbid, int file, uint64_t *off)
{
    if (!len) return 0;
    for (unsigned i = 0; i < v->load_count; ++i) {
        const Elf64_Phdr *p = &v->loads[i];
        if ((p->p_flags & require) != require || (p->p_flags & forbid) ||
            !contains(p->p_vaddr, file ? p->p_filesz : p->p_memsz, at, len)) continue;
        if (off) *off = p->p_offset + (at - p->p_vaddr);
        return 1;
    }
    return 0;
}

static uint32_t word(const struct module_view *v, uint64_t off)
{ uint32_t n; memcpy(&n, v->data + off, sizeof(n)); return n; }

static uint64_t xword(const struct module_view *v, uint64_t off)
{ uint64_t n; memcpy(&n, v->data + off, sizeof(n)); return n; }

static int has(const struct module_view *v, enum dyn_field f)
{ return !!(v->present & (UINT64_C(1) << f)); }

static const char *name_at(const struct module_view *v, uint64_t index)
{
    if (index >= v->fields[D_STRSZ]) return NULL;
    const char *s = (const char *)v->data + v->stroff + index;
    return memchr(s, 0, (size_t)(v->fields[D_STRSZ] - index)) ? s : NULL;
}

static Elf64_Sym symbol_at(const struct module_view *v, uint32_t index)
{
    Elf64_Sym s;
    memcpy(&s, v->data + v->symoff + (uint64_t)index * sizeof(s), sizeof(s));
    return s;
}

static int import_allowed(const char *name)
{ return !strcmp(name, "dlsym") || !strcmp(name, "dl_iterate_phdr"); }

static int read_headers(struct module_view *v)
{
    Elf64_Ehdr h;
    Elf64_Phdr phdr = {0};
    unsigned dynamics = 0, phdrs = 0, stacks = 0;
    memcpy(&h, v->data, sizeof(h));
    if (memcmp(h.e_ident, ELFMAG, SELFMAG) || h.e_ident[EI_CLASS] != ELFCLASS64 ||
        h.e_ident[EI_DATA] != ELFDATA2LSB || h.e_ident[EI_VERSION] != EV_CURRENT ||
        (h.e_ident[EI_OSABI] != ELFOSABI_SYSV && h.e_ident[EI_OSABI] != ELFOSABI_LINUX) ||
        h.e_ident[EI_ABIVERSION] || h.e_type != ET_DYN || h.e_machine != EM_AARCH64 ||
        h.e_version != EV_CURRENT || h.e_flags || h.e_entry ||
        h.e_ehsize != sizeof(h) || h.e_phentsize != sizeof(Elf64_Phdr) ||
        !h.e_phnum || h.e_phnum > MODULE_PHDR_MAX || h.e_phoff < sizeof(h) ||
        !span(v->size, h.e_phoff, (uint64_t)h.e_phnum * sizeof(Elf64_Phdr))) return 0;
    for (unsigned i = 0; i < h.e_phnum; ++i) {
        Elf64_Phdr p;
        memcpy(&p, v->data + h.e_phoff + (uint64_t)i * sizeof(p), sizeof(p));
        if (!span(v->size, p.p_offset, p.p_filesz) || p.p_filesz > p.p_memsz ||
            p.p_vaddr > MODULE_IMAGE_MAX || p.p_memsz > MODULE_IMAGE_MAX - p.p_vaddr ||
            (p.p_flags & ~(PF_R | PF_W | PF_X))) return 0;
        switch (p.p_type) {
        case PT_LOAD:
            if (!p.p_memsz || !(p.p_flags & PF_R) || (p.p_flags & (PF_W | PF_X)) == (PF_W | PF_X) ||
                p.p_align < MODULE_PAGE || (p.p_align & (p.p_align - 1)) ||
                (p.p_vaddr & (p.p_align - 1)) != (p.p_offset & (p.p_align - 1))) return 0;
            for (unsigned j = 0; j < v->load_count; ++j) {
                const Elf64_Phdr *q = &v->loads[j];
                uint64_t lo = p.p_vaddr & ~(uint64_t)(MODULE_PAGE - 1);
                uint64_t hi = (p.p_vaddr + p.p_memsz + MODULE_PAGE - 1) & ~(uint64_t)(MODULE_PAGE - 1);
                uint64_t qlo = q->p_vaddr & ~(uint64_t)(MODULE_PAGE - 1);
                uint64_t qhi = (q->p_vaddr + q->p_memsz + MODULE_PAGE - 1) & ~(uint64_t)(MODULE_PAGE - 1);
                if (intersects(lo, hi - lo, qlo, qhi - qlo)) return 0;
            }
            if (v->load_count && p.p_vaddr <= v->loads[v->load_count - 1].p_vaddr) return 0;
            v->loads[v->load_count++] = p;
            break;
        case PT_DYNAMIC: v->dynamic = p; if (++dynamics != 1) return 0; break;
        case PT_PHDR: phdr = p; if (++phdrs != 1) return 0; break;
        case PT_GNU_STACK:
            if (++stacks != 1 || (p.p_flags & PF_X) || p.p_filesz || p.p_memsz) return 0;
            break;
        case PT_NULL: case PT_NOTE: case PT_GNU_EH_FRAME: case PT_GNU_RELRO: break;
        default: return 0; /* INTERP, TLS and unknown program-header extensions. */
        }
    }
    if (!v->load_count || dynamics != 1 || stacks != 1 ||
        v->loads[0].p_offset || v->loads[0].p_vaddr ||
        !contains(0, v->loads[0].p_filesz, h.e_phoff, (uint64_t)h.e_phnum * sizeof(Elf64_Phdr)) ||
        (v->loads[0].p_flags & (PF_W | PF_X))) return 0;
    if (phdrs && (phdr.p_offset != h.e_phoff || phdr.p_vaddr != h.e_phoff ||
                  phdr.p_filesz != (uint64_t)h.e_phnum * sizeof(Elf64_Phdr) ||
                  phdr.p_memsz != phdr.p_filesz)) return 0;
    if (!v->dynamic.p_filesz || v->dynamic.p_memsz != v->dynamic.p_filesz ||
        v->dynamic.p_filesz > 128u * sizeof(Elf64_Dyn) ||
        v->dynamic.p_filesz % sizeof(Elf64_Dyn) ||
        !mapped(v, v->dynamic.p_vaddr, v->dynamic.p_filesz, PF_R, PF_X, 1, &v->dynoff) ||
        v->dynoff != v->dynamic.p_offset) return 0;
    return 1;
}

static int read_dynamic(struct module_view *v)
{
    int ended = 0;
    for (uint64_t pos = 0; pos < v->dynamic.p_filesz; pos += sizeof(Elf64_Dyn)) {
        Elf64_Dyn d;
        enum dyn_field f;
        memcpy(&d, v->data + v->dynoff + pos, sizeof(d));
        if (ended) { if (d.d_tag || d.d_un.d_val) return 0; continue; }
        if (d.d_tag == DT_NULL) { if (d.d_un.d_val) return 0; ended = 1; continue; }
        switch (d.d_tag) {
        case DT_HASH: f = D_HASH; break;
        case DT_GNU_HASH: f = D_GNU_HASH; break;
        case DT_STRTAB: f = D_STRTAB; break;
        case DT_STRSZ: f = D_STRSZ; break;
        case DT_SYMTAB: f = D_SYMTAB; break;
        case DT_SYMENT: f = D_SYMENT; break;
        case DT_RELA: f = D_RELA; break;
        case DT_RELASZ: f = D_RELASZ; break;
        case DT_RELAENT: f = D_RELAENT; break;
        case DT_RELACOUNT: f = D_RELACOUNT; break;
        case DT_JMPREL: f = D_JMPREL; break;
        case DT_PLTRELSZ: f = D_PLTRELSZ; break;
        case DT_PLTREL: f = D_PLTREL; break;
        case DT_PLTGOT: f = D_PLTGOT; break;
        case DT_SONAME: f = D_SONAME; break;
        case DT_FLAGS: f = D_FLAGS; if (d.d_un.d_val & ~((uint64_t)DF_BIND_NOW)) return 0; break;
        case DT_FLAGS_1: f = D_FLAGS1; if (d.d_un.d_val & ~((uint64_t)DF_1_NOW)) return 0; break;
        case DT_BIND_NOW: f = D_BIND_NOW; if (d.d_un.d_val) return 0; break;
        default: return 0; /* NEEDED, AUDIT/DEPAUDIT, FILTER/AUXILIARY, *_INIT,
                           * *_FINI, REL/RELR, TLS, VERSYM/VERNEED/VERDEF, etc. */
        }
        if (has(v, f)) return 0;
        v->present |= UINT64_C(1) << f;
        v->fields[f] = d.d_un.d_val;
    }
    if (!ended || !has(v, D_HASH) || !has(v, D_STRTAB) || !has(v, D_STRSZ) ||
        !has(v, D_SYMTAB) || !has(v, D_SYMENT) || v->fields[D_SYMENT] != sizeof(Elf64_Sym) ||
        !mapped(v, v->fields[D_STRTAB], v->fields[D_STRSZ], PF_R, PF_W, 1, &v->stroff) ||
        v->data[v->stroff] || v->data[v->stroff + v->fields[D_STRSZ] - 1]) return 0;
    if (has(v, D_SONAME)) {
        const char *name = name_at(v, v->fields[D_SONAME]);
        if (!name || !*name || strchr(name, '/') || strncmp(name, "pilot_", 6)) return 0;
    }
    uint64_t off;
    if (!mapped(v, v->fields[D_HASH], 8, PF_R, PF_W, 1, &off)) return 0;
    v->symbols = word(v, off + 4);
    if (!v->symbols || v->symbols > MODULE_SYMBOL_MAX ||
        !mapped(v, v->fields[D_SYMTAB], (uint64_t)v->symbols * sizeof(Elf64_Sym), PF_R, PF_W, 1, &v->symoff)) return 0;
    if (has(v, D_PLTGOT) && !mapped(v, v->fields[D_PLTGOT], 24, PF_R | PF_W, PF_X, 1, NULL)) return 0;
    return 1;
}

static int check_symbols(struct module_view *v)
{
    Elf64_Sym zero = {0}, s = symbol_at(v, 0);
    if (memcmp(&s, &zero, sizeof(s))) return 0;
    for (uint32_t i = 1; i < v->symbols; ++i) {
        s = symbol_at(v, i);
        const char *name = name_at(v, s.st_name);
        unsigned type = ELF64_ST_TYPE(s.st_info);
        if (!name || !*name || ELF64_ST_BIND(s.st_info) != STB_GLOBAL || s.st_other != STV_DEFAULT) return 0;
        if (s.st_shndx == SHN_UNDEF) {
            if (!import_allowed(name) || s.st_value || s.st_size || (type != STT_FUNC && type != STT_NOTYPE)) return 0;
            continue;
        }
        if (s.st_shndx >= SHN_LORESERVE || import_allowed(name) || !s.st_size ||
            (type != STT_FUNC && type != STT_OBJECT)) return 0;
        if (type == STT_FUNC) {
            if ((s.st_value & 3) || !mapped(v, s.st_value, s.st_size, PF_R | PF_X, PF_W, 1, NULL)) return 0;
        } else if (!mapped(v, s.st_value, s.st_size, PF_R, 0, 0, NULL)) return 0;
        if (!strncmp(name, "pilot_module_model_", 19)) {
            uint64_t off;
            if (strcmp(name, PILOT_MODULE_MODEL_SYMBOL) || v->tag_index || type != STT_OBJECT ||
                s.st_size != sizeof(PILOT_MODEL_ID) ||
                !mapped(v, s.st_value, s.st_size, PF_R, PF_W, 1, &off) ||
                memcmp(v->data + off, PILOT_MODEL_ID, sizeof(PILOT_MODEL_ID))) return 0;
            v->tag_index = i;
        }
        if (!strcmp(name, PILOT_MODULE_INIT_SYMBOL)) {
            if (v->init_index || type != STT_FUNC || s.st_size < 4) return 0;
            v->init_index = i;
        }
        /* Optional Fork probes are called through dlsym just like init.
         * Their names may be absent, but a present data object must never be
         * treated as a callable address. The common FUNC check above binds
         * the complete extent to an aligned, file-backed executable LOAD. */
        if (!strcmp(name, PILOT_MODULE_READY_SYMBOL)) {
            if (v->ready_index || type != STT_FUNC || s.st_size < 4) return 0;
            v->ready_index = i;
        }
        if (!strcmp(name, PILOT_MODULE_COMPLETION_SYMBOL)) {
            if (v->completion_index || type != STT_FUNC || s.st_size < 4) return 0;
            v->completion_index = i;
        }
    }
    return v->tag_index && v->init_index;
}

static uint32_t sysv_hash(const char *s)
{
    uint32_t h = 0;
    while (*s) {
        h = (h << 4) + (unsigned char)*s++;
        uint32_t high = h & UINT32_C(0xf0000000);
        h ^= high >> 24; h &= ~high;
    }
    return h;
}

static uint32_t gnu_hash(const char *s)
{ uint32_t h = 5381; while (*s) h = h * 33 + (unsigned char)*s++; return h; }

static unsigned seen_export(const struct module_view *v, uint32_t i)
{
    return (i == v->tag_index ? 1u : 0u) | (i == v->init_index ? 2u : 0u) |
           (i == v->ready_index ? 4u : 0u) | (i == v->completion_index ? 8u : 0u);
}

static unsigned required_exports(const struct module_view *v)
{ return 3u | (v->ready_index ? 4u : 0u) | (v->completion_index ? 8u : 0u); }

static int check_hashes(const struct module_view *v)
{
    uint64_t off;
    if (!mapped(v, v->fields[D_HASH], 8, PF_R, PF_W, 1, &off)) return 0;
    uint32_t buckets = word(v, off), total = 0;
    unsigned seen = 0;
    if (!buckets || buckets > MODULE_SYMBOL_MAX ||
        !mapped(v, v->fields[D_HASH], 8 + UINT64_C(4) * (buckets + v->symbols), PF_R, PF_W, 1, &off)) return 0;
    uint64_t bucket = off + 8, chain = bucket + UINT64_C(4) * buckets;
    if (word(v, chain)) return 0;
    for (uint32_t i = 0; i < v->symbols; ++i) if (word(v, chain + UINT64_C(4) * i) >= v->symbols) return 0;
    for (uint32_t b = 0; b < buckets; ++b) {
        uint32_t i = word(v, bucket + UINT64_C(4) * b);
        while (i) {
            if (i >= v->symbols || ++total >= v->symbols) return 0;
            Elf64_Sym s = symbol_at(v, i);
            if (sysv_hash(name_at(v, s.st_name)) % buckets != b) return 0;
            seen |= seen_export(v, i); i = word(v, chain + UINT64_C(4) * i);
        }
    }
    if (seen != required_exports(v)) return 0;
    if (!has(v, D_GNU_HASH)) return 1;
    if (!mapped(v, v->fields[D_GNU_HASH], 16, PF_R, PF_W, 1, &off)) return 0;
    buckets = word(v, off);
    uint32_t first = word(v, off + 4), words = word(v, off + 8), shift = word(v, off + 12);
    if (!buckets || buckets > MODULE_SYMBOL_MAX || !first || first > v->symbols ||
        !words || words > MODULE_SYMBOL_MAX || (words & (words - 1)) || shift >= 32 ||
        !mapped(v, v->fields[D_GNU_HASH], 16 + UINT64_C(8) * words + UINT64_C(4) * buckets +
                UINT64_C(4) * (v->symbols - first), PF_R, PF_W, 1, &off)) return 0;
    uint64_t bloom = off + 16;
    bucket = bloom + UINT64_C(8) * words; chain = bucket + UINT64_C(4) * buckets;
    total = 0; seen = 0;
    for (uint32_t b = 0; b < buckets; ++b) {
        uint32_t i = word(v, bucket + UINT64_C(4) * b);
        if (!i) continue;
        if (i < first) return 0;
        for (;;) {
            if (i >= v->symbols || ++total > v->symbols - first) return 0;
            Elf64_Sym s = symbol_at(v, i);
            uint32_t hash = gnu_hash(name_at(v, s.st_name));
            uint32_t link = word(v, chain + UINT64_C(4) * (i - first));
            uint64_t mask = (UINT64_C(1) << (hash % 64)) | (UINT64_C(1) << ((hash >> shift) % 64));
            if (hash % buckets != b || (link & ~1u) != (hash & ~1u) ||
                (xword(v, bloom + UINT64_C(8) * ((hash / 64) & (words - 1))) & mask) != mask) return 0;
            seen |= seen_export(v, i);
            if (link & 1) break;
            ++i;
        }
    }
    return seen == required_exports(v);
}

static int relocations(const struct module_view *v, uint64_t addr, uint64_t bytes,
                       uint64_t relative_count, int plt)
{
    uint64_t off;
    if (!bytes || bytes % sizeof(Elf64_Rela) || relative_count > bytes / sizeof(Elf64_Rela) ||
        !mapped(v, addr, bytes, PF_R, PF_W, 1, &off)) return 0;
    for (uint64_t pos = 0; pos < bytes; pos += sizeof(Elf64_Rela)) {
        Elf64_Rela r;
        memcpy(&r, v->data + off + pos, sizeof(r));
        uint32_t type = ELF64_R_TYPE(r.r_info), index = ELF64_R_SYM(r.r_info);
        if ((r.r_offset & 7) || !mapped(v, r.r_offset, 8, PF_R | PF_W, PF_X, 0, NULL) ||
            intersects(r.r_offset, 8, v->dynamic.p_vaddr, v->dynamic.p_filesz)) return 0;
        if (pos / sizeof(r) < relative_count && type != R_AARCH64_RELATIVE) return 0;
        if (type == R_AARCH64_RELATIVE && !plt) {
            if (index || r.r_addend < 0 || !mapped(v, (uint64_t)r.r_addend, 1, PF_R, 0, 0, NULL)) return 0;
        } else if ((!plt && (type == R_AARCH64_ABS64 || type == R_AARCH64_GLOB_DAT)) ||
                   (plt && type == R_AARCH64_JUMP_SLOT)) {
            if (!index || index >= v->symbols || r.r_addend) return 0;
            Elf64_Sym s = symbol_at(v, index);
            if (plt && s.st_shndx != SHN_UNDEF && ELF64_ST_TYPE(s.st_info) != STT_FUNC) return 0;
        } else return 0; /* In particular IRELATIVE, COPY and TLS/TLSDESC. */
    }
    return 1;
}

static int check_relocations(const struct module_view *v)
{
    int rela = has(v, D_RELA) || has(v, D_RELASZ) || has(v, D_RELAENT) || has(v, D_RELACOUNT);
    int plt = has(v, D_JMPREL) || has(v, D_PLTRELSZ) || has(v, D_PLTREL);
    if (rela && (!has(v, D_RELA) || !has(v, D_RELASZ) || !has(v, D_RELAENT) ||
                 v->fields[D_RELAENT] != sizeof(Elf64_Rela) ||
                 !relocations(v, v->fields[D_RELA], v->fields[D_RELASZ], v->fields[D_RELACOUNT], 0))) return 0;
    if (plt && (!has(v, D_JMPREL) || !has(v, D_PLTRELSZ) || !has(v, D_PLTREL) ||
                !has(v, D_PLTGOT) || v->fields[D_PLTREL] != DT_RELA ||
                !relocations(v, v->fields[D_JMPREL], v->fields[D_PLTRELSZ], 0, 1))) return 0;
    if (rela && plt && intersects(v->fields[D_RELA], v->fields[D_RELASZ],
                                 v->fields[D_JMPREL], v->fields[D_PLTRELSZ])) return 0;
    return 1;
}

int pilot_module_elf_check(const void *input, size_t size)
{
    if (!input || size < sizeof(Elf64_Ehdr) || size > MODULE_FILE_MAX) return 0;
    struct module_view v = {0}; v.data = input; v.size = size;
    return read_headers(&v) && read_dynamic(&v) && check_symbols(&v) &&
           check_hashes(&v) && check_relocations(&v);
}

int pilot_module_file_check(const char *path)
{
    struct stat st, after;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 64 || st.st_size > MODULE_FILE_MAX) {
        close(fd); return 0;
    }
    unsigned char *data = malloc((size_t)st.st_size);
    if (!data) { close(fd); return 0; }
    size_t done = 0; unsigned interrupted = 0;
    while (done < (size_t)st.st_size) {
        ssize_t n = read(fd, data + done, (size_t)st.st_size - done);
        if (n < 0 && errno == EINTR && interrupted++ < 8) continue;
        if (n <= 0) break;
        done += (size_t)n;
    }
    int result = done == (size_t)st.st_size && !fstat(fd, &after) &&
        st.st_dev == after.st_dev && st.st_ino == after.st_ino && st.st_size == after.st_size &&
        st.st_mtim.tv_sec == after.st_mtim.tv_sec && st.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
        st.st_ctim.tv_sec == after.st_ctim.tv_sec && st.st_ctim.tv_nsec == after.st_ctim.tv_nsec &&
        pilot_module_elf_check(data, done);
    if (close(fd)) result = 0;
    free(data);
    return result;
}
