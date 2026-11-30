/* PoC: bytecode-keyed unwinding (x86-64 ELF only).  See pycore_unwind.h.
 *
 * This file holds
 *   1. the frame rules: DWARF frame information, written by hand, for the
 *      Python PC space (the code-object shadow range) and for the native-call
 *      transition;
 *   2. the transition itself, _Py_CallNativeFromPython();
 *   3. the names and line numbers of code objects, given to the debugger
 *      through the GDB JIT interface.
 */

#include "Python.h"
#include "pycore_code.h"          // _PyCode_InitAddressRange()
#include "pycore_pystate.h"       // _PyThreadState_GET()
#include "pycore_unwind.h"

#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>


/* ---- 1. the frame rules --------------------------------------------------- */

/* The rules below are assembler source, and refer to structure layouts by
 * name.  The compiler supplies the values: this function exists only to
 * print them into the assembly as absolute symbols. */
#define CTX(field) \
    ((int)offsetof(_PyEntryFrame, unwind.field) - (int)offsetof(_PyEntryFrame, frame))

__attribute__((used)) static void
unwind_constants(void)
{
    __asm__(
        ".set PYUNW_previous, %c0\n"
        ".set PYUNW_instr_ptr, %c1\n"
        ".set PYUNW_owner, %c2\n"
        ".set PYUNW_interp, %c3\n"
        ".set PYUNW_shadow, %c4\n"
        ".set PYUNW_ctx_pc, %c5\n"
        ".set PYUNW_ctx_rsp, %c6\n"
        ".set PYUNW_ctx_rbp, %c7\n"
        ".set PYUNW_ctx_rbx, %c8\n"
        ".set PYUNW_ctx_r12, %c9\n"
        ".set PYUNW_ctx_r13, %c10\n"
        ".set PYUNW_ctx_r14, %c11\n"
        ".set PYUNW_ctx_r15, %c12\n"
        ".set PYUNW_current_frame, %c13\n"
        : : "i"(offsetof(_PyInterpreterFrame, previous)),
            "i"(offsetof(_PyInterpreterFrame, instr_ptr)),
            "i"(offsetof(_PyInterpreterFrame, owner)),
            "i"(FRAME_OWNED_BY_INTERPRETER),
            "i"(_PyCode_ARENA_SIZE),
            "i"(CTX(pc)), "i"(CTX(rsp)), "i"(CTX(rbp)), "i"(CTX(rbx)),
            "i"(CTX(r12)), "i"(CTX(r13)), "i"(CTX(r14)), "i"(CTX(r15)),
            /* not used below; for tools that write rules of their own */
            "i"(offsetof(PyThreadState, current_frame)));
}

/* How a Python frame is described to the unwinder (x86-64 DWARF register
 * numbers: rbx 3, rbp 6, rsp 7, r12-r15 12-15, return address 16):
 *
 *   r12  carries P, the _PyInterpreterFrame * of the frame being described.
 *   RA   is P's PC plus 1 -- unwinders look up RA-1 -- where a frame's PC is
 *        its instr_ptr plus the shadow distance.
 *   CFA  is synthetic: rsp + 1.  The unwinder sets a caller's rsp to its
 *        callee's CFA, so this alone makes the CFA rise by one per Python
 *        frame, which is what gdb requires of successive frames.
 *   rsp  has a rule only because the end of the chain needs one (below).  For
 *        a Python caller it yields the CFA, as the default would.  It takes
 *        the CFA from the expression's initial stack rather than computing
 *        rsp + 1: a debugger remembers each frame's CFA but recomputes
 *        registers through every younger frame, so reading rsp there would
 *        make a backtrace cubic in its depth.
 *
 * The caller of a frame is its `previous`, stepping over entry frames (whose
 * instr_ptr is not bytecode).  The chain ends at the entry frame E of the
 * thread's outermost interpreter loop.  There the rules hand back the
 * context that loop saved (_PyUnwindContext, at fixed offsets below E): a PC
 * inside the loop, and the registers its own frame information is expressed
 * in.  From that frame on, the compiler's frame information applies.
 *
 * Each rule is a DW_CFA_val_expression, evaluated with the frame's CFA
 * already on the DWARF stack; pyunw_rule assembles one from three parts,
 * named by the macros that emit them:
 *   start   leaves the candidate frame Q on the DWARF stack
 *   py      turns the real frame (or NULL) that the walk found into the value
 *   native  turns E into the value
 */
__asm__(
/* DWARF branches, relative to the end of the operand. */
"    .macro pyunw_bra target\n"
"    .byte 0x28\n"                              /* DW_OP_bra */
"    .short \\target - 1f\n"
"1:\n"
"    .endm\n"
"    .macro pyunw_skip target\n"
"    .byte 0x2f\n"                              /* DW_OP_skip */
"    .short \\target - 1f\n"
"1:\n"
"    .endm\n"

/* With Q on the stack: follow `previous` over entry frames.  Falls out at
 * .Lpy<id> with a real frame or NULL on top; jumps to .Lnative<id> with E on
 * top when an entry frame has no previous frame. */
"    .macro pyunw_walk id\n"
".Lloop\\id:\n"
"    .byte 0x12\n"                              /* dup */
"    pyunw_bra .Lnonnull\\id\n"
"    pyunw_skip .Lpy\\id\n"
".Lnonnull\\id:\n"
"    .byte 0x12\n"                              /* dup */
"    .byte 0x23\n    .uleb128 PYUNW_owner\n"    /* plus_uconst owner */
"    .byte 0x94, 1\n"                           /* deref_size 1 */
"    .byte 0x08, PYUNW_interp\n"                /* const1u OWNED_BY_INTERPRETER */
"    .byte 0x2e\n"                              /* ne */
"    pyunw_bra .Lpy\\id\n"
"    .byte 0x12\n"                              /* dup               Q Q */
"    .byte 0x23\n    .uleb128 PYUNW_previous\n"
"    .byte 0x06\n"                              /* deref             Q Qprev */
"    .byte 0x12\n"                              /* dup */
"    pyunw_bra .Lmore\\id\n"
"    .byte 0x13\n"                              /* drop              E */
"    pyunw_skip .Lnative\\id\n"
".Lmore\\id:\n"
"    .byte 0x16, 0x13\n"                        /* swap; drop        Qprev */
"    pyunw_skip .Lloop\\id\n"
".Lpy\\id:\n"
"    .endm\n"

"    .macro pyunw_rule reg, start, py, native, ctx=0\n"
"    .byte 0x16\n"                              /* DW_CFA_val_expression */
"    .uleb128 \\reg\n"
"    .uleb128 .Lend\\@ - .Lbeg\\@\n"
".Lbeg\\@:\n"
"    \\start\n"
"    pyunw_walk \\@\n"
"    \\py \\reg\n"
"    pyunw_skip .Lend\\@\n"
".Lnative\\@:\n"
"    \\native \\ctx\n"
".Lend\\@:\n"
"    .endm\n"

/* start: the caller of the frame in r12 */
"    .macro pyunw_from_frame\n"
"    .byte 0x7c\n    .sleb128 PYUNW_previous\n" /* breg12 previous */
"    .byte 0x06\n"                              /* deref */
"    .endm\n"
/* start: the frame the transition stashed at CFA-16 (the CFA is on the stack) */
"    .macro pyunw_from_stash\n"
"    .byte 0x09, 0xf0, 0x22, 0x06\n"            /* const1s -16; plus; deref */
"    .endm\n"

/* py: the frame itself */
"    .macro pyunw_py_frame reg\n"
"    .endm\n"
/* py: its PC + 1, or 0 for no frame */
"    .macro pyunw_py_pc reg\n"
"    .byte 0x12\n"                              /* dup */
"    pyunw_bra 2f\n"
"    pyunw_skip 3f\n"
"2:\n"
"    .byte 0x23\n    .uleb128 PYUNW_instr_ptr\n"
"    .byte 0x06\n"                              /* deref */
"    .byte 0x23\n    .uleb128 PYUNW_shadow + 1\n"
"3:\n"
"    .endm\n"
/* py: this frame's CFA, which lies under Q on the stack */
"    .macro pyunw_py_cfa reg\n"
"    .byte 0x13\n"                              /* drop */
"    .endm\n"
/* py: the register unchanged */
"    .macro pyunw_py_same reg\n"
"    .byte 0x13, 0x70 + \\reg, 0\n"             /* drop; breg<reg> 0 */
"    .endm\n"

/* native: a word of the saved context */
"    .macro pyunw_native_ctx off\n"
"    .byte 0x11\n    .sleb128 \\off\n"          /* consts off */
"    .byte 0x22, 0x06\n"                        /* plus; deref */
"    .endm\n"
/* native: nothing to hand back to; 0 ends the trace */
"    .macro pyunw_native_end off\n"
"    .byte 0x13, 0x30\n"                        /* drop; lit0 */
"    .endm\n"

"    .pushsection .debug_frame,\"\",@progbits\n"
".Lpyunw_cie:\n"
"    .long .Lpyunw_cie_end - .Lpyunw_cie_start\n"
".Lpyunw_cie_start:\n"
"    .long 0xffffffff\n"                        /* CIE id */
"    .byte 3\n"                                 /* version */
"    .asciz \"\"\n"                             /* augmentation */
"    .uleb128 1\n"                              /* code alignment */
"    .sleb128 -8\n"                             /* data alignment */
"    .uleb128 16\n"                             /* return address register */
"    .byte 0x0c\n    .uleb128 7\n    .uleb128 8\n"   /* DW_CFA_def_cfa rsp, 8 */
"    .byte 0x90\n    .uleb128 1\n"                   /* DW_CFA_offset ra, cfa-8 */
"    .balign 8\n"
".Lpyunw_cie_end:\n"

/* The same again for Python frames, with the augmentation "zV": V for
 * virtual, frames that are not laid out on the machine stack, so that their
 * CFA is only a name for them.  A debugger that knows the letter need not
 * insist that such a frame's CFA lie above its callee's; one that does not
 * know it skips it, as the z prefix allows, and the synthetic CFA keeps it
 * content up to the depth where that overshoots the real stack. */
".Lpyunw_vcie:\n"
"    .long .Lpyunw_vcie_end - .Lpyunw_vcie_start\n"
".Lpyunw_vcie_start:\n"
"    .long 0xffffffff\n"                        /* CIE id */
"    .byte 3\n"                                 /* version */
"    .asciz \"zV\"\n"                           /* augmentation */
"    .uleb128 1\n"                              /* code alignment */
"    .sleb128 -8\n"                             /* data alignment */
"    .uleb128 16\n"                             /* return address register */
"    .uleb128 0\n"                              /* augmentation data length */
"    .byte 0x0c\n    .uleb128 7\n    .uleb128 8\n"   /* DW_CFA_def_cfa rsp, 8 */
"    .byte 0x90\n    .uleb128 1\n"                   /* DW_CFA_offset ra, cfa-8 */
"    .balign 8\n"
".Lpyunw_vcie_end:\n"

/* Any PC in the shadow range: a Python frame. */
"    .long .Lpyunw_py_end - .Lpyunw_py_start\n"
".Lpyunw_py_start:\n"
"    .long .Lpyunw_vcie\n"
"    .quad _PyCode_Shadow\n"
"    .quad PYUNW_shadow\n"
"    .uleb128 0\n"                              /* augmentation data length */
"    .byte 0x0c\n    .uleb128 7\n    .uleb128 1\n"   /* DW_CFA_def_cfa rsp, 1 */
"    pyunw_rule 12, pyunw_from_frame, pyunw_py_frame, pyunw_native_ctx, PYUNW_ctx_r12\n"
"    pyunw_rule 16, pyunw_from_frame, pyunw_py_pc,    pyunw_native_ctx, PYUNW_ctx_pc\n"
"    pyunw_rule 7,  pyunw_from_frame, pyunw_py_cfa,   pyunw_native_ctx, PYUNW_ctx_rsp\n"
"    pyunw_rule 6,  pyunw_from_frame, pyunw_py_same,  pyunw_native_ctx, PYUNW_ctx_rbp\n"
"    pyunw_rule 3,  pyunw_from_frame, pyunw_py_same,  pyunw_native_ctx, PYUNW_ctx_rbx\n"
"    pyunw_rule 13, pyunw_from_frame, pyunw_py_same,  pyunw_native_ctx, PYUNW_ctx_r13\n"
"    pyunw_rule 14, pyunw_from_frame, pyunw_py_same,  pyunw_native_ctx, PYUNW_ctx_r14\n"
"    pyunw_rule 15, pyunw_from_frame, pyunw_py_same,  pyunw_native_ctx, PYUNW_ctx_r15\n"
"    .balign 8\n"
".Lpyunw_py_end:\n"

/* The transition shim (below), as debuggers are to see it: from the push to
 * the return address of its call, its caller is the stashed Python frame. */
"    .long .Lpyunw_tr_end - .Lpyunw_tr_start\n"
".Lpyunw_tr_start:\n"
"    .long .Lpyunw_cie\n"
"    .quad _PyUnwind_TransitionShim\n"
"    .quad .Lpyunw_shim_end - _PyUnwind_TransitionShim\n"
"    .byte 0x02, .Lpyunw_shim_pushed - _PyUnwind_TransitionShim\n"   /* DW_CFA_advance_loc1 */
"    .byte 0x0e\n    .uleb128 16\n"                                  /* DW_CFA_def_cfa_offset 16 */
"    .byte 0x0a\n"                                                   /* DW_CFA_remember_state */
"    pyunw_rule 12, pyunw_from_stash, pyunw_py_frame, pyunw_native_end\n"
"    pyunw_rule 16, pyunw_from_stash, pyunw_py_pc,    pyunw_native_end\n"
"    .byte 0x02, .Lpyunw_shim_returned - .Lpyunw_shim_pushed\n"
"    .byte 0x0b\n"                                                   /* DW_CFA_restore_state */
"    .byte 0x02, .Lpyunw_shim_popped - .Lpyunw_shim_returned\n"
"    .byte 0x0e\n    .uleb128 8\n"                                   /* DW_CFA_def_cfa_offset 8 */
"    .balign 8\n"
".Lpyunw_tr_end:\n"
"    .popsection\n"
);


/* ---- 2. the native-call transition ---------------------------------------- */

/* void _PyUnwind_TransitionShim(void (*thunk)(void *), void *env,
 *                               _PyInterpreterFrame *frame);
 *
 * Calls thunk(env), with `frame` stashed at CFA-16.  It has two descriptions:
 *   .eh_frame    -- the truth, from the .cfi directives here.  Run-time
 *                   unwinders (C++ exceptions, backtrace()) return to the
 *                   native caller as usual.
 *   .debug_frame -- the hand-written entry above, which debuggers prefer. */
void _PyUnwind_TransitionShim(void (*thunk)(void *), void *env,
                              _PyInterpreterFrame *frame);
__asm__(
"    .pushsection .text\n"
"    .hidden _PyUnwind_TransitionShim\n"
"    .globl _PyUnwind_TransitionShim\n"
"    .type _PyUnwind_TransitionShim, @function\n"
"_PyUnwind_TransitionShim:\n"
"    .cfi_startproc\n"
"    pushq %rdx\n"
".Lpyunw_shim_pushed:\n"
"    .cfi_adjust_cfa_offset 8\n"
"    movq %rdi, %rax\n"
"    movq %rsi, %rdi\n"
"    call *%rax\n"
".Lpyunw_shim_returned:\n"
"    addq $8, %rsp\n"
".Lpyunw_shim_popped:\n"
"    .cfi_adjust_cfa_offset -8\n"
"    ret\n"
"    .cfi_endproc\n"
".Lpyunw_shim_end:\n"
"    .size _PyUnwind_TransitionShim, .-_PyUnwind_TransitionShim\n"
"    .popsection\n"
);

_Py_thread_local _PyUnwindContext _PyUnwind_EntryContext;

void
_PyUnwind_SetEntryContext(const _PyUnwindContext *ctx)
{
    _PyUnwind_EntryContext = *ctx;
}

void
_Py_CallNativeFromPython(void (*thunk)(void *), void *env)
{
    _PyCode_RegisterNames();
    _PyUnwind_TransitionShim(thunk, env, _PyThreadState_GET()->current_frame);
}


/* ---- 3. names and line numbers -------------------------------------------- */

/* The GDB JIT interface: the debugger puts a breakpoint on
 * __jit_debug_register_code and reads the descriptor when it is hit. */
typedef struct jit_code_entry {
    struct jit_code_entry *next_entry, *prev_entry;
    const char *symfile_addr;
    uint64_t symfile_size;
} jit_code_entry;

struct jit_descriptor {
    uint32_t version, action_flag;
    jit_code_entry *relevant_entry, *first_entry;
};

Py_EXPORTED_SYMBOL struct jit_descriptor __jit_debug_descriptor = {1, 0, NULL, NULL};

Py_EXPORTED_SYMBOL Py_NO_INLINE void
__jit_debug_register_code(void)
{
    __asm__("");
}

/* A growable byte buffer.  A failed allocation makes every later write a
 * no-op; the caller checks `failed` once at the end. */
typedef struct {
    unsigned char *data;
    size_t len, cap;
    int failed;
} Buf;

static void
buf_put(Buf *b, const void *p, size_t n)
{
    if (b->failed) {
        return;
    }
    if (b->len + n > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->len + n) {
            cap *= 2;
        }
        unsigned char *data = PyMem_RawRealloc(b->data, cap);
        if (data == NULL) {
            b->failed = 1;
            return;
        }
        b->data = data;
        b->cap = cap;
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

static void buf_u8(Buf *b, unsigned v) { uint8_t x = (uint8_t)v; buf_put(b, &x, 1); }
static void buf_u16(Buf *b, unsigned v) { uint16_t x = (uint16_t)v; buf_put(b, &x, 2); }
static void buf_u32(Buf *b, uint32_t v) { buf_put(b, &v, 4); }
static void buf_u64(Buf *b, uint64_t v) { buf_put(b, &v, 8); }
static void buf_buf(Buf *b, const Buf *src) { buf_put(b, src->data, src->len); }

static void
buf_uleb(Buf *b, uint64_t v)
{
    do {
        unsigned c = v & 0x7f;
        v >>= 7;
        buf_u8(b, v ? c | 0x80 : c);
    } while (v);
}

static void
buf_sleb(Buf *b, int64_t v)
{
    for (;;) {
        unsigned c = v & 0x7f;
        v >>= 7;                    /* arithmetic shift */
        if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40))) {
            buf_u8(b, c);
            return;
        }
        buf_u8(b, c | 0x80);
    }
}

static void
buf_cstr(Buf *b, const char *s)
{
    buf_put(b, s, strlen(s) + 1);
}

/* A str as NUL-terminated UTF-8 (cut at an embedded NUL). */
static void
buf_str(Buf *b, PyObject *str)
{
    const char *s = (str != NULL && PyUnicode_Check(str)) ? PyUnicode_AsUTF8(str) : NULL;
    if (s == NULL) {
        PyErr_Clear();
        s = "?";
    }
    buf_cstr(b, s);
}

static void
buf_patch_u32(Buf *b, size_t at, uint32_t v)
{
    if (!b->failed) {
        memcpy(b->data + at, &v, 4);
    }
}

/* DWARF line-number opcodes */
enum {
    DW_LNS_copy = 1, DW_LNS_advance_pc = 2, DW_LNS_advance_line = 3,
    DW_LNS_set_file = 4,
    DW_LNE_end_sequence = 1, DW_LNE_set_address = 2,
};

/* The files named by this batch of code objects, in line-table order.  The
 * objects are borrowed from live code objects for the duration of one
 * _PyCode_RegisterNames call. */
typedef struct {
    PyObject **names;
    size_t n, cap;
    Buf table;                  /* the DWARF file_names entries so far */
} Files;

/* The 1-based line-table index of a file name. */
static unsigned
files_index(Files *f, PyObject *name)
{
    for (size_t i = f->n; i-- > 0; ) {         /* neighbours share a file */
        if (f->names[i] == name) {
            return (unsigned)(i + 1);
        }
    }
    if (f->n == f->cap) {
        size_t cap = f->cap ? f->cap * 2 : 64;
        PyObject **names = PyMem_RawRealloc(f->names, cap * sizeof(*names));
        if (names == NULL) {
            f->table.failed = 1;
            return 0;
        }
        f->names = names;
        f->cap = cap;
    }
    f->names[f->n++] = name;
    buf_str(&f->table, name);
    buf_uleb(&f->table, 0);                     /* directory */
    buf_uleb(&f->table, 0);                     /* mtime */
    buf_uleb(&f->table, 0);                     /* length */
    return (unsigned)f->n;
}

/* One line-table sequence: the rows of one code object, whose first
 * instruction has the PC `start`. */
static void
line_sequence(Buf *prog, PyCodeObject *co, uintptr_t start, size_t nbytes, unsigned file)
{
    buf_u8(prog, 0);
    buf_uleb(prog, 9);
    buf_u8(prog, DW_LNE_set_address);
    buf_u64(prog, start);
    buf_u8(prog, DW_LNS_set_file);
    buf_uleb(prog, file);

    uintptr_t pc = start;
    int line = 1;                               /* the state machine's initial line */
    int rows = 0;
    PyCodeAddressRange range;
    _PyCode_InitAddressRange(co, &range);
    while (_PyLineTable_NextAddressRange(&range)) {
        int here = range.ar_line;
        if (here < 0) {
            /* No line of its own: it continues the row before it.  At the
               very start there is none, so say where the function begins. */
            if (rows > 0) {
                continue;
            }
            here = co->co_firstlineno;
        }
        uintptr_t at = start + (uintptr_t)range.ar_start;
        if (at != pc) {
            buf_u8(prog, DW_LNS_advance_pc);
            buf_uleb(prog, at - pc);
            pc = at;
        }
        if (here != line) {
            buf_u8(prog, DW_LNS_advance_line);
            buf_sleb(prog, (int64_t)here - line);
            line = here;
        }
        buf_u8(prog, DW_LNS_copy);
        rows++;
    }
    buf_u8(prog, DW_LNS_advance_pc);
    buf_uleb(prog, start + nbytes - pc);
    buf_u8(prog, 0);
    buf_uleb(prog, 1);
    buf_u8(prog, DW_LNE_end_sequence);
}

/* .debug_abbrev: 1 = compile unit, 2 = subprogram. */
static const unsigned char abbrevs[] = {
    1, 0x11 /* DW_TAG_compile_unit */, 1 /* has children */,
        0x25, 0x08,     /* DW_AT_producer, DW_FORM_string */
        0x13, 0x0b,     /* DW_AT_language, DW_FORM_data1 */
        0x03, 0x08,     /* DW_AT_name, DW_FORM_string */
        0x10, 0x17,     /* DW_AT_stmt_list, DW_FORM_sec_offset */
        0x11, 0x01,     /* DW_AT_low_pc, DW_FORM_addr */
        0x12, 0x07,     /* DW_AT_high_pc, DW_FORM_data8 */
        0, 0,
    2, 0x2e /* DW_TAG_subprogram */, 0 /* no children */,
        0x03, 0x08,     /* DW_AT_name, DW_FORM_string */
        0x11, 0x01,     /* DW_AT_low_pc, DW_FORM_addr */
        0x12, 0x07,     /* DW_AT_high_pc, DW_FORM_data8 */
        0x3a, 0x0f,     /* DW_AT_decl_file, DW_FORM_udata */
        0x3b, 0x06,     /* DW_AT_decl_line, DW_FORM_data4 */
        0, 0,
    0,
};

#define DW_LANG_Python 0x14

/* An ELF image describing the PC range [low, high): one NOBITS .text section
 * placed there, and the DWARF.  Returns NULL when out of memory. */
static char *
build_image(uintptr_t low, uintptr_t high, const Buf *subprograms,
            const Files *files, const Buf *prog, size_t *size_out)
{
    Buf info = {0}, line = {0}, image = {0};

    buf_u32(&info, 0);                          /* unit_length, patched */
    buf_u16(&info, 4);                          /* DWARF version */
    buf_u32(&info, 0);                          /* debug_abbrev_offset */
    buf_u8(&info, 8);                           /* address_size */
    buf_uleb(&info, 1);
    buf_cstr(&info, "CPython (bytecode-keyed unwinding)");
    buf_u8(&info, DW_LANG_Python);
    buf_cstr(&info, "<python bytecode>");
    buf_u32(&info, 0);                          /* stmt_list */
    buf_u64(&info, low);
    buf_u64(&info, high - low);
    buf_buf(&info, subprograms);
    buf_u8(&info, 0);                           /* end of children */
    buf_patch_u32(&info, 0, (uint32_t)(info.len - 4));

    static const unsigned char standard_opcode_lengths[] = {0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1};
    buf_u32(&line, 0);                          /* unit_length, patched */
    buf_u16(&line, 4);                          /* DWARF version */
    buf_u32(&line, 0);                          /* header_length, patched */
    size_t header_start = line.len;
    buf_u8(&line, 1);                           /* minimum_instruction_length */
    buf_u8(&line, 1);                           /* maximum_operations_per_instruction */
    buf_u8(&line, 1);                           /* default_is_stmt */
    buf_u8(&line, (unsigned)-5);                /* line_base */
    buf_u8(&line, 14);                          /* line_range */
    buf_u8(&line, 13);                          /* opcode_base */
    buf_put(&line, standard_opcode_lengths, sizeof(standard_opcode_lengths));
    buf_u8(&line, 0);                           /* no include directories */
    buf_buf(&line, &files->table);
    buf_u8(&line, 0);                           /* end of file names */
    buf_patch_u32(&line, 6, (uint32_t)(line.len - header_start));
    buf_buf(&line, prog);
    buf_patch_u32(&line, 0, (uint32_t)(line.len - 4));

    static const char shstrtab[] =
        "\0.text\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab";
    enum { N_TEXT = 1, N_ABBREV = 7, N_INFO = 21, N_LINE = 33, N_SHSTRTAB = 45 };
    enum { S_NULL, S_TEXT, S_ABBREV, S_INFO, S_LINE, S_SHSTRTAB, S_COUNT };

    Elf64_Ehdr ehdr = {
        .e_ident = {ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3, ELFCLASS64, ELFDATA2LSB, EV_CURRENT},
        .e_type = ET_EXEC,
        .e_machine = EM_X86_64,
        .e_version = EV_CURRENT,
        .e_ehsize = sizeof(Elf64_Ehdr),
        .e_shentsize = sizeof(Elf64_Shdr),
        .e_shnum = S_COUNT,
        .e_shstrndx = S_SHSTRTAB,
    };
    Elf64_Shdr shdr[S_COUNT] = {
        [S_TEXT] = {.sh_name = N_TEXT, .sh_type = SHT_NOBITS,
                    .sh_flags = SHF_ALLOC | SHF_EXECINSTR,
                    .sh_addr = low, .sh_size = high - low, .sh_addralign = 1},
        [S_ABBREV] = {.sh_name = N_ABBREV, .sh_type = SHT_PROGBITS,
                      .sh_size = sizeof(abbrevs), .sh_addralign = 1},
        [S_INFO] = {.sh_name = N_INFO, .sh_type = SHT_PROGBITS,
                    .sh_size = info.len, .sh_addralign = 1},
        [S_LINE] = {.sh_name = N_LINE, .sh_type = SHT_PROGBITS,
                    .sh_size = line.len, .sh_addralign = 1},
        [S_SHSTRTAB] = {.sh_name = N_SHSTRTAB, .sh_type = SHT_STRTAB,
                        .sh_size = sizeof(shstrtab), .sh_addralign = 1},
    };
    size_t at = sizeof(ehdr);
    shdr[S_TEXT].sh_offset = at;                /* occupies no file space */
    for (int i = S_ABBREV; i < S_COUNT; i++) {
        shdr[i].sh_offset = at;
        at += shdr[i].sh_size;
    }
    size_t pad = (8 - at % 8) % 8;
    ehdr.e_shoff = at + pad;

    static const char zeros[8];
    buf_put(&image, &ehdr, sizeof(ehdr));
    buf_put(&image, abbrevs, sizeof(abbrevs));
    buf_buf(&image, &info);
    buf_buf(&image, &line);
    buf_put(&image, shstrtab, sizeof(shstrtab));
    buf_put(&image, zeros, pad);
    buf_put(&image, shdr, sizeof(shdr));

    int failed = info.failed || line.failed || image.failed;
    PyMem_RawFree(info.data);
    PyMem_RawFree(line.data);
    if (failed) {
        PyMem_RawFree(image.data);
        return NULL;
    }
    *size_out = image.len;
    return (char *)image.data;
}

/* What the debugger has been told, as consecutive stretches of the arena,
 * each described by one registered image (or by none, when nothing in it was
 * alive).  A batch is as large as the arena grew between two calls of
 * _PyCode_RegisterNames. */
typedef struct {
    size_t start, end;          /* arena offsets */
    jit_code_entry *entry;      /* NULL: nothing registered */
    int stale;                  /* a slot in it has been reused since */
} NameBatch;

static NameBatch *name_batches;
static size_t n_name_batches, cap_name_batches;
static int any_stale_batch;

/* Arena bytes whose code objects the debugger has been told about. */
static size_t names_upto;

void
_PyCode_ArenaSlotReused(size_t offset)
{
    if (offset >= names_upto) {
        return;                 /* never described: nothing to withdraw */
    }
    size_t lo = 0, hi = n_name_batches;
    while (lo < hi) {           /* the batches are contiguous and ascending */
        size_t mid = (lo + hi) / 2;
        if (offset < name_batches[mid].start) {
            hi = mid;
        }
        else if (offset >= name_batches[mid].end) {
            lo = mid + 1;
        }
        else {
            name_batches[mid].stale = 1;
            any_stale_batch = 1;
            return;
        }
    }
}

/* Describe the live code objects in arena[start, end) to the debugger.
 * Returns the registered entry, or NULL if there was nothing to describe or
 * no memory to do it with. */
static jit_code_entry *
register_range(size_t start, size_t end)
{
    Buf subprograms = {0}, prog = {0};
    Files files = {0};
    uintptr_t low = 0, high = 0;
    size_t at = start;
    while (at < end) {
        PyCodeObject *co = (PyCodeObject *)(_PyCode_Arena + at);
        size_t slot = _PyObject_VAR_SIZE(&PyCode_Type, Py_SIZE(co));
        at += (slot + _PyCode_ARENA_ALIGN - 1) & ~(size_t)(_PyCode_ARENA_ALIGN - 1);
        if (Py_REFCNT(co) == 0) {
            continue;                           /* dead */
        }
        uintptr_t pc = (uintptr_t)_PyCode_CODE(co) + _PyCode_ARENA_SIZE;
        size_t nbytes = (size_t)Py_SIZE(co) * sizeof(_Py_CODEUNIT);
        if (low == 0) {
            low = pc;
        }
        high = pc + nbytes;

        unsigned file = files_index(&files, co->co_filename);
        buf_uleb(&subprograms, 2);
        buf_str(&subprograms, co->co_qualname);
        buf_u64(&subprograms, pc);
        buf_u64(&subprograms, nbytes);
        buf_uleb(&subprograms, file);
        buf_u32(&subprograms, (uint32_t)co->co_firstlineno);
        line_sequence(&prog, co, pc, nbytes, file);
    }

    jit_code_entry *entry = NULL;
    if (low != 0 && !subprograms.failed && !prog.failed && !files.table.failed) {
        size_t size;
        char *image = build_image(low, high, &subprograms, &files, &prog, &size);
        entry = image ? PyMem_RawCalloc(1, sizeof(*entry)) : NULL;
        if (entry != NULL) {
            entry->symfile_addr = image;
            entry->symfile_size = size;
            entry->next_entry = __jit_debug_descriptor.first_entry;
            if (entry->next_entry != NULL) {
                entry->next_entry->prev_entry = entry;
            }
            __jit_debug_descriptor.first_entry = entry;
            __jit_debug_descriptor.relevant_entry = entry;
            __jit_debug_descriptor.action_flag = 1;         /* JIT_REGISTER_FN */
            __jit_debug_register_code();
        }
        else {
            PyMem_RawFree(image);
        }
    }
    PyMem_RawFree(subprograms.data);
    PyMem_RawFree(prog.data);
    PyMem_RawFree(files.table.data);
    PyMem_RawFree(files.names);
    return entry;
}

/* Take back what register_range() gave the debugger. */
static void
unregister_entry(jit_code_entry *entry)
{
    if (entry->prev_entry != NULL) {
        entry->prev_entry->next_entry = entry->next_entry;
    }
    else {
        __jit_debug_descriptor.first_entry = entry->next_entry;
    }
    if (entry->next_entry != NULL) {
        entry->next_entry->prev_entry = entry->prev_entry;
    }
    __jit_debug_descriptor.relevant_entry = entry;
    __jit_debug_descriptor.action_flag = 2;                 /* JIT_UNREGISTER_FN */
    __jit_debug_register_code();
    PyMem_RawFree((void *)entry->symfile_addr);
    PyMem_RawFree(entry);
}

void
_PyCode_RegisterNames(void)
{
    size_t used = _PyCode_ArenaBytes;
    if (used == names_upto && !any_stale_batch) {
        return;
    }
    /* This runs on the way into native code, possibly with an exception
       pending; converting names must not disturb it. */
    PyObject *exc = PyErr_GetRaisedException();

    /* Batches in which a slot now holds a different code object: what the
       debugger knows about them is wrong.  Describe them afresh. */
    if (any_stale_batch) {
        for (size_t i = 0; i < n_name_batches; i++) {
            NameBatch *b = &name_batches[i];
            if (b->stale) {
                if (b->entry != NULL) {
                    unregister_entry(b->entry);
                }
                b->entry = register_range(b->start, b->end);
                b->stale = 0;
            }
        }
        any_stale_batch = 0;
    }

    /* What the arena has grown by since last time. */
    if (used != names_upto) {
        if (n_name_batches == cap_name_batches) {
            size_t cap = cap_name_batches ? cap_name_batches * 2 : 16;
            NameBatch *batches = PyMem_RawRealloc(name_batches, cap * sizeof(*batches));
            if (batches != NULL) {
                name_batches = batches;
                cap_name_batches = cap;
            }
        }
        if (n_name_batches < cap_name_batches) {
            NameBatch *b = &name_batches[n_name_batches++];
            b->start = names_upto;
            b->end = used;
            b->stale = 0;
            b->entry = register_range(names_upto, used);
            names_upto = used;
        }
        /* else: out of memory for the bookkeeping; try again next time. */
    }
    PyErr_SetRaisedException(exc);
}
