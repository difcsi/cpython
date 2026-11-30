#ifndef Py_INTERNAL_UNWIND_H
#define Py_INTERNAL_UNWIND_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

/* PoC: bytecode-keyed unwinding (x86-64 ELF only).
 *
 * Python frames are made visible to a DWARF unwinder by using code positions
 * as the keys of frame information.  The pieces:
 *
 *   Objects/codeobject.c  code objects live in an arena; a "shadow" range of
 *                         the same size gives every bytecode address a PC
 *   Python/ceval.c        the outermost interpreter loop of a thread saves
 *                         the context needed to resume unwinding in its own
 *                         C frame (_PyUnwindContext, below)
 *   Python/frame_unwind.c the frame rules, the native-call transition, and
 *                         the names and line numbers given to the debugger
 */

#include "pycore_interpframe_structs.h"   // _PyInterpreterFrame
#include "pycore_stackref.h"              // _PyStackRef

/* ---- the code-object arena ------------------------------------------------ */

/* A frame's PC, as far as an unwinder is concerned, is its instr_ptr plus
 * _PyCode_ARENA_SIZE: an address in the shadow, which is never accessed.
 * Using the bytecode's own address would let a debugger plant breakpoints in
 * live bytecode. */
#define _PyCode_ARENA_SIZE 0x10000000
extern char _PyCode_Arena[], _PyCode_Shadow[];

/* Bytes of the arena handed out so far.  Code objects are laid out end to
 * end from _PyCode_Arena in slots, each rounded up to _PyCode_ARENA_ALIGN.
 * A slot whose object has a reference count of zero is dead; it keeps its
 * object header, so the arena can always be walked slot by slot, and is
 * reused only by a code object of exactly its size, so the slots never
 * move. */
#define _PyCode_ARENA_ALIGN 16
PyAPI_DATA(size_t) _PyCode_ArenaBytes;

/* The slot at this arena offset has been given to a new code object.  If the
 * debugger was told a name for what used to be there, that description is
 * withdrawn and remade at the next _PyCode_RegisterNames(). */
extern void _PyCode_ArenaSlotReused(size_t offset);

/* ---- the interpreter loop's entry frame ----------------------------------- */

/* What a debugger needs to carry on unwinding in the C frame of the
 * interpreter loop once the Python frame chain is exhausted: a PC inside the
 * loop and the registers its own frame information is expressed in.  Saved
 * like a jmp_buf, so nothing depends on how the compiler laid that frame
 * out.  Callee-saved registers the loop has not saved itself still hold its
 * caller's values at that point, which is what its frame information says. */
typedef struct {
    void *pc, *rsp, *rbp, *rbx, *r12, *r13, *r14, *r15;
} _PyUnwindContext;

#define _Py_UNWIND_CAPTURE(ctx)                                         \
    __asm__ volatile(                                                   \
        "leaq 1f(%%rip), %%rax\n"                                       \
        "movq %%rax, 0(%0)\n"                                           \
        "1:\n"                                                          \
        "movq %%rsp, 8(%0)\n"                                           \
        "movq %%rbp, 16(%0)\n"                                          \
        "movq %%rbx, 24(%0)\n"                                          \
        "movq %%r12, 32(%0)\n"                                          \
        "movq %%r13, 40(%0)\n"                                          \
        "movq %%r14, 48(%0)\n"                                          \
        "movq %%r15, 56(%0)\n"                                          \
        : : "r"(ctx) : "rax", "memory")

/* The entry frame of one run of the interpreter loop.  `unwind` sits right
 * before `frame` so the frame rules reach it at a fixed negative offset from
 * the _PyInterpreterFrame * they find at the end of the chain.  It is filled
 * in only by the outermost loop (the one entered with no current frame). */
typedef struct {
    _PyUnwindContext unwind;
    _PyInterpreterFrame frame;
    _PyStackRef stack[1];
} _PyEntryFrame;

/* ---- for foreign-function layers ------------------------------------------ */

/* Calls thunk(env).  While that call is in progress a debugger unwinding out
 * of it sees the current Python frame as the caller, in place of the
 * interpreter's C frames.  Looked up by name (dlsym) by callers that want to
 * work with a Python lacking it too. */
PyAPI_FUNC(void) _Py_CallNativeFromPython(void (*thunk)(void *), void *env);

/* Gives the debugger a name and a line table for every code object it has
 * not been told about yet.  _Py_CallNativeFromPython does this itself; a
 * transition implemented elsewhere calls it before entering native code. */
PyAPI_FUNC(void) _PyCode_RegisterNames(void);

#ifdef __cplusplus
}
#endif
#endif /* !Py_INTERNAL_UNWIND_H */
