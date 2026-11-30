#ifndef Py_INTERNAL_UNWIND_CONTEXT_H
#define Py_INTERNAL_UNWIND_CONTEXT_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

/* PoC: bytecode-keyed unwinding (see pycore_unwind.h).  This part has no
 * dependencies, for the benefit of pycore_ceval.h. */

/* What a debugger needs to carry on unwinding in C once the Python frame
 * chain is exhausted: a PC in the function that entered the interpreter
 * and the registers its frame information is expressed in.  Saved like a
 * jmp_buf, so nothing depends on how the compiler laid that frame out.
 * Callee-saved registers that function has not saved itself still hold its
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

/* The function about to enter the interpreter loop with no Python frame
 * current hands over its context; the loop keeps it beside its entry frame
 * (_PyEntryFrame), where the frame rules find it.  It is the caller's
 * context and not the loop's own, so that the loop's frame is never the
 * place unwinding resumes: its frame information may itself be replaced by
 * a transition into the Python frames (docs/bytecode-unwind-poc in the
 * pycallocs repository, evalframes.py), and resuming there would go round
 * again. */
PyAPI_FUNC(void) _PyUnwind_SetEntryContext(const _PyUnwindContext *ctx);

#ifdef __cplusplus
}
#endif
#endif /* !Py_INTERNAL_UNWIND_CONTEXT_H */
