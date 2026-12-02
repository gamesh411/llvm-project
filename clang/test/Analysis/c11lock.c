// DEFINE: %{analyze} = %clang_analyze_cc1 %s \
// DEFINE:   -analyzer-checker=alpha.core.C11Lock,alpha.unix.PthreadLock \
// DEFINE:   -analyzer-checker=debug.ExprInspection

// RUN: %{analyze} -DTHRD_SUCCESS=0 -verify=expected,known
// RUN: %{analyze} -DTHRD_SUCCESS=4 -verify=expected,known,lor \
// RUN:   -analyzer-config alpha.unix.PthreadLock:WarnOnLockOrderReversal=true
// RUN: %{analyze} -verify=expected,unknown

typedef int mtx_t;
struct timespec;

#ifdef THRD_SUCCESS
enum {
  thrd_success = THRD_SUCCESS,
  thrd_error = 2
};
#else
#define thrd_success 4 // Not an enumerator, so the checker cannot use it.
#endif

int mtx_init(mtx_t *mutex, int type);
int mtx_lock(mtx_t *mutex);
int mtx_timedlock(mtx_t *mutex,
                  const struct timespec *time_point);
int mtx_trylock(mtx_t *mutex);
int mtx_unlock(mtx_t *mutex);
int mtx_destroy(mtx_t *mutex);

void clang_analyzer_eval(int);

mtx_t mtx1;
mtx_t mtx2;

void bad1(void)
{
  mtx_lock(&mtx1);	// no-warning
  mtx_lock(&mtx1);	// expected-warning{{This lock has already been acquired}}
}

void bad2(void) {
  mtx_t mtx;
  mtx_init(&mtx, 0);
  mtx_lock(&mtx);
} // TODO: Warn for missing unlock?

void bad3(void) {
  mtx_t mtx;
  mtx_init(&mtx, 0);
} // TODO: Warn for missing destroy?

void bad4(void) {
  mtx_t mtx;
  mtx_init(&mtx, 0);
  mtx_lock(&mtx);
  mtx_unlock(&mtx);
} // TODO: warn for missing destroy?

void bad5(void) {
  mtx_lock(&mtx1);
  mtx_unlock(&mtx1);
  mtx_unlock(&mtx1); // expected-warning {{This lock has already been unlocked}}
}

void bad6(void) {
  mtx_init(&mtx1, 0);
  if (mtx_trylock(&mtx1) != thrd_success)
    mtx_unlock(&mtx1); // known-warning {{This lock has already been unlocked}}
}

void bad7(void) {
  mtx_lock(&mtx1);
  mtx_lock(&mtx2);
  mtx_unlock(&mtx1); // lor-warning {{This was not the most recently acquired lock; possible lock order reversal}}
  mtx_unlock(&mtx2);
}

void good(void) {
  mtx_t mtx;
  mtx_init(&mtx, 0);
  mtx_lock(&mtx);
  mtx_unlock(&mtx);
  mtx_destroy(&mtx);
}

void good2(void) {
  mtx_t mtx;
  mtx_init(&mtx, 0);
  if (mtx_trylock(&mtx) == thrd_success)
    mtx_unlock(&mtx);
  mtx_destroy(&mtx);
}

void good3(void) {
  mtx_t mtx;
  mtx_init(&mtx, 0);
  if (mtx_timedlock(&mtx, 0) == thrd_success)
    mtx_unlock(&mtx);
  mtx_destroy(&mtx);
}

void good4(void) {
  clang_analyzer_eval(mtx_lock(&mtx1) == thrd_success); // known-warning {{TRUE}}
  // unknown-warning@-1 {{TRUE}} unknown-warning@-1 {{FALSE}}
}

void good5(mtx_t *mtx) {
  if (mtx_trylock(mtx) != thrd_success)
    mtx_lock(mtx); // no-warning
  mtx_unlock(mtx);
}
