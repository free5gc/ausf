package context

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const reapTestTTL = time.Hour

func confirmedAt(ctx *AUSFContext, supi string, at time.Time) *AusfUeContext {
	ue := &AusfUeContext{Supi: supi, ConfirmedAt: at}
	ctx.UePool.Store(supi, ue)
	return ue
}

func TestReapStaleUeAuthContexts(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	useClock(t, &clock)
	ctx := &AUSFContext{}
	confirmedAt(ctx, "imsi-001010000000001", clock.Add(-reapTestTTL-time.Nanosecond))
	confirmedAt(ctx, "imsi-001010000000002", clock.Add(-reapTestTTL/2))

	require.Equal(t, 1, ctx.ReapStaleUeAuthContexts(reapTestTTL))

	_, exists := ctx.UePool.Load("imsi-001010000000001")
	require.False(t, exists, "a context older than the TTL must be reaped")
	_, exists = ctx.UePool.Load("imsi-001010000000002")
	require.True(t, exists, "a recently confirmed context must survive")
	require.Equal(t, 0, ctx.ReapStaleUeAuthContexts(reapTestTTL))
}

// A context exactly ttl old is not stale; one nanosecond older is.
func TestReapStaleUeAuthContextsBoundary(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	useClock(t, &clock)
	ctx := &AUSFContext{}
	confirmedAt(ctx, "imsi-001010000000003", clock.Add(-reapTestTTL))

	require.Equal(t, 0, ctx.ReapStaleUeAuthContexts(reapTestTTL))

	clock = clock.Add(time.Nanosecond)
	require.Equal(t, 1, ctx.ReapStaleUeAuthContexts(reapTestTTL))
}

func TestReapStaleUeAuthContextsLeavesUnconfirmedAlone(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	useClock(t, &clock)
	ctx := &AUSFContext{}
	ctx.AddAuthCtx(authCtxTestSuci, &AusfUeContext{Supi: authCtxTestSupi})

	clock = clock.Add(10 * reapTestTTL)
	require.Equal(t, 0, ctx.ReapStaleUeAuthContexts(reapTestTTL))
	require.Len(t, ctx.authCtxs, 1)
}

// A UE that re-authenticates between the scan and the delete keeps its new
// confirmation.
func TestReapUeAuthContextsKeepsAReplacedContext(t *testing.T) {
	clock := time.Unix(1_000_000, 0)
	useClock(t, &clock)
	ctx := &AUSFContext{}
	const supi = "imsi-001010000000004"
	confirmedAt(ctx, supi, clock.Add(-2*reapTestTTL))

	stale := ctx.staleUeAuthContexts(reapTestTTL)
	require.Len(t, stale, 1)

	fresh := confirmedAt(ctx, supi, clock)
	require.Equal(t, 0, ctx.reapUeAuthContexts(stale))

	stored, exists := ctx.UePool.Load(supi)
	require.True(t, exists)
	require.Same(t, fresh, stored)
}
