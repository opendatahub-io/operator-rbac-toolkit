package scoper

import (
	"context"
	"math/rand/v2"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
)

// deferredRegistrationWarnInterval is how often a still-pending target logs a
// warning after the initial deferWarnAfter threshold has passed.
const (
	deferredRegistrationWarnAfter    = 5 * time.Minute
	deferredRegistrationWarnInterval = 5 * time.Minute
)

// deferredRegistration is a manager.Runnable that waits for a target's CRD to
// appear and registers its controller on the already-running manager.
// controller-runtime supports adding controllers to a started manager, and
// informers added to a started cache begin syncing immediately, so targets
// registered this way are indistinguishable from startup-registered ones.
//
// A target that stays pending does not affect any other target: other
// controllers and the cleanup runnable keep running. Pending state is visible
// through the rbac_scoper_deferred_targets_pending metric and warning logs.
type deferredRegistration struct {
	gvk      schema.GroupVersionKind
	register func() error
	// available reports whether the CRD is installed. A non-nil error means
	// discovery itself failed (auth, TLS, API server outage) and is distinct
	// from the CRD being absent.
	available func() (bool, error)

	initialBackoff time.Duration
	maxBackoff     time.Duration
}

func (d *deferredRegistration) Start(ctx context.Context) error {
	logger := ctrl.Log.WithName("scoper-deferred").WithValues("gvk", d.gvk.String())

	backoff := d.initialBackoff
	if backoff <= 0 {
		backoff = time.Second
	}
	maxBackoff := d.maxBackoff
	if maxBackoff < backoff {
		maxBackoff = backoff
	}

	start := time.Now()
	deferredTargetsPending.WithLabelValues(d.gvk.String()).Set(1)
	defer deferredTargetsPending.WithLabelValues(d.gvk.String()).Set(0)

	logger.Info("CRD not available, deferring controller registration", "backoff", backoff.String())

	var lastWarn time.Time
	for {
		available, err := d.available()
		if err != nil {
			// Discovery failure, not a missing CRD. Keep retrying: the outage
			// may be transient, and failing here would take down the whole
			// manager for one target.
			logger.Error(err, "discovery check failed for deferred target, will retry")
		} else if available {
			if err := d.register(); err != nil {
				return err
			}
			deferredTargetsPending.WithLabelValues(d.gvk.String()).Set(0)
			deferredRegistrationsTotal.WithLabelValues(d.gvk.String()).Inc()
			logger.Info("deferred target registered",
				"waited", time.Since(start).Round(time.Second).String())
			return nil
		}

		// Rate-limited warning once the target has been pending for a while,
		// so a never-appearing CRD is visible in logs, not only in metrics.
		if elapsed := time.Since(start); elapsed >= deferredRegistrationWarnAfter {
			if lastWarn.IsZero() || time.Since(lastWarn) >= deferredRegistrationWarnInterval {
				logger.Info("WARNING: CRD still not available, target remains deferred",
					"elapsed", elapsed.Round(time.Second).String())
				lastWarn = time.Now()
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		// Exponential backoff with jitter, capped at maxBackoff.
		backoff = min(backoff*2, maxBackoff)
		//nolint:gosec // G404: jitter only spreads retry timing; no security property depends on it
		if jitter := time.Duration(rand.Int64N(int64(backoff) / 2)); jitter > 0 {
			backoff -= jitter
		}
	}
}
