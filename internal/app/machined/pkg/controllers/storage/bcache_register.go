// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package storage

import (
	"context"
	"fmt"
	"maps"
	"time"

	"github.com/cosi-project/runtime/pkg/controller"
	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/siderolabs/gen/optional"
	"go.uber.org/zap"

	machineruntime "github.com/siderolabs/talos/internal/app/machined/pkg/runtime"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
	"github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
)

// BcacheRegisterer is the registerer's bcache interface.
type BcacheRegisterer interface {
	Register(ctx context.Context, devPath string) error
}

// BcacheRegisterController registers discovered bcache member devices with the bcache
// kernel driver, which on a udev-equipped distro udev rules do instead.
//
// Registering a backing device publishes a bcacheN device for it, attached to its cache
// set if the cache device is registered already, and a cache device attaches every
// registered backing device of its set: registration order does not matter. The
// published bcacheN devices flow back into block discovery on their own, so volumes on
// top of them are located without any further wiring here.
type BcacheRegisterController struct {
	V1Alpha1Mode machineruntime.Mode
	Bcache       BcacheRegisterer

	// RetryInterval is how often a failed registration is retried while there are no
	// events, defaults to DefaultRetryInterval.
	RetryInterval time.Duration

	// registered holds the device paths which have been registered, so a device is
	// not attempted again on every event.
	registered map[string]struct{}
}

// DefaultRetryInterval is the default interval for retrying failed registrations.
const DefaultRetryInterval = 30 * time.Second

// Name implements controller.Controller interface.
func (ctrl *BcacheRegisterController) Name() string {
	return "storage.BcacheRegisterController"
}

// Inputs implements controller.Controller interface.
func (ctrl *BcacheRegisterController) Inputs() []controller.Input {
	return []controller.Input{
		{
			Namespace: block.NamespaceName,
			Type:      block.DiscoveredVolumeType,
			Kind:      controller.InputWeak,
		},
		{
			Namespace: block.NamespaceName,
			Type:      block.VolumeStatusType,
			ID:        optional.Some(constants.MetaPartitionLabel),
			Kind:      controller.InputWeak,
		},
		{
			Namespace: v1alpha1.NamespaceName,
			Type:      v1alpha1.ServiceType,
			ID:        optional.Some("udevd"),
			Kind:      controller.InputWeak,
		},
	}
}

// Outputs implements controller.Controller interface.
func (ctrl *BcacheRegisterController) Outputs() []controller.Output {
	return nil
}

// Run implements controller.Controller interface.
//
//nolint:gocyclo
func (ctrl *BcacheRegisterController) Run(ctx context.Context, r controller.Runtime, logger *zap.Logger) error {
	// in container mode sysfs belongs to the host, and in agent mode the host owns the devices
	if ctrl.V1Alpha1Mode == machineruntime.ModeContainer || ctrl.V1Alpha1Mode.IsAgent() {
		return nil
	}

	if ctrl.registered == nil {
		ctrl.registered = map[string]struct{}{}
	}

	retryInterval := ctrl.RetryInterval
	if retryInterval <= 0 {
		retryInterval = DefaultRetryInterval
	}

	retryTicker := time.NewTicker(retryInterval)
	defer retryTicker.Stop()

	shouldRetry := false

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-retryTicker.C:
			if !shouldRetry {
				continue
			}

			shouldRetry = false
		case <-r.EventCh():
		}

		ok, err := bootPreconditions(ctx, r, logger)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		discoveredVolumes, err := safe.ReaderListAll[*block.DiscoveredVolume](ctx, r)
		if err != nil {
			return fmt.Errorf("failed to list discovered volumes: %w", err)
		}

		present := map[string]struct{}{}

		for dv := range discoveredVolumes.All() {
			if dv.TypedSpec().Name != "bcache" {
				continue
			}

			devPath := dv.TypedSpec().DevPath

			present[devPath] = struct{}{}

			if _, ok := ctrl.registered[devPath]; ok {
				continue
			}

			logger.Info("registering bcache device", zap.String("device", devPath))

			if err = ctrl.Bcache.Register(ctx, devPath); err != nil {
				// retried on the next event, or on the next tick if there are no events
				shouldRetry = true

				logger.Error("failed to register bcache device", zap.String("device", devPath), zap.Error(err))

				continue
			}

			ctrl.registered[devPath] = struct{}{}
		}

		// a member which went away might come back and need registering again
		maps.DeleteFunc(ctrl.registered, func(devPath string, _ struct{}) bool {
			_, ok := present[devPath]

			return !ok
		})
	}
}
