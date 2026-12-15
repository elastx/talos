// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package storage_test

import (
	"context"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/siderolabs/go-retry/retry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"

	"github.com/siderolabs/talos/internal/app/machined/pkg/controllers/ctest"
	storagectrl "github.com/siderolabs/talos/internal/app/machined/pkg/controllers/storage"
	machineruntime "github.com/siderolabs/talos/internal/app/machined/pkg/runtime"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
	"github.com/siderolabs/talos/pkg/machinery/resources/v1alpha1"
)

// fakeBcacheRegisterer records Register calls, and never touches the kernel.
type fakeBcacheRegisterer struct {
	mu         sync.Mutex
	registered map[string]int
	attempts   map[string]int
	err        error
}

func newFakeBcacheRegisterer() *fakeBcacheRegisterer {
	return &fakeBcacheRegisterer{
		registered: map[string]int{},
		attempts:   map[string]int{},
	}
}

func (f *fakeBcacheRegisterer) Register(_ context.Context, devPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.attempts[devPath]++

	if f.err != nil {
		return f.err
	}

	f.registered[devPath]++

	return nil
}

// calls returns how many times each device path has been registered.
func (f *fakeBcacheRegisterer) calls() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return maps.Clone(f.registered)
}

// attemptsFor returns how many times the device path has been attempted, successfully or not.
func (f *fakeBcacheRegisterer) attemptsFor(devPath string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.attempts[devPath]
}

func (f *fakeBcacheRegisterer) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.err = err
}

func (f *fakeBcacheRegisterer) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.registered = map[string]int{}
	f.attempts = map[string]int{}
	f.err = nil
}

type BcacheRegisterSuite struct {
	ctest.DefaultSuite

	registerer *fakeBcacheRegisterer
}

func (suite *BcacheRegisterSuite) SetupTest() {
	suite.registerer.reset()
	suite.DefaultSuite.SetupTest()
}

// bootSettled publishes the resources the controller waits for before registering:
// a running and healthy udevd, and a ready META volume.
func (suite *BcacheRegisterSuite) bootSettled() {
	udevd := v1alpha1.NewService("udevd")
	udevd.TypedSpec().Running = true
	udevd.TypedSpec().Healthy = true

	suite.Create(udevd)

	meta := block.NewVolumeStatus(block.NamespaceName, constants.MetaPartitionLabel)
	meta.TypedSpec().Phase = block.VolumePhaseReady

	suite.Create(meta)
}

func (suite *BcacheRegisterSuite) createDiscoveredVolume(id, name, devPath string) {
	dv := block.NewDiscoveredVolume(block.NamespaceName, id)
	dv.TypedSpec().Name = name
	dv.TypedSpec().DevPath = devPath

	suite.Create(dv)
}

func (suite *BcacheRegisterSuite) eventually(check func() error) {
	suite.AssertWithin(5*time.Second, 50*time.Millisecond, check)
}

func (suite *BcacheRegisterSuite) assertCalls(want map[string]int) {
	suite.eventually(func() error {
		got := suite.registerer.calls()

		if maps.Equal(got, want) {
			return nil
		}

		return retry.ExpectedErrorf("registerer calls are %v, want %v", got, want)
	})
}

func (suite *BcacheRegisterSuite) TestRegistersBcacheMembers() {
	suite.bootSettled()

	suite.createDiscoveredVolume("sdb1", "bcache", "/dev/sdb1")
	suite.createDiscoveredVolume("sdc1", "bcache", "/dev/sdc1")
	suite.createDiscoveredVolume("sda1", "ext4", "/dev/sda1")

	suite.assertCalls(map[string]int{
		"/dev/sdb1": 1,
		"/dev/sdc1": 1,
	})
}

func (suite *BcacheRegisterSuite) TestWaitsForBootToSettle() {
	// bcache members are discovered, but udevd and META are not settled yet
	suite.createDiscoveredVolume("sdb1", "bcache", "/dev/sdb1")

	time.Sleep(250 * time.Millisecond)

	suite.Assert().Empty(suite.registerer.calls())

	suite.bootSettled()

	suite.assertCalls(map[string]int{"/dev/sdb1": 1})
}

func (suite *BcacheRegisterSuite) TestRegistersEachMemberOnce() {
	suite.bootSettled()

	suite.createDiscoveredVolume("sdb1", "bcache", "/dev/sdb1")

	suite.assertCalls(map[string]int{"/dev/sdb1": 1})

	// an unrelated volume should not re-register the member
	suite.createDiscoveredVolume("sda1", "ext4", "/dev/sda1")

	time.Sleep(250 * time.Millisecond)

	suite.Assert().Equal(map[string]int{"/dev/sdb1": 1}, suite.registerer.calls())
}

func (suite *BcacheRegisterSuite) TestRetriesFailedRegistration() {
	suite.bootSettled()

	suite.registerer.setError(assert.AnError)

	suite.createDiscoveredVolume("sdb1", "bcache", "/dev/sdb1")

	// the failed registration is retried on the retry interval
	suite.eventually(func() error {
		if suite.registerer.attemptsFor("/dev/sdb1") >= 2 {
			return nil
		}

		return retry.ExpectedErrorf("failed registration is not retried")
	})

	suite.Assert().Empty(suite.registerer.calls())

	suite.registerer.setError(nil)

	suite.assertCalls(map[string]int{"/dev/sdb1": 1})
}

func (suite *BcacheRegisterSuite) TestRegistersReturnedMemberAgain() {
	suite.bootSettled()

	suite.createDiscoveredVolume("sdb1", "bcache", "/dev/sdb1")

	suite.assertCalls(map[string]int{"/dev/sdb1": 1})

	// the member went away, and came back
	suite.Destroy(block.NewDiscoveredVolume(block.NamespaceName, "sdb1"))

	// let the controller reconcile the destruction, so the member is forgotten
	time.Sleep(500 * time.Millisecond)

	suite.registerer.reset()

	suite.createDiscoveredVolume("sdb1", "bcache", "/dev/sdb1")

	suite.assertCalls(map[string]int{"/dev/sdb1": 1})
}

func TestBcacheRegisterSuite(t *testing.T) {
	t.Parallel()

	registerer := newFakeBcacheRegisterer()

	s := &BcacheRegisterSuite{registerer: registerer}

	s.DefaultSuite = ctest.DefaultSuite{
		Timeout: 30 * time.Second,
		AfterSetup: func(suite *ctest.DefaultSuite) {
			suite.Require().NoError(suite.Runtime().RegisterController(&storagectrl.BcacheRegisterController{
				V1Alpha1Mode:  machineruntime.ModeMetal,
				Bcache:        registerer,
				RetryInterval: 200 * time.Millisecond,
			}))
		},
	}

	suite.Run(t, s)
}
