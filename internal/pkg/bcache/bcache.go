// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package bcache provides a Go interface to the Linux bcache kernel driver.
package bcache

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/siderolabs/go-cmd/pkg/cmd"
	"golang.org/x/sys/unix"
)

// Bcache provides methods for managing bcache devices.
type Bcache struct {
	bcacheDir    string
	registerPath string
	classBlock   string
	modprobe     string
}

// New creates a new Bcache instance.
func New(opts ...Option) *Bcache {
	b := &Bcache{
		bcacheDir:    "/sys/fs/bcache",
		registerPath: filepath.Join("/sys/fs/bcache", "register"),
		classBlock:   "/sys/class/block",
		modprobe:     "/sbin/modprobe",
	}

	for _, opt := range opts {
		opt(b)
	}

	return b
}

// Option is a functional option for configuring the Bcache instance.
type Option func(*Bcache)

// WithBcacheDir sets an explicit path to the bcache sysfs directory (/sys/fs/bcache),
// and derives the register attribute inside it.
func WithBcacheDir(path string) Option {
	return func(b *Bcache) {
		b.bcacheDir = path
		b.registerPath = filepath.Join(path, "register")
	}
}

// WithRegisterPath sets an explicit path to the register attribute of the bcache
// sysfs directory (/sys/fs/bcache/register).
func WithRegisterPath(path string) Option {
	return func(b *Bcache) {
		b.registerPath = path
	}
}

// WithClassBlockDir sets an explicit path to the sysfs class block directory
// (/sys/class/block), which the registered state of a device is read from.
func WithClassBlockDir(path string) Option {
	return func(b *Bcache) {
		b.classBlock = path
	}
}

// WithModprobePath sets an explicit path to the modprobe binary.
func WithModprobePath(path string) Option {
	return func(b *Bcache) {
		b.modprobe = path
	}
}

// Register registers the device with the bcache kernel driver.
//
// The bcache module is loaded first if /sys/fs/bcache does not exist yet. The device
// path is then written to /sys/fs/bcache/register, which makes the kernel attach the
// device as a backing device (publishing a bcacheN device for it, attached to its
// cache set if the cache device is registered already) or as a cache device.
//
// Registering an already registered device is a no-op, verified through sysfs rather
// than the kernel error, as the kernel answers a re-registration attempt with EBUSY
// both for a registered device and for a device held by someone else.
func (b *Bcache) Register(ctx context.Context, devPath string) error {
	registered, err := b.Registered(devPath)
	if err != nil {
		return err
	}

	if registered {
		return nil
	}

	if err := b.ensureModuleLoaded(ctx); err != nil {
		return err
	}

	if err := os.WriteFile(b.registerPath, []byte(devPath), 0o600); err != nil {
		if !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("failed to register bcache device %s: %w", devPath, err)
		}

		// the kernel answers with EBUSY for a device which is registered already, and for a
		// device held by someone else: only the first is success
		registered, registeredErr := b.Registered(devPath)
		if registeredErr != nil {
			return fmt.Errorf("failed to register bcache device %s: %w", devPath, err)
		}

		if !registered {
			return fmt.Errorf("failed to register bcache device %s: %w", devPath, err)
		}
	}

	return nil
}

// Registered reports whether the device is registered with the bcache kernel driver.
//
// Registering a device, cache or backing, attaches a "bcache" kobject to its block
// device in sysfs, so the presence of that kobject is what a successful registration
// leaves behind.
func (b *Bcache) Registered(devPath string) (bool, error) {
	_, err := os.Stat(filepath.Join(b.classBlock, filepath.Base(devPath), "bcache"))
	if err == nil {
		return true, nil
	}

	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	return false, fmt.Errorf("failed to check whether %s is registered with bcache: %w", devPath, err)
}

// ensureModuleLoaded loads the bcache kernel module if its sysfs directory does not
// exist, which is what registering a device requires but nothing in the kernel
// triggers on its own.
func (b *Bcache) ensureModuleLoaded(ctx context.Context) error {
	_, err := os.Stat(b.bcacheDir)
	if err == nil {
		return nil
	}

	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to check for %s: %w", b.bcacheDir, err)
	}

	if _, err = cmd.RunWithOptions(ctx, b.modprobe, []string{"bcache"}); err != nil {
		return fmt.Errorf("failed to load the bcache kernel module: %w", err)
	}

	if _, err = os.Stat(b.bcacheDir); err != nil {
		return fmt.Errorf("bcache kernel module loaded, but %s is missing: %w", b.bcacheDir, err)
	}

	return nil
}
