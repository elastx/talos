// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package bcache_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/internal/pkg/bcache"
)

// fakeSysfs mirrors the parts of sysfs bcache.Bcache talks to: a class block
// directory, the bcache sysfs directory with its register attribute, and a
// modprobe binary which creates the bcache sysfs directory, like loading the
// module does.
type fakeSysfs struct {
	b          *bcache.Bcache
	classBlock string
	bcacheDir  string
	register   string
}

func newFakeSysfs(t *testing.T) *fakeSysfs {
	t.Helper()

	dir := t.TempDir()

	f := &fakeSysfs{
		classBlock: filepath.Join(dir, "class-block"),
		bcacheDir:  filepath.Join(dir, "fs-bcache"),
		register:   filepath.Join(dir, "fs-bcache", "register"),
	}

	modprobe := filepath.Join(dir, "modprobe.sh")

	require.NoError(t, os.MkdirAll(f.classBlock, 0o755))
	require.NoError(t, os.MkdirAll(f.bcacheDir, 0o755))
	require.NoError(t, os.WriteFile(modprobe, []byte("#!/bin/sh\nmkdir -p "+f.bcacheDir+"\n"), 0o755))

	f.b = bcache.New(
		bcache.WithClassBlockDir(f.classBlock),
		bcache.WithBcacheDir(f.bcacheDir),
		bcache.WithRegisterPath(f.register),
		bcache.WithModprobePath(modprobe),
	)

	return f
}

// setRegistered creates or removes the sysfs entry the kernel publishes next to a
// registered bcache member, cache or backing alike.
func (f *fakeSysfs) setRegistered(t *testing.T, devPath string, registered bool) {
	t.Helper()

	kobject := filepath.Join(f.classBlock, filepath.Base(devPath), "bcache")

	if registered {
		require.NoError(t, os.MkdirAll(kobject, 0o755))
	} else {
		require.NoError(t, os.RemoveAll(kobject))
	}
}

// lastRegisterCall returns the device path written to the register attribute last,
// or an empty string if none was written.
func (f *fakeSysfs) lastRegisterCall(t *testing.T) string {
	t.Helper()

	contents, err := os.ReadFile(f.register)
	if err != nil {
		require.ErrorIs(t, err, os.ErrNotExist)

		return ""
	}

	return string(contents)
}

func TestRegistered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		devPath string
	}{
		{
			name:    "backing device",
			devPath: "/dev/sdb1",
		},
		{
			name:    "whole disk device",
			devPath: "/dev/nvme0n1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSysfs(t)

			f.setRegistered(t, tc.devPath, true)

			registered, err := f.b.Registered(tc.devPath)
			require.NoError(t, err)
			assert.True(t, registered)

			f.setRegistered(t, tc.devPath, false)

			registered, err = f.b.Registered(tc.devPath)
			require.NoError(t, err)
			assert.False(t, registered)
		})
	}
}

func TestRegister(t *testing.T) {
	t.Run("writes the device path to the register attribute", func(t *testing.T) {
		f := newFakeSysfs(t)

		require.NoError(t, f.b.Register(t.Context(), "/dev/sdb1"))

		assert.Equal(t, "/dev/sdb1", f.lastRegisterCall(t))
	})

	t.Run("skips an already registered device", func(t *testing.T) {
		f := newFakeSysfs(t)

		f.setRegistered(t, "/dev/sdb1", true)

		require.NoError(t, f.b.Register(t.Context(), "/dev/sdb1"))

		assert.Empty(t, f.lastRegisterCall(t))
	})

	t.Run("registers a second device after the first", func(t *testing.T) {
		f := newFakeSysfs(t)

		require.NoError(t, f.b.Register(t.Context(), "/dev/sdb1"))
		require.NoError(t, f.b.Register(t.Context(), "/dev/nvme0n1"))

		assert.Equal(t, "/dev/nvme0n1", f.lastRegisterCall(t))
	})
}

func TestRegisterLoadsModule(t *testing.T) {
	f := newFakeSysfs(t)

	// no bcache module: its sysfs directory, and so the register attribute, is gone
	require.NoError(t, os.RemoveAll(f.bcacheDir))

	require.NoError(t, f.b.Register(t.Context(), "/dev/sdb1"))

	assert.DirExists(t, f.bcacheDir)
	assert.Equal(t, "/dev/sdb1", f.lastRegisterCall(t))
}

func TestRegisterModuleUnavailable(t *testing.T) {
	f := newFakeSysfs(t)

	require.NoError(t, os.RemoveAll(f.bcacheDir))

	// a modprobe which never succeeds
	b := bcache.New(
		bcache.WithClassBlockDir(f.classBlock),
		bcache.WithBcacheDir(f.bcacheDir),
		bcache.WithRegisterPath(f.register),
		bcache.WithModprobePath("/bin/false"),
	)

	err := b.Register(t.Context(), "/dev/sdb1")

	require.ErrorContains(t, err, "failed to load the bcache kernel module")
}

func TestRegisterRegisteredWithoutModule(t *testing.T) {
	f := newFakeSysfs(t)

	// an already registered device implies the module is loaded, whatever sysfs says
	f.setRegistered(t, "/dev/sdb1", true)
	require.NoError(t, os.RemoveAll(f.bcacheDir))

	require.NoError(t, f.b.Register(t.Context(), "/dev/sdb1"))

	assert.NoDirExists(t, f.bcacheDir)
}
