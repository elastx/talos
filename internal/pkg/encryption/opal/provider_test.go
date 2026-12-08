// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package opal_test

import (
	"context"
	"errors"
	"testing"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/internal/pkg/encryption/opal"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

type recordedRun struct {
	args  []string
	stdin []byte
}

func newTestProvider(opts opal.Options) (*opal.Provider, *[]recordedRun) {
	var runs []recordedRun

	provider := opal.NewProvider(luks.New(luks.AESXTSPlain64Cipher), opts).WithRunner(
		func(_ context.Context, args []string, stdin []byte) error {
			runs = append(runs, recordedRun{args: args, stdin: stdin})

			return nil
		},
	)

	return provider, &runs
}

func staticPIN(pin string) opal.AdminPINGetter {
	return func(context.Context) ([]byte, error) {
		return []byte(pin), nil
	}
}

func TestEncrypt(t *testing.T) {
	t.Parallel()

	key := encryption.NewKey(0, []byte("passphrase"))

	for _, test := range []struct {
		name          string
		opts          opal.Options
		expectedArgs  []string
		expectedStdin string
	}{
		{
			name: "opal-only",
			opts: opal.Options{
				Hardware: block.EncryptionHardwareOpalOnly,
				AdminPIN: staticPIN("admin"),
				// ignored for hw-only
				Cipher:      "xchacha12,aes-adiantum-plain64",
				KeySize:     256,
				PerfOptions: []string{"no_read_workqueue"},
			},
			expectedArgs: []string{
				"luksFormat", "--type", "luks2", "--batch-mode", "--key-file=-", "--keyfile-size=10",
				"--hw-opal-only",
				"--key-slot=0",
				"/dev/sda5",
			},
			expectedStdin: "passphraseadmin\n",
		},
		{
			name: "opal default cipher",
			opts: opal.Options{
				Hardware: block.EncryptionHardwareOpal,
				AdminPIN: staticPIN("admin"),
			},
			expectedArgs: []string{
				"luksFormat", "--type", "luks2", "--batch-mode", "--key-file=-", "--keyfile-size=10",
				"--hw-opal", "-c", "aes-xts-plain64",
				"--key-slot=0",
				"/dev/sda5",
			},
			expectedStdin: "passphraseadmin\n",
		},
		{
			name: "opal with options",
			opts: opal.Options{
				Hardware:    block.EncryptionHardwareOpal,
				AdminPIN:    staticPIN("0123abcd"),
				Cipher:      "xchacha20,aes-adiantum-plain64",
				KeySize:     256,
				BlockSize:   4096,
				PerfOptions: []string{"no_read_workqueue", "no_write_workqueue"},
			},
			expectedArgs: []string{
				"luksFormat", "--type", "luks2", "--batch-mode", "--key-file=-", "--keyfile-size=10",
				"--hw-opal", "-c", "xchacha20,aes-adiantum-plain64", "--key-size=256",
				"--perf-no_read_workqueue", "--perf-no_write_workqueue",
				"--sector-size=4096",
				"--key-slot=0",
				"/dev/sda5",
			},
			expectedStdin: "passphrase0123abcd\n",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			provider, runs := newTestProvider(test.opts)

			require.NoError(t, provider.Encrypt(t.Context(), "/dev/sda5", key))

			require.Len(t, *runs, 1)
			assert.Equal(t, test.expectedArgs, (*runs)[0].args)
			assert.Equal(t, test.expectedStdin, string((*runs)[0].stdin))
		})
	}
}

func TestEncryptErrors(t *testing.T) {
	t.Parallel()

	key := encryption.NewKey(0, []byte("passphrase"))

	for _, test := range []struct {
		name        string
		opts        opal.Options
		expectedErr string
	}{
		{
			name:        "no admin PIN source",
			opts:        opal.Options{Hardware: block.EncryptionHardwareOpal},
			expectedErr: "opal hardware encryption requires an Admin PIN source",
		},
		{
			name: "admin PIN error",
			opts: opal.Options{
				Hardware: block.EncryptionHardwareOpal,
				AdminPIN: func(context.Context) ([]byte, error) { return nil, errors.New("TPM is locked") },
			},
			expectedErr: "failed to get Opal Admin PIN: TPM is locked",
		},
		{
			name:        "empty admin PIN",
			opts:        opal.Options{Hardware: block.EncryptionHardwareOpal, AdminPIN: staticPIN("")},
			expectedErr: "opal Admin PIN is empty",
		},
		{
			name:        "admin PIN with newline",
			opts:        opal.Options{Hardware: block.EncryptionHardwareOpal, AdminPIN: staticPIN("ad\nmin")},
			expectedErr: "opal Admin PIN contains invalid characters",
		},
		{
			name:        "invalid cipher",
			opts:        opal.Options{Hardware: block.EncryptionHardwareOpal, AdminPIN: staticPIN("admin"), Cipher: "cipher_null"},
			expectedErr: "unknown cipher kind cipher_null",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			provider, runs := newTestProvider(test.opts)

			require.EqualError(t, provider.Encrypt(t.Context(), "/dev/sda5", key), test.expectedErr)
			assert.Empty(t, *runs)
		})
	}
}
