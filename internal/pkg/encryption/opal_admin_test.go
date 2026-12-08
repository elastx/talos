// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package encryption //nolint:testpackage // tests the unexported derivation hook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fakeDerive(label, context []byte) ([]byte, error) {
	sum := sha256.Sum256(append(append([]byte{}, label...), context...))

	return sum[:], nil
}

func noopLocker(_ context.Context, fn func() error) error {
	return fn()
}

func TestOpalAdminPIN(t *testing.T) {
	t.Parallel()

	var derivedLabel, derivedContext []byte

	getter := opalAdminPIN(noopLocker, func(label, context []byte) ([]byte, error) {
		derivedLabel, derivedContext = label, context

		return fakeDerive(label, context)
	})

	pin, err := getter(t.Context())
	require.NoError(t, err)

	assert.Equal(t, "talos-opal-admin", string(derivedLabel))
	assert.Equal(t, "v1", string(derivedContext))

	// Opal drives commonly limit the PIN to 32 bytes, and cryptsetup reads it as a line
	assert.Len(t, pin, 32)
	assert.False(t, bytes.ContainsAny(pin, "\n\x00"))

	// deterministic
	pin2, err := getter(t.Context())
	require.NoError(t, err)
	assert.Equal(t, pin, pin2)
}

func TestOpalAdminPINNoTPM(t *testing.T) {
	t.Parallel()

	_, err := opalAdminPIN(nil, fakeDerive)(t.Context())
	require.EqualError(t, err, "opal hardware encryption requires a TPM")
}
