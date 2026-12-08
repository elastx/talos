// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package block_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/siderolabs/talos/pkg/machinery/config/types/block"
	blockres "github.com/siderolabs/talos/pkg/machinery/resources/block"
)

func TestEncryptionSpecAllowDiscards(t *testing.T) {
	t.Parallel()

	// defaults to false when unset
	assert.False(t, block.EncryptionSpec{}.AllowDiscards())

	assert.True(t, block.EncryptionSpec{EncryptionAllowDiscards: new(true)}.AllowDiscards())
	assert.False(t, block.EncryptionSpec{EncryptionAllowDiscards: new(false)}.AllowDiscards())
}

func TestEncryptionSpecHardwareValidate(t *testing.T) {
	t.Parallel()

	keys := []block.EncryptionKey{
		{
			KeySlot: 0,
			KeyTPM:  &block.EncryptionKeyTPM{},
		},
	}

	for _, test := range []struct {
		name             string
		spec             block.EncryptionSpec
		expectedWarnings []string
		expectedErr      string
	}{
		{
			name: "opal",
			spec: block.EncryptionSpec{
				EncryptionProvider: blockres.EncryptionProviderLUKS2,
				EncryptionKeys:     keys,
				EncryptionHardware: blockres.EncryptionHardwareOpal,
				EncryptionCipher:   "aes-xts-plain64",
			},
		},
		{
			name: "opal-only",
			spec: block.EncryptionSpec{
				EncryptionProvider: blockres.EncryptionProviderLUKS2,
				EncryptionKeys:     keys,
				EncryptionHardware: blockres.EncryptionHardwareOpalOnly,
			},
		},
		{
			name: "opal-only with cipher",
			spec: block.EncryptionSpec{
				EncryptionProvider: blockres.EncryptionProviderLUKS2,
				EncryptionKeys:     keys,
				EncryptionHardware: blockres.EncryptionHardwareOpalOnly,
				EncryptionCipher:   "aes-xts-plain64",
			},
			expectedWarnings: []string{"cipher, keySize and options are ignored with opal-only hardware encryption"},
		},
		{
			name: "invalid",
			spec: block.EncryptionSpec{
				EncryptionProvider: blockres.EncryptionProviderLUKS2,
				EncryptionKeys:     keys,
				EncryptionHardware: blockres.EncryptionHardwareType(42),
			},
			expectedErr: "unsupported hardware encryption: EncryptionHardwareType(42)",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			warnings, err := test.spec.Validate()

			assert.Equal(t, test.expectedWarnings, warnings)

			if test.expectedErr != "" {
				assert.EqualError(t, err, test.expectedErr)
			} else {
				assert.NoError(t, err)
			}

			assert.Equal(t, test.spec.EncryptionHardware, test.spec.Hardware())
		})
	}
}

func TestEncryptionSpecHardwareUnmarshal(t *testing.T) {
	t.Parallel()

	var spec block.EncryptionSpec

	require.NoError(t, yaml.Unmarshal([]byte(`provider: luks2
hardware: opal-only
keys:
  - slot: 0
    tpm: {}
`), &spec))

	assert.Equal(t, blockres.EncryptionHardwareOpalOnly, spec.Hardware())

	require.Error(t, yaml.Unmarshal([]byte(`provider: luks2
hardware: opal-everything
`), &spec))
}
