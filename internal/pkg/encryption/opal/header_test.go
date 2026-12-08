// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package opal //nolint:testpackage // tests the unexported reader

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

const (
	testHdrSize      = 16 * 1024
	testKeyslotsSize = 32 * 1024
	testDataOffset   = 1024 * 1024
)

func testMetadata(segment map[string]any) map[string]any {
	return map[string]any{
		"keyslots": map[string]any{
			"0": map[string]any{
				"type":     "luks2",
				"key_size": 32,
				"area": map[string]any{
					"type":       "raw",
					"offset":     "32768",
					"size":       "258048",
					"encryption": "aes-xts-plain64",
					"key_size":   64,
				},
				"kdf": map[string]any{
					"type": "argon2id",
				},
			},
		},
		"tokens":   map[string]any{},
		"segments": map[string]any{"0": segment},
		"digests":  map[string]any{},
		"config": map[string]any{
			"json_size":     "12288",
			"keyslots_size": "32768",
			"requirements": map[string]any{
				"mandatory": []string{"opal"},
			},
		},
	}
}

func opalSegment() map[string]any {
	return map[string]any{
		"type":                "hw-opal",
		"offset":              "1048576",
		"size":                "1048576",
		"opal_segment_number": 1,
		"opal_key_size":       32,
		"opal_segment_size":   "1048576",
	}
}

func opalCryptSegment() map[string]any {
	segment := opalSegment()
	segment["type"] = "hw-opal-crypt"
	segment["encryption"] = "aes-xts-plain64"
	segment["iv_tweak"] = "0"
	segment["sector_size"] = 512

	return segment
}

func writeBinaryHeader(buf []byte, magic []byte, seqID uint64, offset uint64) {
	copy(buf[offset:], magic)
	binary.BigEndian.PutUint16(buf[offset+6:], 2)
	binary.BigEndian.PutUint64(buf[offset+8:], testHdrSize)
	binary.BigEndian.PutUint64(buf[offset+16:], seqID)
}

func buildHeader(t *testing.T, primary, secondary map[string]any, primarySeqID, secondarySeqID uint64) []byte {
	t.Helper()

	buf := make([]byte, testDataOffset)

	writeBinaryHeader(buf, luks2MagicPrimary, primarySeqID, 0)
	writeBinaryHeader(buf, luks2MagicSecondary, secondarySeqID, testHdrSize)

	primaryJSON, err := json.Marshal(primary)
	require.NoError(t, err)

	secondaryJSON, err := json.Marshal(secondary)
	require.NoError(t, err)

	copy(buf[luks2BinaryHeaderSize:], primaryJSON)
	copy(buf[testHdrSize+luks2BinaryHeaderSize:], secondaryJSON)

	return buf
}

func TestReadHeader(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name        string
		segment     map[string]any
		mutate      func(map[string]any)
		expectOpal  bool
		expectError string
	}{
		{
			name:       "hw-opal",
			segment:    opalSegment(),
			expectOpal: true,
		},
		{
			name:       "hw-opal-crypt",
			segment:    opalCryptSegment(),
			expectOpal: true,
		},
		{
			name: "crypt",
			segment: map[string]any{
				"type":       "crypt",
				"offset":     "1048576",
				"size":       "dynamic",
				"encryption": "aes-xts-plain64",
			},
			expectOpal:  false,
			expectError: `segment 0 has unexpected type "crypt"`,
		},
		{
			name:    "invalid cipher",
			segment: opalCryptSegment(),
			mutate: func(m map[string]any) {
				m["segments"].(map[string]any)["0"].(map[string]any)["encryption"] = "cipher_null-ecb" //nolint:forcetypeassert
			},
			expectOpal:  true,
			expectError: `segment 0 has unexpected encryption "cipher_null-ecb"`,
		},
		{
			name:    "invalid keyslot kdf",
			segment: opalSegment(),
			mutate: func(m map[string]any) {
				m["keyslots"].(map[string]any)["0"].(map[string]any)["kdf"] = map[string]any{"type": "pbkdf2"} //nolint:forcetypeassert
			},
			expectOpal:  true,
			expectError: `keyslot 0 has unexpected KDF type "pbkdf2"`,
		},
		{
			name:    "unexpected requirement",
			segment: opalSegment(),
			mutate: func(m map[string]any) {
				m["config"].(map[string]any)["requirements"] = map[string]any{"mandatory": []string{"opal", "online-reencrypt-v2"}} //nolint:forcetypeassert
			},
			expectOpal:  true,
			expectError: `unexpected LUKS2 mandatory requirement "online-reencrypt-v2"`,
		},
		{
			name:    "segment flags",
			segment: opalSegment(),
			mutate: func(m map[string]any) {
				m["segments"].(map[string]any)["0"].(map[string]any)["flags"] = []string{"backup-final"} //nolint:forcetypeassert
			},
			expectOpal:  true,
			expectError: "segment 0 has unexpected flags: [backup-final]",
		},
		{
			name:    "data offset overlaps header",
			segment: opalSegment(),
			mutate: func(m map[string]any) {
				m["segments"].(map[string]any)["0"].(map[string]any)["offset"] = "4096" //nolint:forcetypeassert
			},
			expectOpal:  true,
			expectError: "data offset 4096 overlaps with the header area",
		},
		{
			name:    "no opal locking range",
			segment: opalSegment(),
			mutate: func(m map[string]any) {
				m["segments"].(map[string]any)["0"].(map[string]any)["opal_segment_number"] = 0 //nolint:forcetypeassert
			},
			expectOpal:  true,
			expectError: "segment 0 has unexpected Opal locking range 0",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			metadata := testMetadata(test.segment)

			if test.mutate != nil {
				test.mutate(metadata)
			}

			header, err := readHeader(bytes.NewReader(buildHeader(t, metadata, metadata, 1, 1)))
			require.NoError(t, err)

			assert.Equal(t, test.expectOpal, header.IsOpal())
			assert.Len(t, header.Raw, 2*testHdrSize+testKeyslotsSize)

			err = header.Validate()

			if test.expectError != "" {
				assert.EqualError(t, err, test.expectError)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestReadHeaderSeqID(t *testing.T) {
	t.Parallel()

	older := testMetadata(opalSegment())
	newer := testMetadata(opalCryptSegment())

	// secondary header is newer
	header, err := readHeader(bytes.NewReader(buildHeader(t, older, newer, 1, 2)))
	require.NoError(t, err)

	assert.Equal(t, SegmentTypeOpalCrypt, header.Metadata.Segments["0"].Type)

	// primary header is newer
	header, err = readHeader(bytes.NewReader(buildHeader(t, newer, older, 3, 2)))
	require.NoError(t, err)

	assert.Equal(t, SegmentTypeOpalCrypt, header.Metadata.Segments["0"].Type)

	// same seqid, different JSON
	_, err = readHeader(bytes.NewReader(buildHeader(t, older, newer, 1, 1)))
	require.EqualError(t, err, "LUKS2 headers have the same seqid but different JSON areas")
}

func TestReadHeaderInvalid(t *testing.T) {
	t.Parallel()

	metadata := testMetadata(opalSegment())

	t.Run("not LUKS", func(t *testing.T) {
		t.Parallel()

		_, err := readHeader(bytes.NewReader(make([]byte, testDataOffset)))
		require.ErrorContains(t, err, "invalid LUKS2 header magic")
	})

	t.Run("LUKS1", func(t *testing.T) {
		t.Parallel()

		buf := buildHeader(t, metadata, metadata, 1, 1)
		binary.BigEndian.PutUint16(buf[6:], 1)

		_, err := readHeader(bytes.NewReader(buf))
		require.EqualError(t, err, "unexpected LUKS header version: 1")
	})

	t.Run("bad header size", func(t *testing.T) {
		t.Parallel()

		buf := buildHeader(t, metadata, metadata, 1, 1)
		binary.BigEndian.PutUint64(buf[8:], 12345)

		_, err := readHeader(bytes.NewReader(buf))
		require.EqualError(t, err, "unexpected LUKS2 header size: 12345")
	})

	t.Run("missing secondary header", func(t *testing.T) {
		t.Parallel()

		buf := buildHeader(t, metadata, metadata, 1, 1)
		copy(buf[testHdrSize:], make([]byte, 6))

		_, err := readHeader(bytes.NewReader(buf))
		require.ErrorContains(t, err, "secondary header: invalid LUKS2 header magic")
	})
}

func TestProviderOpen(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name         string
		segment      map[string]any
		expectedArgs []string
		expectedHW   block.EncryptionHardwareType
	}{
		{
			name:       "hw-opal",
			segment:    opalSegment(),
			expectedHW: block.EncryptionHardwareOpalOnly,
		},
		{
			name:         "hw-opal-crypt",
			segment:      opalCryptSegment(),
			expectedArgs: []string{"--perf-no_read_workqueue", "--allow-discards"},
			expectedHW:   block.EncryptionHardwareOpal,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			metadata := testMetadata(test.segment)
			raw := buildHeader(t, metadata, metadata, 1, 1)

			devicePath := filepath.Join(t.TempDir(), "disk.img")
			require.NoError(t, os.WriteFile(devicePath, raw, 0o600))

			var (
				args          []string
				stdin         []byte
				headerContent []byte
			)

			provider := NewProvider(luks.New(luks.AESXTSPlain64Cipher), Options{
				PerfOptions:   []string{"no_read_workqueue"},
				AllowDiscards: true,
			}).WithRunner(func(_ context.Context, a []string, s []byte) error {
				args = a
				stdin = s

				// the detached header is removed after the activation, so capture it here
				for _, arg := range a {
					if path, ok := strings.CutPrefix(arg, "--header="); ok {
						var err error

						headerContent, err = os.ReadFile(path)
						require.NoError(t, err)
					}
				}

				return nil
			})

			mappedPath, err := provider.Open(t.Context(), devicePath, "luks2-EPHEMERAL", encryption.NewKey(1, []byte("passphrase")))
			require.NoError(t, err)

			assert.Equal(t, "/dev/mapper/luks2-EPHEMERAL", mappedPath)

			require.GreaterOrEqual(t, len(args), 6)
			assert.Equal(t, []string{"luksOpen", devicePath, "luks2-EPHEMERAL"}, args[:3])
			assert.Equal(t, append([]string{"--key-file=-", "--keyfile-size=10", "--key-slot=1"}, test.expectedArgs...), args[4:])
			assert.Equal(t, "passphrase", string(stdin))
			assert.Equal(t, raw[:2*testHdrSize+testKeyslotsSize], headerContent)

			keyslots, err := provider.ReadKeyslots(devicePath)
			require.NoError(t, err)
			assert.Contains(t, keyslots.Keyslots, "0")

			hw, err := HardwareType(devicePath)
			require.NoError(t, err)
			assert.Equal(t, test.expectedHW, hw)
		})
	}
}
