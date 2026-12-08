// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package opal

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
)

// LUKS2 on-disk format constants.
//
// See https://gitlab.com/cryptsetup/LUKS2-docs.
const (
	luks2BinaryHeaderSize = 4096

	luks2MinHeaderSize = 16 * 1024
	luks2MaxHeaderSize = 4 * 1024 * 1024

	// the maximum keyslots area size supported by cryptsetup.
	luks2MaxKeyslotsSize = 128 * 1024 * 1024
)

var (
	luks2MagicPrimary   = []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}
	luks2MagicSecondary = []byte{'S', 'K', 'U', 'L', 0xba, 0xbe}
)

// Segment types used by cryptsetup for the Opal (hardware) encryption.
const (
	// SegmentTypeOpal is the hardware-only (--hw-opal-only) encryption segment.
	SegmentTypeOpal = "hw-opal"
	// SegmentTypeOpalCrypt is the dm-crypt over hardware (--hw-opal) encryption segment.
	SegmentTypeOpalCrypt = "hw-opal-crypt"
	// SegmentTypeCrypt is the software-only encryption segment.
	SegmentTypeCrypt = "crypt"
)

// opalRequirement is the LUKS2 mandatory requirement set by cryptsetup for the Opal segments.
const opalRequirement = "opal"

// validCiphers is the list of ciphers Talos uses for LUKS2 (both keyslots and dm-crypt segments).
var validCiphers = map[string]struct{}{
	luks.AESXTSPlain64CipherString: {},
	luks.XChaCha12String:           {},
	luks.XChaCha20String:           {},
}

// Header is the parsed LUKS2 header.
type Header struct {
	// Metadata is the JSON metadata of the header with the highest sequence ID.
	Metadata Metadata
	// Raw is the binary header area (both headers and keyslots area).
	Raw []byte
}

// Metadata is the LUKS2 JSON metadata.
type Metadata struct {
	Keyslots map[string]*encryption.Keyslot `json:"keyslots"`
	Segments map[string]*Segment            `json:"segments"`
	Config   Config                         `json:"config"`
}

// Segment is a LUKS2 segment, including the Opal fields.
type Segment struct {
	Type              string                `json:"type"`
	Encryption        string                `json:"encryption"`
	Flags             []string              `json:"flags,omitempty"`
	Offset            encryption.StringUint `json:"offset"`
	OpalSegmentNumber int                   `json:"opal_segment_number"`
	OpalKeySize       int                   `json:"opal_key_size"`
}

// Config is the LUKS2 config section.
type Config struct {
	JSONSize     encryption.StringUint `json:"json_size"`
	KeyslotsSize encryption.StringUint `json:"keyslots_size"`
	Requirements struct {
		Mandatory []string `json:"mandatory"`
	} `json:"requirements"`
}

// IsOpal returns true if the volume data segment is encrypted with the Opal hardware encryption.
func (h *Header) IsOpal() bool {
	segment, ok := h.Metadata.Segments["0"]
	if !ok {
		return false
	}

	return segment.Type == SegmentTypeOpal || segment.Type == SegmentTypeOpalCrypt
}

// Keyslots returns the keyslots of the header.
func (h *Header) Keyslots() *encryption.Keyslots {
	return &encryption.Keyslots{Keyslots: h.Metadata.Keyslots}
}

// ReadHeader reads and parses the LUKS2 header from the device.
func ReadHeader(deviceName string) (*Header, error) {
	f, err := os.Open(deviceName)
	if err != nil {
		return nil, err
	}

	defer f.Close() //nolint:errcheck

	return readHeader(f)
}

type binaryHeader struct {
	hdrSize uint64
	seqID   uint64
	version uint16
}

func parseBinaryHeader(buf []byte, magic []byte) (binaryHeader, error) {
	if !bytes.Equal(buf[:len(magic)], magic) {
		return binaryHeader{}, fmt.Errorf("invalid LUKS2 header magic: %q", buf[:len(magic)])
	}

	hdr := binaryHeader{
		version: binary.BigEndian.Uint16(buf[6:8]),
		hdrSize: binary.BigEndian.Uint64(buf[8:16]),
		seqID:   binary.BigEndian.Uint64(buf[16:24]),
	}

	if hdr.version != 2 {
		return binaryHeader{}, fmt.Errorf("unexpected LUKS header version: %d", hdr.version)
	}

	if hdr.hdrSize < luks2MinHeaderSize || hdr.hdrSize > luks2MaxHeaderSize || hdr.hdrSize&(hdr.hdrSize-1) != 0 {
		return binaryHeader{}, fmt.Errorf("unexpected LUKS2 header size: %d", hdr.hdrSize)
	}

	return hdr, nil
}

func readJSONArea(r io.ReaderAt, offset, hdrSize uint64) ([]byte, error) {
	buf := make([]byte, hdrSize-luks2BinaryHeaderSize)

	if _, err := r.ReadAt(buf, int64(offset+luks2BinaryHeaderSize)); err != nil {
		return nil, err
	}

	return bytes.Trim(bytes.TrimSpace(buf), "\x00"), nil
}

//nolint:gocyclo
func readHeader(r io.ReaderAt) (*Header, error) {
	buf := make([]byte, luks2BinaryHeaderSize)

	if _, err := r.ReadAt(buf, 0); err != nil {
		return nil, err
	}

	primary, err := parseBinaryHeader(buf, luks2MagicPrimary)
	if err != nil {
		return nil, err
	}

	if _, err = r.ReadAt(buf, int64(primary.hdrSize)); err != nil {
		return nil, err
	}

	secondary, err := parseBinaryHeader(buf, luks2MagicSecondary)
	if err != nil {
		return nil, fmt.Errorf("secondary header: %w", err)
	}

	if secondary.hdrSize != primary.hdrSize {
		return nil, fmt.Errorf("LUKS2 header size mismatch: %d != %d", primary.hdrSize, secondary.hdrSize)
	}

	primaryJSON, err := readJSONArea(r, 0, primary.hdrSize)
	if err != nil {
		return nil, err
	}

	secondaryJSON, err := readJSONArea(r, primary.hdrSize, primary.hdrSize)
	if err != nil {
		return nil, err
	}

	if primary.seqID == secondary.seqID && !bytes.Equal(primaryJSON, secondaryJSON) {
		return nil, errors.New("LUKS2 headers have the same seqid but different JSON areas")
	}

	selectedJSON := primaryJSON

	if primary.seqID < secondary.seqID {
		selectedJSON = secondaryJSON
	}

	var metadata Metadata

	if err = json.Unmarshal(selectedJSON, &metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal LUKS2 JSON area: %w", err)
	}

	keyslotsSize := uint64(metadata.Config.KeyslotsSize)
	if keyslotsSize == 0 || keyslotsSize > luks2MaxKeyslotsSize {
		return nil, fmt.Errorf("unexpected LUKS2 keyslots area size: %d", keyslotsSize)
	}

	raw := make([]byte, 2*primary.hdrSize+keyslotsSize)

	if _, err = r.ReadAt(raw, 0); err != nil {
		return nil, fmt.Errorf("failed to read LUKS2 header area: %w", err)
	}

	return &Header{
		Metadata: metadata,
		Raw:      raw,
	}, nil
}

// Validate the Opal LUKS2 header metadata.
//
// The validation mirrors the validation done by the go-blockdevice for the software
// encryption, so that the header can't be used to activate the volume with unexpected parameters.
//
//nolint:gocyclo
func (h *Header) Validate() error {
	metadata := h.Metadata

	if len(metadata.Keyslots) == 0 {
		return errors.New("no keyslots found")
	}

	for id, keyslot := range metadata.Keyslots {
		if keyslot.Type != "luks2" {
			return fmt.Errorf("keyslot %s has unexpected type %q", id, keyslot.Type)
		}

		if _, ok := validCiphers[keyslot.Area.Encryption]; !ok {
			return fmt.Errorf("keyslot %s has unexpected area encryption %q", id, keyslot.Area.Encryption)
		}

		switch keyslot.KDF.Type {
		case "argon2id", "argon2i":
		default:
			return fmt.Errorf("keyslot %s has unexpected KDF type %q", id, keyslot.KDF.Type)
		}
	}

	for _, requirement := range metadata.Config.Requirements.Mandatory {
		if requirement != opalRequirement {
			return fmt.Errorf("unexpected LUKS2 mandatory requirement %q", requirement)
		}
	}

	if len(metadata.Segments) != 1 {
		return fmt.Errorf("expected 1 segment, got %d", len(metadata.Segments))
	}

	segment, ok := metadata.Segments["0"]
	if !ok {
		return errors.New("segment 0 not found")
	}

	if segment.Offset == 0 {
		return errors.New("unexpected zero data offset")
	}

	if uint64(segment.Offset) < uint64(len(h.Raw)) {
		return fmt.Errorf("data offset %d overlaps with the header area", segment.Offset)
	}

	switch segment.Type {
	case SegmentTypeOpal:
	case SegmentTypeOpalCrypt:
		if _, ok := validCiphers[segment.Encryption]; !ok {
			return fmt.Errorf("segment 0 has unexpected encryption %q", segment.Encryption)
		}
	default:
		return fmt.Errorf("segment 0 has unexpected type %q", segment.Type)
	}

	if len(segment.Flags) > 0 {
		return fmt.Errorf("segment 0 has unexpected flags: %v", segment.Flags)
	}

	if segment.OpalSegmentNumber < 1 {
		return fmt.Errorf("segment 0 has unexpected Opal locking range %d", segment.OpalSegmentNumber)
	}

	return nil
}
