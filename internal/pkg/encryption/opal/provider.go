// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package opal implements LUKS2 encryption with TCG Opal 2 self-encrypting drives (SED).
//
// The Opal support is implemented by cryptsetup (--hw-opal and --hw-opal-only), this package
// wraps the go-blockdevice LUKS2 provider to format volumes with the Opal hardware encryption,
// and to open volumes which have an Opal segment in the LUKS2 header.
//
// The Opal locking range key is stored in the LUKS2 keyslots (together with the dm-crypt volume key
// for the --hw-opal mode), so the keyslots, tokens and key management work exactly the same way
// as for the software encryption.
//
// The drive-wide Opal Admin PIN is only required to set up (or reset) the Opal locking range
// when formatting the volume.
package opal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/siderolabs/go-blockdevice/v2/encryption"
	"github.com/siderolabs/go-blockdevice/v2/encryption/luks"
	"github.com/siderolabs/go-cmd/pkg/cmd"

	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

// AdminPINGetter returns the Opal Admin PIN for the drive.
//
// The Admin PIN is used to take ownership of the drive (if the drive is in the factory state),
// or to authenticate as the Opal Admin to set up the locking range.
type AdminPINGetter func(ctx context.Context) ([]byte, error)

// Options for the Opal-aware LUKS2 provider.
type Options struct {
	// AdminPIN returns the Opal Admin PIN.
	AdminPIN AdminPINGetter
	// Cipher used for the dm-crypt layer (for hybrid mode only).
	Cipher string
	// PerfOptions are the dm-crypt perf options (for hybrid mode only).
	PerfOptions []string
	// KeySize is the dm-crypt key size (for hybrid mode only).
	KeySize uint
	// BlockSize is the encryption sector size.
	BlockSize uint64
	// Hardware is the hardware encryption mode used when formatting volumes.
	Hardware block.EncryptionHardwareType
	// AllowDiscards passes discards through dm-crypt (for hybrid mode only).
	AllowDiscards bool
}

// Runner executes cryptsetup.
type Runner func(ctx context.Context, args []string, stdin []byte) error

// Provider is the LUKS2 encryption provider which supports Opal hardware encryption.
//
// All operations which are not Opal-specific are delegated to the go-blockdevice LUKS2 provider.
type Provider struct {
	*luks.LUKS

	run  Runner
	opts Options
}

// Check interfaces.
var _ encryption.Provider = (*Provider)(nil)

// NewProvider creates a new Opal-aware provider wrapping the LUKS2 provider.
func NewProvider(provider *luks.LUKS, opts Options) *Provider {
	return &Provider{
		LUKS: provider,
		opts: opts,
		run:  runCryptsetup,
	}
}

// WithRunner overrides the cryptsetup runner (for testing).
func (p *Provider) WithRunner(run Runner) *Provider {
	p.run = run

	return p
}

// Encrypt implements encryption.Provider.
//
// If the hardware encryption is enabled, the volume is formatted with the Opal segment.
func (p *Provider) Encrypt(ctx context.Context, deviceName string, key *encryption.Key) error {
	if p.opts.Hardware == block.EncryptionHardwareNone {
		return p.LUKS.Encrypt(ctx, deviceName, key)
	}

	if p.opts.AdminPIN == nil {
		return errors.New("opal hardware encryption requires an Admin PIN source")
	}

	adminPIN, err := p.opts.AdminPIN(ctx)
	if err != nil {
		return fmt.Errorf("failed to get Opal Admin PIN: %w", err)
	}

	args, stdin, err := p.formatArgs(deviceName, key, adminPIN)
	if err != nil {
		return err
	}

	if err = p.run(ctx, args, stdin); err != nil {
		return fmt.Errorf(
			"failed to format with Opal hardware encryption "+
				"(a drive owned with a different Opal Admin PIN has to be reset with a PSID revert): %w",
			err,
		)
	}

	return nil
}

// formatArgs builds the cryptsetup luksFormat arguments and the standard input.
//
// cryptsetup reads the passphrase first (exactly --keyfile-size bytes from the standard input),
// and then the Opal Admin PIN from the rest of the standard input (up to the newline).
func (p *Provider) formatArgs(deviceName string, key *encryption.Key, adminPIN []byte) ([]string, []byte, error) {
	if len(adminPIN) == 0 {
		return nil, nil, errors.New("opal Admin PIN is empty")
	}

	if bytes.ContainsAny(adminPIN, "\n\x00") {
		return nil, nil, errors.New("opal Admin PIN contains invalid characters")
	}

	args := []string{
		"luksFormat",
		"--type", "luks2",
		"--batch-mode",
		"--key-file=-",
		fmt.Sprintf("--keyfile-size=%d", len(key.Value)),
	}

	switch p.opts.Hardware {
	case block.EncryptionHardwareOpal:
		cipher, err := cipherString(p.opts.Cipher)
		if err != nil {
			return nil, nil, err
		}

		args = append(args, "--hw-opal", "-c", cipher)

		if p.opts.KeySize != 0 {
			args = append(args, fmt.Sprintf("--key-size=%d", p.opts.KeySize))
		}

		args = append(args, perfArgs(p.opts.PerfOptions)...)
	case block.EncryptionHardwareOpalOnly:
		// cipher, key size and perf options are not applicable to hardware-only encryption
		args = append(args, "--hw-opal-only")
	case block.EncryptionHardwareNone:
		fallthrough
	default:
		return nil, nil, fmt.Errorf("unsupported hardware encryption %s", p.opts.Hardware)
	}

	if p.opts.BlockSize != 0 {
		args = append(args, fmt.Sprintf("--sector-size=%d", p.opts.BlockSize))
	}

	args = append(args, keyslotArgs(key)...)
	args = append(args, deviceName)

	stdin := slices.Concat(key.Value, adminPIN, []byte("\n"))

	return args, stdin, nil
}

// Open implements encryption.Provider.
//
// Volumes with an Opal segment are opened by this provider (go-blockdevice rejects such headers),
// other volumes are opened by the go-blockdevice provider.
func (p *Provider) Open(ctx context.Context, deviceName, mappedName string, key *encryption.Key) (string, error) {
	header, err := ReadHeader(deviceName)
	if err != nil || !header.IsOpal() {
		return p.LUKS.Open(ctx, deviceName, mappedName, key)
	}

	if err = header.Validate(); err != nil {
		return "", fmt.Errorf("LUKS2 Opal header validation error: %w", err)
	}

	// write the validated header to RAM, and use it as a detached header,
	// so that the header can't be changed between the validation and the activation
	file, err := os.CreateTemp("", "luks-header-*")
	if err != nil {
		return "", fmt.Errorf("failed to create detached LUKS header file: %w", err)
	}

	defer os.Remove(file.Name()) //nolint:errcheck
	defer file.Close()           //nolint:errcheck

	if _, err = file.Write(header.Raw); err != nil {
		return "", fmt.Errorf("failed to write detached LUKS header: %w", err)
	}

	args := p.openArgs(deviceName, mappedName, file.Name(), key, header.Metadata.Segments["0"].Type)

	if err = p.run(ctx, args, key.Value); err != nil {
		return "", err
	}

	return filepath.Join("/dev/mapper", mappedName), nil
}

func (p *Provider) openArgs(deviceName, mappedName, headerPath string, key *encryption.Key, segmentType string) []string {
	args := []string{
		"luksOpen",
		deviceName,
		mappedName,
		fmt.Sprintf("--header=%s", headerPath),
		"--key-file=-",
		fmt.Sprintf("--keyfile-size=%d", len(key.Value)),
	}

	args = append(args, keyslotArgs(key)...)

	// dm-crypt activation options only apply when there is a dm-crypt layer
	if segmentType == SegmentTypeOpalCrypt {
		args = append(args, perfArgs(p.opts.PerfOptions)...)

		if p.opts.AllowDiscards {
			args = append(args, "--allow-discards")
		}
	}

	return args
}

// ReadKeyslots implements encryption.Provider.
func (p *Provider) ReadKeyslots(deviceName string) (*encryption.Keyslots, error) {
	header, err := ReadHeader(deviceName)
	if err != nil || !header.IsOpal() {
		return p.LUKS.ReadKeyslots(deviceName)
	}

	if err = header.Validate(); err != nil {
		return nil, fmt.Errorf("LUKS2 Opal header validation error: %w", err)
	}

	return header.Keyslots(), nil
}

// HardwareType returns the hardware encryption type of the formatted volume.
func HardwareType(deviceName string) (block.EncryptionHardwareType, error) {
	header, err := ReadHeader(deviceName)
	if err != nil {
		return block.EncryptionHardwareNone, err
	}

	segment, ok := header.Metadata.Segments["0"]
	if !ok {
		return block.EncryptionHardwareNone, errors.New("segment 0 not found")
	}

	switch segment.Type {
	case SegmentTypeOpal:
		return block.EncryptionHardwareOpalOnly, nil
	case SegmentTypeOpalCrypt:
		return block.EncryptionHardwareOpal, nil
	default:
		return block.EncryptionHardwareNone, nil
	}
}

func cipherString(cipher string) (string, error) {
	kind, err := luks.ParseCipherKind(cipher)
	if err != nil {
		return "", err
	}

	return kind.String()
}

func perfArgs(options []string) []string {
	res := make([]string, 0, len(options))

	for _, o := range options {
		res = append(res, fmt.Sprintf("--perf-%s", o))
	}

	return res
}

func keyslotArgs(key *encryption.Key) []string {
	if key.Slot != encryption.AnyKeyslot {
		return []string{fmt.Sprintf("--key-slot=%d", key.Slot)}
	}

	return nil
}

// runCryptsetup executes cryptsetup, mapping the exit codes the same way go-blockdevice does.
func runCryptsetup(ctx context.Context, args []string, stdin []byte) error {
	var opts []cmd.Option

	if stdin != nil {
		opts = append(opts, cmd.WithStandardInput(bytes.NewReader(stdin)))
	}

	_, err := cmd.RunWithOptions(ctx, "cryptsetup", args, opts...)
	if err == nil {
		return nil
	}

	if exitError, ok := errors.AsType[*cmd.ExitError](err); ok {
		switch exitError.ExitCode {
		case 1:
			if strings.Contains(string(exitError.Output), "No usable keyslot is available.") {
				return encryption.ErrEncryptionKeyRejected
			}
		case 2:
			return encryption.ErrEncryptionKeyRejected
		case 4:
			return encryption.ErrDeviceNotReady
		case 5:
			return encryption.ErrDeviceBusy
		}
	}

	return fmt.Errorf("failed to call cryptsetup: %w", err)
}
