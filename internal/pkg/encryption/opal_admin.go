// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package encryption

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/siderolabs/talos/internal/pkg/encryption/helpers"
	"github.com/siderolabs/talos/internal/pkg/encryption/opal"
	"github.com/siderolabs/talos/internal/pkg/secureboot/tpm2"
)

// Opal Admin PIN derivation parameters.
//
// Changing any of these values changes the derived Admin PIN, which locks Talos out
// of the Opal Admin authority of already provisioned drives (recoverable only via PSID revert).
const (
	opalAdminPINLabel   = "talos-opal-admin"
	opalAdminPINContext = "v1"

	// opalAdminPINSecretSize is the number of derived secret bytes used for the Admin PIN.
	//
	// Opal drives commonly limit the PIN length to 32 bytes, the 24 bytes (192 bits) are base64-encoded
	// into exactly 32 printable characters (the PIN is passed to cryptsetup as a newline-terminated line).
	opalAdminPINSecretSize = 24
)

// OpalAdminPIN returns the Opal Admin PIN getter.
//
// The Admin PIN is derived from the TPM (bound to the signed UKI PCR policy), so it is the same
// across reboots and re-provisioning of the machine, and doesn't need to be stored.
// The same Admin PIN is used for all drives of the machine.
//
// The Admin PIN can be derived only before the UKI PCR is extended past the signed boot phase,
// i.e. while the volumes are being provisioned.
func OpalAdminPIN(tpmLocker helpers.TPMLockFunc) opal.AdminPINGetter {
	return opalAdminPIN(tpmLocker, tpm2.DeriveSecret)
}

func opalAdminPIN(tpmLocker helpers.TPMLockFunc, derive func(label, context []byte) ([]byte, error)) opal.AdminPINGetter {
	return func(ctx context.Context) ([]byte, error) {
		if tpmLocker == nil {
			return nil, errors.New("opal hardware encryption requires a TPM")
		}

		var secret []byte

		if err := tpmLocker(ctx, func() error {
			var err error

			secret, err = derive([]byte(opalAdminPINLabel), []byte(opalAdminPINContext))

			return err
		}); err != nil {
			return nil, err
		}

		if len(secret) < opalAdminPINSecretSize {
			return nil, errors.New("derived secret is too short")
		}

		return []byte(base64.RawStdEncoding.EncodeToString(secret[:opalAdminPINSecretSize])), nil
	}
}
