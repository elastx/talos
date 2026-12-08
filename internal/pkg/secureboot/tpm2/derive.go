// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tpm2

import (
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/siderolabs/talos/internal/pkg/tpm"
	"github.com/siderolabs/talos/pkg/machinery/constants"
)

// DeriveSecret deterministically derives a 32-byte secret from the TPM.
//
// The secret is an HMAC-SHA256 of the context computed by a TPM primary key under the owner hierarchy.
// As primary keys are derived from the TPM owner seed and the key template, the same secret is
// derived on every call (until the TPM owner hierarchy is cleared), so it doesn't need to be stored anywhere.
//
// The primary key template carries the signed UKI PCR policy (PolicyAuthorize with the UKI PCR signing key)
// as the auth policy, so the secret can only be derived while the system is booted with a properly
// signed UKI, and before the UKI PCR is extended past the signed boot phase (i.e. during volume provisioning).
//
// The label is mixed into the primary key template, so different labels produce independent keys.
func DeriveSecret(label, context []byte) ([]byte, error) {
	if len(label) == 0 || len(label) > 32 {
		return nil, errors.New("label must be 1-32 bytes long")
	}

	t, err := tpm.Open()
	if err != nil {
		return nil, err
	}

	defer t.Close() //nolint:errcheck

	// fail early if the UKI PCR bank is not present or filled with all zeroes or 0xff
	if err = validatePCRBanks(t, []int{constants.UKIPCR}); err != nil {
		return nil, err
	}

	policyDigest, err := CalculateSealingPolicyDigest(t, SealingPolicyDigestInfo{
		PublicKey: constants.PCRPublicKey,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to calculate policy digest: %w", err)
	}

	return deriveSecret(t, label, context, policyDigest, signedPCRPolicySession)
}

// policySessionFunc starts a policy session (salted with the SRK) satisfying the key auth policy.
type policySessionFunc func(t transport.TPM, srkHandle tpm2.TPMHandle, srkPub *tpm2.TPMTPublic) (tpm2.Session, func() error, error)

//nolint:gocyclo
func deriveSecret(t transport.TPM, label, context, policyDigest []byte, policySession policySessionFunc) (secret []byte, err error) {
	// SRK is used to salt the sessions
	srk := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}

	srkResponse, err := srk.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("failed to create SRK: %w", err)
	}

	defer flushContext(t, srkResponse.ObjectHandle, &err)

	srkPub, err := srkResponse.OutPublic.Contents()
	if err != nil {
		return nil, err
	}

	hmacKey := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(HMACKeyTemplate(label, policyDigest)),
	}

	hmacKeyResponse, err := hmacKey.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("failed to create HMAC primary key: %w", err)
	}

	defer flushContext(t, hmacKeyResponse.ObjectHandle, &err)

	policySess, policyCloseFunc, err := policySession(t, srkResponse.ObjectHandle, srkPub)
	if err != nil {
		return nil, err
	}

	defer policyCloseFunc() //nolint:errcheck

	h, err := tpm2.TPMAlgSHA256.Hash()
	if err != nil {
		return nil, err
	}

	hmacCmd := tpm2.Hmac{
		Handle: tpm2.AuthHandle{
			Handle: hmacKeyResponse.ObjectHandle,
			Name:   hmacKeyResponse.Name,
			Auth:   policySess,
		},
		Buffer: tpm2.TPM2BMaxBuffer{
			Buffer: context,
		},
		HashAlg: tpm2.TPMAlgSHA256,
	}

	// encrypt the response, so that the secret is not sent in clear over the bus
	hmacResponse, err := hmacCmd.Execute(t, tpm2.HMAC(
		tpm2.TPMAlgSHA256,
		h.Size(),
		tpm2.Salted(srkResponse.ObjectHandle, *srkPub),
		tpm2.AESEncryption(128, tpm2.EncryptOut),
	))
	if err != nil {
		return nil, fmt.Errorf("failed to compute HMAC: %w", err)
	}

	return hmacResponse.OutHMAC.Buffer, nil
}

// HMACKeyTemplate returns the template of the HMAC primary key used to derive secrets.
//
// The key can only be used with a policy session satisfying the authPolicy.
func HMACKeyTemplate(label, authPolicy []byte) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        false, // require the policy session
			NoDA:                true,
			SignEncrypt:         true,
		},
		AuthPolicy: tpm2.TPM2BDigest{
			Buffer: authPolicy,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{
				Scheme: tpm2.TPMAlgHMAC,
				Details: tpm2.NewTPMUSchemeKeyedHash(tpm2.TPMAlgHMAC, &tpm2.TPMSSchemeHMAC{
					HashAlg: tpm2.TPMAlgSHA256,
				}),
			},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{
			Buffer: label,
		}),
	}
}

func flushContext(t transport.TPM, handle tpm2.TPMHandle, err *error) {
	flush := tpm2.FlushContext{
		FlushHandle: handle,
	}

	if _, flushErr := flush.Execute(t); flushErr != nil && *err == nil {
		*err = flushErr
	}
}
