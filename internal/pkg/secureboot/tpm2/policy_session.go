// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package tpm2

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/siderolabs/talos/pkg/machinery/constants"
)

// signedPCRPolicySession starts a policy session (salted with the SRK) and satisfies
// the PolicyAuthorize policy for the signed UKI PCR policy.
//
// The PolicyAuthorize policy is satisfied only if the current value of the UKI PCR
// matches a PCR policy signed by the UKI PCR signing key (i.e. the system is booted
// with a properly signed UKI, and is in the expected boot phase).
//
// On success, the caller must close the returned session using the returned function.
//
//nolint:gocyclo
func signedPCRPolicySession(t transport.TPM, srkHandle tpm2.TPMHandle, srkPub *tpm2.TPMTPublic) (tpm2.Session, func() error, error) {
	h, err := tpm2.TPMAlgSHA256.Hash()
	if err != nil {
		return nil, nil, err
	}

	policySess, policyCloseFunc, err := tpm2.PolicySession(
		t,
		tpm2.TPMAlgSHA256,
		h.Size(),
		tpm2.Salted(srkHandle, *srkPub),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create policy session: %w", err)
	}

	if err = authorizeSignedPCRPolicy(t, policySess.Handle()); err != nil {
		policyCloseFunc() //nolint:errcheck

		return nil, nil, err
	}

	return policySess, policyCloseFunc, nil
}

//nolint:gocyclo
func authorizeSignedPCRPolicy(t transport.TPM, policySessHandle tpm2.TPMHandle) (err error) {
	pubKey, err := ParsePCRSigningPubKey(constants.PCRPublicKey)
	if err != nil {
		return err
	}

	loadExternal := tpm2.LoadExternal{
		Hierarchy: tpm2.TPMRHOwner,
		InPublic:  tpm2.New2B(RSAPubKeyTemplate(pubKey.N.BitLen(), pubKey.E, pubKey.N.Bytes())),
	}

	loadExternalResponse, err := loadExternal.Execute(t)
	if err != nil {
		return fmt.Errorf("failed to load external key: %w", err)
	}

	defer func() {
		flush := tpm2.FlushContext{
			FlushHandle: loadExternalResponse.ObjectHandle,
		}

		_, flushErr := flush.Execute(t)
		if flushErr != nil && err == nil {
			err = flushErr
		}
	}()

	pcrSelector, err := CreateSelector([]int{constants.UKIPCR})
	if err != nil {
		return err
	}

	policyDigest, err := PolicyPCRDigest(t, policySessHandle, tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: pcrSelector,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("failed to retrieve policy digest: %w", err)
	}

	sigJSON, err := ParsePCRSignature()
	if err != nil {
		return err
	}

	pubKeyFingerprint := sha256.Sum256(x509.MarshalPKCS1PublicKey(pubKey))

	var signature string

	// TODO: maybe we should use the highest supported algorithm of the TPM
	// fallback to the next one if the signature is not found
	for _, bank := range sigJSON.SHA256 {
		digest, decodeErr := hex.DecodeString(bank.Pol)
		if decodeErr != nil {
			return decodeErr
		}

		if bytes.Equal(digest, policyDigest.Buffer) {
			signature = bank.Sig

			if hex.EncodeToString(pubKeyFingerprint[:]) != bank.PKFP {
				return errors.New("certificate fingerprint does not match")
			}

			break
		}
	}

	if signature == "" {
		return errors.New("no signatures matching PCR SHA256 digest found in signature JSON")
	}

	signatureDecoded, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return err
	}

	// Verify will only verify the RSA part of the RSA+SHA256 signature,
	// hence we need to do the SHA256 part ourselves
	policyDigestHash := sha256.Sum256(policyDigest.Buffer)

	verifySignature := tpm2.VerifySignature{
		KeyHandle: loadExternalResponse.ObjectHandle,
		Digest: tpm2.TPM2BDigest{
			Buffer: policyDigestHash[:],
		},
		Signature: tpm2.TPMTSignature{
			SigAlg: tpm2.TPMAlgRSASSA,
			Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSASSA, &tpm2.TPMSSignatureRSA{
				Hash: tpm2.TPMAlgSHA256,
				Sig: tpm2.TPM2BPublicKeyRSA{
					Buffer: signatureDecoded,
				},
			}),
		},
	}

	verifySignatureResponse, err := verifySignature.Execute(t)
	if err != nil {
		return fmt.Errorf("failed to verify signature: %w", err)
	}

	policyAuthorize := tpm2.PolicyAuthorize{
		PolicySession:  policySessHandle,
		ApprovedPolicy: *policyDigest,
		KeySign:        loadExternalResponse.Name,
		CheckTicket:    verifySignatureResponse.Validation,
	}

	if _, err = policyAuthorize.Execute(t); err != nil {
		return fmt.Errorf("failed to execute policy authorize: %w", err)
	}

	return nil
}
