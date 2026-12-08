// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package block

// EncryptionHardwareType describes the hardware (self-encrypting drive) encryption mode.
type EncryptionHardwareType int

// Encryption hardware types.
//
//structprotogen:gen_enum
const (
	EncryptionHardwareNone     EncryptionHardwareType = iota // none
	EncryptionHardwareOpal                                   // opal
	EncryptionHardwareOpalOnly                               // opal-only
)
