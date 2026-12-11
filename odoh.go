package rdns

import (
	"encoding/binary"
	"errors"
	"fmt"

	odoh "github.com/cloudflare/odoh-go"
)

// The odoh package doesn't handle all invalid data. Anything that was received from
// another system should be passed to the functions here instead.

// Returns the first supported config in a list as defined in RFC 9230 5. The function in
// the odoh package can end up in an infinite loop.
func parseODoHConfigs(b []byte) (*odoh.ObliviousDoHConfig, error) {
	errInvalid := errors.New("invalid ODoH config")
	if len(b) < 2 {
		return nil, errInvalid
	}
	length := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if length > len(b) {
		return nil, errInvalid
	}
	b = b[:length]
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errInvalid
		}
		n := 4 + int(binary.BigEndian.Uint16(b[2:])) // version, length, contents
		if n > len(b) {
			return nil, errInvalid
		}
		if config, err := odoh.UnmarshalObliviousDoHConfig(b[:n]); err == nil {
			return &config, nil
		}
		b = b[n:]
	}
	return nil, errors.New("no supported ODoH config")
}

func unmarshalODoHMessage(b []byte) (msg odoh.ObliviousDNSMessage, err error) {
	defer recoverODoH(&err)
	return odoh.UnmarshalDNSMessage(b)
}

func decryptODoHQuery(key odoh.ObliviousDoHKeyPair, msg odoh.ObliviousDNSMessage) (q *odoh.ObliviousDNSQuery, c odoh.ResponseContext, err error) {
	defer recoverODoH(&err)
	return key.DecryptQuery(msg)
}

func decryptODoHResponse(c odoh.QueryContext, msg odoh.ObliviousDNSMessage) (b []byte, err error) {
	defer recoverODoH(&err)
	return c.OpenAnswer(msg)
}

// Turns a panic in the odoh package into an error.
func recoverODoH(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("invalid ODoH message: %v", r)
	}
}
