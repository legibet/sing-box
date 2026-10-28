// Package simpletls implements a lightweight proxy protocol over TLS.
//
// The wire format is intentionally minimal: a single TCP+TLS connection
// carries one logical proxy stream at a time, but the connection may be
// reused for subsequent streams (see outbound.go). Every stream starts with
// a header frame whose data is [auth?][SocksAddr] — the 32-byte auth token
// is present on the first stream of a connection and omitted afterwards.
// The header travels through the same frame format as payload data, so it
// picks up the per-stream random padding (first paddedFrames frames per
// direction; the same approach naive takes with its kFirstPaddings).
package simpletls

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

// streamEnd is returned by readFrame for a terminal frame, after which the
// conn stays aligned. err is what the stream reader sees: io.EOF for EOS,
// the remote reason for Err.
type streamEnd struct {
	err error
}

func (e *streamEnd) Error() string { return e.err.Error() }
func (e *streamEnd) Unwrap() error { return e.err }

// idleTimeout is returned by readFrame when a read deadline fires before any
// byte of a frame arrived, so reading can resume after the deadline moves.
type idleTimeout struct {
	err error
}

func (e *idleTimeout) Error() string { return e.err.Error() }
func (e *idleTimeout) Unwrap() error { return e.err }

// errAborted is what the reader sees for an Err frame without a reason.
var errAborted = E.Cause(net.ErrClosed, "simpletls: stream aborted by peer")

// Wire-format constants.
//
//	authSize       sha256 of password, sent once per TCP+TLS connection.
//	frameHeader    [2B data length][2B padding length].
//	maxFrameData   inclusive upper bound on data per frame; the next two
//	               values are reserved as control markers (frameErr, frameEOS).
//	frameErr       stream failed or was aborted; padding-length field
//	               carries the byte length of the utf-8 reason text that
//	               immediately follows the header, zero for an abort.
//	frameEOS       clean end-of-stream; padding-length field must be zero.
//	paddedFrames   first N frames per direction per stream are padded; matches
//	               naive's kFirstPaddings, chosen to cover common initial
//	               handshake bursts. After N frames padding stops for the
//	               remaining lifetime of the stream.
//
// Each direction of a stream ends with exactly one terminal frame, EOS or
// Err, sent by either side. Once both are through, the next frame on the
// conn is the next stream's header.
const (
	authSize     = sha256.Size
	frameHeader  = 4
	maxFrameData = 0xFFFD
	frameErr     = 0xFFFE
	frameEOS     = 0xFFFF
	paddedFrames = 8
)

func passwordKey(password string) [authSize]byte {
	return sha256.Sum256([]byte(password))
}

// padding is the per-direction state for the padding scheme. The zero value
// represents a fresh stream: the next paddedFrames calls to next return a
// random padding length in [0, 255], after which padding is disabled.
type padding struct {
	frames uint8
}

func (p *padding) next() int {
	if p.frames >= paddedFrames {
		return 0
	}
	p.frames++
	var b [1]byte
	_, _ = rand.Read(b[:])
	return int(b[0])
}

// data must be at most maxFrameData bytes; callers split larger payloads.
func writeFrame(w io.Writer, p *padding, data []byte) error {
	padLen := p.next()
	frame := buf.NewSize(frameHeader + len(data) + padLen)
	defer frame.Release()
	binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(data)))
	binary.BigEndian.PutUint16(frame.Extend(2), uint16(padLen))
	common.Must1(frame.Write(data))
	common.Must(frame.WriteZeroN(padLen))
	_, err := w.Write(frame.Bytes())
	return err
}

func writeEOS(w io.Writer) error {
	var hdr [frameHeader]byte
	binary.BigEndian.PutUint16(hdr[0:2], frameEOS)
	_, err := w.Write(hdr[:])
	return err
}

// writeErr sends a failure marker carrying msg as the reason text; an empty
// msg marks an abort. msg is truncated to maxFrameData bytes to fit the
// uint16 length field.
func writeErr(w io.Writer, msg string) error {
	body := []byte(msg)
	if len(body) > maxFrameData {
		body = body[:maxFrameData]
	}
	frame := buf.NewSize(frameHeader + len(body))
	defer frame.Release()
	binary.BigEndian.PutUint16(frame.Extend(2), uint16(frameErr))
	binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(body)))
	common.Must1(frame.Write(body))
	_, err := w.Write(frame.Bytes())
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [frameHeader]byte
	if n, err := io.ReadFull(r, hdr[:]); err != nil {
		if n == 0 && E.IsTimeout(err) {
			return nil, &idleTimeout{err}
		}
		return nil, err
	}
	dataLen := binary.BigEndian.Uint16(hdr[0:2])
	padLen := binary.BigEndian.Uint16(hdr[2:4])
	if dataLen == frameEOS {
		// Disallow padding on EOS so a peer cannot leave bytes in the
		// stream that the next ReadAddrPort would mis-parse.
		if padLen != 0 {
			return nil, E.New("simpletls: EOS frame with padding")
		}
		return nil, &streamEnd{io.EOF}
	}
	if dataLen == frameErr {
		if padLen == 0 {
			return nil, &streamEnd{errAborted}
		}
		msg := make([]byte, padLen)
		if _, err := io.ReadFull(r, msg); err != nil {
			return nil, err
		}
		return nil, &streamEnd{E.New("remote: ", string(msg))}
	}
	data := make([]byte, dataLen)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return nil, err
		}
	}
	return data, nil
}
