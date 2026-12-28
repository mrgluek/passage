package handshake

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

const recordFile = "testdata/records.json"

// The first records of each direction of the sessions in vectors.json. A record
// is its length (2) and AES-256-GCM of the frame, with a nonce of 4 zero bytes
// and the record number (8), from 0 in each direction, and no additional data.
type recordVector struct {
	Name         string   `json:"name"` // as in vectors.json
	ClientToExit []record `json:"client_to_exit"`
	ExitToClient []record `json:"exit_to_client"`
}

type record struct {
	Frame  string `json:"frame"` // type (1), stream ID (4), body
	Record string `json:"record"`
}

func TestRecordVectors(t *testing.T) {
	seal := func(key string, frames ...string) (records []record) {
		raw, err := hex.DecodeString(key)
		if err != nil {
			t.Fatal(err)
		}
		aead := testAEAD(t, raw)
		for i, frame := range frames {
			plain, err := hex.DecodeString(frame)
			if err != nil {
				t.Fatal(err)
			}
			nonce := binary.BigEndian.AppendUint64(make([]byte, 4), uint64(i))
			out := binary.BigEndian.AppendUint16(nil, uint16(len(plain)+aead.Overhead()))
			records = append(records, record{Frame: frame, Record: hex.EncodeToString(aead.Seal(out, nonce, plain, nil))})
		}
		return records
	}
	open := hex.EncodeToString([]byte("\x01\x00\x00\x00\x01\x01\xbbexample.org"))
	hello := hex.EncodeToString([]byte("\x00\x00\x00\x00\x00\x00\x20"))
	ping := hex.EncodeToString([]byte("\x03\x00\x00\x00\x01ping"))
	pong := hex.EncodeToString([]byte("\x03\x00\x00\x00\x01pong"))

	var vectors []recordVector
	for _, input := range vectorInputs() {
		v := compute(t, input)
		vectors = append(vectors, recordVector{
			Name:         v.Name,
			ClientToExit: seal(v.ClientToExit, open, ping),
			ExitToClient: seal(v.ExitToClient, hello, pong),
		})
	}
	got, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(recordFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Fatalf("%s does not match the implementation", recordFile)
	}
}
