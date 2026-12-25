package tunnel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"testing"
)

type recordStream struct {
	net.Conn
	bytes.Buffer
}

func (c *recordStream) Read(p []byte) (int, error)  { return c.Buffer.Read(p) }
func (c *recordStream) Write(p []byte) (int, error) { return c.Buffer.Write(p) }

// The record vectors of the handshake package hold for the record layer here.
func TestHandshakeRecordVectors(t *testing.T) {
	load := func(name string, into any) {
		data, err := os.ReadFile("../internal/handshake/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, into); err != nil {
			t.Fatal(err)
		}
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) == 0 {
			t.Fatalf("bad hex %q", s)
		}
		return b
	}
	type record struct{ Frame, Record string }
	var sessions []struct {
		Name         string
		ClientToExit string `json:"client_to_exit"`
		ExitToClient string `json:"exit_to_client"`
	}
	var vectors []struct {
		Name         string
		ClientToExit []record `json:"client_to_exit"`
		ExitToClient []record `json:"exit_to_client"`
	}
	load("vectors.json", &sessions)
	load("records.json", &vectors)
	if len(vectors) == 0 || len(vectors) != len(sessions) {
		t.Fatalf("%d record vectors for %d sessions", len(vectors), len(sessions))
	}
	for i, v := range vectors {
		if v.Name != sessions[i].Name {
			t.Fatalf("vector %q for session %q", v.Name, sessions[i].Name)
		}
		for key, records := range map[string][]record{sessions[i].ClientToExit: v.ClientToExit, sessions[i].ExitToClient: v.ExitToClient} {
			if len(records) != 2 {
				t.Fatalf("%s: %d records", v.Name, len(records))
			}
			conn := &recordStream{}
			writer := &wssRecords{conn: conn, seal: wssAEAD(unhex(key))}
			reader := &wssRecords{conn: conn, open: wssAEAD(unhex(key))}
			for _, r := range records {
				if err := writer.write(unhex(r.Frame)); err != nil {
					t.Fatal(err)
				}
				if got := conn.Bytes(); !bytes.Equal(got, unhex(r.Record)) {
					t.Fatalf("%s: wrote %x", v.Name, got)
				}
				frame, err := reader.read()
				if err != nil || !bytes.Equal(frame, unhex(r.Frame)) {
					t.Fatalf("%s: read %x: %v", v.Name, frame, err)
				}
			}
		}
	}
}
